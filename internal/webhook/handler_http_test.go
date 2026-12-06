package webhook

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/InfraSecID/yara-registry-scanner/internal/scanner"
)

const pushBody = `{"events":[{"action":"push","target":{"repository":"team/app","tag":"v1.2.3"}}]}`

func postWebhook(t *testing.T, h *Handler, body string, signature string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/webhook", bytes.NewReader([]byte(body)))
	req.Header.Set("Content-Type", "application/json")
	if signature != "" {
		req.Header.Set(SignatureHeader, signature)
	}
	rr := httptest.NewRecorder()
	h.HandleWebhook(rr, req)
	return rr
}

func newTestHandler(t *testing.T, scan ScanFunc, workers, queue int) *Handler {
	t.Helper()
	h, err := New(Config{
		Secret:              testSecret,
		Workers:             workers,
		QueueSize:           queue,
		MaxBodyBytes:        1 << 20,
		MaxEventsPerRequest: 50,
	}, scan, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = h.Close(ctx)
	})
	return h
}

func TestHandleWebhookAcceptsSignedPush(t *testing.T) {
	scanned := make(chan string, 1)
	h := newTestHandler(t, func(_ context.Context, image string) (*scanner.ScanResult, error) {
		scanned <- image
		return &scanner.ScanResult{Image: image, ScanID: "test", Verdict: "clean"}, nil
	}, 1, 4)

	rr := postWebhook(t, h, pushBody, sign(testSecret, []byte(pushBody)))
	if rr.Code != http.StatusAccepted {
		t.Fatalf("status = %d, want 202 (body %s)", rr.Code, rr.Body.String())
	}

	select {
	case image := <-scanned:
		if image != "team/app:v1.2.3" {
			t.Fatalf("scanned image = %q", image)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("scan function was not invoked")
	}
}

func TestHandleWebhookRejectsBadSignature(t *testing.T) {
	called := make(chan struct{}, 1)
	h := newTestHandler(t, func(context.Context, string) (*scanner.ScanResult, error) {
		called <- struct{}{}
		return &scanner.ScanResult{}, nil
	}, 1, 4)

	rr := postWebhook(t, h, pushBody, sign("wrong-secret-value", []byte(pushBody)))
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rr.Code)
	}
	select {
	case <-called:
		t.Fatal("scan was queued despite an invalid signature")
	case <-time.After(100 * time.Millisecond):
	}
}

func TestHandleWebhookRejectsOversizedBody(t *testing.T) {
	h := newTestHandler(t, func(context.Context, string) (*scanner.ScanResult, error) {
		return &scanner.ScanResult{}, nil
	}, 1, 4)
	h.cfg.MaxBodyBytes = 64

	body := strings.Repeat("a", 128)
	rr := postWebhook(t, h, body, sign(testSecret, []byte(body)))
	if rr.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want 413", rr.Code)
	}
}

func TestHandleWebhookQueueFull(t *testing.T) {
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	h := newTestHandler(t, func(ctx context.Context, image string) (*scanner.ScanResult, error) {
		select {
		case started <- struct{}{}:
		default:
		}
		select {
		case <-release:
		case <-ctx.Done():
		}
		return &scanner.ScanResult{Image: image, ScanID: "test", Verdict: "clean"}, nil
	}, 1, 1)
	defer close(release)

	// Fill the worker so the queue has a known occupancy.
	if rr := postWebhook(t, h, pushBody, sign(testSecret, []byte(pushBody))); rr.Code != http.StatusAccepted {
		t.Fatalf("first request status = %d", rr.Code)
	}
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("worker did not start the first scan")
	}

	// One event fits in the queue, the second must trip the overload path.
	twoEvents := `{"events":[` +
		`{"action":"push","target":{"repository":"team/app","tag":"v1"}},` +
		`{"action":"push","target":{"repository":"team/app","tag":"v2"}}]}`
	rr := postWebhook(t, h, twoEvents, sign(testSecret, []byte(twoEvents)))
	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503 (body %s)", rr.Code, rr.Body.String())
	}
	if got := rr.Header().Get("Retry-After"); got != "5" {
		t.Fatalf("Retry-After = %q, want 5", got)
	}
	var response webhookResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if response.Status != "partial" || response.Accepted != 1 || response.Error == "" {
		t.Fatalf("partial queue response = %+v, want one accepted scan and an error", response)
	}
}

func TestHandleWebhookRejectsNonPost(t *testing.T) {
	h := newTestHandler(t, func(context.Context, string) (*scanner.ScanResult, error) {
		return &scanner.ScanResult{}, nil
	}, 1, 1)

	req := httptest.NewRequest(http.MethodGet, "/webhook", nil)
	rr := httptest.NewRecorder()
	h.HandleWebhook(rr, req)
	if rr.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d, want 405", rr.Code)
	}
}
