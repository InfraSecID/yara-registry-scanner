// Package webhook implements the registry push webhook endpoint: HMAC
// verification, bounded payload parsing, and a bounded asynchronous scan queue.
package webhook

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/InfraSecID/yara-registry-scanner/internal/metrics"
	"github.com/InfraSecID/yara-registry-scanner/internal/scanner"
)

const (
	// SignatureHeader carries "sha256=<hex>" over the exact request body.
	SignatureHeader = "X-Registry-Signature"
	// CallbackSignatureHeader signs outbound verdict callbacks with the same
	// shared secret (when configured).
	CallbackSignatureHeader = "X-Scanner-Signature"

	signaturePrefix = "sha256="
)

var (
	// Docker distribution repository name grammar (lowercase only).
	repositoryPattern = regexp.MustCompile(`^[a-z0-9]+(?:(?:[._]|__|[-]+)[a-z0-9]+)*(?:/[a-z0-9]+(?:(?:[._]|__|[-]+)[a-z0-9]+)*)*$`)
	tagPattern        = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`)
	registryPattern   = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?(?::[0-9]{1,5})?$`)
)

var ErrQueueFull = errors.New("scanner queue is full")

// Config configures the webhook handler.
type Config struct {
	Secret              string
	CallbackURL         string
	RegistryHost        string
	Workers             int
	QueueSize           int
	MaxBodyBytes        int64
	MaxEventsPerRequest int
	OnQueued            func(id, image, requestedBy string) error
	OnStarted           func(id string) error
	OnFinished          func(id string, result *scanner.ScanResult, scanErr error) error
}

// ScanFunc is the scanner entry point (injected for tests).
type ScanFunc func(ctx context.Context, imageRef string) (*scanner.ScanResult, error)

type job struct {
	id          string
	image       string
	requestedBy string
	queuedAt    time.Time
}

// Handler owns the worker pool and the optional callback client.
type Handler struct {
	cfg          Config
	scan         ScanFunc
	log          *slog.Logger
	metrics      *metrics.Metrics
	httpClient   *http.Client
	callbackURL  *url.URL
	callbackHost string

	jobs      chan job
	wg        sync.WaitGroup
	baseCtx   context.Context
	cancel    context.CancelFunc
	mu        sync.RWMutex
	closed    bool
	closeOnce sync.Once
}

// New validates configuration and starts the worker pool.
func New(cfg Config, scan ScanFunc, log *slog.Logger, m *metrics.Metrics) (*Handler, error) {
	if scan == nil {
		return nil, errors.New("scan function is required")
	}
	if log == nil {
		log = slog.Default()
	}
	if cfg.Workers <= 0 {
		cfg.Workers = 2
	}
	if cfg.Workers > 64 {
		return nil, errors.New("workers must be <= 64")
	}
	if cfg.QueueSize <= 0 {
		cfg.QueueSize = 100
	}
	if cfg.QueueSize > 10000 {
		return nil, errors.New("queue size must be <= 10000")
	}
	if cfg.MaxBodyBytes <= 0 {
		cfg.MaxBodyBytes = 1 << 20
	}
	if cfg.MaxBodyBytes > 8<<20 {
		return nil, errors.New("max body bytes must be <= 8 MiB")
	}
	if cfg.MaxEventsPerRequest <= 0 {
		cfg.MaxEventsPerRequest = 50
	}
	if cfg.MaxEventsPerRequest > 1000 {
		return nil, errors.New("max events per request must be <= 1000")
	}
	if err := validateRegistryHost(cfg.RegistryHost); err != nil {
		return nil, err
	}
	if cfg.Secret != "" && len(cfg.Secret) < 16 {
		log.Warn("WEBHOOK_SECRET is shorter than 16 bytes; use a high-entropy secret in production")
	}

	var callbackURL *url.URL
	callbackHost := ""
	if strings.TrimSpace(cfg.CallbackURL) != "" {
		u, err := url.Parse(cfg.CallbackURL)
		if err != nil {
			return nil, errors.New("CALLBACK_URL is not a valid URL")
		}
		if u.Scheme != "http" && u.Scheme != "https" {
			return nil, errors.New("CALLBACK_URL must use http or https")
		}
		if u.Host == "" || u.User != nil {
			return nil, errors.New("CALLBACK_URL must have a host and must not embed credentials")
		}
		callbackURL = u
		callbackHost = u.Host
	}

	ctx, cancel := context.WithCancel(context.Background())
	h := &Handler{
		cfg:          cfg,
		scan:         scan,
		log:          log,
		metrics:      m,
		httpClient:   &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		callbackURL:  callbackURL,
		callbackHost: callbackHost,
		jobs:         make(chan job, cfg.QueueSize),
		baseCtx:      ctx,
		cancel:       cancel,
	}
	for i := 0; i < cfg.Workers; i++ {
		h.wg.Add(1)
		go h.worker()
	}
	return h, nil
}

// HandleWebhook accepts POST /webhook. It validates the signature before
// parsing, returns 202 after enqueueing, and never performs scanning inline.
func (h *Handler) HandleWebhook(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, h.cfg.MaxBodyBytes)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			h.countError("webhook_body_too_large")
			writeError(w, http.StatusRequestEntityTooLarge, "payload too large")
			return
		}
		h.countError("webhook_read_failed")
		writeError(w, http.StatusBadRequest, "could not read request body")
		return
	}

	if !h.validSignature(body, r.Header.Get(SignatureHeader)) {
		h.countError("webhook_invalid_signature")
		writeError(w, http.StatusUnauthorized, "invalid signature")
		return
	}

	var payload registryPayload
	if err := json.Unmarshal(body, &payload); err != nil {
		h.countError("webhook_invalid_json")
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	if len(payload.Events) > h.cfg.MaxEventsPerRequest {
		h.countError("webhook_too_many_events")
		writeError(w, http.StatusRequestEntityTooLarge, "too many events")
		return
	}

	accepted, invalid, overloaded := 0, 0, false
	persistFailed := false
	for _, event := range payload.Events {
		if event.Action != "push" {
			continue
		}
		ref, err := buildImageRef(h.cfg.RegistryHost, event.Target.Repository, event.Target.Tag)
		if err != nil {
			invalid++
			h.log.Warn("ignoring push event with invalid image reference")
			continue
		}
		if _, err := h.SubmitImage(ref, "webhook"); err == nil {
			accepted++
		} else if errors.Is(err, ErrQueueFull) {
			overloaded = true
		} else {
			persistFailed = true
			h.log.Error("could not enqueue webhook scan", "error", err)
		}
	}

	h.log.Info("registry webhook processed", "events", len(payload.Events), "accepted", accepted, "invalid", invalid, "overloaded", overloaded)

	if overloaded {
		h.countError("webhook_queue_full")
		w.Header().Set("Retry-After", "5")
		writeJSON(w, http.StatusServiceUnavailable, webhookResponse{Status: "partial", Accepted: accepted, Error: "scanner queue is full; retry later"})
		return
	}
	if persistFailed {
		h.countError("scan_persist_failed")
		writeJSON(w, http.StatusServiceUnavailable, webhookResponse{Status: "partial", Accepted: accepted, Error: "could not persist all scan jobs"})
		return
	}
	if accepted == 0 && invalid > 0 {
		h.countError("webhook_invalid_reference")
		writeError(w, http.StatusBadRequest, "no valid push events")
		return
	}
	writeJSON(w, http.StatusAccepted, webhookResponse{Status: "queued", Accepted: accepted, Rejected: invalid})
}

// Close stops accepting jobs, drains the queue until ctx expires, then cancels
// in-flight scans. It is safe to call more than once.
func (h *Handler) Close(ctx context.Context) error {
	h.closeOnce.Do(func() {
		h.mu.Lock()
		h.closed = true
		close(h.jobs)
		h.mu.Unlock()
	})

	done := make(chan struct{})
	go func() {
		h.wg.Wait()
		close(done)
	}()

	select {
	case <-done:
		h.cancel()
		return nil
	case <-ctx.Done():
		h.cancel()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
		}
		return ctx.Err()
	}
}

// SubmitImage queues one image scan and returns its durable scan ID.
func (h *Handler) SubmitImage(imageRef, requestedBy string) (string, error) {
	if strings.TrimSpace(imageRef) == "" {
		return "", errors.New("image reference is required")
	}
	id, err := newJobID()
	if err != nil {
		return "", fmt.Errorf("create scan ID: %w", err)
	}
	j := job{id: id, image: imageRef, requestedBy: requestedBy, queuedAt: time.Now().UTC()}

	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return "", errors.New("scanner is shutting down")
	}
	if len(h.jobs) == cap(h.jobs) {
		return "", ErrQueueFull
	}
	if h.cfg.OnQueued != nil {
		if err := h.cfg.OnQueued(j.id, j.image, j.requestedBy); err != nil {
			return "", fmt.Errorf("record queued scan: %w", err)
		}
	}
	select {
	case h.jobs <- j:
		return id, nil
	default:
		if h.cfg.OnFinished != nil {
			if err := h.cfg.OnFinished(id, nil, errors.New("scanner queue is full")); err != nil {
				h.log.Error("could not record rejected scan", "scan_id", id, "error", err)
			}
		}
		return "", ErrQueueFull
	}
}

// ResumeImage puts a previously persisted job back on the queue without
// creating a second database record.
func (h *Handler) ResumeImage(id, imageRef, requestedBy string) error {
	if id == "" || strings.TrimSpace(imageRef) == "" {
		return errors.New("scan ID and image reference are required")
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return errors.New("scanner is shutting down")
	}
	select {
	case h.jobs <- job{id: id, image: imageRef, requestedBy: requestedBy, queuedAt: time.Now().UTC()}:
		return nil
	default:
		return errors.New("scanner recovery queue is full")
	}
}

func (h *Handler) worker() {
	defer h.wg.Done()
	for {
		select {
		case <-h.baseCtx.Done():
			return
		case j, ok := <-h.jobs:
			if !ok {
				return
			}
			if h.baseCtx.Err() != nil {
				return
			}
			h.process(j)
		}
	}
}

func (h *Handler) process(j job) {
	if h.cfg.OnStarted != nil {
		if err := h.cfg.OnStarted(j.id); err != nil {
			h.log.Error("could not record scan start", "scan_id", j.id, "error", err)
		}
	}
	result, err := h.scan(h.baseCtx, j.image)
	if result != nil {
		result.ScanID = j.id
	}
	if h.cfg.OnFinished != nil {
		if persistErr := h.cfg.OnFinished(j.id, result, err); persistErr != nil {
			h.log.Error("could not persist scan result", "scan_id", j.id, "error", persistErr)
		}
	}
	if err != nil {
		h.countError("scan_failed")
		h.log.Error("asynchronous scan failed", "image", j.image, "queue_wait_ms", time.Since(j.queuedAt).Milliseconds(), "error", err)
		return
	}

	h.log.Info("asynchronous scan finished",
		"scan_id", result.ScanID,
		"image", result.Image,
		"verdict", result.Verdict,
		"matches", result.TotalMatches,
		"matches_stored", len(result.Matches),
		"matches_truncated", result.Truncated,
		"duration_ms", result.DurationMS,
	)

	if h.callbackURL != nil {
		if err := h.sendCallback(h.baseCtx, result); err != nil {
			h.countError("callback_failed")
			h.log.Warn("verdict callback failed", "callback_host", h.callbackHost, "error", err)
		}
	}

}

func newJobID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func (h *Handler) sendCallback(ctx context.Context, result *scanner.ScanResult) error {
	body, err := json.Marshal(result)
	if err != nil {
		return fmt.Errorf("marshal verdict: %w", err)
	}

	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, h.callbackURL.String(), bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("build callback request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "yara-registry-scanner")
	if h.cfg.Secret != "" {
		mac := hmac.New(sha256.New, []byte(h.cfg.Secret))
		_, _ = mac.Write(body)
		req.Header.Set(CallbackSignatureHeader, signaturePrefix+hex.EncodeToString(mac.Sum(nil)))
	}

	resp, err := h.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("post callback: %w", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("callback returned HTTP %d", resp.StatusCode)
	}
	return nil
}

// validSignature verifies "sha256=<hex>" over body using a constant-time
// comparison. An empty configured secret disables verification (dev mode).
func (h *Handler) validSignature(body []byte, header string) bool {
	if h.cfg.Secret == "" {
		return true
	}
	header = strings.TrimSpace(header)
	header = strings.TrimPrefix(header, signaturePrefix)
	provided, err := hex.DecodeString(header)
	if err != nil || len(provided) != sha256.Size {
		return false
	}
	mac := hmac.New(sha256.New, []byte(h.cfg.Secret))
	_, _ = mac.Write(body)
	return hmac.Equal(mac.Sum(nil), provided)
}

func (h *Handler) countError(reason string) {
	if h.metrics != nil {
		h.metrics.ScanErrors.WithLabelValues(reason).Inc()
	}
}

type registryPayload struct {
	Events []registryEvent `json:"events"`
}

type registryEvent struct {
	Action string `json:"action"`
	Target struct {
		Repository string `json:"repository"`
		Tag        string `json:"tag"`
		Digest     string `json:"digest"`
	} `json:"target"`
}

type webhookResponse struct {
	Status   string `json:"status"`
	Accepted int    `json:"accepted"`
	Rejected int    `json:"rejected,omitempty"`
	Error    string `json:"error,omitempty"`
}

func buildImageRef(registryHost, repository, tag string) (string, error) {
	repository = strings.TrimSpace(repository)
	tag = strings.TrimSpace(tag)
	registryHost = strings.TrimSpace(registryHost)

	if len(repository) == 0 || len(repository) > 255 || !repositoryPattern.MatchString(repository) {
		return "", errors.New("invalid repository name")
	}
	if !tagPattern.MatchString(tag) {
		return "", errors.New("invalid image tag")
	}
	if registryHost != "" {
		if err := validateRegistryHost(registryHost); err != nil {
			return "", err
		}
		return registryHost + "/" + repository + ":" + tag, nil
	}
	return repository + ":" + tag, nil
}

func validateRegistryHost(host string) error {
	host = strings.TrimSpace(host)
	if host == "" {
		return nil
	}
	if len(host) > 253 || !registryPattern.MatchString(host) {
		return errors.New("REGISTRY_HOST is not a valid host[:port]")
	}
	if idx := strings.LastIndex(host, ":"); idx >= 0 {
		port, err := strconv.Atoi(host[idx+1:])
		if err != nil || port < 1 || port > 65535 {
			return errors.New("REGISTRY_HOST has an invalid port")
		}
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}
