package auth

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/InfraSecID/yara-registry-scanner/internal/store"
)

func TestLocalLoginSessionAndCSRF(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "scanner.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	svc, err := New(ctx, db, Config{
		BootstrapUsername: "admin",
		BootstrapPassword: "correct-horse-battery-staple-2026",
	})
	if err != nil {
		t.Fatal(err)
	}

	user, err := svc.Login(ctx, "192.0.2.5:1234", "admin", "correct-horse-battery-staple-2026")
	if err != nil || user.Role != "admin" {
		t.Fatalf("login = (%+v, %v)", user, err)
	}
	if _, err := svc.Login(ctx, "192.0.2.5:1234", "admin", "wrong-password"); err == nil {
		t.Fatal("expected invalid password error")
	}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "https://scanner.test/logout", nil)
	if err := svc.SetSession(rec, req, user.ID); err != nil {
		t.Fatal(err)
	}
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 || cookies[0].HttpOnly == false {
		t.Fatalf("unexpected session cookies: %+v", cookies)
	}
	sessionRequest := httptest.NewRequest(http.MethodPost, "https://scanner.test/logout", strings.NewReader("csrf="+cookies[0].Value))
	sessionRequest.AddCookie(cookies[0])
	sessionRequest.Header.Set("Origin", "https://scanner.test")
	session, err := svc.Session(sessionRequest)
	if err != nil {
		t.Fatal(err)
	}
	sessionRequest.Body = io.NopCloser(strings.NewReader("csrf=" + session.CSRFToken))
	sessionRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if !svc.CSRFValid(sessionRequest) {
		t.Fatal("valid same-origin CSRF token was rejected")
	}
	sessionRequest.Header.Set("Origin", "https://attacker.test")
	if svc.CSRFValid(sessionRequest) {
		t.Fatal("cross-origin request was accepted")
	}
}
