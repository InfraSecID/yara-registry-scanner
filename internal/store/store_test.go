package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/InfraSecID/yara-registry-scanner/internal/scanner"
)

func TestStorePersistsUsersSessionsAndScanResults(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "scanner.db")
	db, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.EnsureBootstrapAdmin(ctx, "admin", "bcrypt-hash"); err != nil {
		t.Fatal(err)
	}
	admin, err := db.UserByUsername(ctx, "ADMIN")
	if err != nil || admin.Role != "admin" {
		t.Fatalf("admin lookup = (%+v, %v)", admin, err)
	}

	expires := time.Now().UTC().Add(time.Hour)
	if err := db.CreateSession(ctx, "hashed-token", admin.ID, "csrf", expires); err != nil {
		t.Fatal(err)
	}
	session, err := db.SessionByToken(ctx, "hashed-token")
	if err != nil || session.CSRFToken != "csrf" {
		t.Fatalf("session lookup = (%+v, %v)", session, err)
	}

	result := &scanner.ScanResult{
		ScanID: "scan-1", Image: "registry:5000/team/app:1",
		Verdict: "suspicious", Findings: []scanner.SecurityFinding{{ID: "CVE-2026-1234", Kind: "vulnerability", Severity: "HIGH"}},
	}
	if err := db.CreateScan(ctx, "scan-1", result.Image, admin.Username); err != nil {
		t.Fatal(err)
	}
	if err := db.SetScanRunning(ctx, "scan-1"); err != nil {
		t.Fatal(err)
	}
	if err := db.CompleteScan(ctx, "scan-1", result); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	db, err = Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	got, err := db.ScanByID(ctx, "scan-1")
	if err != nil || got.Status != "completed" || got.Result == nil || got.Result.Findings[0].ID != "CVE-2026-1234" {
		t.Fatalf("scan lookup = (%+v, %v)", got, err)
	}
}

func TestStorePreventsRemovingLastAdmin(t *testing.T) {
	db, err := Open(context.Background(), filepath.Join(t.TempDir(), "scanner.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.EnsureBootstrapAdmin(context.Background(), "admin", "hash"); err != nil {
		t.Fatal(err)
	}
	admin, err := db.UserByUsername(context.Background(), "admin")
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SetUserRole(context.Background(), admin.ID, "viewer"); !errors.Is(err, ErrLastAdmin) {
		t.Fatalf("SetUserRole error = %v, want ErrLastAdmin", err)
	}
}

func TestCredentialChangesRevokeExistingSessions(t *testing.T) {
	ctx := context.Background()
	db, err := Open(ctx, filepath.Join(t.TempDir(), "scanner.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.EnsureBootstrapAdmin(ctx, "admin", "initial-hash"); err != nil {
		t.Fatal(err)
	}
	admin, err := db.UserByUsername(ctx, "admin")
	if err != nil {
		t.Fatal(err)
	}
	for _, token := range []string{"password-session", "disabled-session"} {
		if err := db.CreateSession(ctx, token, admin.ID, "csrf", time.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.SetPasswordHash(ctx, admin.ID, "updated-hash"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SessionByToken(ctx, "password-session"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("password update session error = %v, want ErrNotFound", err)
	}
	if err := db.CreateSession(ctx, "disabled-session", admin.ID, "csrf", time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := db.SetUserDisabled(ctx, admin.ID, true); !errors.Is(err, ErrLastAdmin) {
		t.Fatalf("disable last admin error = %v, want ErrLastAdmin", err)
	}

	operator, err := db.CreateUser(ctx, "operator", "", "operator", "hash", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := db.CreateSession(ctx, "operator-session", operator.ID, "csrf", time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := db.SetUserDisabled(ctx, operator.ID, true); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SessionByToken(ctx, "operator-session"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("disabled user session error = %v, want ErrNotFound", err)
	}
}
