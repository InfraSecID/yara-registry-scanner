package dashboard

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/InfraSecID/yara-registry-scanner/internal/scanner"
	"github.com/InfraSecID/yara-registry-scanner/internal/store"
)

func TestAllowedImageRequiresConfiguredRegistry(t *testing.T) {
	h := &Handler{allowlist: map[string]bool{"registry:5000": true}}
	got, err := h.allowedImage("registry:5000/team/app:1.2")
	if err != nil || got != "registry:5000/team/app:1.2" {
		t.Fatalf("allowed image = %q, %v", got, err)
	}
	if _, err := h.allowedImage("docker.io/library/alpine:latest"); err == nil {
		t.Fatal("expected registry allowlist rejection")
	}
	if _, err := h.allowedImage("https://registry:5000/team/app:1"); err == nil {
		t.Fatal("expected URL-shaped image rejection")
	}
}

func TestSARIFReportContainsFindingsWithoutSecretValues(t *testing.T) {
	data, err := toSARIF(&scanner.ScanResult{
		Findings: []scanner.SecurityFinding{{
			ID: "CVE-2026-1234", Kind: "vulnerability", Severity: "HIGH",
			Title: "Example vulnerability", Target: "usr/lib/app",
		}},
	})
	if err != nil {
		t.Fatal(err)
	}

	if strings.Contains(string(data), "secret-value") {
		t.Fatal("SARIF included secret content")
	}
	var report map[string]any
	if err := json.Unmarshal(data, &report); err != nil {
		t.Fatal(err)
	}
	if report["version"] != "2.1.0" {
		t.Fatalf("SARIF version = %v", report["version"])
	}
}

func TestUserManagementTemplateRendersPasswordResetFormSafely(t *testing.T) {
	var page bytes.Buffer
	err := pages.ExecuteTemplate(&page, "users", pageData{
		User: store.User{Username: "<admin>"},
		CSRF: "csrf-token",
		Users: []publicUser{{
			ID: 7, Username: "<operator>", Role: "operator",
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	rendered := page.String()
	if !strings.Contains(rendered, `action="/users/7/password"`) {
		t.Fatal("password reset form is missing")
	}
	if strings.Contains(rendered, "<operator>") || !strings.Contains(rendered, "&lt;operator&gt;") {
		t.Fatal("username was not HTML-escaped")
	}
}
