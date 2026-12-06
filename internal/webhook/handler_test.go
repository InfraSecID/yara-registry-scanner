package webhook

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

const testSecret = "test-secret-with-enough-entropy"

func sign(secret string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

func TestValidSignature(t *testing.T) {
	h := &Handler{cfg: Config{Secret: testSecret}}
	body := []byte(`{"events":[]}`)
	if !h.validSignature(body, sign(testSecret, body)) {
		t.Fatal("valid signature was rejected")
	}
}

func TestValidSignatureRejectsTampering(t *testing.T) {
	h := &Handler{cfg: Config{Secret: testSecret}}
	body := []byte(`{"events":[]}`)
	sig := sign(testSecret, body)
	if h.validSignature([]byte(`{"events":[{"action":"push"}]}`), sig) {
		t.Fatal("signature from a different body was accepted")
	}
	if h.validSignature(body, "sha256=deadbeef") {
		t.Fatal("malformed signature was accepted")
	}
	if h.validSignature(body, "") {
		t.Fatal("empty signature was accepted")
	}
	if h.validSignature(body, sign("wrong-secret-value", body)) {
		t.Fatal("signature with the wrong secret was accepted")
	}
}

func TestSignatureDisabledWhenSecretEmpty(t *testing.T) {
	h := &Handler{cfg: Config{}}
	if !h.validSignature([]byte("anything"), "") {
		t.Fatal("empty secret should disable verification (dev mode)")
	}
}

func TestBuildImageRef(t *testing.T) {
	got, err := buildImageRef("registry.example.com:5000", "team/app", "v1.2.3")
	if err != nil {
		t.Fatal(err)
	}
	if got != "registry.example.com:5000/team/app:v1.2.3" {
		t.Fatalf("unexpected ref: %s", got)
	}

	got, err = buildImageRef("", "library/alpine", "3.19")
	if err != nil {
		t.Fatal(err)
	}
	if got != "library/alpine:3.19" {
		t.Fatalf("unexpected ref: %s", got)
	}
}

func TestBuildImageRefRejectsInjection(t *testing.T) {
	cases := []struct{ repo, tag, host string }{
		{"../../etc/passwd", "latest", ""},
		{"repo;rm -rf /", "latest", ""},
		{"repo", "latest;id", ""},
		{"repo", "latest", "evil.example.com/../../x"},
		{"repo", "latest", "http://registry"},
		{"UPPERCASE", "latest", ""},
		{"repo", "", ""},
	}
	for _, tc := range cases {
		if _, err := buildImageRef(tc.host, tc.repo, tc.tag); err == nil {
			t.Fatalf("buildImageRef(%q,%q,%q) accepted an invalid reference", tc.host, tc.repo, tc.tag)
		}
	}
}

func TestValidateRegistryHost(t *testing.T) {
	for _, host := range []string{"", "localhost", "registry:5000", "registry.example.com:443"} {
		if err := validateRegistryHost(host); err != nil {
			t.Fatalf("valid host %q rejected: %v", host, err)
		}
	}
	for _, host := range []string{"http://registry", "registry/extra", "registry:99999", "host name"} {
		if err := validateRegistryHost(host); err == nil {
			t.Fatalf("invalid host %q accepted", host)
		}
	}
}
