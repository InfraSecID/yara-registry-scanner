package scanner

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestParseTrivyReportNormalizesFindingsAndRedactsSecretValues(t *testing.T) {
	raw := `{
  "Results": [{
    "Target": "rootfs/etc/app.env",
    "Vulnerabilities": [{
      "VulnerabilityID": "CVE-2026-1234", "PkgName": "example", "InstalledVersion": "1.0",
      "FixedVersion": "1.1", "Severity": "HIGH", "Title": "Example issue",
      "PrimaryURL": "https://example.test/CVE-2026-1234"
    }],
    "Misconfigurations": [{"ID":"CFG-1","Severity":"MEDIUM","Message":"Unsafe setting"}],
    "Secrets": [{"RuleID":"generic-password","Category":"Generic","Severity":"CRITICAL","Title":"Potential secret","StartLine":7,"Match":"do-not-store-this"}],
    "Licenses": [{"Name":"GPL-3.0","Severity":"LOW","PkgName":"example"}]
  }]
}`
	findings, err := parseTrivyReport([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 4 {
		t.Fatalf("got %d findings, want 4", len(findings))
	}
	if findings[0].ID != "CVE-2026-1234" || findings[0].Severity != "HIGH" || findings[0].FixedVersion != "1.1" {
		t.Fatalf("unexpected vulnerability finding: %+v", findings[0])
	}
	encoded, err := json.Marshal(findings)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "do-not-store-this") {
		t.Fatal("secret value was retained in normalized findings")
	}
	if findings[2].Kind != "secret" || findings[2].Line != 7 {
		t.Fatalf("unexpected secret finding: %+v", findings[2])
	}
}

func TestParseTrivyReportRejectsMalformedJson(t *testing.T) {
	if _, err := parseTrivyReport([]byte(`{"Results":`)); err == nil {
		t.Fatal("expected parse error")
	}
}
