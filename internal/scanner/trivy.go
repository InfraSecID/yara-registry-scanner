package scanner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

const maxTrivyReportBytes = 64 << 20

type SecurityFinding struct {
	ID               string   `json:"id"`
	Kind             string   `json:"kind"`
	Severity         string   `json:"severity"`
	Title            string   `json:"title"`
	Target           string   `json:"target,omitempty"`
	Package          string   `json:"package,omitempty"`
	InstalledVersion string   `json:"installed_version,omitempty"`
	FixedVersion     string   `json:"fixed_version,omitempty"`
	PrimaryURL       string   `json:"primary_url,omitempty"`
	References       []string `json:"references,omitempty"`
	RuleID           string   `json:"rule_id,omitempty"`
	Line             int      `json:"line,omitempty"`
}

type trivyReport struct {
	Results []struct {
		Target            string                  `json:"Target"`
		Vulnerabilities   []trivyVulnerability    `json:"Vulnerabilities"`
		Misconfigurations []trivyMisconfiguration `json:"Misconfigurations"`
		Secrets           []trivySecret           `json:"Secrets"`
		Licenses          []trivyLicense          `json:"Licenses"`
	} `json:"Results"`
}

type trivyVulnerability struct {
	ID               string   `json:"VulnerabilityID"`
	PkgName          string   `json:"PkgName"`
	InstalledVersion string   `json:"InstalledVersion"`
	FixedVersion     string   `json:"FixedVersion"`
	Severity         string   `json:"Severity"`
	Title            string   `json:"Title"`
	PrimaryURL       string   `json:"PrimaryURL"`
	References       []string `json:"References"`
}

type trivyMisconfiguration struct {
	ID         string   `json:"ID"`
	Type       string   `json:"Type"`
	Severity   string   `json:"Severity"`
	Message    string   `json:"Message"`
	Title      string   `json:"Title"`
	PrimaryURL string   `json:"PrimaryURL"`
	References []string `json:"References"`
}

type trivySecret struct {
	RuleID    string `json:"RuleID"`
	Category  string `json:"Category"`
	Severity  string `json:"Severity"`
	Title     string `json:"Title"`
	StartLine int    `json:"StartLine"`
}

type trivyLicense struct {
	Name     string `json:"Name"`
	Severity string `json:"Severity"`
	PkgName  string `json:"PkgName"`
}

func runTrivy(ctx context.Context, binary, cacheDir, rootfs string) ([]SecurityFinding, error) {
	if binary == "" {
		binary = "trivy"
	}
	output, err := os.CreateTemp("", "trivy-report-*.json")
	if err != nil {
		return nil, fmt.Errorf("create Trivy report file: %w", err)
	}
	outputPath := output.Name()
	if err := output.Close(); err != nil {
		_ = os.Remove(outputPath)
		return nil, fmt.Errorf("close Trivy report file: %w", err)
	}
	defer os.Remove(outputPath)

	args := []string{"fs", "--quiet", "--scanners", "vuln,misconfig,secret,license", "--format", "json", "--output", outputPath}
	if cacheDir != "" {
		args = append(args, "--cache-dir", cacheDir)
	}
	args = append(args, rootfs)
	cmd := exec.CommandContext(ctx, binary, args...)
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return nil, errors.New("Trivy scan failed")
		}
		return nil, fmt.Errorf("run Trivy: %w", err)
	}

	info, err := os.Stat(outputPath)
	if err != nil {
		return nil, fmt.Errorf("stat Trivy report: %w", err)
	}
	if info.Size() > maxTrivyReportBytes {
		return nil, fmt.Errorf("Trivy report exceeds %d bytes", maxTrivyReportBytes)
	}
	f, err := os.Open(outputPath)
	if err != nil {
		return nil, fmt.Errorf("open Trivy report: %w", err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxTrivyReportBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read Trivy report: %w", err)
	}
	return parseTrivyReport(data)
}

func parseTrivyReport(data []byte) ([]SecurityFinding, error) {
	var report trivyReport
	if err := json.Unmarshal(data, &report); err != nil {
		return nil, fmt.Errorf("parse Trivy report: %w", err)
	}
	findings := make([]SecurityFinding, 0)
	for _, result := range report.Results {
		target := filepath.ToSlash(filepath.Clean(result.Target))
		for _, vuln := range result.Vulnerabilities {
			findings = append(findings, SecurityFinding{
				ID: vuln.ID, Kind: "vulnerability", Severity: cleanSeverity(vuln.Severity),
				Title: vuln.Title, Target: target, Package: vuln.PkgName,
				InstalledVersion: vuln.InstalledVersion, FixedVersion: vuln.FixedVersion,
				PrimaryURL: safeURL(vuln.PrimaryURL), References: safeURLs(vuln.References),
			})
		}
		for _, item := range result.Misconfigurations {
			title := item.Title
			if title == "" {
				title = item.Message
			}
			findings = append(findings, SecurityFinding{
				ID: item.ID, Kind: "misconfiguration", Severity: cleanSeverity(item.Severity),
				Title: title, Target: target, PrimaryURL: safeURL(item.PrimaryURL), References: safeURLs(item.References),
			})
		}
		for _, item := range result.Secrets {
			findings = append(findings, SecurityFinding{
				ID: item.Category, Kind: "secret", Severity: cleanSeverity(item.Severity),
				Title: item.Title, Target: target, RuleID: item.RuleID, Line: item.StartLine,
			})
		}
		for _, item := range result.Licenses {
			findings = append(findings, SecurityFinding{
				ID: item.Name, Kind: "license", Severity: cleanSeverity(item.Severity),
				Title: item.Name, Target: target, Package: item.PkgName,
			})
		}
	}
	return findings, nil
}

func cleanSeverity(severity string) string {
	switch strings.ToUpper(strings.TrimSpace(severity)) {
	case "CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN":
		return strings.ToUpper(strings.TrimSpace(severity))
	default:
		return "UNKNOWN"
	}
}

func safeURL(value string) string {
	if strings.HasPrefix(value, "https://") || strings.HasPrefix(value, "http://") {
		return value
	}
	return ""
}

func safeURLs(values []string) []string {
	out := make([]string, 0, len(values))
	for _, value := range values {
		if safe := safeURL(value); safe != "" {
			out = append(out, safe)
			if len(out) == 10 {
				break
			}
		}
	}
	return out
}
