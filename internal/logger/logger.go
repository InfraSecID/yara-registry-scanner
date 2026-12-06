// Package logger builds the structured JSON logger used by the scanner.
//
// Security invariant: log attributes whose keys look like secrets are
// redacted before they reach the sink. Callers must still avoid logging raw
// request bodies, headers, or Docker registry credentials.
package logger

import (
	"log/slog"
	"os"
	"strings"
)

// ServiceName is attached to every log record.
const ServiceName = "yara-registry-scanner"

// sensitiveFragments are matched, case-insensitively, against log attribute
// keys (including nested group keys). Keep this list boring and broad.
var sensitiveFragments = []string{
	"secret",
	"signature",
	"authorization",
	"auth_header",
	"password",
	"passwd",
	"token",
	"credential",
	"api_key",
	"apikey",
	"private_key",
	"cookie",
	"registry_auth",
}

const maxStringAttr = 2048

// New returns a JSON logger writing to stdout. Unknown levels fall back to
// info so a typo cannot silently disable logging.
func New(level string) *slog.Logger {
	var lvl slog.Level
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "debug":
		lvl = slog.LevelDebug
	case "warn", "warning":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	default:
		lvl = slog.LevelInfo
	}

	handler := slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{
		Level:       lvl,
		ReplaceAttr: redact,
	})
	return slog.New(handler).With(slog.String("service", ServiceName))
}

func redact(_ []string, a slog.Attr) slog.Attr {
	key := strings.ToLower(a.Key)
	for _, fragment := range sensitiveFragments {
		if strings.Contains(key, fragment) {
			return slog.String(a.Key, "[REDACTED]")
		}
	}

	// Bound log volume: daemon/YARA errors can contain very long strings.
	if a.Value.Kind() == slog.KindString {
		s := a.Value.String()
		if len(s) > maxStringAttr {
			return slog.String(a.Key, s[:maxStringAttr]+"...(truncated)")
		}
	}
	return a
}
