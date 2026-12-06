package metrics

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestLabelValueReplacesControlCharacters(t *testing.T) {
	got := LabelValue("team/app:v1\n\x1b[31m")
	if strings.ContainsAny(got, "\n\x1b") {
		t.Fatalf("control characters survived: %q", got)
	}
	if got != "team/app:v1__[31m" {
		t.Fatalf("unexpected sanitized value: %q", got)
	}
}

func TestLabelValueReplacesInvalidUTF8(t *testing.T) {
	got := LabelValue("bad\xffvalue")
	if !utf8.ValidString(got) {
		t.Fatalf("result is not valid UTF-8: %q", got)
	}
	if got != "bad_value" {
		t.Fatalf("unexpected sanitized value: %q", got)
	}
}

func TestLabelValueTruncatesOnRuneBoundary(t *testing.T) {
	long := strings.Repeat("é", maxLabelBytes) // two bytes per rune
	got := LabelValue(long)
	if len(got) > maxLabelBytes {
		t.Fatalf("value is %d bytes, want <= %d", len(got), maxLabelBytes)
	}
	if !utf8.ValidString(got) {
		t.Fatalf("truncation split a rune: %q", got)
	}
}

func TestLabelValuePassesNormalValues(t *testing.T) {
	const value = "registry.example.com:5000/team/app:v1.2.3"
	if got := LabelValue(value); got != value {
		t.Fatalf("normal value changed: %q", got)
	}
}
