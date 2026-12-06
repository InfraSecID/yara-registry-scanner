// Package metrics defines and registers the Prometheus collectors exposed by
// the scanner. All collectors are created against an explicit registerer so
// tests (and future multi-instance deployments) do not fight over the default
// registry.
package metrics

import (
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

// maxLabelBytes bounds label values. Image references and rule metadata are
// attacker-influenced (an attacker can push thousands of tags), so unbounded
// labels would create a metrics-cardinality denial of service.
const maxLabelBytes = 200

// Metrics is the set of scanner collectors.
type Metrics struct {
	ScansTotal   *prometheus.CounterVec
	ScanDuration *prometheus.HistogramVec
	MatchesTotal *prometheus.CounterVec
	FilesScanned *prometheus.CounterVec
	ScanErrors   *prometheus.CounterVec
}

// New creates and registers all collectors with reg.
func New(reg prometheus.Registerer) *Metrics {
	if reg == nil {
		reg = prometheus.DefaultRegisterer
	}
	factory := promauto.With(reg)
	return &Metrics{
		ScansTotal: factory.NewCounterVec(prometheus.CounterOpts{
			Name: "yara_scans_total",
			Help: "Total number of completed image scans, partitioned by image and verdict.",
		}, []string{"image", "verdict"}),

		ScanDuration: factory.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "yara_scan_duration_seconds",
			Help:    "End-to-end image scan duration in seconds (pull, extract, scan).",
			Buckets: prometheus.ExponentialBuckets(1, 2, 12), // 1s .. ~34m
		}, []string{"image"}),

		MatchesTotal: factory.NewCounterVec(prometheus.CounterOpts{
			Name: "yara_matches_total",
			Help: "Total YARA rule matches, partitioned by rule and severity.",
		}, []string{"rule", "severity"}),

		FilesScanned: factory.NewCounterVec(prometheus.CounterOpts{
			Name: "yara_files_scanned_total",
			Help: "Total regular files submitted to YARA, partitioned by image.",
		}, []string{"image"}),

		ScanErrors: factory.NewCounterVec(prometheus.CounterOpts{
			Name: "yara_scan_errors_total",
			Help: "Total scanner errors, partitioned by a bounded reason label.",
		}, []string{"reason"}),
	}
}

// LabelValue makes an arbitrary string safe to use as a Prometheus label:
// control characters are replaced, invalid UTF-8 is replaced, and oversized
// values are truncated on a rune boundary. The limit is still a cardinality
// mitigation, not a full fix.
func LabelValue(v string) string {
	v = strings.ToValidUTF8(v, "_")
	v = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return '_'
		}
		return r
	}, v)
	if len(v) <= maxLabelBytes {
		return v
	}
	for i := maxLabelBytes; i > 0; i-- {
		if utf8.RuneStart(v[i]) {
			return v[:i]
		}
	}
	return ""
}
