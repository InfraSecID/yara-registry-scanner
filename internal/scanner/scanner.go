package scanner

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/docker/docker/client"

	"github.com/InfraSecID/yara-registry-scanner/internal/metrics"
)

// Config controls one scanner instance.
type Config struct {
	TempDir          string
	TrivyPath        string
	TrivyCacheDir    string
	MaxFileSizeBytes int64
	MaxExtractBytes  int64
	YARATimeout      time.Duration
	ScanTimeout      time.Duration
}

const (
	// maxStoredMatches bounds the matches kept in memory and in the verdict
	// callback. A malicious image can otherwise produce millions of matches and
	// exhaust memory even though every individual file is small.
	maxStoredMatches = 1000
)

// Scanner orchestrates pull -> extract -> YARA -> verdict.
type Scanner struct {
	cli       *client.Client
	yara      *YARAScanner
	extractor *Extractor
	cfg       Config
	log       *slog.Logger
	metrics   *metrics.Metrics
}

// ScanResult is the verdict returned to callers (and the callback endpoint).
type ScanResult struct {
	Image        string            `json:"image"`
	ScanID       string            `json:"scan_id"`
	Verdict      string            `json:"verdict"`
	Matches      []Match           `json:"matches"`
	Findings     []SecurityFinding `json:"security_findings"`
	TotalMatches int64             `json:"total_matches"`
	Truncated    bool              `json:"matches_truncated,omitempty"`
	FilesScanned int64             `json:"files_scanned"`
	FilesSkipped int64             `json:"files_skipped"`
	BytesScanned int64             `json:"bytes_scanned"`
	DurationMS   int64             `json:"duration_ms"`
	StartedAt    time.Time         `json:"started_at"`
	FinishedAt   time.Time         `json:"finished_at"`
}

// New wires a scanner. Defaults are applied for zero-valued limits so a
// misconfiguration cannot silently remove all safety rails.
func New(cli *client.Client, yaraScanner *YARAScanner, cfg Config, log *slog.Logger, m *metrics.Metrics) *Scanner {
	if log == nil {
		log = slog.Default()
	}
	if cfg.MaxFileSizeBytes <= 0 {
		cfg.MaxFileSizeBytes = 100 << 20
	}
	if cfg.MaxExtractBytes <= 0 {
		cfg.MaxExtractBytes = 4 << 30
	}
	if cfg.YARATimeout <= 0 {
		cfg.YARATimeout = 30 * time.Second
	}
	if cfg.ScanTimeout <= 0 {
		cfg.ScanTimeout = 15 * time.Minute
	}
	return &Scanner{
		cli:       cli,
		yara:      yaraScanner,
		extractor: NewExtractor(cli, cfg.MaxExtractBytes),
		cfg:       cfg,
		log:       log,
		metrics:   m,
	}
}

// ScanImage returns a clean/suspicious verdict for imageRef. A returned error
// means no trustworthy verdict was produced; the temp directory is always
// removed on both paths.
func (s *Scanner) ScanImage(parent context.Context, imageRef string) (*ScanResult, error) {
	start := time.Now().UTC()
	scanID := newScanID()
	log := s.log.With("scan_id", scanID, "image", imageRef)

	if imageRef == "" {
		return nil, errors.New("empty image reference")
	}
	ctx, cancel := context.WithTimeout(parent, s.cfg.ScanTimeout)
	defer cancel()

	scanDir, err := os.MkdirTemp(s.cfg.TempDir, "scan-"+scanID+"-")
	if err != nil {
		s.countError("temp_dir")
		return nil, fmt.Errorf("create scan directory: %w", err)
	}
	defer func() {
		if rmErr := os.RemoveAll(scanDir); rmErr != nil {
			log.Warn("could not remove scan temp directory", "error", rmErr)
		}
	}()

	rootfs := filepath.Join(scanDir, "rootfs")
	// #nosec G301 -- rootfs lives under the 0700 scan directory created above.
	if err := os.Mkdir(rootfs, 0o755); err != nil {
		s.countError("temp_dir")
		return nil, fmt.Errorf("create rootfs directory: %w", err)
	}

	log.Info("scan started")
	if err := s.extractor.PullAndExtract(ctx, imageRef, rootfs); err != nil {
		reason := "extract_failed"
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
			reason = "scan_timeout"
		}
		s.countError(reason)
		// The error is returned to the caller and logged there; internal
		// extraction paths stay out of the HTTP response.
		return nil, fmt.Errorf("prepare image filesystem: %w", err)
	}

	findings, err := runTrivy(ctx, s.cfg.TrivyPath, s.cfg.TrivyCacheDir, rootfs)
	if err != nil {
		s.countError("trivy_scan")
		return nil, fmt.Errorf("security scan failed: %w", err)
	}

	result := &ScanResult{
		Image:     imageRef,
		ScanID:    scanID,
		Verdict:   "clean",
		Matches:   make([]Match, 0),
		Findings:  findings,
		StartedAt: start,
	}

	var filesScanned, filesSkipped, bytesScanned int64
	var totalMatches int64
	walkErr := filepath.WalkDir(rootfs, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			filesSkipped++
			log.Warn("skipping unreadable path", "path", relativePath(rootfs, p), "error", walkErr)
			return nil
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		// WalkDir does not follow symlinks, but check explicitly for clarity.
		if d.Type()&fs.ModeSymlink != 0 {
			filesSkipped++
			return nil
		}
		info, err := d.Info()
		if err != nil {
			filesSkipped++
			return nil
		}
		if !info.Mode().IsRegular() || info.Size() == 0 || info.Size() > s.cfg.MaxFileSizeBytes {
			filesSkipped++
			return nil
		}

		matches, err := s.yara.ScanFile(p)
		if err != nil {
			s.countError("yara_file_scan")
			log.Warn("YARA file scan failed", "path", relativePath(rootfs, p), "timeout", IsTimeout(err), "error", err)
			filesSkipped++
			return nil
		}
		filesScanned++
		bytesScanned += info.Size()

		rel := relativePath(rootfs, p)
		for i := range matches {
			matches[i].File = rel
		}
		totalMatches += int64(len(matches))
		if s.metrics != nil {
			for _, match := range matches {
				s.metrics.MatchesTotal.WithLabelValues(
					metrics.LabelValue(match.Rule),
					metrics.LabelValue(match.Severity),
				).Inc()
			}
		}
		if len(result.Matches) < maxStoredMatches {
			remaining := maxStoredMatches - len(result.Matches)
			if len(matches) > remaining {
				result.Matches = append(result.Matches, matches[:remaining]...)
				result.Truncated = true
			} else {
				result.Matches = append(result.Matches, matches...)
			}
		} else if len(matches) > 0 {
			result.Truncated = true
		}
		return nil
	})
	if walkErr != nil {
		reason := "walk_failed"
		if errors.Is(walkErr, context.DeadlineExceeded) || errors.Is(walkErr, context.Canceled) {
			reason = "scan_timeout"
		}
		s.countError(reason)
		return nil, fmt.Errorf("walk image filesystem: %w", walkErr)
	}

	sort.Slice(result.Matches, func(i, j int) bool {
		if result.Matches[i].File != result.Matches[j].File {
			return result.Matches[i].File < result.Matches[j].File
		}
		return result.Matches[i].Rule < result.Matches[j].Rule
	})

	result.FilesScanned = filesScanned
	result.FilesSkipped = filesSkipped
	result.BytesScanned = bytesScanned
	result.TotalMatches = totalMatches
	result.FinishedAt = time.Now().UTC()
	result.DurationMS = result.FinishedAt.Sub(start).Milliseconds()
	if totalMatches > 0 || len(findings) > 0 {
		result.Verdict = "suspicious"
	}

	if s.metrics != nil {
		imageLabel := metrics.LabelValue(imageRef)
		s.metrics.ScansTotal.WithLabelValues(imageLabel, result.Verdict).Inc()
		s.metrics.ScanDuration.WithLabelValues(imageLabel).Observe(time.Since(start).Seconds())
		s.metrics.FilesScanned.WithLabelValues(imageLabel).Add(float64(filesScanned))
	}

	log.Info("scan completed",
		"verdict", result.Verdict,
		"matches", result.TotalMatches,
		"matches_stored", len(result.Matches),
		"matches_truncated", result.Truncated,
		"files_scanned", result.FilesScanned,
		"files_skipped", result.FilesSkipped,
		"bytes_scanned", result.BytesScanned,
		"duration_ms", result.DurationMS,
	)
	return result, nil
}

func (s *Scanner) countError(reason string) {
	if s.metrics != nil {
		s.metrics.ScanErrors.WithLabelValues(reason).Inc()
	}
}

func newScanID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		// IDs are for correlation, not authorization. Keep the service alive.
		return fmt.Sprintf("%x", time.Now().UnixNano())
	}
	return hex.EncodeToString(b[:])
}

func relativePath(root, p string) string {
	rel, err := filepath.Rel(root, p)
	if err != nil {
		return filepath.Base(p)
	}
	return filepath.ToSlash(rel)
}
