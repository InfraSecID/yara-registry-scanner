package scanner

import (
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/hillu/go-yara/v4"
)

const (
	maxMatchStringsPerRule = 25
	maxMatchPreviewBytes   = 80
	maxIncludesBytes       = 1 << 20 // 1 MiB per included rule file
)

// StringMatch is a bounded, printable representation of one YARA string hit.
type StringMatch struct {
	Identifier string `json:"identifier"`
	Offset     uint64 `json:"offset"`
	Data       string `json:"data,omitempty"`
}

// Match is one rule hit for one file.
type Match struct {
	Rule        string        `json:"rule"`
	Namespace   string        `json:"namespace,omitempty"`
	Severity    string        `json:"severity"`
	Description string        `json:"description,omitempty"`
	File        string        `json:"file"`
	Strings     []StringMatch `json:"strings,omitempty"`
}

// YARAScanner owns a compiled, read-only rule set. go-yara Rules objects are
// safe for concurrent scans; each ScanFile opens its own file descriptor.
type YARAScanner struct {
	rules     *yara.Rules
	ruleCount int
	rulesPath string
	timeout   time.Duration
	log       *slog.Logger
}

// NewYARAScanner compiles every .yar/.yara file below rulesPath. Includes are
// resolved through a callback that refuses to read outside rulesPath.
func NewYARAScanner(rulesPath string, timeout time.Duration, log *slog.Logger) (*YARAScanner, error) {
	if log == nil {
		log = slog.Default()
	}
	if timeout <= 0 {
		timeout = 30 * time.Second
	}

	absRoot, err := filepath.Abs(rulesPath)
	if err != nil {
		return nil, fmt.Errorf("resolve rules path: %w", err)
	}
	resolvedRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		return nil, fmt.Errorf("resolve rules path symlinks: %w", err)
	}
	info, err := os.Stat(resolvedRoot)
	if err != nil {
		return nil, fmt.Errorf("stat rules path: %w", err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("rules path %q is not a directory", rulesPath)
	}

	files, err := collectRuleFiles(absRoot)
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("no .yar or .yara files found in %q", rulesPath)
	}

	compiler, err := yara.NewCompiler()
	if err != nil {
		return nil, fmt.Errorf("create YARA compiler: %w", err)
	}
	defer compiler.Destroy()

	compiler.SetIncludeCallback(func(name, filename, _ string) []byte {
		return readInclude(resolvedRoot, name, filename, log)
	})

	for _, file := range files {
		// AddFile takes an *os.File. Opening here (rather than letting libyara
		// resolve a path) keeps the descriptor out of attacker-controlled
		// filesystem races as much as practical.
		f, openErr := os.Open(file) // #nosec G304 -- file comes from collectRuleFiles, which walks the operator-controlled rules root.
		if openErr != nil {
			return nil, fmt.Errorf("open rule file %q: %w", file, openErr)
		}
		namespace := strings.TrimSuffix(filepath.Base(file), filepath.Ext(file))
		addErr := compiler.AddFile(f, namespace)
		closeErr := f.Close()
		if addErr != nil {
			detail := formatCompilerErrors(compiler.Errors)
			return nil, fmt.Errorf("compile rule file %q: %w%s", file, addErr, detail)
		}
		if closeErr != nil {
			return nil, fmt.Errorf("close rule file %q: %w", file, closeErr)
		}
	}

	rules, err := compiler.GetRules()
	if err != nil {
		return nil, fmt.Errorf("finalize YARA rules: %w", err)
	}
	ruleCount := len(rules.GetRules())
	if ruleCount == 0 {
		rules.Destroy()
		return nil, errors.New("YARA ruleset is empty")
	}

	for _, warning := range compiler.Warnings {
		log.Warn("YARA compiler warning", "file", warning.Filename, "line", warning.Line, "text", warning.Text)
	}

	return &YARAScanner{
		rules:     rules,
		ruleCount: ruleCount,
		rulesPath: absRoot,
		timeout:   timeout,
		log:       log,
	}, nil
}

// RuleCount returns the number of compiled rules.
func (y *YARAScanner) RuleCount() int { return y.ruleCount }

// RulesPath returns the configured (absolute) rule directory.
func (y *YARAScanner) RulesPath() string { return y.rulesPath }

// Close releases the compiled ruleset.
func (y *YARAScanner) Close() {
	if y != nil && y.rules != nil {
		y.rules.Destroy()
		y.rules = nil
	}
}

// ScanFile scans one regular file with a hard YARA timeout. The caller is
// responsible for size limits and for replacing Match.File with a path that is
// safe to expose.
func (y *YARAScanner) ScanFile(path string) ([]Match, error) {
	f, err := os.Open(path) // #nosec G304 -- path is produced by filepath.WalkDir under the private extraction root.
	if err != nil {
		return nil, fmt.Errorf("open file: %w", err)
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("refusing to scan non-regular file")
	}

	var found yara.MatchRules
	if err := y.rules.ScanFileDescriptor(f.Fd(), 0, y.timeout, &found); err != nil {
		return nil, err
	}

	matches := make([]Match, 0, len(found))
	for _, rule := range found {
		m := Match{
			Rule:        rule.Rule,
			Namespace:   rule.Namespace,
			Severity:    metaString(rule.Metas, "severity", "unknown"),
			Description: metaString(rule.Metas, "description", ""),
			File:        path,
			Strings:     make([]StringMatch, 0, len(rule.Strings)),
		}
		for i, s := range rule.Strings {
			if i >= maxMatchStringsPerRule {
				break
			}
			m.Strings = append(m.Strings, StringMatch{
				Identifier: s.Name,
				Offset:     s.Offset,
			})
		}
		matches = append(matches, m)
	}

	sort.Slice(matches, func(i, j int) bool { return matches[i].Rule < matches[j].Rule })
	return matches, nil
}

// IsTimeout reports whether err is YARA's scan-timeout error.
func IsTimeout(err error) bool {
	var yaraErr yara.Error
	return errors.As(err, &yaraErr) && yaraErr.Code == yara.ERROR_SCAN_TIMEOUT
}

func collectRuleFiles(root string) ([]string, error) {
	var files []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		// Never follow symlinked rule files: rules are code for libyara.
		if d.Type()&fs.ModeSymlink != 0 || !d.Type().IsRegular() {
			return nil
		}
		switch strings.ToLower(filepath.Ext(path)) {
		case ".yar", ".yara":
			files = append(files, path)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("walk rules path: %w", err)
	}
	sort.Strings(files)
	return files, nil
}

// readInclude is deliberately strict: includes may only resolve to a regular
// file inside the rule directory, after symlink resolution.
func readInclude(root, name, includingFile string, log *slog.Logger) []byte {
	var candidate string
	if filepath.IsAbs(name) {
		candidate = filepath.Clean(name)
	} else {
		candidate = filepath.Join(filepath.Dir(includingFile), name)
	}
	resolved, err := filepath.EvalSymlinks(candidate)
	if err != nil {
		log.Warn("YARA include rejected", "include", name, "reason", "unresolvable")
		return nil
	}
	if !withinDir(root, resolved) {
		log.Warn("YARA include rejected", "include", name, "reason", "outside rules directory")
		return nil
	}
	info, err := os.Stat(resolved)
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxIncludesBytes {
		log.Warn("YARA include rejected", "include", name, "reason", "not a regular file or too large")
		return nil
	}
	data, err := os.ReadFile(resolved)
	if err != nil {
		log.Warn("YARA include rejected", "include", name, "reason", "read failed")
		return nil
	}
	return data
}

func withinDir(root, path string) bool {
	rel, err := filepath.Rel(root, path)
	if err != nil || filepath.IsAbs(rel) {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator))
}

func metaString(metas []yara.Meta, key, fallback string) string {
	for _, meta := range metas {
		if meta.Identifier != key {
			continue
		}
		if value, ok := meta.Value.(string); ok && strings.TrimSpace(value) != "" {
			return value
		}
	}
	return fallback
}

// preview renders matched bytes as printable ASCII. It intentionally does not
// echo arbitrary binary data into JSON responses or logs.
func formatCompilerErrors(msgs []yara.CompilerMessage) string {
	if len(msgs) == 0 {
		return ""
	}
	parts := make([]string, 0, len(msgs))
	for _, msg := range msgs {
		parts = append(parts, fmt.Sprintf("%s:%d: %s", filepath.Base(msg.Filename), msg.Line, msg.Text))
	}
	return " (" + strings.Join(parts, "; ") + ")"
}
