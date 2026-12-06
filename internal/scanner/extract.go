package scanner

import (
	"archive/tar"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/docker/docker/api/types/image"
	"github.com/docker/docker/client"
)

const (
	maxOuterEntries = 4096
	maxLayerCount   = 512
	maxManifestSize = 8 << 20 // 8 MiB
)

// Extractor pulls an image through the Docker daemon and materializes its
// root filesystem in a caller-provided, empty directory.
type Extractor struct {
	cli             *client.Client
	maxExtractBytes int64
}

// NewExtractor builds an extractor. maxExtractBytes bounds the total number of
// regular-file bytes written for one image.
func NewExtractor(cli *client.Client, maxExtractBytes int64) *Extractor {
	if maxExtractBytes <= 0 {
		maxExtractBytes = 4 << 30 // 4 GiB
	}
	return &Extractor{cli: cli, maxExtractBytes: maxExtractBytes}
}

// PullAndExtract pulls imageRef, saves it, and applies layers bottom-to-top to
// destDir. Layer order comes from the image manifest, never from tar iteration
// order. Layers are spooled to anonymous temp files first so the manifest (at
// the end of the Docker save archive) can be honored.
func (e *Extractor) PullAndExtract(ctx context.Context, imageRef, destDir string) error {
	if e == nil || e.cli == nil {
		return errors.New("docker client is not configured")
	}
	if strings.TrimSpace(imageRef) == "" {
		return errors.New("empty image reference")
	}
	// #nosec G301 -- extraction root is nested in a 0700 per-scan directory.
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		return fmt.Errorf("create extraction root: %w", err)
	}

	layerDir, err := os.MkdirTemp(filepath.Dir(destDir), "layers-*")
	if err != nil {
		return fmt.Errorf("create layer spool directory: %w", err)
	}
	defer os.RemoveAll(layerDir)

	if err := e.pull(ctx, imageRef); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	saveStream, err := e.cli.ImageSave(ctx, []string{imageRef})
	if err != nil {
		return fmt.Errorf("save image: %w", err)
	}
	defer saveStream.Close()

	// Bound the outer stream as well. Layer bytes are separately accounted
	// for, but a malicious daemon could otherwise stream an unbounded
	// non-layer entry (config JSON/attestations) that tar.Reader would skip.
	const outerOverhead = int64(1 << 30) // 1 GiB for manifest, configs, padding
	spoolLimit := &extractLimits{maxEntries: maxOuterEntries, maxBytes: e.maxExtractBytes}
	layers, manifestBytes, err := spoolImageSave(io.LimitReader(saveStream, e.maxExtractBytes+outerOverhead), layerDir, spoolLimit)
	if err != nil {
		return fmt.Errorf("read image archive: %w", err)
	}

	manifest, err := selectManifest(manifestBytes)
	if err != nil {
		return err
	}
	if len(manifest.Layers) == 0 {
		return errors.New("image manifest contains no layers")
	}
	if len(manifest.Layers) > maxLayerCount {
		return fmt.Errorf("image has %d layers, limit is %d", len(manifest.Layers), maxLayerCount)
	}

	extractLimit := &extractLimits{maxEntries: maxOuterEntries * maxLayerCount, maxBytes: e.maxExtractBytes}
	applied := 0
	for _, layerName := range manifest.Layers {
		if err := ctx.Err(); err != nil {
			return err
		}
		key := cleanArchiveName(layerName)
		if key == "" {
			return errors.New("manifest contains an empty layer path")
		}
		layerPath, ok := layers[key]
		if !ok {
			// Do not echo the manifest path: it is attacker-controlled and may
			// contain confusing terminal escapes or overly long junk.
			return fmt.Errorf("image manifest references a missing layer (index %d)", applied)
		}
		if err := applyLayer(layerPath, destDir, extractLimit); err != nil {
			return fmt.Errorf("extract layer %d: %w", applied, err)
		}
		applied++
	}
	if applied == 0 {
		return errors.New("no layers were extracted")
	}
	return nil
}

func (e *Extractor) pull(ctx context.Context, imageRef string) error {
	stream, err := e.cli.ImagePull(ctx, imageRef, image.PullOptions{})
	if err != nil {
		return fmt.Errorf("pull image: %w", err)
	}
	defer stream.Close()

	// Docker streams newline-delimited JSON. It can signal an error in-band
	// with HTTP 200, so decode and inspect instead of blindly discarding.
	dec := json.NewDecoder(io.LimitReader(stream, 32<<20))
	for {
		var msg struct {
			Error       string `json:"error"`
			ErrorDetail *struct {
				Message string `json:"message"`
			} `json:"errorDetail"`
		}
		if err := dec.Decode(&msg); err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return fmt.Errorf("decode pull response: %w", err)
		}
		if msg.Error != "" {
			return fmt.Errorf("pull rejected by daemon: %s", msg.Error)
		}
		if msg.ErrorDetail != nil && msg.ErrorDetail.Message != "" {
			return fmt.Errorf("pull rejected by daemon: %s", msg.ErrorDetail.Message)
		}
	}
}

// spoolImageSave reads the outer `docker save` tar. Only manifest.json and
// layer tars are consumed; no name from this archive is ever used as a path.
func spoolImageSave(r io.Reader, dir string, lim *extractLimits) (map[string]string, []byte, error) {
	layers := make(map[string]string)
	var manifest []byte
	tr := tar.NewReader(r)

	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, nil, err
		}
		if err := lim.addEntry(); err != nil {
			return nil, nil, err
		}

		name := cleanArchiveName(hdr.Name)
		if name == "" || name == ".." || strings.HasPrefix(name, "../") {
			continue
		}

		switch {
		case name == "manifest.json":
			if hdr.Size < 0 || hdr.Size > maxManifestSize {
				return nil, nil, fmt.Errorf("manifest.json is too large")
			}
			manifest, err = io.ReadAll(io.LimitReader(tr, maxManifestSize+1))
			if err != nil {
				return nil, nil, fmt.Errorf("read manifest.json: %w", err)
			}
			if len(manifest) > maxManifestSize {
				return nil, nil, fmt.Errorf("manifest.json exceeds size limit")
			}

		case strings.HasSuffix(name, "layer.tar"):
			if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
				continue
			}
			if hdr.Size < 0 {
				return nil, nil, errors.New("negative layer size")
			}
			if err := lim.addBytes(hdr.Size); err != nil {
				return nil, nil, err
			}
			if len(layers) >= maxLayerCount && layers[name] == "" {
				return nil, nil, fmt.Errorf("too many layers (limit %d)", maxLayerCount)
			}
			f, err := os.CreateTemp(dir, "layer-*.tar")
			if err != nil {
				return nil, nil, fmt.Errorf("create layer spool file: %w", err)
			}
			n, copyErr := io.CopyN(f, tr, hdr.Size)
			closeErr := f.Close()
			if copyErr != nil {
				return nil, nil, fmt.Errorf("spool layer: %w", copyErr)
			}
			if closeErr != nil {
				return nil, nil, fmt.Errorf("close layer spool file: %w", closeErr)
			}
			if n != hdr.Size {
				return nil, nil, fmt.Errorf("short layer read: got %d, want %d", n, hdr.Size)
			}
			layers[name] = f.Name()

		default:
			// repositories, config JSON, attestation manifests, etc. are not
			// needed for filesystem extraction.
			continue
		}
	}

	if len(manifest) == 0 {
		return nil, nil, errors.New("image archive has no manifest.json")
	}
	if len(layers) == 0 {
		return nil, nil, errors.New("image archive has no layer tars")
	}
	return layers, manifest, nil
}

type imageManifest struct {
	Layers   []string `json:"Layers"`
	RepoTags []string `json:"RepoTags"`
}

func selectManifest(data []byte) (*imageManifest, error) {
	var manifests []imageManifest
	if err := json.Unmarshal(data, &manifests); err != nil {
		return nil, fmt.Errorf("parse image manifest: %w", err)
	}
	for i := range manifests {
		if len(manifests[i].Layers) > 0 {
			return &manifests[i], nil
		}
	}
	return nil, errors.New("image manifest has no usable entry")
}

// applyLayer applies one layer tar to dest. It scans twice: first to apply
// whiteouts (which must hide lower-layer content before this layer lands), then
// to extract regular files and directories. Symlinks and hardlinks are
// intentionally skipped, which removes the classic symlink-traversal class.
func applyLayer(layerPath, dest string, lim *extractLimits) error {
	f, err := os.Open(layerPath) // #nosec G304 -- layerPath is a spool file created with os.CreateTemp, never a manifest path.
	if err != nil {
		return err
	}
	defer f.Close()

	if err := applyWhiteouts(f, dest); err != nil {
		return err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}

	tr := tar.NewReader(f)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		if err := lim.addEntry(); err != nil {
			return err
		}

		clean, err := cleanLayerPath(hdr.Name)
		if err != nil {
			return err
		}
		base := path.Base(clean)
		if strings.HasPrefix(base, ".wh.") {
			continue // handled in pass one
		}

		switch hdr.Typeflag {
		case tar.TypeDir:
			target, err := secureJoin(dest, clean)
			if err != nil {
				return err
			}
			if target == filepath.Clean(dest) {
				continue
			}
			if err := ensureDirectory(target); err != nil {
				return err
			}

		case tar.TypeReg, tar.TypeRegA:
			if hdr.Size < 0 {
				return errors.New("negative file size in layer")
			}
			if err := lim.addBytes(hdr.Size); err != nil {
				return err
			}
			target, err := secureJoin(dest, clean)
			if err != nil {
				return err
			}
			if target == filepath.Clean(dest) {
				continue
			}
			if err := extractRegularFile(target, tr, hdr.Size); err != nil {
				return err
			}

		case tar.TypeSymlink, tar.TypeLink:
			// Skipped by design. Creating links inside an extracted image
			// would let a later layer write through the link and escape the
			// destination root.
			continue

		default:
			// Devices, FIFOs, sockets and unknown types are not scannable
			// regular files and are never recreated.
			continue
		}
	}
	return nil
}

func applyWhiteouts(f *os.File, dest string) error {
	tr := tar.NewReader(f)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
			continue
		}
		clean, err := cleanLayerPath(hdr.Name)
		if err != nil {
			return err
		}
		base := path.Base(clean)
		if !strings.HasPrefix(base, ".wh.") {
			continue
		}
		dir := path.Dir(clean)
		if dir == "." {
			dir = ""
		}

		if base == ".wh..wh..opq" {
			target, err := secureJoin(dest, dir)
			if err != nil {
				return err
			}
			if err := clearDirectory(target); err != nil {
				return err
			}
			continue
		}

		victim := path.Join(dir, strings.TrimPrefix(base, ".wh."))
		target, err := secureJoin(dest, victim)
		if err != nil {
			return err
		}
		if target == filepath.Clean(dest) {
			return errors.New("whiteout targets extraction root")
		}
		if err := os.RemoveAll(target); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("apply whiteout: %w", err)
		}
	}
}

func cleanLayerPath(raw string) (string, error) {
	if raw == "" {
		return "", errors.New("empty path in layer")
	}
	if strings.ContainsRune(raw, '\x00') {
		return "", errors.New("NUL byte in layer path")
	}
	clean := path.Clean(strings.ReplaceAll(raw, "\\", "/"))
	if clean == "." {
		return "", nil
	}
	if path.IsAbs(clean) || clean == ".." || strings.HasPrefix(clean, "../") {
		return "", errors.New("layer path escapes extraction root")
	}
	return clean, nil
}

// secureJoin maps a sanitized slash-separated layer path into root and then
// verifies the result with filepath.Rel. Both lexical checks must agree.
func secureJoin(root, raw string) (string, error) {
	root = filepath.Clean(root)
	clean, err := cleanLayerPath(raw)
	if err != nil {
		return "", err
	}
	if clean == "" {
		return root, nil
	}
	target := filepath.Join(root, filepath.FromSlash(clean))
	rel, err := filepath.Rel(root, target)
	if err != nil || filepath.IsAbs(rel) || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return "", fmt.Errorf("path escapes extraction root: %q", raw)
	}
	return target, nil
}

func ensureDirectory(target string) error {
	info, err := os.Lstat(target)
	if err == nil && !info.IsDir() {
		if err := os.RemoveAll(target); err != nil {
			return err
		}
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	// #nosec G301 -- target is inside the private extraction root.
	return os.MkdirAll(target, 0o755)
}

func extractRegularFile(target string, r io.Reader, size int64) error {
	if err := ensureDirectory(filepath.Dir(target)); err != nil {
		return err
	}
	// Replace a lower-layer file (or any non-directory conflict) atomically
	// from the scanner's perspective.
	if err := os.RemoveAll(target); err != nil {
		return err
	}
	out, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644) // #nosec G304,G302 -- target comes from secureJoin; 0644 inside a 0700 scan directory is intentional.
	if err != nil {
		return err
	}
	written, copyErr := io.Copy(out, io.LimitReader(r, size))
	closeErr := out.Close()
	if copyErr != nil {
		_ = os.Remove(target)
		return copyErr
	}
	if closeErr != nil {
		_ = os.Remove(target)
		return closeErr
	}
	if written != size {
		_ = os.Remove(target)
		return fmt.Errorf("short file write: got %d, want %d", written, size)
	}
	return nil
}

func clearDirectory(dir string) error {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if err := os.RemoveAll(filepath.Join(dir, entry.Name())); err != nil {
			return err
		}
	}
	return nil
}

func cleanArchiveName(name string) string {
	name = strings.ReplaceAll(name, "\\", "/")
	name = path.Clean(name)
	name = strings.TrimPrefix(name, "./")
	name = strings.TrimPrefix(name, "/")
	return name
}

// extractLimits is shared across a single extraction to bound entry count and
// decompressed bytes (protecting against tar bombs and disk exhaustion).
type extractLimits struct {
	maxEntries int
	maxBytes   int64
	entries    int
	bytes      int64
}

func (l *extractLimits) addEntry() error {
	l.entries++
	if l.entries > l.maxEntries {
		return fmt.Errorf("archive exceeds entry limit (%d)", l.maxEntries)
	}
	return nil
}

func (l *extractLimits) addBytes(n int64) error {
	if n < 0 {
		return errors.New("negative size in archive")
	}
	l.bytes += n
	if l.bytes > l.maxBytes {
		return fmt.Errorf("archive exceeds extracted size limit (%d bytes)", l.maxBytes)
	}
	return nil
}
