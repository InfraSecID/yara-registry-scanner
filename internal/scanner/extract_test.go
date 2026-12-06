package scanner

import (
	"archive/tar"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type tarEntry struct {
	name     string
	typeflag byte
	mode     int64
	body     string
	linkname string
}

func makeTar(t *testing.T, entries []tarEntry) string {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "layer-*.tar")
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(f)
	for _, entry := range entries {
		hdr := &tar.Header{
			Name:     entry.name,
			Mode:     entry.mode,
			Size:     int64(len(entry.body)),
			Typeflag: entry.typeflag,
			Linkname: entry.linkname,
		}
		if hdr.Typeflag == 0 {
			hdr.Typeflag = tar.TypeReg
		}
		if hdr.Mode == 0 {
			hdr.Mode = 0o644
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if entry.body != "" {
			if _, err := tw.Write([]byte(entry.body)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	return f.Name()
}

func newLimits() *extractLimits {
	return &extractLimits{maxEntries: 1000, maxBytes: 1 << 20}
}

func TestSecureJoinRejectsEscapes(t *testing.T) {
	root := t.TempDir()
	cases := []string{"../../etc/passwd", "/etc/passwd", "a/../../b", "..", "foo/../../../bar"}
	for _, input := range cases {
		if _, err := secureJoin(root, input); err == nil {
			t.Fatalf("secureJoin(%q) accepted an escaping path", input)
		}
	}
}

func TestSecureJoinAllowsNormalPaths(t *testing.T) {
	root := t.TempDir()
	got, err := secureJoin(root, "usr/bin/tool")
	if err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(root, "usr", "bin", "tool")
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestApplyLayerRejectsTraversal(t *testing.T) {
	dest := t.TempDir()
	layer := makeTar(t, []tarEntry{{name: "../../escape.txt", body: "owned"}})
	if err := applyLayer(layer, dest, newLimits()); err == nil {
		t.Fatal("expected traversal layer to be rejected")
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(dest), "escape.txt")); err == nil {
		t.Fatal("traversal file was written outside the extraction root")
	}
}

func TestApplyLayerSkipsSymlinks(t *testing.T) {
	dest := t.TempDir()
	layer := makeTar(t, []tarEntry{
		{name: "link", typeflag: tar.TypeSymlink, linkname: "/etc/passwd"},
		{name: "link/nested.txt", body: "inside"},
	})
	if err := applyLayer(layer, dest, newLimits()); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(filepath.Join(dest, "link"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		t.Fatal("symlink entry was created")
	}
	if !info.IsDir() {
		t.Fatalf("nested path was not materialized as a directory: %v", info.Mode())
	}
	// The nested path is still contained because "link" was created as a
	// directory, not a symlink.
	data, err := os.ReadFile(filepath.Join(dest, "link", "nested.txt"))
	if err != nil || string(data) != "inside" {
		t.Fatalf("nested file not extracted safely: %v", err)
	}
}

func TestApplyLayerWhiteout(t *testing.T) {
	dest := t.TempDir()
	base := makeTar(t, []tarEntry{{name: "dir/victim.txt", body: "old"}})
	if err := applyLayer(base, dest, newLimits()); err != nil {
		t.Fatal(err)
	}
	whiteout := makeTar(t, []tarEntry{{name: "dir/.wh.victim.txt", body: ""}})
	if err := applyLayer(whiteout, dest, newLimits()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dest, "dir", "victim.txt")); !os.IsNotExist(err) {
		t.Fatalf("whiteout did not remove file: %v", err)
	}
}

func TestApplyLayerOpaqueWhiteout(t *testing.T) {
	dest := t.TempDir()
	base := makeTar(t, []tarEntry{{name: "dir/old.txt", body: "old"}})
	if err := applyLayer(base, dest, newLimits()); err != nil {
		t.Fatal(err)
	}
	opaque := makeTar(t, []tarEntry{{name: "dir/.wh..wh..opq", body: ""}})
	if err := applyLayer(opaque, dest, newLimits()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dest, "dir", "old.txt")); !os.IsNotExist(err) {
		t.Fatalf("opaque whiteout did not clear directory: %v", err)
	}
}

func TestApplyLayerRejectsWhiteoutTraversal(t *testing.T) {
	dest := t.TempDir()
	layer := makeTar(t, []tarEntry{{name: "../../.wh.victim", body: ""}})
	if err := applyLayer(layer, dest, newLimits()); err == nil {
		t.Fatal("expected traversal whiteout to be rejected")
	}
}

func TestApplyLayerSkipsFIFOsAndHardlinks(t *testing.T) {
	dest := t.TempDir()
	layer := makeTar(t, []tarEntry{
		{name: "pipe", typeflag: tar.TypeFifo},
		{name: "hardlink", typeflag: tar.TypeLink, linkname: "/etc/passwd"},
		{name: "regular.txt", body: "ok"},
	})
	if err := applyLayer(layer, dest, newLimits()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(dest, "pipe")); !os.IsNotExist(err) {
		t.Fatalf("FIFO entry was created: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(dest, "hardlink")); !os.IsNotExist(err) {
		t.Fatalf("hardlink entry was created: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(dest, "regular.txt"))
	if err != nil || string(data) != "ok" {
		t.Fatalf("regular file not extracted: %v", err)
	}
}

func TestApplyLayerEnforcesEntryLimit(t *testing.T) {
	dest := t.TempDir()
	layer := makeTar(t, []tarEntry{
		{name: "a.txt", body: "a"},
		{name: "b.txt", body: "b"},
	})
	lim := &extractLimits{maxEntries: 1, maxBytes: 1 << 20}
	if err := applyLayer(layer, dest, lim); err == nil {
		t.Fatal("expected entry limit error")
	}
}

func TestApplyLayerEnforcesByteLimit(t *testing.T) {
	dest := t.TempDir()
	layer := makeTar(t, []tarEntry{{name: "big.bin", body: strings.Repeat("A", 2048)}})
	lim := &extractLimits{maxEntries: 100, maxBytes: 1024}
	if err := applyLayer(layer, dest, lim); err == nil {
		t.Fatal("expected byte limit error")
	}
}
