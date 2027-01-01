// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	collector "github.com/eshu-hq/eshu-collector-sbom-attestation"
	"github.com/eshu-hq/eshu-sdk/collector/seed"
)

const goodImage = "ghcr.io/eshu-hq/eshu-collector-sbom-attestation@sha256:" +
	"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func writeFile(t *testing.T, path string, content string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
}

func TestSeedWritesBinaryAndManifestAndIsIdempotent(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	executable := filepath.Join(dir, "self")
	writeFile(t, executable, "binary-bytes-v1", 0o600)
	dest := filepath.Join(dir, "nested", "component")
	manifest := []byte("kind: ComponentPackage\n")

	report, err := seed.Install(seed.Options{Dest: dest, ExecutablePath: executable, Manifest: manifest})
	if err != nil {
		t.Fatalf("seed.Install() error = %v", err)
	}
	sum := sha256.Sum256([]byte("binary-bytes-v1"))
	if report.BinarySHA256 != hex.EncodeToString(sum[:]) || !report.BinaryChanged || !report.ManifestChanged {
		t.Fatalf("report = %+v", report)
	}
	assertSeeded(t, dest, "binary-bytes-v1", string(manifest))

	// A second run, and a run over stale files, converges on the same state.
	writeFile(t, filepath.Join(dest, "collector"), "stale", 0o600)
	writeFile(t, filepath.Join(dest, "manifest.yaml"), "stale", 0o600)
	for i := range 2 {
		r, err := seed.Install(seed.Options{Dest: dest, ExecutablePath: executable, Manifest: manifest})
		if err != nil {
			t.Fatalf("re-seed error = %v", err)
		}
		if i == 1 && (r.BinaryChanged || r.ManifestChanged) {
			t.Fatalf("idempotent re-seed reported change: %+v", r)
		}
		assertSeeded(t, dest, "binary-bytes-v1", string(manifest))
	}
	entries, err := os.ReadDir(dest)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("destination holds %d entries, want exactly collector and manifest.yaml", len(entries))
	}
}

func assertSeeded(t *testing.T, dest string, binary string, manifest string) {
	t.Helper()
	info, err := os.Stat(filepath.Join(dest, "collector"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o755 {
		t.Fatalf("binary mode = %v, want 0755", info.Mode().Perm())
	}
	got, err := os.ReadFile(filepath.Join(dest, "collector"))
	if err != nil || string(got) != binary {
		t.Fatalf("binary content = %q (err %v)", got, err)
	}
	info, err = os.Stat(filepath.Join(dest, "manifest.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o644 {
		t.Fatalf("manifest mode = %v, want 0644", info.Mode().Perm())
	}
	got, err = os.ReadFile(filepath.Join(dest, "manifest.yaml"))
	if err != nil || string(got) != manifest {
		t.Fatalf("manifest content = %q (err %v)", got, err)
	}
}

func TestSeedRefusesBadInput(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	executable := filepath.Join(dir, "self")
	writeFile(t, executable, "x", 0o600)
	if _, err := seed.Install(seed.Options{Dest: "  ", ExecutablePath: executable}); err == nil {
		t.Error("seed.Install() with no destination error = nil")
	}
	if _, err := seed.Install(seed.Options{Dest: filepath.Join(dir, "d"), ExecutablePath: filepath.Join(dir, "missing")}); err == nil {
		t.Error("seed.Install() with a missing executable error = nil")
	}
	blocker := filepath.Join(dir, "file")
	writeFile(t, blocker, "x", 0o600)
	if _, err := seed.Install(seed.Options{Dest: filepath.Join(blocker, "sub"), ExecutablePath: executable}); err == nil {
		t.Error("seed.Install() under a regular file error = nil")
	}
}

func TestManifestForStampsOnlyADigestPinnedImage(t *testing.T) {
	t.Parallel()

	got, err := seed.ManifestFor(collector.ManifestYAML, goodImage)
	if err != nil {
		t.Fatalf("seed.ManifestFor() error = %v", err)
	}
	if !bytes.Contains(got, []byte("image: "+goodImage+"\n")) {
		t.Fatalf("stamped manifest lacks the image:\n%s", got)
	}
	if prev := embeddedImageRef(t); prev != goodImage && bytes.Contains(got, []byte(prev)) {
		t.Fatal("the previous embedded digest survived stamping")
	}
	if len(got) <= len(collector.ManifestYAML)-200 {
		t.Fatal("stamping must not drop manifest lines")
	}
	unchanged, err := seed.ManifestFor(collector.ManifestYAML, "")
	if err != nil || !bytes.Equal(unchanged, collector.ManifestYAML) {
		t.Fatalf("an empty --image-ref must leave the manifest untouched (err %v)", err)
	}
	for _, bad := range []string{
		"ghcr.io/eshu-hq/eshu-collector-sbom-attestation:latest", "ghcr.io/x@sha256:abc", "ghcr.io/x@sha256:" + strings.Repeat("G", 64),
		"ghcr.io/x@sha256:" + strings.Repeat("A", 64), "a b@sha256:" + strings.Repeat("a", 64), "@sha256:" + strings.Repeat("a", 64),
		"a@@sha256:" + strings.Repeat("a", 64), "ghcr.io/x@sha256:" + strings.Repeat("a", 64) + " trailing",
	} {
		if _, err := seed.ManifestFor(collector.ManifestYAML, bad); !errors.Is(err, seed.ErrInvalidImageRef) {
			t.Errorf("seed.ManifestFor(%q) error = %v, want ErrInvalidImageRef", bad, err)
		}
	}
	if _, err := seed.ManifestFor([]byte("spec: {}\n"), goodImage); !errors.Is(err, seed.ErrManifestImage) {
		t.Error("a manifest with no artifact image must fail with ErrManifestImage")
	}
}

func TestEmbeddedManifestMatchesTheRepositoryManifest(t *testing.T) {
	t.Parallel()

	onDisk, err := os.ReadFile(filepath.Join("..", "..", "manifest.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(onDisk, collector.ManifestYAML) {
		t.Fatal("embedded manifest differs from manifest.yaml")
	}
}

// TestSeedFromTheBuiltBinary builds the real static binary and runs its seed
// subcommand, proving the init-container contract end to end: the seeded
// collector is byte-identical to the running binary and the manifest is the
// embedded one, with no shell involved.
func TestSeedFromTheBuiltBinary(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the collector binary")
	}
	t.Parallel()

	dir := t.TempDir()
	binary := filepath.Join(dir, "collector-built")
	build := exec.CommandContext(context.Background(), "go", "build", "-trimpath", "-o", binary, ".")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build error = %v\n%s", err, output)
	}
	dest := filepath.Join(dir, "home", "component")
	seedCmd := exec.CommandContext(context.Background(), binary, "seed", "--dest", dest, "--image-ref", goodImage)
	if output, err := seedCmd.CombinedOutput(); err != nil {
		t.Fatalf("seed error = %v\n%s", err, output)
	}
	built, err := os.ReadFile(binary)
	if err != nil {
		t.Fatal(err)
	}
	seeded, err := os.ReadFile(filepath.Join(dest, "collector"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(built, seeded) {
		t.Fatal("seeded collector differs from the running binary")
	}
	manifest, err := os.ReadFile(filepath.Join(dest, "manifest.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(manifest, []byte(goodImage)) {
		t.Fatalf("seeded manifest lacks the stamped image:\n%s", manifest)
	}
	// The seeded binary is itself runnable: it rejects empty stdin without a shell.
	run := exec.CommandContext(context.Background(), filepath.Join(dest, "collector"))
	run.Stdin = strings.NewReader("")
	if output, err := run.CombinedOutput(); err == nil {
		t.Fatalf("seeded collector accepted empty stdin (output %q), want a decode failure", output)
	}
}
