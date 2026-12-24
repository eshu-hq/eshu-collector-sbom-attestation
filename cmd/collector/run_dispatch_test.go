// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package main

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/eshu-hq/eshu-sdk/collector/seed"
)

type failingSeedWriter struct{}

func (failingSeedWriter) Write([]byte) (int, error) {
	return 0, errors.New("stdout write failed")
}

// TestRunDispatchesSeedSubcommand proves the run entry point routes the seed
// subcommand to the seeder: an invalid seed flag fails from seed parsing,
// not from claim serving.
func TestRunDispatchesSeedSubcommand(t *testing.T) {
	t.Parallel()

	var stdout, stderr bytes.Buffer
	err := run(context.Background(), []string{"seed", "--bad-flag"}, &bytes.Buffer{}, &stdout, &stderr, nil)
	if !errors.Is(err, seed.ErrUsage) {
		t.Fatalf("run(seed --bad-flag) error = %v, want seed.ErrUsage", err)
	}
	if err := run(context.Background(), []string{"seed", "--dest", t.TempDir()}, &bytes.Buffer{}, failingSeedWriter{}, &stderr, nil); err == nil {
		t.Fatal("run(seed) with failing stdout error = nil, want write error")
	}
}

// TestRunSurfacesClaimFlagErrors proves a malformed claim flag fails fast
// from flag parsing instead of starting the claim loop.
func TestRunSurfacesClaimFlagErrors(t *testing.T) {
	t.Parallel()

	var stdout, stderr bytes.Buffer
	err := run(context.Background(), []string{"--sdk-stdio=maybe"}, &bytes.Buffer{}, &stdout, &stderr, nil)
	if err == nil {
		t.Fatal("run(--sdk-stdio=maybe) error = nil, want flag parse failure")
	}
}

// TestSelectImageRefPrefersFlag proves the flag value wins over the
// environment and a lone newline counts as unset.
func TestSelectImageRefPrefersFlag(t *testing.T) {
	t.Parallel()

	const ref = "example.com/collector@sha256:1111111111111111111111111111111111111111111111111111111111111111"
	if got := seed.SelectImageRef(ref, "other"); got != ref {
		t.Errorf("SelectImageRef(flag) = %q, want the flag value", got)
	}
	if got := seed.SelectImageRef("\n", ""); got != "" {
		t.Errorf("SelectImageRef(newline, empty) = %q, want empty", got)
	}
	if got := seed.SelectImageRef("", ""); got != "" {
		t.Errorf("SelectImageRef(empty, empty) = %q, want empty", got)
	}
}
