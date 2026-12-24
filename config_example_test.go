// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"context"
	"os"
	"testing"

	"github.com/eshu-hq/eshu-collector-sbom-attestation/runtime"
	"gopkg.in/yaml.v3"
)

type exampleConfigProvider struct{}

func (exampleConfigProvider) FetchDocument(
	context.Context, runtime.TargetConfig,
) (runtime.Document, error) {
	return runtime.Document{}, nil
}

// TestConfigExampleParses proves config.example.yaml matches the exact
// schema ParseSettings accepts and that every target passes runtime
// validation, with credentials resolved only through *_env references.
func TestConfigExampleParses(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile("config.example.yaml")
	if err != nil {
		t.Fatalf("read config.example.yaml: %v", err)
	}
	var config map[string]any
	if err := yaml.Unmarshal(raw, &config); err != nil {
		t.Fatalf("unmarshal config.example.yaml: %v", err)
	}
	settings, err := ParseSettings(config, func(string) string { return "placeholder" })
	if err != nil {
		t.Fatalf("ParseSettings(config.example.yaml) error = %v", err)
	}
	if len(settings.Source.Targets) != 2 {
		t.Fatalf("targets = %d, want 2", len(settings.Source.Targets))
	}
	source := settings.Source
	source.Provider = exampleConfigProvider{}
	if _, err := runtime.NewClaimedSource(source); err != nil {
		t.Fatalf("NewClaimedSource(config.example.yaml) error = %v", err)
	}
}
