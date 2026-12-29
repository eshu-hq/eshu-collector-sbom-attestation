// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	collector "github.com/eshu-hq/eshu-collector-sbom-attestation"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
)

// Trap 6: Zero raw input / hostile protocol_version / OTLP endpoint secret echo on stderr or stdout.
func TestSecretAndHostileInputCanariesNeverEchoOnStderrOrStdout(t *testing.T) {
	t.Run("hostile protocol_version never echoes", func(t *testing.T) {
		t.Parallel()
		const canary = "HOSTILE_PROTO_CANARY_9f8e7d"
		raw := runnerRequest(t, func(r *sdk.Request) {
			r.ProtocolVersion = canary
			r.Contract.ProtocolVersion = canary
		})
		var stdout, stderr bytes.Buffer
		err := run(context.Background(), nil, bytes.NewReader(raw), &stdout, &stderr, func(string) string { return "" })
		if err == nil {
			t.Fatal("expected hostile protocol_version to fail")
		}
		if strings.Contains(stderr.String(), canary) || strings.Contains(stdout.String(), canary) || strings.Contains(err.Error(), canary) {
			t.Fatalf("hostile protocol_version canary echoed: err=%v stderr=%q stdout=%q", err, stderr.String(), stdout.String())
		}
		if stdout.Len() != 0 {
			t.Fatalf("stdout must be empty on runner failure, got %q", stdout.String())
		}
		assertAllStderrLinesValidJSON(t, stderr.String())
	})

	t.Run("hostile flag and trailing arg never echo", func(t *testing.T) {
		t.Parallel()
		for _, args := range [][]string{{"--HOSTILE_FLAG_CANARY"}, {"HOSTILE_ARG_CANARY"}} {
			var stdout, stderr bytes.Buffer
			err := run(context.Background(), args, &bytes.Buffer{}, &stdout, &stderr, func(string) string { return "" })
			if err == nil {
				t.Fatalf("args %v unexpectedly succeeded", args)
			}
			for _, token := range []string{"HOSTILE_FLAG_CANARY", "HOSTILE_ARG_CANARY"} {
				if strings.Contains(stderr.String(), token) || strings.Contains(stdout.String(), token) || strings.Contains(err.Error(), token) {
					t.Fatalf("canary %q echoed: err=%v stderr=%q", token, err, stderr.String())
				}
			}
			assertAllStderrLinesValidJSON(t, stderr.String())
		}
	})

	t.Run("secret tokens in OTEL_EXPORTER_OTLP_ENDPOINT and protocol never echo", func(t *testing.T) {
		rig := newE2ERig(t)
		reqBytes := rig.request(t, nil)

		cases := []struct {
			name     string
			endpoint string
			protocol string
			canary   string
		}{
			{
				name:     "url userinfo",
				endpoint: "https://user:OTLP_SECRET_CANARY_1@127.0.0.1:1/v1/traces",
				canary:   "OTLP_SECRET_CANARY_1",
			},
			{
				name:     "malformed url userinfo",
				endpoint: "https://user:OTLP_SECRET_CANARY_2@bad host:4318",
				canary:   "OTLP_SECRET_CANARY_2",
			},
			{
				name:     "bare host userinfo",
				endpoint: "user:OTLP_SECRET_CANARY_3@127.0.0.1:4317",
				canary:   "OTLP_SECRET_CANARY_3",
			},
			{
				name:     "query token",
				endpoint: "http://127.0.0.1:1/v1/traces?token=OTLP_SECRET_CANARY_4",
				canary:   "OTLP_SECRET_CANARY_4",
			},
			{
				name:     "invalid protocol",
				endpoint: "http://127.0.0.1:1",
				protocol: "OTLP_PROTO_CANARY_5",
				canary:   "OTLP_PROTO_CANARY_5",
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", tc.endpoint)
				t.Setenv("OTEL_EXPORTER_OTLP_PROTOCOL", tc.protocol)

				var stdout, stderr bytes.Buffer
				err := runClaimWithOptions(
					context.Background(),
					nil,
					bytes.NewReader(reqBytes),
					&stdout,
					&stderr,
					os.Getenv,
					telemetryOptions{shutdownTimeout: 50 * time.Millisecond},
				)
				if err != nil {
					t.Fatalf("runClaimWithOptions() error = %v (stderr=%q)", err, stderr.String())
				}
				if strings.Contains(stderr.String(), tc.canary) || strings.Contains(stdout.String(), tc.canary) {
					t.Fatalf("OTLP canary %q leaked! stderr=%q stdout=%q", tc.canary, stderr.String(), stdout.String())
				}
				assertAllStderrLinesValidJSON(t, stderr.String())
				var res sdk.Result
				if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
					t.Fatalf("stdout invalid JSON: %v", err)
				}
				if res.State != sdk.ResultComplete || res.Telemetry == nil {
					t.Fatalf("expected complete result with local fallback telemetry, got state=%q tel=%v", res.State, res.Telemetry)
				}
			})
		}
	})

	t.Run("unreachable clean OTLP endpoint keeps stderr 100 percent canonical JSON", func(t *testing.T) {
		rig := newE2ERig(t)
		reqBytes := rig.request(t, nil)
		t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:1")
		t.Setenv("OTEL_EXPORTER_OTLP_PROTOCOL", "http/protobuf")

		var stdout, stderr bytes.Buffer
		err := runClaimWithOptions(
			context.Background(),
			nil,
			bytes.NewReader(reqBytes),
			&stdout,
			&stderr,
			os.Getenv,
			telemetryOptions{shutdownTimeout: 50 * time.Millisecond},
		)
		if err != nil {
			t.Fatalf("runClaimWithOptions() error = %v", err)
		}
		assertAllStderrLinesValidJSON(t, stderr.String())
		var res sdk.Result
		if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
			t.Fatalf("stdout invalid JSON: %v", err)
		}
		if res.State != sdk.ResultComplete || res.Telemetry == nil {
			t.Fatalf("expected complete result with telemetry, got state=%q tel=%v", res.State, res.Telemetry)
		}
	})

	t.Run("secret token in document_url userinfo or missing key path never echoes", func(t *testing.T) {
		t.Parallel()
		const urlSecret = "DOC_URL_SECRET_CANARY_777"
		const pathSecret = "/nonexistent/SECRET_KEY_PATH_CANARY_666.pem"

		for name, target := range map[string]map[string]any{
			"url userinfo": {
				"scope_id": "sbom://configured/example", "source_type": "configured_source",
				"artifact_kind": "sbom", "document_format": "cyclonedx",
				"document_url": "https://user:" + urlSecret + "@127.0.0.1:1/sbom.json",
			},
			"missing key file": {
				"scope_id": "sbom://configured/example", "source_type": "configured_source",
				"artifact_kind": "attestation", "document_format": "in_toto",
				"document_url":           "https://127.0.0.1:1/att.json",
				"cosign_public_key_file": pathSecret,
			},
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				reqBytes, err := json.Marshal(map[string]any{
					"protocol_version": sdk.ProtocolVersionV1Alpha1,
					"claim": map[string]any{
						"component_id": "dev.eshu.collector.sbom-attestation", "instance_id": "sbom-attestation-test",
						"collector_kind": "sbom_attestation", "source_system": "sbom_attestation",
						"scope":         map[string]any{"id": "sbom://configured/example", "kind": "sbom_attestation"},
						"source_run_id": "run-canary", "generation_id": "sbom-attestation:gen-canary",
						"work_item_id": "work-canary", "fencing_token": "7", "attempt": 1,
						"deadline":      time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano),
						"config_handle": "test-config",
					},
					"contract": map[string]any{"protocol_version": sdk.ProtocolVersionV1Alpha1},
					"config": map[string]any{
						"collector_instance_id": "sbom-attestation-test",
						"targets":               []any{target},
					},
				})
				if err != nil {
					t.Fatal(err)
				}
				var stdout, stderr bytes.Buffer
				if err := run(context.Background(), nil, bytes.NewReader(reqBytes), &stdout, &stderr, func(string) string { return "" }); err != nil {
					t.Fatalf("run() error = %v", err)
				}
				for _, canary := range []string{urlSecret, pathSecret} {
					if strings.Contains(stderr.String(), canary) || strings.Contains(stdout.String(), canary) {
						t.Fatalf("canary %q echoed! stderr=%q stdout=%q", canary, stderr.String(), stdout.String())
					}
				}
				assertAllStderrLinesValidJSON(t, stderr.String())
			})
		}
	})
}

func TestRunnerErrorReasonCoversAllCodes(t *testing.T) {
	t.Parallel()
	if runnerErrorReason(nil) != "none" {
		t.Fatal("nil error must map to none")
	}
	for raw, want := range map[string]string{
		"command options invalid":          "options_invalid",
		"command options protocol invalid": "options_invalid",
		"command read failed":              "read_failed",
		"command request limit exceeded":   "request_limit_exceeded",
		"command decode failed":            "decode_failed",
		"command trailing data":            "trailing_data",
		"command request invalid":          "request_invalid",
		"command protocol unsupported":     "protocol_unsupported",
		"command deadline expired":         "deadline_expired",
		"command handler failed":           "handler_failed",
		"command encode failed":            "encode_failed",
		"command result limit exceeded":    "result_limit_exceeded",
		"command write failed":             "write_failed",
		"command canceled":                 "canceled",
		"collector invalid flags":          "invalid_flags",
		"collector unexpected argument":    "unexpected_argument",
		"something unexpected":             "other",
	} {
		if got := runnerErrorReason(errors.New(raw)); got != want {
			t.Errorf("runnerErrorReason(%q) = %q, want %q", raw, got, want)
		}
	}
	if !hasUnsafeOTLPEndpoint("ftp://example.com:4317") || !hasUnsafeOTLPEndpoint("http://") || !hasUnsafeOTLPEndpoint("http://a\nb") {
		t.Fatal("hasUnsafeOTLPEndpoint missed invalid endpoints")
	}
	if hasUnsafeOTLPEndpoint("") || hasUnsafeOTLPEndpoint("http://127.0.0.1:4318") || hasUnsafeOTLPEndpoint("127.0.0.1:4317") {
		t.Fatal("hasUnsafeOTLPEndpoint rejected valid endpoints")
	}
	logRunnerError(context.Background(), io.Discard, nil)
	if collectTelemetrySafe(context.Background(), nil) != nil {
		t.Fatal("collectTelemetrySafe(nil) must return nil")
	}
	shutdownTelemetrySafe(context.Background(), nil)
}

func TestSubprocessBinaryStderrRemainsCanonicalJSONOnRefusedOTLP(t *testing.T) {
	t.Parallel()

	rig := newE2ERig(t)
	reqBytes := rig.request(t, nil)

	binary := filepath.Join(t.TempDir(), "collector")
	buildCmd := exec.CommandContext(t.Context(), "go", "build", "-o", binary, ".")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("go build ./cmd/collector error = %v\n%s", err, out)
	}

	env := make([]string, 0, len(os.Environ())+3)
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "OTEL_") {
			continue
		}
		env = append(env, kv)
	}
	env = append(env,
		"OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:1",
		"OTEL_EXPORTER_OTLP_PROTOCOL=http/protobuf",
		"OTEL_EXPORTER_OTLP_INSECURE=true",
	)

	cmd := exec.CommandContext(t.Context(), binary, "--sdk-stdio")
	cmd.Stdin = bytes.NewReader(reqBytes)
	cmd.Env = env
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("collector --sdk-stdio error = %v\nstderr:\n%s\nstdout:\n%s", err, stderr.String(), stdout.String())
	}

	for _, forbidden := range []string{"127.0.0.1:1", "traces export"} {
		if strings.Contains(stderr.String(), forbidden) || strings.Contains(stdout.String(), forbidden) {
			t.Fatalf("forbidden OTEL text %q leaked:\nstderr:\n%s\nstdout:\n%s", forbidden, stderr.String(), stdout.String())
		}
	}

	var nonEmptyLines int
	for i, line := range strings.Split(stderr.String(), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		nonEmptyLines++
		var rec map[string]any
		if err := json.Unmarshal([]byte(trimmed), &rec); err != nil {
			t.Fatalf("stderr line %d is not valid canonical JSON: %v\nline: %q\nfull stderr:\n%s", i, err, line, stderr.String())
		}
		if rec["service_name"] != collector.ServiceName {
			t.Fatalf("stderr line %d missing canonical service_name=%q: %v", i, collector.ServiceName, rec)
		}
		if _, ok := rec["severity_text"].(string); !ok {
			t.Fatalf("stderr line %d missing canonical severity_text: %v", i, rec)
		}
	}
	if nonEmptyLines == 0 {
		t.Fatalf("expected at least one canonical JSON log line on stderr, got empty stderr")
	}

	if strings.Count(stdout.String(), "\n") != 1 || !strings.HasSuffix(stdout.String(), "\n") {
		t.Fatalf("stdout must be a single newline-terminated JSON document, got:\n%s", stdout.String())
	}
	dec := json.NewDecoder(bytes.NewReader(stdout.Bytes()))
	var res sdk.Result
	if err := dec.Decode(&res); err != nil {
		t.Fatalf("stdout invalid JSON: %v\nstdout:\n%s", err, stdout.String())
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		t.Fatalf("stdout contains trailing data after first JSON document: err=%v trailing=%v", err, trailing)
	}
	if res.State != sdk.ResultComplete || len(res.Facts) == 0 || res.Telemetry == nil {
		t.Fatalf("expected complete result with facts and telemetry, got state=%q facts=%d tel=%v", res.State, len(res.Facts), res.Telemetry)
	}
}
