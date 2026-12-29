// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

// Command collector is the Eshu SBOM attestation collector entrypoint. With
// no arguments (or --sdk-stdio) it serves one claim: it reads one
// collector-sdk/v1alpha1 request from stdin and writes one result to stdout.
// With the seed subcommand it writes its own binary and manifest into a
// directory so an init container can install the component without a shell.
//
// runner.go replaces the SDK command.Run so the result can carry the
// additive top-level "cursor" object (github.com/eshu-hq/eshu-sdk/collector/scopecursor)
// and attach in-process OTEL Result.Telemetry bootstrapped via
// github.com/eshu-hq/eshu-sdk/otel.BootstrapCollector. MaxResultBytes is
// enforced after attaching Result.Telemetry (dropping telemetry with a
// bounded canonical WARN on stderr so facts survive when telemetry alone
// exceeds budget), and both CollectTelemetry and Shutdown run under
// context.WithoutCancel(ctx). With nil telemetry hooks and nil cursor,
// TestRunnerMatchesCommandRunByteForByte holds it to command.Run byte for
// byte.
package main
