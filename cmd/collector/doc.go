// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

// Command collector is the Eshu SBOM attestation collector entrypoint. With
// no arguments (or --sdk-stdio) it serves one claim: it reads one
// collector-sdk/v1alpha1 request from stdin and writes one result to stdout.
// With the seed subcommand it writes its own binary and manifest into a
// directory so an init container can install the component without a shell.
//
// runner.go replaces the SDK command.Run so the result can carry the
// additive top-level "cursor" object the host scope cursor needs. It keeps
// command.Run's bounds, strict request decoding, deadline handling, staged
// size check, and error text; TestRunnerMatchesCommandRunByteForByte holds
// it to the SDK runner byte for byte when no cursor is emitted.
package main
