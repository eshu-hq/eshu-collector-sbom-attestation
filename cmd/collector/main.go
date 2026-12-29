// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	collector "github.com/eshu-hq/eshu-collector-sbom-attestation"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/collector/scopecursor"
	"github.com/eshu-hq/eshu-sdk/collector/seed"
)

func main() {
	args := os.Args[1:]
	if err := run(context.Background(), args, os.Stdin, os.Stdout, os.Stderr, os.Getenv); err != nil {
		if len(args) > 0 && args[0] == "seed" {
			fmt.Fprintf(os.Stderr, "collector: %v\n", err)
		}
		os.Exit(1)
	}
}

// run dispatches on the first argument: "seed" installs the binary and
// manifest, anything else serves one claim.
func run(
	ctx context.Context,
	args []string,
	stdin io.Reader,
	stdout io.Writer,
	stderr io.Writer,
	getenv func(string) string,
) error {
	if len(args) > 0 && args[0] == "seed" {
		executable, err := os.Executable()
		if err != nil {
			return fmt.Errorf("seed: resolve own executable: %w", err)
		}
		return seed.Run(args[1:], stdout, getenv, executable, collector.ManifestYAML)
	}
	return runClaim(ctx, args, stdin, stdout, stderr, getenv)
}

func runClaim(
	ctx context.Context,
	args []string,
	stdin io.Reader,
	stdout io.Writer,
	stderr io.Writer,
	getenv func(string) string,
) error {
	return runClaimWithOptions(ctx, args, stdin, stdout, stderr, getenv, telemetryOptions{})
}

func runClaimWithOptions(
	ctx context.Context,
	args []string,
	stdin io.Reader,
	stdout io.Writer,
	stderr io.Writer,
	getenv func(string) string,
	telOpts telemetryOptions,
) error {
	silenceOTELGlobals()
	flags := flag.NewFlagSet("collector", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	// --sdk-stdio is the documented process-adapter argument. Serving one
	// claim from stdin is the only claim mode, so the flag only has to parse.
	flags.Bool("sdk-stdio", true, "read one collector SDK host request from stdin")
	if err := flags.Parse(args); err != nil {
		parseErr := errors.New("collector invalid flags")
		logRunnerError(ctx, stderr, parseErr)
		return parseErr
	}
	if flags.NArg() > 0 {
		argErr := errors.New("collector unexpected argument")
		logRunnerError(ctx, stderr, argErr)
		return argErr
	}
	err := serveClaim(ctx, stdin, stdout, nil, runnerOptions{
		SupportedProtocols: []string{sdk.ProtocolVersionV1Alpha1},
		MaxRequestBytes:    1 << 20,
		MaxResultBytes:     32 << 20,
		Telemetry: &claimTelemetryHooks{
			bootstrap: func(bctx context.Context, req sdk.Request) (context.Context, claimTelemetryRuntime) {
				return bootstrapClaimTelemetry(bctx, req, stderr, getenv, telOpts)
			},
			handle: func(hctx context.Context, req sdk.Request, rt claimTelemetryRuntime) (sdk.Result, *scopecursor.Update, error) {
				handler := collector.Handler{
					Getenv: getenv,
					Log:    stderr,
				}
				if rt != nil {
					handler.Logger = rt.Logger()
					handler.Tracer = rt.Tracer("")
					handler.Meter = rt.Meter("")
				}
				return handler.HandleWithCursor(hctx, req)
			},
		},
	})
	if err != nil {
		logRunnerError(ctx, stderr, err)
		return err
	}
	return nil
}
