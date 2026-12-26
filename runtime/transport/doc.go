// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

// Package transport owns the collector's HTTP redirect policy: a bounded
// default client, safe-redirect enforcement that refuses HTTPS downgrades
// and strips credentials across origins, and a no-redirect mode for
// credential-bearing requests.
package transport
