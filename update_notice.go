/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package main

import (
	"context"
	"os"
	"strconv"
	"time"

	"golang.org/x/term"

	"github.com/TxnLab/zs-node/internal/build"
	"github.com/TxnLab/zs-node/internal/update"
)

// updateCheckTimeout bounds the whole preamble so no invocation is delayed more
// than this by the (at-most-once-daily) network check.
const updateCheckTimeout = 2 * time.Second

// maybeNotifyUpdate is the main() preamble: before any subcommand or the daemon
// starts, it prints a "newer version available" notice to stderr when
// appropriate. Every guard below is a reason to stay silent; the check itself
// (internal/update) is fully fail-silent.
//
// It runs at the very top of main(), ahead of the subcommand dispatch switch and
// the daemon's config/logging setup, so it covers every entry point at once
// (unlike the proxy, which hangs the same notice off cobra's root
// PersistentPreRun — the node has no cobra command tree). Output goes straight
// to os.Stderr, bypassing slog, so parseable stdout (`version`, …) is never
// corrupted.
func maybeNotifyUpdate() {
	// A source/`go build` node binary leaves build.Version empty (the node's
	// dev sentinel — see internal/build), so there is no release to compare
	// against.
	if build.Version == "" {
		return
	}
	// Opt-out (matches the NODE_ZS_* env convention). Enabled by default.
	if v, ok := os.LookupEnv("NODE_ZS_CHECK_UPDATES"); ok {
		if enabled, err := strconv.ParseBool(v); err == nil && !enabled {
			return
		}
	}
	// Only speak to an interactive terminal. This single guard skips OS-service
	// runs (systemd/launchd) and piped/scripted invocations, and keeps the
	// notice off stdout so parseable output is never corrupted.
	if !term.IsTerminal(int(os.Stderr.Fd())) {
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), updateCheckTimeout)
	defer cancel()
	update.Notify(ctx, os.Stderr, build.Version)
}
