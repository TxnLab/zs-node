/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

// Package scaletest holds shared helpers for the node's build-tag-gated scale
// tests (memory snapshots, a concurrent driver, env-tunable knobs, and
// deterministic distinct-IP generation).
//
// The real contents live in scaletest.go behind `//go:build scale`. This file
// carries no build tag on purpose: it keeps the package non-empty for an
// untagged `go build ./...` / `go test ./...`, which would otherwise fail with
// "build constraints exclude all Go files in .../scaletest". Under `-tags=scale`
// both files compile and the helpers become available.
package scaletest
