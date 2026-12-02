/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package tee

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"

	dstackdeploy "github.com/TxnLab/zs-node/deploy/dstack"
)

const releaseTestImage = dstackdeploy.ImageRepository +
	"@sha256:e9b6c927265197ce8bcd9234d852ab2d4ad8f2166434487835260cc7a519baaf"

// appComposeAround wraps a docker-compose YAML in the app-compose.json shape
// dstack measures. The wrapper is the thing /Info publishes; the YAML is one
// field inside it, and conflating the two makes the release check fail on
// every node.
func appComposeAround(t *testing.T, dockerCompose string) string {
	t.Helper()
	raw, err := json.Marshal(map[string]any{
		"manifest_version":    2,
		"name":                "zs-node",
		"runner":              "docker-compose",
		"docker_compose_file": dockerCompose,
	})
	if err != nil {
		t.Fatalf("marshal app-compose: %v", err)
	}
	return string(raw)
}

func captureWarnings(t *testing.T, fn func()) string {
	t.Helper()
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	fn()
	return buf.String()
}

// mutateLeadingComment changes one character in the compose's leading comment
// block — the plainest edit there is outside both lifted spans, which is what
// makes it evidence that the skeleton covers ordinary prose.
//
// DERIVED from the file, never matched against a literal. This used to
// substitute one specific comment (`# Never a tag.`); when that line was
// edited out of docker-compose.yaml.example the three tests keyed on it went
// red together, reporting "the anchor comment is gone". The loud failure was
// the design working — a silent pass would have left the skeleton check
// unverified — but a fixture that breaks on any documentation edit is a
// standing tax for no coverage. Any leading comment does the job equally, so
// take whichever one is there.
//
// The FIRST such line is deliberately the one chosen: it sits above `services:`
// and therefore cannot fall inside the image or NODE_CONFIG_YAML spans, which
// are lifted before hashing and would make the mutation invisible.
func mutateLeadingComment(t *testing.T, compose string) string {
	t.Helper()
	lines := strings.Split(compose, "\n")
	for i, line := range lines {
		if !strings.HasPrefix(line, "#") || strings.TrimSpace(line) == "#" {
			continue
		}
		lines[i] = line + " ."
		return strings.Join(lines, "\n")
	}
	t.Fatal("the compose carries no leading comment to mutate")
	return ""
}

// TestWarnIfNotReleaseCompose covers both directions. The silent case is the
// one that keeps the rest honest: a warning that fired unconditionally would
// satisfy every mismatch assertion below while telling every correctly
// deployed operator their node is broken.
func TestWarnIfNotReleaseCompose(t *testing.T) {
	release, err := dstackdeploy.WithImage(releaseTestImage)
	if err != nil {
		t.Fatalf("WithImage: %v", err)
	}

	t.Run("the release compose is silent", func(t *testing.T) {
		out := captureWarnings(t, func() {
			warnIfNotReleaseCompose(appComposeAround(t, release))
		})
		if out != "" {
			t.Errorf("warned about a correctly deployed compose; log was:\n%s", out)
		}
	})

	t.Run("the GPU release compose is silent too", func(t *testing.T) {
		// The regression this subtest exists for: while the check compared
		// against ONE constant, every GPU node warned on every boot that a
		// perfectly routable deployment was not the published release. Nothing
		// else notices — the node serves, the quote verifies, and the only
		// symptom is an operator who has learned to ignore the one message
		// that reports a genuinely unroutable compose.
		gpu, err := dstackdeploy.ShapeGPU.WithImage(
			dstackdeploy.ImageRepository + "@sha256:" + strings.Repeat("11", 32))
		if err != nil {
			t.Fatalf("ShapeGPU.WithImage: %v", err)
		}
		out := captureWarnings(t, func() {
			warnIfNotReleaseCompose(appComposeAround(t, gpu))
		})
		if out != "" {
			t.Errorf("warned about a correctly deployed sealed_local compose; log was:\n%s", out)
		}
	})

	t.Run("an operator's own identifiers stay silent", func(t *testing.T) {
		// The four values an operator is INSTRUCTED to edit live inside the
		// lifted config span. If this warned, the check would fire on every
		// real deployment and be ignored within a week.
		edited := strings.Replace(release, "operator_id: 0", "operator_id: 7", 1)
		edited = strings.Replace(edited, "node_id: 0", "node_id: 3", 1)
		out := captureWarnings(t, func() {
			warnIfNotReleaseCompose(appComposeAround(t, edited))
		})
		if out != "" {
			t.Errorf("warned about the edit the recipe tells operators to make; log was:\n%s", out)
		}
	})

	t.Run("one comment character warns", func(t *testing.T) {
		mutated := mutateLeadingComment(t, release)
		out := captureWarnings(t, func() {
			warnIfNotReleaseCompose(appComposeAround(t, mutated))
		})
		if !strings.Contains(out, "not a published release") {
			t.Errorf("no mismatch warning; log was:\n%s", out)
		}
		// The digests are the whole diagnostic value. A warning saying only
		// "does not match" leaves the operator with nowhere to go.
		if !strings.Contains(out, dstackdeploy.ReleaseComposeSkeletonDigest) {
			t.Errorf("warning omits the published digest; log was:\n%s", out)
		}
	})

	t.Run("the unfilled placeholder warns", func(t *testing.T) {
		// This one hashes to the CORRECT skeleton, so the digest check passes
		// on it. Without a separate arm the node would report clean about a
		// compose that names no pullable image.
		out := captureWarnings(t, func() {
			warnIfNotReleaseCompose(appComposeAround(t, dstackdeploy.ComposeExample))
		})
		if !strings.Contains(out, "unfilled image placeholder") {
			t.Errorf("no placeholder warning; log was:\n%s", out)
		}
	})

	// THE IMAGE IS THE SECOND HALF OF THE PAYER'S CHECK. The skeleton is
	// invariant under the image span, so every case below hashes to the
	// CORRECT skeleton — a check that watched only the digest would report
	// clean on all of them while payers refuse the node.
	t.Run("image half", func(t *testing.T) {
		for _, tc := range []struct{ name, ref, want string }{
			{
				name: "a tag",
				ref:  dstackdeploy.ImageRepository + ":v0.19.0",
				want: "does not pin its image by digest",
			},
			{
				name: "a foreign repository",
				ref:  "registry.example.com/mine@sha256:" + strings.Repeat("ab", 32),
				want: "not a published zs-node release",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				doc := strings.Replace(release, releaseTestImage, tc.ref, 1)
				if doc == release {
					t.Fatal("fixture did not vary")
				}
				out := captureWarnings(t, func() {
					warnIfNotReleaseCompose(appComposeAround(t, doc))
				})
				if !strings.Contains(out, tc.want) {
					t.Errorf("no warning about %s; log was:\n%s", tc.name, out)
				}
			})
		}
	})

	t.Run("a document with no image warns rather than passing", func(t *testing.T) {
		out := captureWarnings(t, func() {
			warnIfNotReleaseCompose(appComposeAround(t, "services:\n  zs-node:\n    ports: []\n"))
		})
		if !strings.Contains(out, "does not yield a skeleton") {
			t.Errorf("no skeleton-extraction warning; log was:\n%s", out)
		}
	})

	t.Run("a wrapper with no docker_compose_file warns", func(t *testing.T) {
		out := captureWarnings(t, func() {
			warnIfNotReleaseCompose(`{"manifest_version":2,"name":"zs-node"}`)
		})
		if !strings.Contains(out, "no docker_compose_file") {
			t.Errorf("no missing-field warning; log was:\n%s", out)
		}
	})
}

// TestDstackProvider_CheckAvailableRunsTheReleaseCheck proves the arm is
// actually reached from the boot path. Every case above calls the function
// directly, so all of them would keep passing if the call site were removed.
func TestDstackProvider_CheckAvailableRunsTheReleaseCheck(t *testing.T) {
	quoteHex, eventLog := loadCapture(t)

	mutated := mutateLeadingComment(t, dstackdeploy.ComposeExample)
	info := infoWithAppCompose(t, appComposeAround(t, mutated))

	out := captureWarnings(t, func() {
		p := newTestProvider(t, &fakeAgent{
			quoteHex: quoteHex, eventLog: eventLog, info: info,
		}, capturedKey, nil)
		if err := p.CheckAvailable(context.Background()); err != nil {
			t.Fatalf("CheckAvailable = %v — a compose mismatch must not refuse the boot", err)
		}
	})

	if !strings.Contains(out, "not a published release") {
		t.Errorf("the boot path did not run the release check; log was:\n%s", out)
	}
}
