/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package main

import (
	"os"
	"os/exec"
	"path"
	"strings"
	"testing"
)

// The Dockerfile keeps `.git` in the build context so Go's VCS stamping can
// read it, which means `git status` runs inside the builder against a tree that
// .dockerignore has already filtered. Excluding a TRACKED file therefore makes
// git see a deletion, the tree reads dirty, and every binary is stamped
// `<sha>-dirty` — permanently, so the flag stops distinguishing CI from a build
// with real uncommitted changes.
//
// That regression is invisible: nothing fails, the image still builds, and the
// only symptom is a suffix in a version string nobody diffs. It had already
// happened to 13 files. So the invariant gets a test rather than a comment.
//
// The check is deliberately one-directional — it flags tracked files that WOULD
// be excluded, and says nothing about untracked ones. Over-matching in the
// simplified matcher below produces a loud failure; under-matching only returns
// us to the state this test was written to escape.
func TestDockerignoreExcludesNoTrackedFile(t *testing.T) {
	rules := loadDockerignore(t)
	if len(rules) == 0 {
		t.Fatal("parsed no rules from .dockerignore — the matcher or the file moved")
	}

	// Self-check the matcher on paths it MUST exclude. Without this, a
	// matcher that silently matched nothing would make the whole test
	// vacuous and green.
	for _, mustExclude := range []string{
		"data/settlement.db",
		"dist/zs-node_linux_amd64/zs-node",
		"config.yaml",
		"node.key",
		"node.json",
		"localnet.settlement.db",
		".vscode/settings.json",
		"RELEASE_NOTES.md",
		"foo.ours.md",              // unanchored, so it matches at the root...
		"internal/tee/x.theirs.md", // ...and at depth
		// The provider key and operator mnemonic for a dstack deployment.
		// The /.env.* rule is root-anchored and does NOT reach a
		// subdirectory, so this file rode into the builder layer until an
		// unanchored rule was added. Listed here because the rest of this
		// test only proves tracked files are KEPT — nothing else would
		// notice the exclusion being dropped.
		"deploy/dstack/.env.secrets",
	} {
		if !dockerignoreExcludes(rules, mustExclude) {
			t.Fatalf("matcher failed to exclude %q — it is not evaluating rules correctly, "+
				"so the assertion below proves nothing", mustExclude)
		}
	}
	// And paths it must NOT exclude, so a matcher that excluded
	// everything is caught too.
	for _, mustKeep := range []string{
		"main.go",
		"go.mod",
		"internal/tee/dstack.go",
		".goreleaser.yaml",
		"config.example.yaml",
		// The anchoring case: `/*.yaml` is root-level only, so a YAML
		// file nested under internal/ stays in the context.
		"internal/tee/dstackprobe.compose.yaml",
	} {
		if dockerignoreExcludes(rules, mustKeep) {
			t.Fatalf("matcher excluded %q, which must stay in the context", mustKeep)
		}
	}

	out, err := exec.Command("git", "ls-files").Output()
	if err != nil {
		t.Skipf("git ls-files unavailable (%v); this check needs a checkout", err)
	}

	var excluded []string
	for _, f := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if f == "" {
			continue
		}
		if dockerignoreExcludes(rules, f) {
			excluded = append(excluded, f)
		}
	}
	if len(excluded) > 0 {
		t.Errorf("%d git-tracked file(s) are excluded from the Docker build context, "+
			"which makes every image stamp its binary `-dirty`:\n  %s\n"+
			"Either drop the rule (add a `!` negation) or untrack the file.",
			len(excluded), strings.Join(excluded, "\n  "))
	}
}

type dockerignoreRule struct {
	pattern string
	negated bool

	// anchored records whether the rule began with `/`. It is load-bearing
	// and easy to drop: `/*.yaml` matches only root-level YAML, while a
	// bare `*.ours.md` matches at any depth. Losing the distinction made
	// this test report internal/tee/dstackprobe.compose.yaml as excluded
	// when Docker keeps it — a false positive that would have sent the
	// reader to edit .dockerignore over nothing.
	anchored bool
}

func loadDockerignore(t *testing.T) []dockerignoreRule {
	t.Helper()
	raw, err := os.ReadFile(".dockerignore")
	if err != nil {
		t.Fatalf("read .dockerignore: %v", err)
	}
	var rules []dockerignoreRule
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		r := dockerignoreRule{pattern: line}
		if strings.HasPrefix(line, "!") {
			r.negated = true
			r.pattern = line[1:]
		}
		if strings.HasPrefix(r.pattern, "/") {
			r.anchored = true
			r.pattern = r.pattern[1:]
		}
		rules = append(rules, r)
	}
	return rules
}

// dockerignoreExcludes evaluates the rules against a repo-relative path,
// last-match-wins with `!` negation — Docker's own precedence.
//
// A deliberate SUBSET of Docker's pattern syntax, covering the forms this file
// actually uses: an anchored path, a directory prefix, a `*` glob within one
// segment, and a leading `**/`. If a future rule needs more, teach this matcher
// rather than removing the assertion.
func dockerignoreExcludes(rules []dockerignoreRule, file string) bool {
	excluded := false
	for _, r := range rules {
		if dockerignoreMatch(r, file) {
			excluded = !r.negated
		}
	}
	return excluded
}

func dockerignoreMatch(r dockerignoreRule, file string) bool {
	pattern := r.pattern

	// `**/name` matches `name` at any depth.
	if rest, ok := strings.CutPrefix(pattern, "**/"); ok {
		if path.Base(file) == rest {
			return true
		}
		pattern = rest
	}

	// A bare `*.ext` rule applies at any depth — but ONLY when it was
	// unanchored. `/*.yaml` is root-level YAML and nothing deeper.
	if !r.anchored && !strings.Contains(pattern, "/") {
		if ok, _ := path.Match(pattern, path.Base(file)); ok {
			return true
		}
	}

	// Directory prefix: `dir/` excludes everything beneath it.
	if dir, ok := strings.CutSuffix(pattern, "/"); ok {
		return file == dir || strings.HasPrefix(file, dir+"/")
	}

	// Exact path, or a glob over the full path.
	if file == pattern {
		return true
	}
	if ok, _ := path.Match(pattern, file); ok {
		return true
	}
	// An un-suffixed directory rule (`/data` for `data/x`).
	return strings.HasPrefix(file, pattern+"/")
}
