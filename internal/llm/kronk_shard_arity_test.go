/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package llm

import "testing"

func TestShardArityOf(t *testing.T) {
	for _, tc := range []struct {
		name     string
		filename string
		want     int
		wantOK   bool
	}{
		{"a real split shard", "gemma-4-31B-it-BF16-00001-of-00002.gguf", 2, true},
		{"the last shard", "model-00009-of-00009.gguf", 9, true},
		{"uppercase extension", "model-00001-of-00002.GGUF", 2, true},
		{"a safetensors shard set", "model-00001-of-00004.safetensors", 4, true},
		{"a single-file model", "Qwen3-0.6B-Q8_0.gguf", 0, false},
		{"a projection file", "mmproj-gemma-4-31B-it-BF16.gguf", 0, false},
		// The suffix must be anchored, or an ordinary name containing digits
		// and "of" is read as a shard and its model silently loses its digest.
		{"the pattern in the middle", "weird-00001-of-00002-extra.gguf", 0, false},
		{"no extension", "gemma-00001-of-00002", 0, false},
		{"a zero total", "model-00000-of-00000.gguf", 0, false},
		// The two rows above LOOK like they pin the end anchor and the extension
		// alternation, and neither does. "the pattern in the middle" moves the
		// suffix away from the end, so the extension no longer follows the digits
		// and it passes anchored or not; "no extension" has nothing to anchor.
		// These two are what actually hold that half of the pattern down.
		{"a partial-download temp name", "model-00001-of-00002.gguf.part", 0, false},
		{"a non-weights extension", "model-00001-of-00002.bin", 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := shardArityOf(tc.filename)
			if ok != tc.wantOK || got != tc.want {
				t.Errorf("shardArityOf(%q) = (%d, %v), want (%d, %v)",
					tc.filename, got, ok, tc.want, tc.wantOK)
			}
		})
	}
}

func TestDeclaredShards(t *testing.T) {
	art := func(names ...string) []kronkIntegrityArtifact {
		out := make([]kronkIntegrityArtifact, 0, len(names))
		for _, n := range names {
			out = append(out, kronkIntegrityArtifact{Filename: n})
		}
		return out
	}

	t.Run("a complete set declares its arity", func(t *testing.T) {
		if got := declaredShards(art(
			"m-00001-of-00002.gguf", "m-00002-of-00002.gguf")); got != 2 {
			t.Errorf("declaredShards = %d, want 2", got)
		}
	})

	// The whole point: the count DECLARED must survive holding fewer than that
	// many, or the disagreement the guard reads can never appear.
	t.Run("a partial set still declares the full arity", func(t *testing.T) {
		if got := declaredShards(art(
			"m-00001-of-00003.gguf", "m-00002-of-00003.gguf")); got != 3 {
			t.Errorf("declaredShards = %d, want 3 — a partial set that reported its own "+
				"length would make the incompleteness invisible", got)
		}
	})

	t.Run("a suffixless artifact does not mask the arity", func(t *testing.T) {
		// Taking the FIRST would return 0 here, depending on listing order.
		if got := declaredShards(art("notes.gguf", "m-00001-of-00003.gguf")); got != 3 {
			t.Errorf("declaredShards = %d, want 3", got)
		}
	})

	t.Run("no suffix anywhere is no claim", func(t *testing.T) {
		if got := declaredShards(art("a.gguf", "b.gguf")); got != 0 {
			t.Errorf("declaredShards = %d, want 0", got)
		}
	})

	// Two totals is not a set. Guessing which is right would turn a confused
	// report into a confident one.
	t.Run("disagreeing totals are no claim", func(t *testing.T) {
		if got := declaredShards(art(
			"m-00001-of-00002.gguf", "n-00001-of-00005.gguf")); got != 0 {
			t.Errorf("declaredShards = %d, want 0", got)
		}
	})
}

// TestParseKronkIntegrity_CarriesTheDeclaredArity closes the gap between the
// two units above and the guard that consumes them.
//
// declaredShards and shardArityOf are pinned in isolation, and Server.
// dropIncompleteShardSets is pinned against hand-built structs — so NOTHING
// asserted that the parser ever puts the arity ON the record. Zeroing either
// assignment in parseKronkIntegrity left every one of those tests green while
// the guard went permanently inert, which is the shape a half-downloaded model
// needs to keep advertising runtime_attested + matched.
//
// Both branches are here because they fill different fields (Filename vs
// Parts) and read the arity through different code, and the single-artifact one
// is the case from the real incident.
func TestParseKronkIntegrity_CarriesTheDeclaredArity(t *testing.T) {
	const raw = `{"data":[
		{"id":"org/lonely","owned_by":"org","artifacts":[
			{"role":"weights","filename":"lonely-00001-of-00002.gguf",
			 "digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			 "status":"verified","verified":true}]},
		{"id":"org/split","owned_by":"org","artifacts":[
			{"role":"weights","filename":"split-00001-of-00003.gguf",
			 "digest":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
			 "status":"verified","verified":true},
			{"role":"weights","filename":"split-00002-of-00003.gguf",
			 "digest":"sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
			 "status":"verified","verified":true}]},
		{"id":"org/plain","owned_by":"org","artifacts":[
			{"role":"weights","filename":"plain-Q8_0.gguf",
			 "digest":"sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
			 "status":"verified","verified":true}]}]}`

	out, err := parseKronkIntegrity([]byte(raw))
	if err != nil {
		t.Fatalf("parseKronkIntegrity: %v", err)
	}

	for _, tc := range []struct {
		id   string
		want int
		why  string
	}{
		{"org/lonely", 2, "the single-artifact branch — the incident's own shape, one shard of two"},
		{"org/split", 3, "the split branch — two verified parts of a three-part set"},
		{"org/plain", 0, "an ordinary model claims no arity, so the guard must stay silent about it"},
	} {
		ri, ok := out[tc.id]
		if !ok {
			t.Errorf("%s absent from the parsed report", tc.id)
			continue
		}
		if ri.DeclaredShards != tc.want {
			t.Errorf("%s: DeclaredShards = %d, want %d (%s) — the arity never leaves the "+
				"parser, so Server.dropIncompleteShardSets can never fire",
				tc.id, ri.DeclaredShards, tc.want, tc.why)
		}
	}
}
