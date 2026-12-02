/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package builtin

import (
	"slices"
	"testing"
)

// expectedBuiltins is the authoritative list of sorted workflow names this
// package ships. Adding a *.json file to this directory without also
// updating this slice fails the test below — that gate exists because
// every embedded file becomes operator-facing via `template_internal:`
// and accidental commits (developer scratch templates, ComfyUI exports
// with hardcoded prompts) must not silently become valid built-in
// choices. To add a new built-in: drop the file, then add its bare
// name here.
var expectedBuiltins = []string{"comfy_zimage", "flux2_edit", "hidream_edit", "zimage"}

func TestEmbedNamesDeterministic(t *testing.T) {
	got := Names()
	if !slices.Equal(got, expectedBuiltins) {
		t.Fatalf("Names() = %v, want %v — update expectedBuiltins in embed_test.go to register a new built-in, or remove the stray *.json from this directory",
			got, expectedBuiltins)
	}
}

func TestHas(t *testing.T) {
	if !Has("zimage") {
		t.Fatal("Has(\"zimage\") = false; expected true")
	}
	if Has("") {
		t.Fatal("Has(\"\") = true; expected false")
	}
	if Has("not-a-real-workflow") {
		t.Fatal("Has(unknown) = true; expected false")
	}
}
