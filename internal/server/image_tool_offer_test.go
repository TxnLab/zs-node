/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"encoding/json"
	"strings"
	"testing"

	prototools "github.com/TxnLab/zerosignal/go/tools"
	"github.com/TxnLab/zs-node/internal/config"
)

// bodyWith builds a minimal Responses/Chat body whose tools[] lists the given
// bare opt-in entries ({"type":"..."}). The bare shape is identical on both
// endpoints, which is exactly what dropUnofferableImageTools relies on.
func bodyWith(types ...string) []byte {
	entries := make([]string, len(types))
	for i, ty := range types {
		entries[i] = `{"type":"` + ty + `"}`
	}
	return []byte(`{"model":"m","tools":[` + strings.Join(entries, ",") + `]}`)
}

func toolTypeSet(t *testing.T, body []byte) map[string]bool {
	t.Helper()
	var obj struct {
		Tools []struct {
			Type string `json:"type"`
			Name string `json:"name"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(body, &obj); err != nil {
		t.Fatalf("parse body: %v\n%s", err, body)
	}
	set := map[string]bool{}
	for _, e := range obj.Tools {
		// Pre-rewrite entries carry the hayai type in `type`; post-rewrite
		// function tools carry it in `name`. Record both so callers can
		// assert against either shape.
		if e.Type != "" {
			set[e.Type] = true
		}
		if e.Name != "" {
			set[e.Name] = true
		}
	}
	return set
}

func TestDropUnofferableImageTools_DropsUnoffered(t *testing.T) {
	body := bodyWith("zs_web_search", "zs_image_generation", "zs_image_edit")
	out := dropUnofferableImageTools(body, false, false)

	got := toolTypeSet(t, out)
	if got["zs_image_generation"] {
		t.Error("zs_image_generation should have been dropped (no budget/binding)")
	}
	if got["zs_image_edit"] {
		t.Error("zs_image_edit should have been dropped (no budget/binding)")
	}
	if !got["zs_web_search"] {
		t.Error("zs_web_search must always be preserved")
	}
}

func TestDropUnofferableImageTools_KeepsOffered(t *testing.T) {
	body := bodyWith("zs_web_search", "zs_image_generation", "zs_image_edit")
	out := dropUnofferableImageTools(body, true, true)

	// Both offered ⇒ fast path returns the body untouched, byte-for-byte.
	if string(out) != string(body) {
		t.Errorf("offered body should be unchanged\n got: %s\nwant: %s", out, body)
	}
}

func TestDropUnofferableImageTools_Mixed(t *testing.T) {
	body := bodyWith("zs_image_generation", "zs_image_edit")
	out := dropUnofferableImageTools(body, true /*gen*/, false /*edit*/)

	got := toolTypeSet(t, out)
	if !got["zs_image_generation"] {
		t.Error("offered gen tool should be kept")
	}
	if got["zs_image_edit"] {
		t.Error("unoffered edit tool should be dropped")
	}
}

func TestDropUnofferableImageTools_OmitsEmptiedTools(t *testing.T) {
	// The image tool is the only entry; dropping it must omit tools[]
	// entirely rather than leave "tools":[] (matches client/'s convention).
	body := bodyWith("zs_image_generation")
	out := dropUnofferableImageTools(body, false, false)

	var obj map[string]json.RawMessage
	if err := json.Unmarshal(out, &obj); err != nil {
		t.Fatalf("parse out: %v\n%s", err, out)
	}
	if _, ok := obj["tools"]; ok {
		t.Errorf("tools[] should be omitted when emptied, got: %s", out)
	}
}

func TestDropUnofferableImageTools_NoImageToolUnchanged(t *testing.T) {
	// Body names a hayai tool but no gen/edit image tool — the bytes
	// pre-filter short-circuits and returns it untouched, no re-marshal.
	body := bodyWith("zs_web_search", "zs_web_read")
	out := dropUnofferableImageTools(body, false, false)
	if string(out) != string(body) {
		t.Errorf("body with no image tool must be unchanged\n got: %s\nwant: %s", out, body)
	}
}

func TestDropUnofferableImageTools_NoToolsUnchanged(t *testing.T) {
	body := []byte(`{"model":"m","input":"hi"}`)
	out := dropUnofferableImageTools(body, false, false)
	if string(out) != string(body) {
		t.Errorf("body without tools[] must be returned unchanged\n got: %s\nwant: %s", out, body)
	}
}

func TestDropUnofferableImageTools_MalformedUnchanged(t *testing.T) {
	body := []byte(`{"model":"m","tools":`) // truncated / invalid JSON
	out := dropUnofferableImageTools(body, false, false)
	if string(out) != string(body) {
		t.Errorf("malformed body must be returned unchanged\n got: %s\nwant: %s", out, body)
	}
}

// TestImageToolOffers covers the handler-level wiring: each image tool is
// offered only when the admitted model is bound to it AND the per-request
// budget is non-zero.
func TestImageToolOffers(t *testing.T) {
	srv := newImageToolServer(t, &fakeImageProvider{})
	// newImageToolServer binds gpt-test to generation only; add an edit
	// binding so both branches are exercised.
	m := srv.cfg.Zs.Models["gpt-test"]
	m.ImageTools.Edit = &config.ImageToolConfig{Enabled: bptr(true), Model: "sdxl", Rate: config.Rate(float64(genFactor) / 1_000_000), MaxN: 4}
	srv.cfg.Zs.Models["gpt-test"] = m

	cases := []struct {
		name                  string
		model                 string
		genBudget, editBudget int
		wantGen, wantEdit     bool
	}{
		{"bound + budget for both", "gpt-test", 2, 2, true, true},
		{"bound but zero budget", "gpt-test", 0, 0, false, false},
		{"gen budgeted, edit not", "gpt-test", 2, 0, true, false},
		{"unbound model with budget", "no-tools-model", 4, 4, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rc := &requestContext{
				admitted:                 &ConsumedTicket{Model: tc.model},
				imageBudgetRemaining:     tc.genBudget,
				imageEditBudgetRemaining: tc.editBudget,
			}
			gotGen, gotEdit := srv.imageToolOffers(rc)
			if gotGen != tc.wantGen || gotEdit != tc.wantEdit {
				t.Errorf("imageToolOffers = (gen=%v, edit=%v), want (gen=%v, edit=%v)",
					gotGen, gotEdit, tc.wantGen, tc.wantEdit)
			}
		})
	}
}

// TestDropUnofferableImageTools_ThenRewrite confirms the end-to-end intent: a
// dropped image tool never reaches the upstream model. After filtering with the
// image tool unoffered, the proto rewriter expands only the surviving hayai
// entries — so the function tool the LLM sees has no zs_image_generation.
func TestDropUnofferableImageTools_ThenRewrite(t *testing.T) {
	defs := map[prototools.BuiltinToolType]prototools.BuiltinToolDef{
		"zs_web_search": {
			Type:        "zs_web_search",
			Name:        "zs_web_search",
			Description: "search",
			Parameters:  json.RawMessage(`{"type":"object"}`),
		},
		prototools.ToolTypeImageGeneration: {
			Type:        prototools.ToolTypeImageGeneration,
			Name:        string(prototools.ToolTypeImageGeneration),
			Description: "gen",
			Parameters:  json.RawMessage(`{"type":"object"}`),
		},
	}

	body := bodyWith("zs_web_search", "zs_image_generation")
	filtered := dropUnofferableImageTools(body, false /*gen*/, false /*edit*/)

	rewritten, names, err := prototools.RewriteBuiltinToolsResponses(filtered, defs)
	if err != nil {
		t.Fatalf("rewrite: %v", err)
	}
	if strings.Contains(string(rewritten), "zs_image_generation") {
		t.Errorf("dropped image tool must not survive into the upstream tools[]: %s", rewritten)
	}
	if _, ok := names["zs_image_generation"]; ok {
		t.Error("rewriter should not report a dropped image tool as rewritten")
	}
	if !strings.Contains(string(rewritten), "zs_web_search") {
		t.Errorf("web_search tool must survive filter + rewrite: %s", rewritten)
	}
}

// TestStripBuiltinTools covers the tool_use:false suppression path: every
// zs_* entry is removed while caller-supplied function tools survive, an
// emptied tools[] is omitted, and bodies with nothing to strip are returned
// byte-for-byte unchanged.
func TestStripBuiltinTools_RemovesAllHayaiKeepsFunction(t *testing.T) {
	body := []byte(`{"model":"m","tools":[` +
		`{"type":"zs_web_search"},` +
		`{"type":"zs_image_generation"},` +
		`{"type":"function","function":{"name":"get_weather"}}]}`)
	out := stripBuiltinTools(body)

	got := toolTypeSet(t, out)
	if got["zs_web_search"] || got["zs_image_generation"] {
		t.Errorf("zs_* tools must be stripped for a tool_use:false model: %s", out)
	}
	if !got["function"] && !got["get_weather"] {
		t.Errorf("caller-supplied function tool must survive: %s", out)
	}
}

func TestStripBuiltinTools_OmitsEmptiedTools(t *testing.T) {
	body := bodyWith("zs_web_search", "zs_web_read")
	out := stripBuiltinTools(body)
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(out, &obj); err != nil {
		t.Fatalf("parse out: %v\n%s", err, out)
	}
	if _, ok := obj["tools"]; ok {
		t.Errorf("tools[] should be omitted when every entry was stripped, got: %s", out)
	}
}

func TestStripBuiltinTools_NoHayaiUnchanged(t *testing.T) {
	// Only a caller function tool — the bytes pre-filter short-circuits and
	// returns the body untouched (no re-marshal).
	body := []byte(`{"model":"m","tools":[{"type":"function","function":{"name":"get_weather"}}]}`)
	out := stripBuiltinTools(body)
	if string(out) != string(body) {
		t.Errorf("body with no hayai tool must be unchanged\n got: %s\nwant: %s", out, body)
	}
}

func TestStripBuiltinTools_NoToolsUnchanged(t *testing.T) {
	body := []byte(`{"model":"m","input":"hi"}`)
	out := stripBuiltinTools(body)
	if string(out) != string(body) {
		t.Errorf("body without tools[] must be returned unchanged\n got: %s\nwant: %s", out, body)
	}
}
