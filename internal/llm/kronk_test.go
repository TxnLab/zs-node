/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package llm

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

// kronkServedID is the id Kronk reports for this model on /v1/models and
// /kronk/models from v1.31.4 on: the canonical "<org>/<file stem>". Note it is
// NOT the HF repo — that is model_family ("Qwen3-8B-GGUF") — which is exactly
// why the provenance gate still needs a source from elsewhere.
//
// The bare stem this replaced is what Kronk up to v1.31.3 served, and both eras
// have to keep working; the tests below that use an inline bare-stem fixture say
// so at their own godoc.
const kronkServedID = "unsloth/Qwen3-8B-Q8_0"

// The OpenAI-shaped list Kronk serves at /v1/models.
const kronkModelsPayload = `{
  "object": "list",
  "data": [
    {"id": "unsloth/Qwen3-8B-Q8_0", "object": "model", "created": 1735142223, "owned_by": "unsloth"}
  ]
}`

// The native list adds the models-directory layout: owned_by is the HF org,
// model_family the HF repo (note the -GGUF suffix, absent from the served id).
const kronkNativePayload = `{
  "object": "list",
  "data": [
    {"id": "unsloth/Qwen3-8B-Q8_0", "object": "model", "owned_by": "unsloth",
     "model_family": "Qwen3-8B-GGUF", "size": 8700000000, "validated": true}
  ]
}`

// The catalog is a bare array, keyed by the canonical "<owned_by>/<id>" — which
// from v1.31.4 is the served id itself.
const kronkCatalogPayload = `[
  {"id": "unsloth/Qwen3-8B-Q8_0", "owned_by": "unsloth", "model_family": "Qwen3-8B-GGUF",
   "revision": "main", "downloaded": true, "validated": true,
   "capabilities": {"endpoint": "chat_completion", "images": false, "streaming": true,
                    "reasoning": true, "tooling": true, "embedding": false, "rerank": false}}
]`

const kronkDetailPayload = `{"model_config": {"context-window": 32768, "nseq-max": 4}}`

type kronkServer struct {
	*httptest.Server
	detailHits atomic.Int32
}

// newKronkTestServer stands up the four endpoints the provider consumes. An
// empty body for a native endpoint makes it 404, exercising the soft-fail path.
func newKronkTestServer(t *testing.T, models, native, catalog, detail string) *kronkServer {
	t.Helper()
	ks := &kronkServer{}
	writeOr404 := func(body string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			if body == "" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(body))
		}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/models", writeOr404(models))
	mux.HandleFunc("GET /v1/kronk/models", writeOr404(native))
	mux.HandleFunc("GET /v1/kronk/catalog", writeOr404(catalog))
	mux.HandleFunc("GET /v1/kronk/models/{id}", func(w http.ResponseWriter, r *http.Request) {
		ks.detailHits.Add(1)
		writeOr404(detail)(w, r)
	})
	ks.Server = httptest.NewServer(mux)
	return ks
}

func newKronkProviderFor(srv *kronkServer) *KronkProvider {
	return NewKronkProvider(NewOpenAIPassthrough(srv.URL+"/v1", "", 0, nil), nil)
}

func TestKronkProvider_DiscoveredModels(t *testing.T) {
	srv := newKronkTestServer(t, kronkModelsPayload, kronkNativePayload, kronkCatalogPayload, kronkDetailPayload)
	defer srv.Close()

	got, err := newKronkProviderFor(srv).DiscoveredModels(t.Context())
	if err != nil {
		t.Fatalf("DiscoveredModels: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("want 1 model, got %d (%v)", len(got), got)
	}
	m, ok := got[kronkServedID]
	if !ok {
		t.Fatalf("model keyed by the served id is missing: %v", got)
	}
	// The repo is model_family, NOT the served id — getting that wrong yields a
	// well-formed ref pointing at a repo that does not exist.
	if want := "hf:unsloth/Qwen3-8B-GGUF@main"; m.Source != want {
		t.Errorf("Source = %q, want %q", m.Source, want)
	}
	if m.ContextWindow != 32768 {
		t.Errorf("ContextWindow = %d, want 32768", m.ContextWindow)
	}
	if m.Reasoning == nil || !m.Reasoning.Supported {
		t.Errorf("Reasoning = %+v, want supported", m.Reasoning)
	}
	if m.ToolUse == nil || !*m.ToolUse {
		t.Errorf("ToolUse = %v, want true", m.ToolUse)
	}
	if !equalSlice(m.InputModalities, []string{"text"}) {
		t.Errorf("InputModalities = %v, want [text]", m.InputModalities)
	}
	if !equalSlice(m.OutputModalities, []string{"text"}) {
		t.Errorf("OutputModalities = %v, want [text]", m.OutputModalities)
	}
}

// Bare-stem fixture on purpose: this is a Kronk up to v1.31.3, where the org
// has to be re-attached before the catalog can be consulted at all.
func TestKronkProvider_DiscoveredModels_VisionModalities(t *testing.T) {
	const catalog = `[
      {"id": "unsloth/Qwen2.5-VL-Q8_0", "revision": "main",
       "capabilities": {"images": true, "audio": true, "tooling": false}}
    ]`
	const models = `{"object":"list","data":[{"id":"Qwen2.5-VL-Q8_0"}]}`
	const native = `{"object":"list","data":[{"id":"Qwen2.5-VL-Q8_0","owned_by":"unsloth",
       "model_family":"Qwen2.5-VL-GGUF","has_projection":true}]}`

	srv := newKronkTestServer(t, models, native, catalog, kronkDetailPayload)
	defer srv.Close()

	got, err := newKronkProviderFor(srv).DiscoveredModels(t.Context())
	if err != nil {
		t.Fatalf("DiscoveredModels: %v", err)
	}
	m := got["Qwen2.5-VL-Q8_0"]
	if !equalSlice(m.InputModalities, []string{"text", "image", "audio"}) {
		t.Errorf("InputModalities = %v, want [text image audio]", m.InputModalities)
	}
	// An explicit false must stay distinguishable from "the runner said nothing".
	if m.ToolUse == nil || *m.ToolUse {
		t.Errorf("ToolUse = %v, want an explicit false", m.ToolUse)
	}
}

// The catalog describes the upstream REPO, has_projection describes THIS
// install. A model whose mmproj was never pulled does not reject an image — it
// silently answers from the text alone, so the payer is billed for a vision
// request whose picture was discarded. Observed live against Kronk: LFM2.5-VL
// with has_projection=false answered "White" for a solid blue image, HTTP 200.
func TestKronkProvider_DiscoveredModels_NoVisionWithoutProjection(t *testing.T) {
	const catalog = `[
      {"id": "unsloth/LFM2.5-VL-1.6B-Q8_0", "revision": "main",
       "capabilities": {"endpoint": "chat_completion", "images": true, "audio": true}}
    ]`
	const models = `{"object":"list","data":[{"id":"LFM2.5-VL-1.6B-Q8_0"}]}`
	const native = `{"object":"list","data":[{"id":"LFM2.5-VL-1.6B-Q8_0","owned_by":"unsloth",
      "model_family":"LFM2.5-VL-1.6B-GGUF","has_projection":false}]}`

	srv := newKronkTestServer(t, models, native, catalog, kronkDetailPayload)
	defer srv.Close()

	got, err := newKronkProviderFor(srv).DiscoveredModels(t.Context())
	if err != nil {
		t.Fatalf("DiscoveredModels: %v", err)
	}
	m, ok := got["LFM2.5-VL-1.6B-Q8_0"]
	if !ok {
		t.Fatalf("model missing: %v", got)
	}
	// Still advertised — it serves text perfectly well (verified live, HTTP 200).
	if !equalSlice(m.InputModalities, []string{"text"}) {
		t.Errorf("InputModalities = %v, want [text] — the mmproj is not installed", m.InputModalities)
	}
	// The source must still resolve; only the modality is withheld.
	if want := "hf:unsloth/LFM2.5-VL-1.6B-GGUF@main"; m.Source != want {
		t.Errorf("Source = %q, want %q", m.Source, want)
	}
}

// A GGUF dropped straight into the models root has no org/repo directories, so
// there is no repo to name. Emitting a ref anyway would pass the gate while
// pointing at nothing, which is strictly worse than being dropped.
//
// The leading slash is not a typo: Kronk canonicalizes by prepending owned_by
// unconditionally, so an empty org yields "/<file stem>". The fixture carries
// the shape the wire actually has rather than a tidied one, because the tidied
// version would make the assertion pass for the wrong reason — an id that never
// matched the native list at all also reports no source.
func TestKronkProvider_DiscoveredModels_NoSourceWithoutLayout(t *testing.T) {
	const rootID = "/Qwen3-8B-Q8_0"
	const models = `{"object":"list","data":[{"id":"/Qwen3-8B-Q8_0","owned_by":"kronk"}]}`
	const native = `{"object":"list","data":[{"id":"/Qwen3-8B-Q8_0","owned_by":"","model_family":""}]}`

	srv := newKronkTestServer(t, models, native, kronkCatalogPayload, kronkDetailPayload)
	defer srv.Close()

	got, err := newKronkProviderFor(srv).DiscoveredModels(t.Context())
	if err != nil {
		t.Fatalf("DiscoveredModels: %v", err)
	}
	m, ok := got[rootID]
	if !ok {
		t.Fatalf("the model must still be advertised: %v", got)
	}
	if m.Source != "" {
		t.Errorf("Source = %q, want empty", m.Source)
	}
}

// The revision is catalog-only, so a catalog outage must still yield a usable
// (revision-less) ref rather than dropping provenance entirely.
func TestKronkProvider_DiscoveredModels_CatalogSoftFails(t *testing.T) {
	srv := newKronkTestServer(t, kronkModelsPayload, kronkNativePayload, "", kronkDetailPayload)
	defer srv.Close()

	got, err := newKronkProviderFor(srv).DiscoveredModels(t.Context())
	if err != nil {
		t.Fatalf("catalog failure must be soft, got %v", err)
	}
	m, ok := got[kronkServedID]
	if !ok {
		t.Fatalf("model missing: %v", got)
	}
	if want := "hf:unsloth/Qwen3-8B-GGUF"; m.Source != want {
		t.Errorf("Source = %q, want %q", m.Source, want)
	}
	if m.Reasoning != nil || m.ToolUse != nil {
		t.Errorf("capabilities must stay nil without a catalog, got reasoning=%+v tooluse=%v", m.Reasoning, m.ToolUse)
	}
}

// Kronk gates /v1/kronk/* behind a stricter grant than inference. Losing it
// must degrade to "declare source: by hand", never to "this node is down" —
// chat still works, so reporting the backend unavailable would refuse every
// reserve for no reason.
func TestKronkProvider_DiscoveredModels_NativeSoftFails(t *testing.T) {
	srv := newKronkTestServer(t, kronkModelsPayload, "", kronkCatalogPayload, kronkDetailPayload)
	defer srv.Close()

	got, err := newKronkProviderFor(srv).DiscoveredModels(t.Context())
	if err != nil {
		t.Fatalf("native list failure must be soft, got %v", err)
	}
	if _, ok := got[kronkServedID]; !ok {
		t.Fatalf("the model must still be advertised: %v", got)
	}
	if src := got[kronkServedID].Source; src != "" {
		t.Errorf("Source = %q, want empty", src)
	}
	// The detail endpoint shares the native grant, so probing it would be N
	// guaranteed failures per health tick.
	if n := srv.detailHits.Load(); n != 0 {
		t.Errorf("detail endpoint hit %d times, want 0", n)
	}
	// The catalog is keyed by "<owned_by>/<id>", and from v1.31.4 the served id
	// already IS that key, so losing owned_by costs no metadata. The bare-stem
	// era needed the stem fallback for exactly this case — see
	// TestKronkProvider_DiscoveredModels_StemFallbackWithoutCatalogOwnedBy.
	m := got[kronkServedID]
	if m.Reasoning == nil || !m.Reasoning.Supported || m.ToolUse == nil || !*m.ToolUse {
		t.Errorf("catalog metadata lost with the native list: reasoning=%+v tooluse=%v", m.Reasoning, m.ToolUse)
	}
}

// While the native list is down the detail endpoint must not be probed at all:
// it shares that auth grant, so every lookup would be a guaranteed failure, and
// the models still have to be advertised (with sizing left to operator config).
func TestKronkProvider_DiscoveredModels_NoDetailProbeDuringNativeBlip(t *testing.T) {
	var nativeUp atomic.Bool
	nativeUp.Store(true)

	var detailHits atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/models", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(kronkModelsPayload))
	})
	mux.HandleFunc("GET /v1/kronk/models", func(w http.ResponseWriter, _ *http.Request) {
		if !nativeUp.Load() {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(kronkNativePayload))
	})
	mux.HandleFunc("GET /v1/kronk/catalog", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(kronkCatalogPayload))
	})
	mux.HandleFunc("GET /v1/kronk/models/{id}", func(w http.ResponseWriter, _ *http.Request) {
		detailHits.Add(1)
		_, _ = w.Write([]byte(kronkDetailPayload))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	p := NewKronkProvider(NewOpenAIPassthrough(srv.URL+"/v1", "", 0, nil), nil)
	if cw := mustDiscover(t, p)[kronkServedID].ContextWindow; cw != 32768 {
		t.Fatalf("ContextWindow = %d before the blip, want 32768", cw)
	}

	nativeUp.Store(false)
	got := mustDiscover(t, p)
	m, ok := got[kronkServedID]
	if !ok {
		t.Fatalf("the model must still be advertised during the blip: %v", got)
	}
	// 0 reads downstream as "no cap declared", handing sizing to operator
	// config — the same safe fallback as any other lookup failure here.
	if m.ContextWindow != 0 {
		t.Errorf("ContextWindow = %d during the blip, want 0", m.ContextWindow)
	}
	if n := detailHits.Load(); n != 1 {
		t.Errorf("detail endpoint hit %d times, want 1 (no probe while the native list is down)", n)
	}
}

func mustDiscover(t *testing.T, p *KronkProvider) map[string]DiscoveredModel {
	t.Helper()
	got, err := p.DiscoveredModels(t.Context())
	if err != nil {
		t.Fatalf("DiscoveredModels: %v", err)
	}
	return got
}

// The stem fallback must not depend on the catalog repeating owned_by as its
// own field: the canonical id already carries the org as its first segment. If
// it did, a catalog that omits the field would take the fallback offline
// wholesale — and with it the embedding/rerank filter, which is the one thing
// keeping a reranker GGUF out of the chat catalog when the native list is down.
//
// Bare-stem fixture, and it has to stay one: from v1.31.4 the served id is the
// catalog key outright, so byStem is unreachable on a canonical id and this is
// the only shape that can still catch a regression in it.
func TestKronkProvider_DiscoveredModels_StemFallbackWithoutCatalogOwnedBy(t *testing.T) {
	const models = `{"object":"list","data":[{"id":"Qwen3-8B-Q8_0"},{"id":"bge-reranker-v2-m3-Q8_0"}]}`
	// No owned_by on either entry — the org is only the canonical id's prefix.
	const catalog = `[
      {"id":"unsloth/Qwen3-8B-Q8_0","revision":"main","capabilities":{"tooling":true}},
      {"id":"BAAI/bge-reranker-v2-m3-Q8_0","revision":"main","capabilities":{"rerank":true}}]`

	// Native list down, so every lookup has to go through byStem.
	srv := newKronkTestServer(t, models, "", catalog, kronkDetailPayload)
	defer srv.Close()

	got, err := newKronkProviderFor(srv).DiscoveredModels(t.Context())
	if err != nil {
		t.Fatalf("DiscoveredModels: %v", err)
	}
	if m := got["Qwen3-8B-Q8_0"]; m.ToolUse == nil || !*m.ToolUse {
		t.Errorf("ToolUse = %v, want true — the stem lookup missed", m.ToolUse)
	}
	if _, ok := got["bge-reranker-v2-m3-Q8_0"]; ok {
		t.Error("a reranker reached the chat catalog; the stem lookup missed its capability flags")
	}
}

// A profile/extension id carries a slash of its own, so the fallback must strip
// only the leading org segment, not everything up to the last slash.
func TestKronkCatalogEntry_StemKeepsProfileSuffix(t *testing.T) {
	for _, e := range []kronkCatalogEntry{
		{ID: "unsloth/Qwen3-8B-Q8_0/FMC", OwnedBy: "unsloth"},
		{ID: "unsloth/Qwen3-8B-Q8_0/FMC"}, // owned_by absent — same answer
	} {
		if got := e.stem(); got != "Qwen3-8B-Q8_0/FMC" {
			t.Errorf("stem(%+v) = %q, want %q", e, got, "Qwen3-8B-Q8_0/FMC")
		}
	}
}

// Two orgs shipping the same GGUF file name make the stem ambiguous, so the
// fallback must decline rather than hand back the wrong org's capability flags
// — the same "emit nothing rather than a guess" rule kronkSource follows.
func TestKronkProvider_DiscoveredModels_AmbiguousStemYieldsNoMetadata(t *testing.T) {
	const models = `{"object":"list","data":[{"id":"Qwen3-8B-Q8_0"},{"id":"Solo-Q8_0"}]}`
	const catalog = `[
      {"id":"unsloth/Qwen3-8B-Q8_0","owned_by":"unsloth","revision":"main","capabilities":{"tooling":true}},
      {"id":"bartowski/Qwen3-8B-Q8_0","owned_by":"bartowski","revision":"main","capabilities":{"tooling":true}},
      {"id":"unsloth/Solo-Q8_0","owned_by":"unsloth","revision":"main","capabilities":{"tooling":true}}]`

	srv := newKronkTestServer(t, models, "", catalog, kronkDetailPayload)
	defer srv.Close()

	got, err := newKronkProviderFor(srv).DiscoveredModels(t.Context())
	if err != nil {
		t.Fatalf("DiscoveredModels: %v", err)
	}
	if m := got[kronkServedID]; m.ToolUse != nil {
		t.Errorf("ToolUse = %v for an ambiguous stem, want nil (no metadata)", *m.ToolUse)
	}
	// The unambiguous one in the same catalog still resolves.
	if m := got["Solo-Q8_0"]; m.ToolUse == nil || !*m.ToolUse {
		t.Errorf("ToolUse = %v for an unambiguous stem, want true", m.ToolUse)
	}
}

// The OpenAI list is the liveness signal — its failure is the one that means
// "backend unreachable" and must reach the HealthMonitor.
func TestKronkProvider_DiscoveredModels_ModelsFailureSurfaced(t *testing.T) {
	srv := newKronkTestServer(t, "", kronkNativePayload, kronkCatalogPayload, kronkDetailPayload)
	defer srv.Close()

	if _, err := newKronkProviderFor(srv).DiscoveredModels(t.Context()); err == nil {
		t.Fatal("want an error when /v1/models fails")
	}
}

// /v1/models lists embedding and reranker GGUFs indistinguishably from chat
// models; only the catalog can tell them apart. Bare-stem fixture, so this is
// the Kronk <= v1.31.3 half; the canonical half is
// TestKronkProvider_DiscoveredModels_SkipsNonChatEndpoints_CanonicalIDs.
func TestKronkProvider_DiscoveredModels_SkipsNonChatEndpoints(t *testing.T) {
	const models = `{"object":"list","data":[
      {"id":"Qwen3-8B-Q8_0"},{"id":"nomic-embed-text-v1.5-Q8_0"},{"id":"bge-reranker-v2-m3-Q8_0"}]}`
	const native = `{"object":"list","data":[
      {"id":"Qwen3-8B-Q8_0","owned_by":"unsloth","model_family":"Qwen3-8B-GGUF"},
      {"id":"nomic-embed-text-v1.5-Q8_0","owned_by":"nomic-ai","model_family":"nomic-embed-text-v1.5-GGUF"},
      {"id":"bge-reranker-v2-m3-Q8_0","owned_by":"BAAI","model_family":"bge-reranker-v2-m3-GGUF"}]}`
	const catalog = `[
      {"id":"unsloth/Qwen3-8B-Q8_0","revision":"main","capabilities":{"endpoint":"chat_completion"}},
      {"id":"nomic-ai/nomic-embed-text-v1.5-Q8_0","revision":"main","capabilities":{"endpoint":"embedding","embedding":true}},
      {"id":"BAAI/bge-reranker-v2-m3-Q8_0","revision":"main","capabilities":{"endpoint":"rerank","rerank":true}}]`

	srv := newKronkTestServer(t, models, native, catalog, kronkDetailPayload)
	defer srv.Close()

	got, err := newKronkProviderFor(srv).DiscoveredModels(t.Context())
	if err != nil {
		t.Fatalf("DiscoveredModels: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("want only the chat model, got %d (%v)", len(got), got)
	}
	if _, ok := got["Qwen3-8B-Q8_0"]; !ok {
		t.Errorf("the chat model was filtered out: %v", got)
	}
}

// Kronk v1.31.4 canonicalized the ids on BOTH lists, which broke the catalog
// lookup silently: the org used to be re-attached, so re-attaching it to an
// already-canonical id produced "unsloth/unsloth/…" and missed every entry.
// Nothing failed loudly — the models kept being advertised, minus their
// capability flags, which meant embedding and reranker GGUFs walked straight
// into the chat catalog. That is the regression this pins.
func TestKronkProvider_DiscoveredModels_SkipsNonChatEndpoints_CanonicalIDs(t *testing.T) {
	const models = `{"object":"list","data":[
      {"id":"unsloth/Qwen3-8B-Q8_0","owned_by":"unsloth"},
      {"id":"nomic-ai/nomic-embed-text-v1.5-Q8_0","owned_by":"nomic-ai"},
      {"id":"BAAI/bge-reranker-v2-m3-Q8_0","owned_by":"BAAI"}]}`
	const native = `{"object":"list","data":[
      {"id":"unsloth/Qwen3-8B-Q8_0","owned_by":"unsloth","model_family":"Qwen3-8B-GGUF"},
      {"id":"nomic-ai/nomic-embed-text-v1.5-Q8_0","owned_by":"nomic-ai","model_family":"nomic-embed-text-v1.5-GGUF"},
      {"id":"BAAI/bge-reranker-v2-m3-Q8_0","owned_by":"BAAI","model_family":"bge-reranker-v2-m3-GGUF"}]}`
	const catalog = `[
      {"id":"unsloth/Qwen3-8B-Q8_0","owned_by":"unsloth","revision":"main",
       "capabilities":{"endpoint":"chat_completion","reasoning":true,"tooling":true}},
      {"id":"nomic-ai/nomic-embed-text-v1.5-Q8_0","owned_by":"nomic-ai","revision":"main",
       "capabilities":{"endpoint":"embedding","embedding":true}},
      {"id":"BAAI/bge-reranker-v2-m3-Q8_0","owned_by":"BAAI","revision":"main",
       "capabilities":{"endpoint":"rerank","rerank":true}}]`

	srv := newKronkTestServer(t, models, native, catalog, kronkDetailPayload)
	defer srv.Close()

	got, err := newKronkProviderFor(srv).DiscoveredModels(t.Context())
	if err != nil {
		t.Fatalf("DiscoveredModels: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("want only the chat model, got %d (%v)", len(got), got)
	}
	m, ok := got[kronkServedID]
	if !ok {
		t.Fatalf("the chat model was filtered out: %v", got)
	}
	// The flags are the same evidence the drop keys on, so asserting them here
	// is what distinguishes "the lookup hit" from "the drop happened to be a
	// no-op for this entry".
	if m.ToolUse == nil || !*m.ToolUse || m.Reasoning == nil || !m.Reasoning.Supported {
		t.Errorf("catalog metadata missing: tooluse=%v reasoning=%+v", m.ToolUse, m.Reasoning)
	}
}

// Both id eras must resolve to identical metadata from one code path: an
// operator upgrades Kronk on their own schedule, and the wire carries no version
// to branch on. Without this the bare-stem rung can be deleted with every other
// test still green.
func TestKronkProvider_DiscoveredModels_LegacyAndCanonicalIDsAgree(t *testing.T) {
	const legacyModels = `{"object":"list","data":[{"id":"Qwen3-8B-Q8_0","owned_by":"unsloth"}]}`
	const legacyNative = `{"object":"list","data":[{"id":"Qwen3-8B-Q8_0","owned_by":"unsloth",
      "model_family":"Qwen3-8B-GGUF","has_projection":true}]}`
	const canonicalModels = `{"object":"list","data":[{"id":"unsloth/Qwen3-8B-Q8_0","owned_by":"unsloth"}]}`
	const canonicalNative = `{"object":"list","data":[{"id":"unsloth/Qwen3-8B-Q8_0","owned_by":"unsloth",
      "model_family":"Qwen3-8B-GGUF","has_projection":true}]}`
	const catalog = `[
      {"id":"unsloth/Qwen3-8B-Q8_0","owned_by":"unsloth","revision":"main",
       "capabilities":{"endpoint":"chat_completion","images":true,"reasoning":true,"tooling":true}}]`

	for _, tc := range []struct {
		era, id, models, native string
	}{
		{"kronk <= 1.31.3", "Qwen3-8B-Q8_0", legacyModels, legacyNative},
		{"kronk >= 1.31.4", kronkServedID, canonicalModels, canonicalNative},
	} {
		t.Run(tc.era, func(t *testing.T) {
			srv := newKronkTestServer(t, tc.models, tc.native, catalog, kronkDetailPayload)
			defer srv.Close()

			m, ok := mustDiscover(t, newKronkProviderFor(srv))[tc.id]
			if !ok {
				t.Fatalf("model %q missing", tc.id)
			}
			if want := "hf:unsloth/Qwen3-8B-GGUF@main"; m.Source != want {
				t.Errorf("Source = %q, want %q", m.Source, want)
			}
			if m.ToolUse == nil || !*m.ToolUse {
				t.Errorf("ToolUse = %v, want true", m.ToolUse)
			}
			if m.Reasoning == nil || !m.Reasoning.Supported {
				t.Errorf("Reasoning = %+v, want supported", m.Reasoning)
			}
			if !equalSlice(m.InputModalities, []string{"text", "image"}) {
				t.Errorf("InputModalities = %v, want [text image]", m.InputModalities)
			}
		})
	}
}

// A model_config profile has no catalog entry of its own — it reuses the files
// installed for its base model — so its capabilities have to come from the
// base's entry. Without that a profile is indistinguishable from a model the
// catalog has never heard of, which costs it tool-use and reasoning and, worse,
// exempts it from the embedding/rerank drop.
func TestKronkProvider_DiscoveredModels_ProfileInheritsBaseEntry(t *testing.T) {
	const catalog = `[
      {"id":"unsloth/Qwen3-8B-Q8_0","owned_by":"unsloth","revision":"main",
       "capabilities":{"endpoint":"chat_completion","reasoning":true,"tooling":true}},
      {"id":"BAAI/bge-reranker-v2-m3-Q8_0","owned_by":"BAAI","revision":"main",
       "capabilities":{"endpoint":"rerank","rerank":true}}]`

	for _, tc := range []struct {
		era, chatID, rerankID, models, native string
	}{
		{
			era: "kronk <= 1.31.3", chatID: "Qwen3-8B-Q8_0/AGENT", rerankID: "bge-reranker-v2-m3-Q8_0/FAST",
			models: `{"object":"list","data":[{"id":"Qwen3-8B-Q8_0/AGENT"},{"id":"bge-reranker-v2-m3-Q8_0/FAST"}]}`,
			native: `{"object":"list","data":[
              {"id":"Qwen3-8B-Q8_0/AGENT","owned_by":"unsloth","model_family":"Qwen3-8B-GGUF"},
              {"id":"bge-reranker-v2-m3-Q8_0/FAST","owned_by":"BAAI","model_family":"bge-reranker-v2-m3-GGUF"}]}`,
		},
		{
			era: "kronk >= 1.31.4", chatID: "unsloth/Qwen3-8B-Q8_0/AGENT", rerankID: "BAAI/bge-reranker-v2-m3-Q8_0/FAST",
			models: `{"object":"list","data":[{"id":"unsloth/Qwen3-8B-Q8_0/AGENT"},{"id":"BAAI/bge-reranker-v2-m3-Q8_0/FAST"}]}`,
			native: `{"object":"list","data":[
              {"id":"unsloth/Qwen3-8B-Q8_0/AGENT","owned_by":"unsloth","model_family":"Qwen3-8B-GGUF"},
              {"id":"BAAI/bge-reranker-v2-m3-Q8_0/FAST","owned_by":"BAAI","model_family":"bge-reranker-v2-m3-GGUF"}]}`,
		},
	} {
		t.Run(tc.era, func(t *testing.T) {
			srv := newKronkTestServer(t, tc.models, tc.native, catalog, kronkDetailPayload)
			defer srv.Close()

			got := mustDiscover(t, newKronkProviderFor(srv))
			m, ok := got[tc.chatID]
			if !ok {
				t.Fatalf("profile %q missing: %v", tc.chatID, got)
			}
			if m.ToolUse == nil || !*m.ToolUse || m.Reasoning == nil || !m.Reasoning.Supported {
				t.Errorf("profile did not inherit its base's capabilities: tooluse=%v reasoning=%+v",
					m.ToolUse, m.Reasoning)
			}
			if _, ok := got[tc.rerankID]; ok {
				t.Errorf("a reranker profile reached the chat catalog: %v", got)
			}
		})
	}
}

// The org-reattach rung is the ONLY thing that resolves a bare stem two orgs
// both ship, because byStem deliberately deletes an ambiguous stem rather than
// guess. Every other legacy fixture is resolvable either way, so without this
// case that rung can be deleted with the whole suite green — and losing it puts
// an embedding or reranker GGUF into the advertised chat catalog, since the drop
// is gated on having found an entry at all.
func TestKronkProvider_DiscoveredModels_AmbiguousStemResolvedByOwnedBy(t *testing.T) {
	const models = `{"object":"list","data":[{"id":"Qwen3-8B-Q8_0"},{"id":"bge-reranker-v2-m3-Q8_0"}]}`
	// The native list is UP, so owned_by is known — that is what separates this
	// from TestKronkProvider_DiscoveredModels_AmbiguousStemYieldsNoMetadata.
	const native = `{"object":"list","data":[
      {"id":"Qwen3-8B-Q8_0","owned_by":"unsloth","model_family":"Qwen3-8B-GGUF"},
      {"id":"bge-reranker-v2-m3-Q8_0","owned_by":"BAAI","model_family":"bge-reranker-v2-m3-GGUF"}]}`
	// Both stems are ambiguous across orgs, so byStem holds neither.
	const catalog = `[
      {"id":"unsloth/Qwen3-8B-Q8_0","owned_by":"unsloth","revision":"main",
       "capabilities":{"endpoint":"chat_completion","tooling":true}},
      {"id":"bartowski/Qwen3-8B-Q8_0","owned_by":"bartowski","revision":"main",
       "capabilities":{"endpoint":"embedding","embedding":true}},
      {"id":"BAAI/bge-reranker-v2-m3-Q8_0","owned_by":"BAAI","revision":"main",
       "capabilities":{"endpoint":"rerank","rerank":true}},
      {"id":"unsloth/bge-reranker-v2-m3-Q8_0","owned_by":"unsloth","revision":"main",
       "capabilities":{"endpoint":"chat_completion","tooling":true}}]`

	srv := newKronkTestServer(t, models, native, catalog, kronkDetailPayload)
	defer srv.Close()

	got := mustDiscover(t, newKronkProviderFor(srv))
	m, ok := got["Qwen3-8B-Q8_0"]
	if !ok {
		t.Fatalf("the chat model was dropped — the wrong org's entry won: %v", got)
	}
	if m.ToolUse == nil || !*m.ToolUse {
		t.Errorf("ToolUse = %v, want true from unsloth's entry", m.ToolUse)
	}
	// The reranker's stem is ambiguous the other way round, so resolving it by
	// the wrong org would ADVERTISE it. Both directions in one fixture.
	if _, ok := got["bge-reranker-v2-m3-Q8_0"]; ok {
		t.Errorf("a reranker reached the chat catalog on another org's entry: %v", got)
	}
}

// A KNOWN org that the catalog disagrees with must yield silence, not a
// stem-keyed hit. Every canonical rung is org-qualified, so reaching the byStem
// fallback with owned_by set means the catalog has no entry for this model under
// the org the runner reported — and byStem is keyed by stem alone, so consulting
// it there hands one org's flags, revision, and embedding/rerank verdict to
// another org's weights. Both id shapes reach the fallback this way (a bare stem
// directly, a profile id after both of its base rungs miss), so both are pinned.
// Each case needs a catalog that actually POPULATES byStem at the served id, or
// the gate has nothing to hold back and the assertion is satisfied by the map's
// key shape instead. byStem is keyed by stems with the org stripped, so a
// canonical served id only appears there if the catalog holds an entry one
// segment deeper — hence the "mirror/" entries.
func TestKronkProvider_DiscoveredModels_StemFallbackIgnoredWhenOrgIsKnown(t *testing.T) {
	for _, tc := range []struct{ name, id, models, native, catalog string }{
		{
			name: "bare stem", id: "Qwen3-8B-Q8_0",
			models: `{"object":"list","data":[{"id":"Qwen3-8B-Q8_0"}]}`,
			native: `{"object":"list","data":[{"id":"Qwen3-8B-Q8_0",
              "owned_by":"bartowski","model_family":"Qwen3-8B-GGUF"}]}`,
			// stem "Qwen3-8B-Q8_0" — the served id.
			catalog: `[{"id":"unsloth/Qwen3-8B-Q8_0","owned_by":"unsloth","revision":"deadbeef",
              "capabilities":{"endpoint":"embedding","embedding":true,"reasoning":true,"tooling":true}}]`,
		},
		{
			name: "profile id", id: "Qwen3-8B-Q8_0/AGENT",
			models: `{"object":"list","data":[{"id":"Qwen3-8B-Q8_0/AGENT"}]}`,
			native: `{"object":"list","data":[{"id":"Qwen3-8B-Q8_0/AGENT",
              "owned_by":"bartowski","model_family":"Qwen3-8B-GGUF"}]}`,
			// stem "Qwen3-8B-Q8_0/AGENT" — the served id, profile and all.
			catalog: `[{"id":"unsloth/Qwen3-8B-Q8_0/AGENT","owned_by":"unsloth","revision":"deadbeef",
              "capabilities":{"endpoint":"embedding","embedding":true,"reasoning":true,"tooling":true}}]`,
		},
		{
			name: "canonical id", id: "unsloth/Qwen3-8B-Q8_0",
			models: `{"object":"list","data":[{"id":"unsloth/Qwen3-8B-Q8_0"}]}`,
			native: `{"object":"list","data":[{"id":"unsloth/Qwen3-8B-Q8_0",
              "owned_by":"bartowski","model_family":"Qwen3-8B-GGUF"}]}`,
			// stem "unsloth/Qwen3-8B-Q8_0" — the served canonical id. Without an
			// entry this deep, byStem could not hold a slash-bearing key at all
			// and this case would pass with the gate deleted.
			catalog: `[{"id":"mirror/unsloth/Qwen3-8B-Q8_0","owned_by":"mirror","revision":"deadbeef",
              "capabilities":{"endpoint":"embedding","embedding":true,"reasoning":true,"tooling":true}}]`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := newKronkTestServer(t, tc.models, tc.native, tc.catalog, kronkDetailPayload)
			defer srv.Close()

			got := mustDiscover(t, newKronkProviderFor(srv))
			m, ok := got[tc.id]
			if !ok {
				t.Fatalf("another org's embedding entry un-advertised this model: %v", got)
			}
			if m.ToolUse != nil || m.Reasoning != nil {
				t.Errorf("inherited another org's capabilities via the stem fallback: tooluse=%v reasoning=%+v",
					m.ToolUse, m.Reasoning)
			}
			// The revision rides the same entry, so a wrong hit also mints a ref
			// mixing this org's repo with that org's revision.
			if want := "hf:bartowski/Qwen3-8B-GGUF"; m.Source != want {
				t.Errorf("Source = %q, want %q — no revision, since no entry legitimately matched",
					m.Source, want)
			}
		})
	}
}

// With the org unknown the fallback must still key on the EXACT served id, never
// on a profile's base stem. Climbing there is the tempting symmetry with
// kronkCatalogKeys' profile rungs, but those rungs are org-qualified and this one
// cannot be: it would silently adopt whichever single org happens to ship that
// file name, for a variant we have no evidence belongs to it.
func TestKronkProvider_DiscoveredModels_StemFallbackDoesNotClimbToABase(t *testing.T) {
	const models = `{"object":"list","data":[{"id":"Qwen3-8B-Q8_0/AGENT"}]}`
	// No native list, so owned_by is unknown for every model and byStem is the
	// only rung left — the one case where the climb would actually fire.
	const catalog = `[
      {"id":"unsloth/Qwen3-8B-Q8_0","owned_by":"unsloth","revision":"deadbeef",
       "capabilities":{"endpoint":"embedding","embedding":true,"tooling":true}}]`

	srv := newKronkTestServer(t, models, "", catalog, kronkDetailPayload)
	defer srv.Close()

	got := mustDiscover(t, newKronkProviderFor(srv))
	m, ok := got["Qwen3-8B-Q8_0/AGENT"]
	if !ok {
		t.Fatalf("the base entry's embedding flag un-advertised a profile it was never matched to: %v", got)
	}
	if m.ToolUse != nil {
		t.Errorf("ToolUse = %v, want nil — the base's entry was adopted on a stem climb", m.ToolUse)
	}
}

// The canonical ladder must be consulted BEFORE byStem, not after or alongside.
// That only becomes observable when both indexes hold the served id mapped to
// DIFFERENT entries, which needs a catalog entry whose stem equals another
// entry's full id — so this is the fixture that makes a "cheap byStem pre-check"
// refactor fail instead of merely being harmless.
func TestKronkProvider_DiscoveredModels_ExactIDBeatsAStemCollision(t *testing.T) {
	const models = `{"object":"list","data":[{"id":"unsloth/Qwen3-8B-Q8_0"}]}`
	// Native list down, so owned_by is unknown and byStem is live — the only
	// state in which a pre-check could win.
	const catalog = `[
      {"id":"unsloth/Qwen3-8B-Q8_0","owned_by":"unsloth","revision":"main",
       "capabilities":{"endpoint":"chat_completion","tooling":true}},
      {"id":"mirror/unsloth/Qwen3-8B-Q8_0","owned_by":"mirror","revision":"bogus-rev",
       "capabilities":{"endpoint":"embedding","embedding":true}}]`

	srv := newKronkTestServer(t, models, "", catalog, kronkDetailPayload)
	defer srv.Close()

	got := mustDiscover(t, newKronkProviderFor(srv))
	m, ok := got[kronkServedID]
	if !ok {
		t.Fatalf("the stem collision's embedding entry won and un-advertised the model: %v", got)
	}
	if m.ToolUse == nil || !*m.ToolUse {
		t.Errorf("ToolUse = %v, want true from the model's OWN canonical entry", m.ToolUse)
	}
}

// The candidate order only becomes observable when two rungs can hit at once,
// which needs a catalog carrying an entry for a profile as well as its base.
// Kronk publishes no such entry today, so every order agrees and the ordering is
// otherwise unfalsifiable — this is the fixture that makes it fail.
func TestKronkProvider_DiscoveredModels_ProfileEntryBeatsItsBase(t *testing.T) {
	const models = `{"object":"list","data":[{"id":"unsloth/Qwen3-8B-Q8_0/AGENT"}]}`
	const native = `{"object":"list","data":[{"id":"unsloth/Qwen3-8B-Q8_0/AGENT",
      "owned_by":"unsloth","model_family":"Qwen3-8B-GGUF"}]}`
	const catalog = `[
      {"id":"unsloth/Qwen3-8B-Q8_0","owned_by":"unsloth","revision":"base-rev",
       "capabilities":{"endpoint":"chat_completion","tooling":false,"reasoning":false}},
      {"id":"unsloth/Qwen3-8B-Q8_0/AGENT","owned_by":"unsloth","revision":"profile-rev",
       "capabilities":{"endpoint":"chat_completion","tooling":true,"reasoning":true}}]`

	srv := newKronkTestServer(t, models, native, catalog, kronkDetailPayload)
	defer srv.Close()

	m, ok := mustDiscover(t, newKronkProviderFor(srv))["unsloth/Qwen3-8B-Q8_0/AGENT"]
	if !ok {
		t.Fatal("profile model missing")
	}
	if m.ToolUse == nil || !*m.ToolUse || m.Reasoning == nil || !m.Reasoning.Supported {
		t.Errorf("the base's entry won over the profile's own: tooluse=%v reasoning=%+v",
			m.ToolUse, m.Reasoning)
	}
	if want := "hf:unsloth/Qwen3-8B-GGUF@profile-rev"; m.Source != want {
		t.Errorf("Source = %q, want %q", m.Source, want)
	}
}

// A catalog id with no org prefix is kept, not dropped, and nothing in the
// lookup ladder may depend on its absence. Kronk publishes canonical keys today,
// but the key shape is Kronk's to change and it already changed once here — so
// the policy is asserted on the parser, and the trimmed-base rung is guarded
// instead of assuming.
//
// The dangerous pairing is the one this builds: a slashless entry whose id equals
// the ORG of a canonical id served alongside it. If the unqualified base rung
// fired for a two-segment id, "unsloth/Qwen3-8B-Q8_0" would trim to "unsloth" and
// inherit an unrelated model's flags.
func TestParseKronkCatalog_SlashlessIDIsKeptAndNeverInheritedAsAnOrg(t *testing.T) {
	// Deliberately the ONLY entry. Adding the served model's own canonical entry
	// would let the exact rung win and the gate would never be consulted — the
	// assertion below would then pass with the gate deleted.
	const catalog = `[
      {"id":"unsloth","owned_by":"","revision":"bogus-rev",
       "capabilities":{"endpoint":"embedding","embedding":true,"tooling":true}}]`

	c, err := parseKronkCatalog([]byte(catalog))
	if err != nil {
		t.Fatalf("parseKronkCatalog: %v", err)
	}
	// Kept: a slashless id is a model the catalog knows about, and discarding it
	// would lose metadata for whatever serves it.
	if _, ok := c.byCanonical["unsloth"]; !ok {
		t.Errorf("slashless catalog id dropped: %v", c.byCanonical)
	}

	// Now the behavioral half. The served id trims to exactly "unsloth", so that
	// entry is the only candidate that could match, and the unqualified-base gate
	// is the sole thing between them. Without the gate this model inherits
	// embedding:true and is silently un-advertised.
	const models = `{"object":"list","data":[{"id":"unsloth/Qwen3-8B-Q8_0"}]}`
	const native = `{"object":"list","data":[{"id":"unsloth/Qwen3-8B-Q8_0",
      "owned_by":"unsloth","model_family":"Qwen3-8B-GGUF"}]}`

	srv := newKronkTestServer(t, models, native, catalog, kronkDetailPayload)
	defer srv.Close()

	m, ok := mustDiscover(t, newKronkProviderFor(srv))[kronkServedID]
	if !ok {
		t.Fatalf("an unrelated org-named entry's embedding flag un-advertised the chat model")
	}
	if m.ToolUse != nil {
		t.Errorf("ToolUse = %v, want nil — the org-named entry was inherited", m.ToolUse)
	}
	if want := "hf:unsloth/Qwen3-8B-GGUF"; m.Source != want {
		t.Errorf("Source = %q, want %q — the org-named entry's revision leaked in", m.Source, want)
	}
}

func TestTrimProfileSuffix(t *testing.T) {
	tests := []struct{ id, want string }{
		{"unsloth/Qwen3-8B-Q8_0/AGENT", "unsloth/Qwen3-8B-Q8_0"},
		{"Qwen3-8B-Q8_0/AGENT", "Qwen3-8B-Q8_0"},
		// Two segments: the remainder is a bare org, never a catalog key, so it
		// is the same answer as "nothing to trim".
		{"unsloth/Qwen3-8B-Q8_0", "unsloth"},
		// The row carrying the weight: "" here is what stops a bare stem from
		// producing rungs at all.
		{"Qwen3-8B-Q8_0", ""},
		// Kronk's shape for a GGUF in the models root. Documentation rather than
		// a guard — id[:0] is "" either way, so no mutation of the boundary can
		// make these two disagree. That is deliberate: returning "" instead of a
		// second boolean made the distinction unrepresentable.
		{"/Qwen3-8B-Q8_0", ""},
		{"", ""},
	}
	for _, tc := range tests {
		if got := trimProfileSuffix(tc.id); got != tc.want {
			t.Errorf("trimProfileSuffix(%q) = %q, want %q", tc.id, got, tc.want)
		}
	}
}

// The candidate order is what makes trying several keys safe rather than a
// guess, so it is pinned directly: catalog keys always contain a slash, so the
// exact-id rung can never be fooled by a bare stem, and the profile rungs must
// come last so a real entry always beats an inherited one.
func TestKronkCatalogKeys(t *testing.T) {
	tests := []struct {
		name, ownedBy, id string
		want              []string
	}{
		// Two segments: the trimmed base is a bare ORG, so the unqualified rung
		// is withheld — that is the one rung that could match an unrelated
		// model. Only the org-qualified form of it survives.
		{"canonical id", "unsloth", "unsloth/Qwen3-8B-Q8_0",
			[]string{"unsloth/Qwen3-8B-Q8_0", "unsloth/unsloth/Qwen3-8B-Q8_0", "unsloth/unsloth"}},
		{"bare stem", "unsloth", "Qwen3-8B-Q8_0",
			[]string{"Qwen3-8B-Q8_0", "unsloth/Qwen3-8B-Q8_0"}},
		// Three segments: the trimmed base is itself org-qualified, so the
		// unqualified rung is safe and is what resolves a canonical profile.
		{"canonical profile", "unsloth", "unsloth/Qwen3-8B-Q8_0/AGENT",
			[]string{"unsloth/Qwen3-8B-Q8_0/AGENT", "unsloth/unsloth/Qwen3-8B-Q8_0/AGENT",
				"unsloth/Qwen3-8B-Q8_0", "unsloth/unsloth/Qwen3-8B-Q8_0"}},
		// A pre-v1.31.4 profile resolves through the org-qualified base rung
		// alone, which is why that one must NOT be gated the same way.
		{"legacy profile", "unsloth", "Qwen3-8B-Q8_0/AGENT",
			[]string{"Qwen3-8B-Q8_0/AGENT", "unsloth/Qwen3-8B-Q8_0/AGENT", "unsloth/Qwen3-8B-Q8_0"}},
		// No org means the native list was unreachable, so only the served id
		// itself can be tried; byStem takes it from there.
		{"no owned_by", "", "unsloth/Qwen3-8B-Q8_0", []string{"unsloth/Qwen3-8B-Q8_0"}},
		{"no owned_by, bare stem", "", "Qwen3-8B-Q8_0", []string{"Qwen3-8B-Q8_0"}},
		{"no owned_by, canonical profile", "", "unsloth/Qwen3-8B-Q8_0/AGENT",
			[]string{"unsloth/Qwen3-8B-Q8_0/AGENT", "unsloth/Qwen3-8B-Q8_0"}},
		// A GGUF in Kronk's models root: the org prefix is empty, so trimming
		// must yield nothing rather than an empty-string key (which would make
		// the org rung "<org>/" — junk that can never match).
		{"models-root id", "", "/Qwen3-8B-Q8_0", []string{"/Qwen3-8B-Q8_0"}},
		{"models-root id with an org", "kronk", "/Qwen3-8B-Q8_0",
			[]string{"/Qwen3-8B-Q8_0", "kronk//Qwen3-8B-Q8_0"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := kronkCatalogKeys(tc.ownedBy, tc.id); !equalSlice(got, tc.want) {
				t.Errorf("kronkCatalogKeys(%q, %q) = %v, want %v", tc.ownedBy, tc.id, got, tc.want)
			}
		})
	}
}

// A profile whose base is a DIFFERENT org's model must not inherit from it. The
// profile rung drops the last segment only, so the org stays part of the key —
// this is the assertion that would catch someone "simplifying" it into a stem
// match.
func TestKronkProvider_DiscoveredModels_ProfileDoesNotCrossOrgs(t *testing.T) {
	const models = `{"object":"list","data":[{"id":"bartowski/Qwen3-8B-Q8_0/AGENT"}]}`
	const native = `{"object":"list","data":[{"id":"bartowski/Qwen3-8B-Q8_0/AGENT",
      "owned_by":"bartowski","model_family":"Qwen3-8B-GGUF"}]}`
	// Only unsloth's copy is catalogued, and it is a reranker. Inheriting it
	// would drop bartowski's chat model from the catalog entirely.
	const catalog = `[
      {"id":"unsloth/Qwen3-8B-Q8_0","owned_by":"unsloth","revision":"main",
       "capabilities":{"endpoint":"rerank","rerank":true}}]`

	srv := newKronkTestServer(t, models, native, catalog, kronkDetailPayload)
	defer srv.Close()

	got := mustDiscover(t, newKronkProviderFor(srv))
	m, ok := got["bartowski/Qwen3-8B-Q8_0/AGENT"]
	if !ok {
		t.Fatalf("another org's catalog entry dropped this model: %v", got)
	}
	if m.ToolUse != nil || m.Reasoning != nil {
		t.Errorf("inherited another org's capabilities: tooluse=%v reasoning=%+v", m.ToolUse, m.Reasoning)
	}
}

// Absent catalog metadata must never un-advertise a model the operator priced —
// the filter fires only on a positive embedding/rerank signal.
func TestKronkProvider_DiscoveredModels_KeepsModelMissingFromCatalog(t *testing.T) {
	srv := newKronkTestServer(t, kronkModelsPayload, kronkNativePayload, `[]`, kronkDetailPayload)
	defer srv.Close()

	got, err := newKronkProviderFor(srv).DiscoveredModels(t.Context())
	if err != nil {
		t.Fatalf("DiscoveredModels: %v", err)
	}
	if _, ok := got[kronkServedID]; !ok {
		t.Fatalf("model absent from the catalog must still be advertised: %v", got)
	}
}

// The context window must be re-read on every discovery, never cached. Kronk
// locks a model's window in at load time and does not move it underneath you —
// but the detail endpoint answers with a VRAM sizing analysis, so for a model
// that is NOT loaded the number is a recommendation, and the recommendation
// moves with conditions (65536 then 4096, same model, one session, no restart).
// Nothing on the wire distinguishes the two, and Kronk evicts on idle TTL and
// memory pressure, so a cached value can be a recommendation that never became
// real. The stale direction that matters is the high one: a window larger than
// the backend serves means a payer reserves for a context the request then
// exceeds, i.e. a failure they already paid for.
func TestKronkProvider_DiscoveredModels_ContextWindowNotCached(t *testing.T) {
	srv := newKronkTestServer(t, kronkModelsPayload, kronkNativePayload, kronkCatalogPayload, kronkDetailPayload)
	defer srv.Close()

	p := newKronkProviderFor(srv)
	for i := range 3 {
		got, err := p.DiscoveredModels(t.Context())
		if err != nil {
			t.Fatalf("DiscoveredModels #%d: %v", i, err)
		}
		if cw := got[kronkServedID].ContextWindow; cw != 32768 {
			t.Fatalf("call #%d: ContextWindow = %d, want 32768", i, cw)
		}
	}
	if n := srv.detailHits.Load(); n != 3 {
		t.Errorf("detail endpoint hit %d times across 3 discoveries, want 3", n)
	}
}

// A shrinking window must be picked up, not held at the larger earlier value —
// this is the over-advertising direction that bills a payer for a reserve the
// backend cannot honor.
func TestKronkProvider_DiscoveredModels_ContextWindowShrinkIsPickedUp(t *testing.T) {
	var window atomic.Int64
	window.Store(131072)

	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/models", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(kronkModelsPayload))
	})
	mux.HandleFunc("GET /v1/kronk/models", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(kronkNativePayload))
	})
	mux.HandleFunc("GET /v1/kronk/catalog", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(kronkCatalogPayload))
	})
	mux.HandleFunc("GET /v1/kronk/models/{id}", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, `{"model_config":{"context-window":%d}}`, window.Load())
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	p := NewKronkProvider(NewOpenAIPassthrough(srv.URL+"/v1", "", 0, nil), nil)
	if cw := mustDiscover(t, p)[kronkServedID].ContextWindow; cw != 131072 {
		t.Fatalf("ContextWindow = %d, want 131072", cw)
	}

	window.Store(4096)
	if cw := mustDiscover(t, p)[kronkServedID].ContextWindow; cw != 4096 {
		t.Errorf("ContextWindow = %d after the backend shrank it, want 4096", cw)
	}
}

// A failed lookup leaves the window at 0 and is retried next tick; sizing falls
// back to operator config in the meantime.
func TestKronkProvider_DiscoveredModels_ContextWindowFailureRetried(t *testing.T) {
	srv := newKronkTestServer(t, kronkModelsPayload, kronkNativePayload, kronkCatalogPayload, "")
	defer srv.Close()

	p := newKronkProviderFor(srv)
	for i := range 2 {
		got, err := p.DiscoveredModels(t.Context())
		if err != nil {
			t.Fatalf("DiscoveredModels #%d: %v", i, err)
		}
		if cw := got[kronkServedID].ContextWindow; cw != 0 {
			t.Fatalf("call #%d: ContextWindow = %d, want 0", i, cw)
		}
	}
	if n := srv.detailHits.Load(); n != 2 {
		t.Errorf("detail endpoint hit %d times, want 2 (a failure must be retried)", n)
	}
}

// The list itself is never cached: the HealthMonitor owns the cadence and
// relies on a live fetch to notice the backend went away.
func TestKronkProvider_DiscoveredModels_ListNotCached(t *testing.T) {
	var hits atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/models", func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(kronkModelsPayload))
	})
	mux.HandleFunc("GET /v1/kronk/", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	p := NewKronkProvider(NewOpenAIPassthrough(srv.URL+"/v1", "", 0, nil), nil)
	for range 3 {
		if _, err := p.DiscoveredModels(context.Background()); err != nil {
			t.Fatalf("DiscoveredModels: %v", err)
		}
	}
	if n := hits.Load(); n != 3 {
		t.Errorf("/v1/models fetched %d times, want 3", n)
	}
}

// Kronk's model ids contain slashes — one for the canonical org prefix and a
// second for a profile — and the detail route is a single-segment wildcard, so
// every one of them has to survive as one path segment. Kronk's own mux is a
// plain http.ServeMux, which is why percent-encoding works: it matches the
// escaped path and unescapes each wildcard afterwards.
func TestKronkProvider_ContextWindow_EscapesModelID(t *testing.T) {
	for _, id := range []string{
		"unsloth/Qwen3-8B-Q8_0",     // canonical, v1.31.4+
		"unsloth/Qwen3-8B-Q8_0/FMC", // canonical profile, two slashes
		"Qwen3-8B-Q8_0/FMC",         // profile on a Kronk <= v1.31.3
	} {
		t.Run(id, func(t *testing.T) {
			var gotID string
			mux := http.NewServeMux()
			mux.HandleFunc("GET /v1/kronk/models/{id}", func(w http.ResponseWriter, r *http.Request) {
				gotID = r.PathValue("id")
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(kronkDetailPayload))
			})
			srv := httptest.NewServer(mux)
			defer srv.Close()

			p := NewKronkProvider(NewOpenAIPassthrough(srv.URL+"/v1", "", 0, nil), nil)
			detail, err := p.fetchModelDetail(t.Context(), id)
			if err != nil {
				t.Fatalf("fetchModelDetail: %v", err)
			}
			if detail.ModelConfig.ContextWindow != 32768 {
				t.Errorf("context window = %d, want 32768", detail.ModelConfig.ContextWindow)
			}
			if gotID != id {
				t.Errorf("server saw id %q, want the escaped id to round-trip whole as %q", gotID, id)
			}
		})
	}
}

// admission-capacity is authoritative when published; the factors are a
// fallback for a Kronk that predates it. The load-bearing row is nseq-max
// alone: a build that publishes no queue-depth is making no claim about one,
// and assuming Kronk's stock 2 would double the node's cap on no evidence.
// Over-counting is the direction that bills a payer for a refusal, since the
// escrow is already open by the time the backend turns the request away.
func TestKronkAdmissionCapacity(t *testing.T) {
	tests := []struct {
		name   string
		detail kronkModelDetail
		want   uint64
	}{
		{"published capacity wins", kronkModelDetail{AdmissionCapacity: 8, NSeqMax: 4, QueueDepth: 2}, 8},
		{"published capacity wins even when it disagrees with the factors",
			kronkModelDetail{AdmissionCapacity: 6, NSeqMax: 4, QueueDepth: 2}, 6},
		{"both factors multiply", kronkModelDetail{NSeqMax: 4, QueueDepth: 2}, 8},
		{"nseq-max alone is NOT multiplied by an assumed depth", kronkModelDetail{NSeqMax: 4}, 4},
		{"queue-depth alone says nothing", kronkModelDetail{QueueDepth: 2}, 0},
		{"empty", kronkModelDetail{}, 0},
		{"context-window alone says nothing", kronkModelDetail{ContextWindow: 32768}, 0},
		{"negatives read as absent", kronkModelDetail{AdmissionCapacity: -1, NSeqMax: -4, QueueDepth: -2}, 0},
		// The high end needs closing too: the consumers narrow to int, so a
		// wrapped product would reach the wizard as a NEGATIVE cap and generate
		// a config config.Load then refuses.
		{"an implausible product is bounded, not wrapped",
			kronkModelDetail{NSeqMax: math.MaxInt64, QueueDepth: 4}, maxKronkAdmissionCapacity},
		{"so is an implausible published total",
			kronkModelDetail{AdmissionCapacity: math.MaxInt64}, maxKronkAdmissionCapacity},
		{"so is an implausible nseq-max alone",
			kronkModelDetail{NSeqMax: math.MaxInt64}, maxKronkAdmissionCapacity},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.detail.admissionCapacity(); got != tc.want {
				t.Errorf("admissionCapacity() = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestKronkProvider_DiscoveredModels_AdmissionCapacity(t *testing.T) {
	const detail = `{"model_config": {"context-window": 32768, "nseq-max": 4,
	                  "queue-depth": 2, "admission-capacity": 8}}`
	srv := newKronkTestServer(t, kronkModelsPayload, kronkNativePayload, kronkCatalogPayload, detail)
	defer srv.Close()

	m := mustDiscover(t, newKronkProviderFor(srv))[kronkServedID]
	if m.MaxConcurrency != 8 {
		t.Errorf("MaxConcurrency = %d, want 8", m.MaxConcurrency)
	}
	if m.ContextWindow != 32768 {
		t.Errorf("ContextWindow = %d, want 32768", m.ContextWindow)
	}
}

// The two fields are merged independently. A body carrying one but not the
// other is an ordinary older-or-newer Kronk, not an error — before this split
// the whole detail was discarded when the window was absent.
func TestKronkProvider_DiscoveredModels_OneFieldAbsentKeepsTheOther(t *testing.T) {
	tests := []struct {
		name           string
		detail         string
		wantWindow     uint64
		wantConcurrent uint64
	}{
		{"no context-window", `{"model_config":{"admission-capacity":8}}`, 0, 8},
		{"no concurrency keys", `{"model_config":{"context-window":32768}}`, 32768, 0},
		{"empty model_config", `{"model_config":{}}`, 0, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := newKronkTestServer(t, kronkModelsPayload, kronkNativePayload, kronkCatalogPayload, tc.detail)
			defer srv.Close()

			m := mustDiscover(t, newKronkProviderFor(srv))[kronkServedID]
			if m.ContextWindow != tc.wantWindow {
				t.Errorf("ContextWindow = %d, want %d", m.ContextWindow, tc.wantWindow)
			}
			if m.MaxConcurrency != tc.wantConcurrent {
				t.Errorf("MaxConcurrency = %d, want %d", m.MaxConcurrency, tc.wantConcurrent)
			}
		})
	}
}

// Quantization rides the same detail body as the window and the capacity, but
// it sits at the TOP level rather than under model_config, and it only exists
// from Kronk v1.31.x. So it must merge on its own: an older Kronk that
// publishes the model_config keys and no quantization has to keep filling the
// two it does publish, and the reverse must hold too.
func TestKronkProvider_DiscoveredModels_Quantization(t *testing.T) {
	tests := []struct {
		name       string
		detail     string
		wantQuant  string
		wantWindow uint64
	}{
		{
			name:      "reported alongside model_config",
			detail:    `{"quantization":"Q8_0","file_type":7,"model_config":{"context-window":32768}}`,
			wantQuant: "Q8_0", wantWindow: 32768,
		},
		{
			// A Kronk older than v1.31.x. The window must still land.
			name:      "absent on an older kronk",
			detail:    `{"model_config":{"context-window":32768}}`,
			wantQuant: "", wantWindow: 32768,
		},
		{
			// The reverse split: taxonomy without sizing.
			name:      "reported with no model_config",
			detail:    `{"quantization":"Q4_K_M","model_config":{}}`,
			wantQuant: "Q4_K_M", wantWindow: 0,
		},
		{
			// Kronk's placeholder for a general.file_type its own table
			// doesn't know. It describes Kronk's version, not the model, so
			// it must read as "said nothing" — otherwise two operators
			// serving identical bytes advertise different taxonomy.
			name:      "unknown placeholder is dropped",
			detail:    `{"quantization":"unknown(41)","model_config":{"context-window":32768}}`,
			wantQuant: "", wantWindow: 32768,
		},
		{
			name:      "whitespace trimmed",
			detail:    `{"quantization":"  BF16 ","model_config":{}}`,
			wantQuant: "BF16", wantWindow: 0,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := newKronkTestServer(t, kronkModelsPayload, kronkNativePayload, kronkCatalogPayload, tc.detail)
			defer srv.Close()

			m := mustDiscover(t, newKronkProviderFor(srv))[kronkServedID]
			if m.Quantization != tc.wantQuant {
				t.Errorf("Quantization = %q, want %q", m.Quantization, tc.wantQuant)
			}
			if m.ContextWindow != tc.wantWindow {
				t.Errorf("ContextWindow = %d, want %d", m.ContextWindow, tc.wantWindow)
			}
		})
	}
}

// newKronkResponsesServer captures the body of a POST /v1/responses and answers
// with a minimal terminal SSE event, so a test can assert what actually went
// upstream.
func newKronkResponsesServer(t *testing.T) (*httptest.Server, *atomic.Pointer[[]byte]) {
	t.Helper()
	var seen atomic.Pointer[[]byte]
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/responses", func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read request body: %v", err)
			return
		}
		seen.Store(&body)
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("data: {\"type\":\"response.completed\"}\n\n"))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, &seen
}

func kronkResponsesProvider(srv *httptest.Server) *KronkProvider {
	return NewKronkProvider(NewOpenAIPassthrough(srv.URL+"/v1", "", 0, nil), nil)
}

// Kronk made streaming usage opt-in on the Responses API in 1.30.3. Without the
// injection the terminal event carries no usage and the request silently bills
// the frame-count estimate instead of authoritative counts, so assert on the
// bytes that reach the wire rather than on a return value.
func TestKronkProvider_ResponseStream_ForcesIncludeUsage(t *testing.T) {
	srv, seen := newKronkResponsesServer(t)
	p := kronkResponsesProvider(srv)

	err := p.ResponseStream(context.Background(),
		[]byte(`{"model":"Qwen3-8B-Q8_0","input":"hi","stream":true}`),
		func([]byte) error { return nil })
	if err != nil {
		t.Fatalf("ResponseStream: %v", err)
	}

	body := seen.Load()
	if body == nil {
		t.Fatal("upstream never received a request")
	}
	var got struct {
		StreamOptions *struct {
			IncludeUsage *bool `json:"include_usage"`
		} `json:"stream_options"`
	}
	if err := json.Unmarshal(*body, &got); err != nil {
		t.Fatalf("upstream body is not JSON: %v (%s)", err, *body)
	}
	if got.StreamOptions == nil || got.StreamOptions.IncludeUsage == nil {
		t.Fatalf("stream_options.include_usage absent upstream: %s", *body)
	}
	if !*got.StreamOptions.IncludeUsage {
		t.Errorf("stream_options.include_usage = false upstream, want true: %s", *body)
	}
}

// The injector respects an explicit caller value, and that must survive the
// override: a client that deliberately opted out gets what it asked for and
// bills the estimated fallback, not zero.
func TestKronkProvider_ResponseStream_RespectsCallerOptOut(t *testing.T) {
	srv, seen := newKronkResponsesServer(t)
	p := kronkResponsesProvider(srv)

	err := p.ResponseStream(context.Background(),
		[]byte(`{"model":"m","input":"hi","stream":true,"stream_options":{"include_usage":false}}`),
		func([]byte) error { return nil })
	if err != nil {
		t.Fatalf("ResponseStream: %v", err)
	}

	body := seen.Load()
	if body == nil {
		t.Fatal("upstream never received a request")
	}
	var got struct {
		StreamOptions struct {
			IncludeUsage bool `json:"include_usage"`
		} `json:"stream_options"`
	}
	if err := json.Unmarshal(*body, &got); err != nil {
		t.Fatalf("upstream body is not JSON: %v (%s)", err, *body)
	}
	if got.StreamOptions.IncludeUsage {
		t.Errorf("caller's include_usage:false was overwritten: %s", *body)
	}
}

func TestKronkSource(t *testing.T) {
	tests := []struct {
		name                          string
		ownedBy, modelFamily, revison string
		want                          string
	}{
		{"full ref", "unsloth", "Qwen3-8B-GGUF", "main", "hf:unsloth/Qwen3-8B-GGUF@main"},
		{"no revision", "unsloth", "Qwen3-8B-GGUF", "", "hf:unsloth/Qwen3-8B-GGUF"},
		{"no org", "", "Qwen3-8B-GGUF", "main", ""},
		{"no repo", "unsloth", "", "main", ""},
		{"blank org", "   ", "Qwen3-8B-GGUF", "main", ""},
		// A directory name carrying a separator would otherwise mint a ref that
		// parses as a different repo than the one on disk.
		{"repo with slash", "unsloth", "Qwen3/8B-GGUF", "main", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := kronkSource(tt.ownedBy, tt.modelFamily, tt.revison); got != tt.want {
				t.Errorf("kronkSource(%q,%q,%q) = %q, want %q",
					tt.ownedBy, tt.modelFamily, tt.revison, got, tt.want)
			}
		})
	}
}
