//go:build tinfoillive

/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/llm"
	"github.com/TxnLab/zs-node/internal/upstreamgate"
)

// The node's own Tinfoil code against the live router, end to end: boot's
// appraisal (setUpUpstreamAttestation), a lease refresh, and inference through
// the provider buildProvider wires from it. The tinfoilprobe module checks the
// same router with upstream libraries; this runs the verifier the node ships.
//
//	TINFOIL_API_KEY=… go test -tags tinfoillive -run TestLive_Tinfoil -v .
//
// ZS_TF_CACHE_MODEL (default deepseek-v4-1-flash) must have a cached-input
// rate on Tinfoil; ZS_TF_MODEL (default gpt-oss-120b) serves the rest.

// liveTinfoilRepos are the models' config-registry projects, which the router
// verifies their replicas against since 2026-12.
var liveTinfoilRepos = map[string]string{
	"deepseek-v4-1-flash": "tinfoil-inference/deepseek-v4-1-flash-1214",
	"glm-5-3":             "tinfoil-inference/glm-5-3",
	"gpt-oss-120b":        "tinfoil-inference/gpt-oss-120b",
	"kimi-k3-1-pro":       "tinfoil-inference/kimi-k3-1-pro",
	"gemma4-31b":          "tinfoil-inference/gemma4-31b",
	"llama3-3-70b":        "tinfoil-inference/llama3-3-70b",
	"inkling-2-small":     "tinfoil-inference/inkling-2-small",
}

func liveTinfoilConfig(t *testing.T, models []string, repos []string) *config.Config {
	return liveTinfoilConfigFor(t, "https://inference.tinfoil.sh/v1", config.TEEUpstreamProtocolTinfoilV3, models, repos)
}

func liveTinfoilConfigFor(t *testing.T, base, protocol string, models []string, repos []string) *config.Config {
	t.Helper()
	key := os.Getenv("TINFOIL_API_KEY")
	if key == "" {
		t.Skip("TINFOIL_API_KEY unset")
	}
	cfg := &config.Config{}
	cfg.LLM.Provider = "openai_passthrough"
	cfg.LLM.OpenAI.BaseURL = base
	cfg.LLM.OpenAI.APIKey = key
	cfg.TEE.Mode = config.TEEModeDstackTDX
	cfg.TEE.Dataflow = config.TEEDataflowAttestedPassthrough
	cfg.TEE.UpstreamAttestation = config.TEEUpstreamAttestationConfig{
		Protocol:          protocol,
		RequireModelRepos: repos,
	}
	cfg.Zs.Models = map[string]config.ModelConfig{}
	for _, m := range models {
		cfg.Zs.Models[m] = config.ModelConfig{}
	}
	return cfg
}

func liveLogger(t *testing.T) *slog.Logger {
	return slog.New(slog.NewTextHandler(testWriter{t}, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

type testWriter struct{ t *testing.T }

func (w testWriter) Write(p []byte) (int, error) {
	w.t.Log(strings.TrimRight(string(p), "\n"))
	return len(p), nil
}

func TestLive_Tinfoil_BootAppraisalAndInference(t *testing.T) {
	models := make([]string, 0, len(liveTinfoilRepos))
	repos := make([]string, 0, len(liveTinfoilRepos))
	for m, r := range liveTinfoilRepos {
		models, repos = append(models, m), append(repos, r)
	}
	cfg := liveTinfoilConfig(t, models, repos)
	ctx := t.Context()

	ua, err := setUpUpstreamAttestation(ctx, cfg, liveLogger(t))
	if err != nil {
		t.Fatalf("boot appraisal refused the live router: %v", err)
	}
	v := ua.Verdict
	t.Logf("verdict: release %s, digest %s, keyset %s, spki %s, not_after %s",
		v.RepoCommit, v.ImageDigest, v.KeysetDigest, v.SPKI, v.NotAfter.Format(time.RFC3339))
	if err := ua.Attestor.RequireLive(); err != nil {
		t.Fatalf("lease not live after boot: %v", err)
	}
	if ev := ua.Evidence(cfg.LLM.OpenAI.BaseURL); ev == nil || ev.ReportURL != "https://inference.tinfoil.sh/.well-known/tinfoil-attestation" {
		t.Fatalf("evidence %+v", ev)
	}

	// A refresh takes the path every refresh_interval takes: an unpinned
	// document fetch, the live-key compare, the rollback floor at the
	// release just admitted, and the map through the pin.
	if err := ua.Lease.Refresh(ctx); err != nil {
		t.Fatalf("refresh refused the router boot admitted: %v", err)
	}
	if err := ua.Attestor.RequireLive(); err != nil {
		t.Fatalf("lease not live after refresh: %v", err)
	}

	p, _, _, err := buildProvider(cfg, liveLogger(t), ua)
	if err != nil {
		t.Fatal(err)
	}
	model := os.Getenv("ZS_TF_MODEL")
	if model == "" {
		model = "gpt-oss-120b"
	}
	alice := llm.WithPayerScope(ctx, "ALICE")

	t.Run("chat", func(t *testing.T) {
		raw, err := p.ChatCompletion(alice, []byte(`{"model":"`+model+`","max_tokens":64,`+
			`"messages":[{"role":"user","content":"Reply with the single word: ping"}]}`))
		if err != nil {
			t.Fatal(err)
		}
		var r struct {
			Usage map[string]any `json:"usage"`
		}
		_ = json.Unmarshal(raw, &r)
		t.Logf("usage %v", r.Usage)
		if r.Usage == nil {
			t.Error("no usage")
		}
	})

	t.Run("stream", func(t *testing.T) {
		var usage string
		err := p.ChatCompletionStream(alice, []byte(`{"model":"`+model+`","max_tokens":64,"stream":true,`+
			`"stream_options":{"include_usage":true},`+
			`"messages":[{"role":"user","content":"Reply with the single word: ping"}]}`),
			func(frame []byte) error {
				if bytes.Contains(frame, []byte(`"usage":{`)) {
					usage = string(frame)
				}
				return nil
			})
		if err != nil {
			t.Fatal(err)
		}
		if usage == "" {
			t.Fatal("stream carried no usage frame")
		}
	})

	// Boot's route check, per model: llama3-3-70b's enclave does not expose
	// /v1/responses, and the check has to say so by name.
	t.Run("responses_routes", func(t *testing.T) {
		err := llm.VerifyResponsesRoutes(ctx, p, []string{"gpt-oss-120b", "llama3-3-70b"}, liveLogger(t))
		t.Logf("verdict: %v", err)
		if !errors.Is(err, llm.ErrNoResponsesRoute) || !strings.Contains(err.Error(), "llama3-3-70b") {
			t.Errorf("want ErrNoResponsesRoute naming llama3-3-70b")
		}
	})

	t.Run("per_payer_cache", func(t *testing.T) { checkPerPayerCache(t, p) })
}

// checkPerPayerCache runs the node's per-payer cache secret end to end: the
// same payer's repeat hits within the hour, another payer's identical request
// does not, and neither does a request with no payer.
func checkPerPayerCache(t *testing.T, p llm.Provider) {
	ctx := t.Context()
	cm := os.Getenv("ZS_TF_CACHE_MODEL")
	if cm == "" {
		cm = "deepseek-v4-1-flash"
	}
	lead := make([]byte, 16)
	_, _ = rand.Read(lead)
	prompt := hex.EncodeToString(lead) + "\n" +
		strings.Repeat("The quick brown fox jumps over the lazy dog. ", 400) + "\nReply with: ok"
	body, _ := json.Marshal(map[string]any{
		"model": cm, "max_tokens": 8,
		"messages": []map[string]string{{"role": "user", "content": prompt}},
	})
	cached := func(ctx context.Context) uint64 {
		raw, err := p.ChatCompletion(ctx, body)
		if err != nil {
			t.Fatal(err)
		}
		var r struct {
			Usage struct {
				PromptTokensDetails struct {
					CachedTokens uint64 `json:"cached_tokens"`
				} `json:"prompt_tokens_details"`
			} `json:"usage"`
		}
		_ = json.Unmarshal(raw, &r)
		return r.Usage.PromptTokensDetails.CachedTokens
	}
	alice := llm.WithPayerScope(ctx, "ALICE")
	first := cached(alice)
	repeat := cached(alice)
	bob := cached(llm.WithPayerScope(ctx, "BOB"))
	none := cached(ctx)
	t.Logf("ALICE first %d, ALICE repeat %d, BOB %d, no payer %d", first, repeat, bob, none)
	if repeat == 0 {
		t.Error("the same payer's repeat missed the cache")
	}
	if bob != 0 {
		t.Errorf("another payer hit ALICE's cache: %d tokens", bob)
	}
	if none != 0 {
		t.Errorf("a request with no payer hit the cache: %d tokens", none)
	}
}

// liveGatewayModels are the gateway's chat models with a replica the node
// admits, and their config-registry projects. kimi-k3-1-pro and
// inkling-2-small each serve from only some of their hosts: on 2026-12-14
// four of Kimi's six and one of inkling's two were below the Turin firmware
// floor. Whether the gateway routes to the admitted ones is what
// every_model_serves_conversations asks.
var liveGatewayModels = map[string]string{
	"deepseek-v4-1-flash": "tinfoil-inference/deepseek-v4-1-flash-1214",
	"glm-5-3":             "tinfoil-inference/glm-5-3",
	"gpt-oss-120b":        "tinfoil-inference/gpt-oss-120b",
	"gemma4-31b":          "tinfoil-inference/gemma4-31b",
	"llama3-3-70b":        "tinfoil-inference/llama3-3-70b",
	"kimi-k3-1-pro":       "tinfoil-inference/kimi-k3-1-pro",
	"inkling-2-small":     "tinfoil-inference/inkling-2-small",
}

const liveGatewayBase = "https://inference-gateway.tinfoil.sh/v1"

// The gateway mode end to end: the node appraises every listed replica of
// each declared model itself, seals each request to one it admitted, and
// reads the plaintext's own end, so a stream must reach its terminator.
//
//	TINFOIL_API_KEY=… go test -tags tinfoillive -run TestLive_TinfoilGateway -v .
func TestLive_TinfoilGateway_BootAppraisalAndInference(t *testing.T) {
	models := make([]string, 0, len(liveGatewayModels))
	var projects []string
	for m, r := range liveGatewayModels {
		models = append(models, m)
		if !slices.Contains(projects, r) {
			projects = append(projects, r)
		}
	}
	cfg := liveTinfoilConfigFor(t, liveGatewayBase, config.TEEUpstreamProtocolTinfoilGatewayV1, models, projects)
	ctx := t.Context()

	start := time.Now()
	ua, err := setUpUpstreamAttestation(ctx, cfg, liveLogger(t))
	if err != nil {
		t.Fatalf("boot appraisal refused the gateway's enclaves: %v", err)
	}
	// The cold boot asks NVIDIA for every RIM and every chip's revocation
	// status, all inside the boot budget; read this against it.
	t.Logf("boot appraisal took %s of the %s budget", time.Since(start).Round(time.Millisecond), upstreamgate.BootBudget)
	perModel := map[string]int{}
	gpus := map[string]int{}
	for _, e := range ua.Verdict.Enclaves {
		perModel[e.Model]++
		gpus[e.Model+": "+e.GPUs]++
		if !strings.Contains(e.GPUs, "driver 5") {
			t.Errorf("%s at %s was admitted with no GPU appraised: %q", e.Model, e.Host, e.GPUs)
		}
	}
	for _, k := range slices.Sorted(maps.Keys(gpus)) {
		t.Logf("%3d enclaves  %s", gpus[k], k)
	}
	t.Logf("admitted %d enclaves %v, keyset %s, not_after %s", len(ua.Verdict.Enclaves), perModel,
		ua.Verdict.KeysetDigest, ua.Verdict.NotAfter.Format(time.RFC3339))
	for _, m := range models {
		if perModel[m] == 0 {
			t.Errorf("%s: no enclave admitted", m)
		}
	}
	if ev := ua.Evidence(cfg.LLM.OpenAI.BaseURL); ev == nil ||
		ev.ReportURL != "https://inference-gateway.tinfoil.sh/.well-known/tinfoil-attestation" {
		t.Fatalf("evidence %+v", ev)
	}
	if err := ua.Lease.Refresh(ctx); err != nil {
		t.Fatalf("refresh refused the enclaves boot admitted: %v", err)
	}
	if err := ua.Attestor.RequireLive(); err != nil {
		t.Fatalf("lease not live after refresh: %v", err)
	}

	p, _, _, err := buildProvider(cfg, liveLogger(t), ua)
	if err != nil {
		t.Fatal(err)
	}
	disc, err := p.DiscoveredModels(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range models {
		if _, ok := disc[m]; !ok {
			t.Errorf("%s: not in discovery, which is the admitted set", m)
		}
	}

	model := os.Getenv("ZS_TF_MODEL")
	if model == "" {
		model = "gpt-oss-120b"
	}
	alice := llm.WithPayerScope(ctx, "ALICE")
	ping := `"messages":[{"role":"user","content":"Reply with the single word: ping"}]`

	t.Run("chat", func(t *testing.T) {
		raw, err := p.ChatCompletion(alice, []byte(`{"model":"`+model+`","max_tokens":64,`+ping+`}`))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(raw, []byte(`"usage":{`)) {
			t.Error("no usage")
		}
	})

	t.Run("stream", func(t *testing.T) {
		var usage, done bool
		err := p.ChatCompletionStream(alice, []byte(`{"model":"`+model+`","max_tokens":64,"stream":true,`+
			`"stream_options":{"include_usage":true},`+ping+`}`),
			func(frame []byte) error {
				usage = usage || bytes.Contains(frame, []byte(`"usage":{`))
				done = done || bytes.Equal(bytes.TrimSpace(frame), []byte("[DONE]"))
				return nil
			})
		if err != nil {
			t.Fatal(err)
		}
		if !usage || !done {
			t.Fatalf("usage frame %v, [DONE] %v", usage, done)
		}
	})

	// The transport ends a Responses stream at [DONE] or its terminal event,
	// and fails any other end as a cut response. The enclaves send no [DONE].
	t.Run("responses_stream", func(t *testing.T) {
		var frames int
		err := p.ResponseStream(alice, []byte(`{"model":"`+model+`","max_output_tokens":64,"stream":true,`+
			`"input":"Reply with the single word: ping"}`),
			func([]byte) error { frames++; return nil })
		t.Logf("%d frames", frames)
		if err != nil {
			t.Fatal(err)
		}
	})

	t.Run("usage_probe", func(t *testing.T) {
		if err := llm.UsageProbeGate(ctx, p, model, false, liveLogger(t)); err != nil {
			t.Fatal(err)
		}
	})

	// The boot check's verdict per model, measured. On 2026-12-10
	// llama3-3-70b's enclave answered 404 though Tinfoil's model list and its
	// registry config both name the route, so nothing short of asking it says.
	t.Run("responses_routes", func(t *testing.T) {
		for _, m := range models {
			err := llm.VerifyResponsesRoutes(ctx, p, []string{m}, liveLogger(t))
			t.Logf("%s: %v", m, err)
		}
	})

	// The gateway routes a conversation to whichever of a model's replicas
	// it likes, and answers a request sealed for another with a 412 naming
	// its choice; every declared model must still be served. On 2026-12-10 it
	// sent every gemma4-31b conversation to one replica outside the 8 the
	// node had admitted.
	t.Run("every_model_serves_conversations", func(t *testing.T) {
		for _, m := range models {
			t.Run(m, func(t *testing.T) {
				for i := range 6 {
					lead := make([]byte, 8)
					_, _ = rand.Read(lead)
					body := `{"model":"` + m + `","max_tokens":8,"messages":[{"role":"user","content":"` +
						hex.EncodeToString(lead) + ` reply with: ok"}]}`
					if _, err := p.ChatCompletion(llm.WithPayerScope(ctx, fmt.Sprintf("P%d", i)), []byte(body)); err != nil {
						t.Fatalf("conversation %d: %v", i, err)
					}
				}
			})
		}
	})

	t.Run("per_payer_cache", func(t *testing.T) { checkPerPayerCache(t, p) })
}

// An enclave running a project outside require_model_repos must stop the
// boot, naming the model.
func TestLive_TinfoilGateway_RefusesAnUnlistedProject(t *testing.T) {
	cfg := liveTinfoilConfigFor(t, liveGatewayBase, config.TEEUpstreamProtocolTinfoilGatewayV1,
		[]string{"gpt-oss-120b", "llama3-3-70b"}, []string{"tinfoil-inference/gpt-oss-120b"})
	ua, err := setUpUpstreamAttestation(t.Context(), cfg, liveLogger(t))
	if err == nil {
		t.Fatalf("boot admitted llama3-3-70b with its project unlisted: %+v", ua.Verdict)
	}
	t.Logf("refused: %v", err)
	if !strings.Contains(err.Error(), "llama3-3-70b") {
		t.Errorf("the refusal does not name the model: %v", err)
	}
}

// The map gate on live data: a declared model routed to a repository outside
// require_model_repos must stop the boot.
func TestLive_Tinfoil_RefusesAnUnlistedRepo(t *testing.T) {
	cfg := liveTinfoilConfig(t, []string{"gpt-oss-120b", "llama3-3-70b"},
		[]string{"tinfoil-inference/gpt-oss-120b"})
	ua, err := setUpUpstreamAttestation(t.Context(), cfg, liveLogger(t))
	if err == nil {
		t.Fatalf("boot admitted llama3-3-70b with its repository unlisted: %+v", ua.Verdict)
	}
	t.Logf("refused: %v", err)
	if !strings.Contains(err.Error(), "llama3-3-70b") {
		t.Errorf("the refusal does not name the model: %v", err)
	}
}
