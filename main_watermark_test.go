package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/llm"
)

// The gating decides WHETHER the check costs anything: forced open, every
// non-xAI node runs a paid inference per model at every boot.
func TestWatermarkProbeModels(t *testing.T) {
	models := map[string]config.ModelConfig{
		"a": {}, "b": {}, "c": {},
		"pic": {Image: &config.ImageConfig{Backend: config.ImageBackendOpenAIPassthrough, Rate: &oneMicroUSDC}},
	}

	t.Run("non-xAI probes nothing", func(t *testing.T) {
		for _, base := range []string{"https://api.openai.com/v1", "https://openrouter.ai/api/v1", "http://127.0.0.1:8080/v1"} {
			if got := watermarkProbeModels(zdrCfg(base, "", models)); len(got) != 0 {
				t.Errorf("%s: probes %v, want none", base, got)
			}
		}
	})
	// The usage probe's model is included: that probe streamed, and an absent
	// header on a stream passes, so it is no evidence about this header.
	t.Run("xAI probes every declared text model", func(t *testing.T) {
		got := watermarkProbeModels(zdrCfg("https://api.x.ai/v1", "", models))
		if want := []string{"a", "b", "c"}; !slices.Equal(got, want) {
			t.Errorf("probes %v, want %v (image models excluded, none other)", got, want)
		}
	})
}

func TestCheckWatermarkModels_Verdicts(t *testing.T) {
	watermarked := &llm.ProviderRefusalError{Status: 403, Code: llm.WatermarkedOutputCode}
	unretained := &llm.ProviderRefusalError{Status: 403, Code: llm.ZeroDataRetentionCode}
	otherRefusal := &llm.ProviderRefusalError{Status: 403, Code: llm.UpstreamAttestationCode}
	models := []string{"a", "b", "c"}

	cases := []struct {
		name      string
		results   map[string]error
		wantFatal string // model the error must name; "" = nil
		wantCalls int
	}{
		{"all pass", nil, "", 3},
		{"watermark refusal is fatal and stops", map[string]error{"b": watermarked}, "b", 2},
		{"ZDR refusal is fatal", map[string]error{"a": unretained}, "a", 1},
		// Advisory: the per-request guard still holds, and a fatal default
		// would let an xAI outage block every xAI node's boot.
		{"transport error proceeds", map[string]error{"a": errors.New("dial tcp: refused")}, "", 3},
		{"upstream 5xx proceeds", map[string]error{"b": &llm.UpstreamError{Status: 503}}, "", 3},
		// A timeout is not fatal, but it stops the loop: each model has its
		// own budget, so an unresponsive upstream would hold boot for one
		// budget per model.
		{"timeout proceeds and stops", map[string]error{"a": fmt.Errorf("upstream request: %w", context.DeadlineExceeded)}, "", 1},
		{"another refusal code proceeds", map[string]error{"a": otherRefusal}, "", 3},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var calls int
			err := checkWatermarkModels(context.Background(), models, quietLog(),
				func(_ context.Context, m string) error {
					calls++
					return tc.results[m]
				})
			if calls != tc.wantCalls {
				t.Errorf("check ran %d times, want %d", calls, tc.wantCalls)
			}
			if tc.wantFatal == "" {
				if err != nil {
					t.Fatalf("err = %v, want nil", err)
				}
				return
			}
			if err == nil {
				t.Fatal("err = nil, want a fatal verdict")
			}
			if !strings.Contains(err.Error(), `"`+tc.wantFatal+`"`) {
				t.Errorf("err = %v, want it to name model %q", err, tc.wantFatal)
			}
			if _, ok := errors.AsType[*llm.ProviderRefusalError](err); !ok {
				t.Errorf("err = %v, want the refusal wrapped (the operator needs its message)", err)
			}
		})
	}
}

// A cancelled boot returns nil and stops probing: the caller's abort check
// reports it, and every further probe would be a paid inference the operator
// asked to stop.
func TestCheckWatermarkModels_StopsOnCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	var calls int
	err := checkWatermarkModels(ctx, []string{"a", "b", "c"}, quietLog(),
		func(context.Context, string) error {
			calls++
			cancel()
			return context.Canceled
		})
	if err != nil {
		t.Fatalf("err = %v, want nil (the abort is the caller's to report)", err)
	}
	if calls != 1 {
		t.Errorf("check ran %d times, want 1", calls)
	}
}

func TestCheckWatermarkModels_HandsTheCheckTheUsageProbeBudget(t *testing.T) {
	var budget time.Duration
	err := checkWatermarkModels(context.Background(), []string{"m"}, quietLog(),
		func(ctx context.Context, _ string) error {
			if err := ctx.Err(); err != nil {
				t.Fatalf("the check was handed an already-cancelled context: %v", err)
			}
			dl, ok := ctx.Deadline()
			if !ok {
				t.Fatal("the check was handed a context with no deadline")
			}
			budget = time.Until(dl)
			return nil
		})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if budget < llm.UsageProbeTimeout-time.Second || budget > llm.UsageProbeTimeout {
		t.Errorf("check budget = %s, want ~%s (llm.UsageProbeTimeout)", budget, llm.UsageProbeTimeout)
	}
}

// The JOIN: config → built provider → probe → guard → verdict. Each half has
// its own test, so without this one the boot check could probe through a
// provider built without the guard and pass every assertion above.
func TestVerifyWatermarkCoverage_ThroughTheBuiltProvider(t *testing.T) {
	for _, tc := range []struct {
		name        string
		watermarked bool
		wantErr     bool
	}{
		{"watermarked model fails boot", true, true},
		{"unwatermarked model passes", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := zdrCfg("https://api.x.ai/v1", "", map[string]config.ModelConfig{"a": {}, "b": {}})
			cfg.LLM.OpenAI.APIKey = "k"
			p, _, _, err := buildProvider(cfg, discardLogger(), nil)
			if err != nil {
				t.Fatalf("buildProvider: %v", err)
			}
			pt, ok := concreteProvider(p).(*llm.OpenAIPassthrough)
			if !ok {
				t.Fatalf("provider is %T, want *llm.OpenAIPassthrough", concreteProvider(p))
			}
			tr := &countingTransport{status: 200, body: `{"choices":[{"message":{"content":"hi"}}]}`,
				header: http.Header{"X-Zero-Data-Retention": []string{"true"}}}
			if tc.watermarked {
				tr.header.Set("X-Watermark", "true")
			}
			pt.Client.Transport = tr

			err = verifyWatermarkCoverage(context.Background(), cfg, p, quietLog())
			// Both models are asked when clean; a refusal of the first stops it.
			wantCalls := int64(2)
			if tc.wantErr {
				wantCalls = 1
			}
			if got := tr.calls.Load(); got != wantCalls {
				t.Fatalf("stub transport saw %d requests, want %d", got, wantCalls)
			}
			if tc.wantErr {
				if err == nil || !strings.Contains(err.Error(), `"a"`) {
					t.Fatalf("err = %v, want a fatal verdict naming model \"a\"", err)
				}
				refusal, ok := errors.AsType[*llm.ProviderRefusalError](err)
				if !ok || refusal.Code != llm.WatermarkedOutputCode {
					t.Errorf("err = %v, want the %s refusal", err, llm.WatermarkedOutputCode)
				}
				return
			}
			if err != nil {
				t.Fatalf("err = %v, want nil", err)
			}
		})
	}
}

// modelRecorder answers every completion with the given headers and records
// the model each request named. A probe that sends the wrong model id gets a
// 4xx from xAI, which the boot check reads as advisory, so a check probing no
// declared model would otherwise pass every assertion.
type modelRecorder struct {
	header http.Header
	models []string
}

func (m *modelRecorder) RoundTrip(r *http.Request) (*http.Response, error) {
	var body struct {
		Model string `json:"model"`
	}
	if r.Body != nil {
		_ = json.NewDecoder(r.Body).Decode(&body)
	}
	m.models = append(m.models, body.Model)
	h := m.header.Clone()
	h.Set("Content-Type", "application/json")
	return &http.Response{
		StatusCode: 200,
		Header:     h,
		Body:       io.NopCloser(strings.NewReader(`{"choices":[{"message":{"content":"hi"}}]}`)),
		Request:    r,
	}, nil
}

func TestVerifyWatermarkCoverage_ProbesTheDeclaredModels(t *testing.T) {
	cfg := zdrCfg("https://api.x.ai/v1", "", map[string]config.ModelConfig{
		"grok-a": {}, "grok-b": {},
		"pic": {Image: &config.ImageConfig{Backend: config.ImageBackendOpenAIPassthrough, Rate: &oneMicroUSDC}},
	})
	cfg.LLM.OpenAI.APIKey = "k"
	p, _, _, err := buildProvider(cfg, discardLogger(), nil)
	if err != nil {
		t.Fatalf("buildProvider: %v", err)
	}
	rec := &modelRecorder{header: http.Header{"X-Zero-Data-Retention": []string{"true"}}}
	concreteProvider(p).(*llm.OpenAIPassthrough).Client.Transport = rec

	if err := verifyWatermarkCoverage(context.Background(), cfg, p, quietLog()); err != nil {
		t.Fatalf("err = %v, want nil", err)
	}
	if want := []string{"grok-a", "grok-b"}; !slices.Equal(rec.models, want) {
		t.Errorf("upstream saw models %v, want %v", rec.models, want)
	}
}

// verifyWatermarkCoverage's own tests prove it returns a fatal error. Nothing
// executable proves runDaemon calls it and exits on the result, because
// runDaemon cannot run under test; so, like the responses-route and TEE gates,
// this asserts the call site from the source. Read the note on
// TestRunDaemon_ActsOnTheResponsesRouteCheck before verifying it with an
// overlay.
func TestRunDaemon_ActsOnTheWatermarkCheck(t *testing.T) {
	_, fn := parseRunDaemon(t)

	var errVar string
	var rightArgs bool
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		assign, ok := n.(*ast.AssignStmt)
		if !ok || len(assign.Rhs) != 1 || len(assign.Lhs) != 1 {
			return true
		}
		call, ok := assign.Rhs[0].(*ast.CallExpr)
		if !ok || !isCall(call, "verifyWatermarkCoverage") {
			return true
		}
		if id, ok := assign.Lhs[0].(*ast.Ident); ok {
			errVar = id.Name
		}
		var names []string
		for _, a := range call.Args {
			if id, ok := a.(*ast.Ident); ok {
				names = append(names, id.Name)
			}
		}
		rightArgs = slices.Equal(names, []string{"driverCtx", "cfg", "provider", "log"})
		return false
	})
	if errVar == "" {
		t.Fatal("runDaemon never calls verifyWatermarkCoverage, or discards its result")
	}
	if !rightArgs {
		t.Error("verifyWatermarkCoverage is not called with (driverCtx, cfg, provider, log)")
	}

	// `if <errVar> != nil { … return <non-zero> }`.
	var actedOn bool
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		ifStmt, ok := n.(*ast.IfStmt)
		if !ok {
			return true
		}
		cmp, ok := ifStmt.Cond.(*ast.BinaryExpr)
		if !ok {
			return true
		}
		if lhs, ok := cmp.X.(*ast.Ident); !ok || lhs.Name != errVar {
			return true
		}
		if rhs, ok := cmp.Y.(*ast.Ident); !ok || rhs.Name != "nil" {
			return true
		}
		ast.Inspect(ifStmt.Body, func(b ast.Node) bool {
			if ret, ok := b.(*ast.ReturnStmt); ok && len(ret.Results) == 1 {
				if lit, ok := ret.Results[0].(*ast.BasicLit); ok && lit.Value != "0" {
					actedOn = true
				}
			}
			return true
		})
		return true
	})
	if !actedOn {
		t.Errorf("runDaemon does not fail startup on %s — a watermarked model would boot", errVar)
	}
}

func TestBuildImageProvider_WiresTheWatermarkGateFromBaseURL(t *testing.T) {
	for _, tc := range []struct {
		base string
		want bool
	}{
		{"https://api.x.ai/v1", true},
		{"https://api.openai.com/v1", false},
		{"https://openrouter.ai/api/v1", false},
	} {
		t.Run(tc.base, func(t *testing.T) {
			cfg := zdrCfg("https://api.openai.com/v1", tc.base, map[string]config.ModelConfig{
				"pic": {Image: &config.ImageConfig{Backend: config.ImageBackendOpenAIPassthrough, Rate: &oneMicroUSDC}},
			})
			p, err := buildImageProvider(cfg, quietLog())
			if err != nil {
				t.Fatalf("buildImageProvider: %v", err)
			}
			img, ok := p.(*llm.OpenAIImageProvider)
			if !ok {
				t.Fatalf("want *llm.OpenAIImageProvider, got %T", p)
			}
			if got := img.RefusesWatermark(); got != tc.want {
				t.Errorf("RefusesWatermark() = %v, want %v", got, tc.want)
			}
		})
	}
}
