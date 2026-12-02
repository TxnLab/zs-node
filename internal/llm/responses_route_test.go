/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

const probeModel = "probe-model"

// responsesRouteProvider is a minimal Provider whose calls return a scripted
// error, so the boot gate can be driven without a backend.
//
// EVERY method bumps `calls`, not just Response. The "skipped when translating"
// test asserts the upstream was never touched, and a translating provider
// reaches its inner provider through ChatCompletion — so a counter on Response
// alone would read zero whether or not the skip worked.
type responsesRouteProvider struct {
	err     error
	body    []byte
	calls   int
	lastReq []byte
}

func (p *responsesRouteProvider) Response(_ context.Context, req []byte) ([]byte, error) {
	p.calls++
	p.lastReq = append([]byte(nil), req...)
	return p.body, p.err
}

func (p *responsesRouteProvider) ChatCompletion(_ context.Context, req []byte) ([]byte, error) {
	p.calls++
	p.lastReq = append([]byte(nil), req...)
	return p.body, p.err
}

// Unused Provider methods — each still counts, so no path to the upstream is
// invisible to the "never touched" assertion.
func (p *responsesRouteProvider) ChatCompletionStream(context.Context, []byte, FrameEmitter) error {
	p.calls++
	return errors.New("not used")
}
func (p *responsesRouteProvider) ResponseStream(context.Context, []byte, FrameEmitter) error {
	p.calls++
	return errors.New("not used")
}
func (p *responsesRouteProvider) ListModels(context.Context) ([]byte, error) {
	p.calls++
	return nil, errors.New("not used")
}
func (p *responsesRouteProvider) GetModel(context.Context, string) ([]byte, error) {
	p.calls++
	return nil, errors.New("not used")
}
func (p *responsesRouteProvider) DiscoveredModels(context.Context) (map[string]DiscoveredModel, error) {
	p.calls++
	return nil, errors.New("not used")
}

// Only a router-level refusal is evidence the route is missing. These are the
// statuses an HTTP router emits for a path it does not serve.
func TestVerifyResponsesRoute_RouteMissingIsFatal(t *testing.T) {
	for _, status := range []int{http.StatusNotFound, http.StatusMethodNotAllowed, http.StatusNotImplemented} {
		p := &responsesRouteProvider{err: &UpstreamError{Status: status, Method: http.MethodPost, URL: "http://up/responses"}}
		err := VerifyResponsesRoute(context.Background(), p, probeModel, quietLogger())
		if !errors.Is(err, ErrNoResponsesRoute) {
			t.Errorf("status %d: err = %v, want ErrNoResponsesRoute", status, err)
		}
		// The operator needs to be told what to do, not just that something broke.
		if err != nil {
			for _, want := range []string{"translate_responses_to_chat", "doctor"} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("status %d: message does not mention %q: %v", status, want, err)
				}
			}
		}
	}
}

// A 400 is the EXPECTED answer: the probe body names a model but carries no
// input, so a route that exists parses it and rejects it. Treating that as
// absence would refuse to boot a node whose backend is fine.
func TestVerifyResponsesRoute_RejectedProbeBodyIsAPass(t *testing.T) {
	for _, status := range []int{http.StatusBadRequest, http.StatusUnprocessableEntity} {
		p := &responsesRouteProvider{err: &UpstreamError{Status: status}}
		if err := VerifyResponsesRoute(context.Background(), p, probeModel, quietLogger()); err != nil {
			t.Errorf("status %d: err = %v, want nil", status, err)
		}
	}
}

// Everything that is not a router refusal is evidence about this request, not
// about the routing table. Booting is the safe direction: the alternative is
// refusing to start a working node because the upstream had a bad minute.
func TestVerifyResponsesRoute_InconclusiveFailuresStillBoot(t *testing.T) {
	cases := map[string]error{
		"5xx":             &UpstreamError{Status: http.StatusBadGateway},
		"auth":            &UpstreamError{Status: http.StatusUnauthorized},
		"rate limited":    &UpstreamError{Status: http.StatusTooManyRequests},
		"transport error": errors.New("dial tcp: connection refused"),
		"cancelled":       context.Canceled,
	}
	for name, scripted := range cases {
		p := &responsesRouteProvider{err: scripted}
		var logs bytes.Buffer
		log := slog.New(slog.NewTextHandler(&logs, nil))
		if err := VerifyResponsesRoute(context.Background(), p, probeModel, log); err != nil {
			t.Errorf("%s: err = %v, want nil", name, err)
		}
		// No verdict is not a pass: the operator is told it was inconclusive.
		if !strings.Contains(logs.String(), "level=WARN") || !strings.Contains(logs.String(), "inconclusive") {
			t.Errorf("%s: logged %q, want an inconclusive warning", name, logs.String())
		}
	}
}

func TestVerifyResponsesRoute_SuccessIsAPass(t *testing.T) {
	p := &responsesRouteProvider{body: []byte(`{"id":"resp_1"}`)}
	if err := VerifyResponsesRoute(context.Background(), p, probeModel, quietLogger()); err != nil {
		t.Fatalf("err = %v, want nil", err)
	}
	if p.calls != 1 {
		t.Errorf("calls = %d, want 1", p.calls)
	}
}

// The gate must not bill the operator on every boot. The probe names a model so
// a model-routing gateway can resolve it, but carries no input, so there is
// nothing for the upstream to generate.
func TestVerifyResponsesRoute_ProbeNamesAModelAndRunsNoInference(t *testing.T) {
	p := &responsesRouteProvider{err: &UpstreamError{Status: http.StatusBadRequest}}
	_ = VerifyResponsesRoute(context.Background(), p, probeModel, quietLogger())

	if !strings.Contains(string(p.lastReq), probeModel) {
		t.Errorf("probe body does not name the model — a model-routing gateway would 404 it: %s", p.lastReq)
	}
	for _, generative := range []string{"input", "messages", "max_output_tokens", "prompt"} {
		if strings.Contains(string(p.lastReq), generative) {
			t.Errorf("probe body carries %q — it would cost tokens: %s", generative, p.lastReq)
		}
	}
}

// Without a model a 404 cannot be told apart from a gateway failing to resolve
// one, and this gate does not fail a node on ambiguous evidence.
func TestVerifyResponsesRoute_NoModelIsSkippedRatherThanGuessed(t *testing.T) {
	p := &responsesRouteProvider{err: &UpstreamError{Status: http.StatusNotFound}}
	if err := VerifyResponsesRoute(context.Background(), p, "", quietLogger()); err != nil {
		t.Fatalf("err = %v, want nil", err)
	}
	if p.calls != 0 {
		t.Errorf("upstream was probed %d times without a model to name", p.calls)
	}
}

// A translating provider serves /v1/responses itself, so there is nothing
// upstream to ask. Skipping keeps boot free of a pointless call — and keeps the
// zero-token property: un-skipped, a `provider: local` node would send the
// TRANSLATED chat request at its own llama-server, which does generate.
func TestVerifyResponsesRoute_SkippedWhenTheNodeEmulatesTheRoute(t *testing.T) {
	inner := &responsesRouteProvider{err: &UpstreamError{Status: http.StatusNotFound}}
	wrapped := WrapWithResponsesTranslation(inner, quietLogger())

	if err := VerifyResponsesRoute(context.Background(), wrapped, probeModel, quietLogger()); err != nil {
		t.Fatalf("err = %v, want nil (the node emulates the route)", err)
	}
	// Counts EVERY method: the translator reaches the upstream via
	// ChatCompletion, so a Response-only counter would pass either way.
	if inner.calls != 0 {
		t.Errorf("upstream was touched %d times; a translating node must not ask", inner.calls)
	}
}

// perModelRouteProvider answers each probe by the model it names.
type perModelRouteProvider struct {
	responsesRouteProvider
	byModel   map[string]error
	probed    []string
	deadlines []time.Time
}

func (p *perModelRouteProvider) Response(ctx context.Context, req []byte) ([]byte, error) {
	var b struct {
		Model string `json:"model"`
	}
	_ = json.Unmarshal(req, &b)
	p.probed = append(p.probed, b.Model)
	d, _ := ctx.Deadline()
	p.deadlines = append(p.deadlines, d)
	return nil, p.byModel[b.Model]
}

// A gateway can serve the route for one model and not another, so every model
// is probed and the one without it fails the boot by name.
func TestVerifyResponsesRoutes_OneModelWithoutTheRouteIsFatal(t *testing.T) {
	p := &perModelRouteProvider{byModel: map[string]error{
		"gpt-oss-120b": &UpstreamError{Status: http.StatusBadRequest},
		"llama3-3-70b": &UpstreamError{Status: http.StatusNotFound},
	}}
	err := VerifyResponsesRoutes(context.Background(), p, []string{"gpt-oss-120b", "llama3-3-70b"}, quietLogger())
	if !errors.Is(err, ErrNoResponsesRoute) || !strings.Contains(err.Error(), "llama3-3-70b") {
		t.Fatalf("err = %v, want ErrNoResponsesRoute naming llama3-3-70b", err)
	}
	if len(p.probed) != 2 {
		t.Errorf("probed %v, want both models", p.probed)
	}
}

func TestVerifyResponsesRoutes_EveryModelIsProbed(t *testing.T) {
	p := &perModelRouteProvider{byModel: map[string]error{}}
	models := []string{"a", "b", "c"}
	if err := VerifyResponsesRoutes(context.Background(), p, models, quietLogger()); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(p.probed, models) {
		t.Errorf("probed %v, want %v", p.probed, models)
	}
	// One budget for all of them: a budget per model would let a black-holed
	// upstream hold boot for one timeout per model.
	for i, d := range p.deadlines {
		if d.IsZero() || !d.Equal(p.deadlines[0]) {
			t.Errorf("probe %d ran under deadline %v, want the shared %v", i, d, p.deadlines[0])
		}
	}
}

// The models share one budget: once it is spent, the rest are skipped and the
// node boots, as on any inconclusive probe.
func TestVerifyResponsesRoutes_ASpentBudgetSkipsTheRest(t *testing.T) {
	p := &perModelRouteProvider{byModel: map[string]error{"b": &UpstreamError{Status: http.StatusNotFound}}}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := VerifyResponsesRoutes(ctx, p, []string{"a", "b"}, quietLogger()); err != nil {
		t.Fatalf("err = %v, want nil", err)
	}
	if len(p.probed) != 0 {
		t.Errorf("probed %v after the budget was spent", p.probed)
	}
}

func TestVerifyResponsesRoutes_SkippedWhenTheNodeEmulatesTheRoute(t *testing.T) {
	inner := &responsesRouteProvider{err: &UpstreamError{Status: http.StatusNotFound}}
	wrapped := WrapWithResponsesTranslation(inner, quietLogger())
	if err := VerifyResponsesRoutes(context.Background(), wrapped, []string{"a", "b"}, quietLogger()); err != nil {
		t.Fatalf("err = %v, want nil", err)
	}
	if inner.calls != 0 {
		t.Errorf("upstream was touched %d times; a translating node must not ask", inner.calls)
	}
}

func TestVerifyResponsesRoute_NilProviderIsAPass(t *testing.T) {
	if err := VerifyResponsesRoute(context.Background(), nil, probeModel, quietLogger()); err != nil {
		t.Fatalf("err = %v, want nil", err)
	}
}
