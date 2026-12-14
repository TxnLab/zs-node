/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/TxnLab/zs-node/deploy/dstack"
	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/probe"
	"github.com/TxnLab/zs-node/internal/upstreamattest"
)

const fakeGateway = "https://gateway.example/v1"

// stubGateway answers the gateway lookups for fakeGateway with a catalog of
// two chat models, one of them with vision, and an embedding model, and
// records every lookup made. Any other base URL is not a gateway.
func stubGateway(t *testing.T, listErr error) *[]string {
	t.Helper()
	prevGW, prevList, prevConfig, prevPlatform := tinfoilGatewayFetcher, tinfoilListFetcher, tinfoilEnclaveFetcher, tinfoilPlatformFetcher
	t.Cleanup(func() {
		tinfoilGatewayFetcher, tinfoilListFetcher, tinfoilEnclaveFetcher, tinfoilPlatformFetcher = prevGW, prevList, prevConfig, prevPlatform
	})
	var asked []string
	// The enclave configs are fetched concurrently.
	var mu sync.Mutex
	record := func(s string) {
		mu.Lock()
		defer mu.Unlock()
		asked = append(asked, s)
	}
	tinfoilGatewayFetcher = func(_ context.Context, base string) (map[string]gatewayCatalogEntry, error) {
		record("catalog " + base)
		if base != fakeGateway {
			return nil, errors.New("not a gateway")
		}
		return map[string]gatewayCatalogEntry{
			"gpt-oss-120b":     {Project: "tinfoil-inference/gpt-oss-120b", Hosts: []string{"a.example"}, Context: 131072},
			"glm-5-3":          {Project: "tinfoil-inference/glm-5-3", Hosts: []string{"amd.example", "b.example"}, Context: 1048576, Vision: true},
			"nomic-embed-text": {Project: "tinfoil-inference/small-models", Hosts: []string{"c.example"}, Context: 8192},
			"amd-only":         {Project: "tinfoil-inference/amd-only", Hosts: []string{"amd.example"}, Context: 8192},
		}, nil
	}
	tinfoilPlatformFetcher = func(_ context.Context, base, host string) (error, error) {
		record("platform " + host)
		if base != fakeGateway {
			return nil, errors.New("not the gateway")
		}
		if host == "amd.example" {
			return errBelowFloor, nil
		}
		return nil, nil
	}
	tinfoilListFetcher = func(context.Context) (map[string]tinfoilListedModel, error) {
		record("list")
		if listErr != nil {
			return nil, listErr
		}
		chat := []string{"/v1/chat/completions", "/v1/responses"}
		return map[string]tinfoilListedModel{
			"gpt-oss-120b":     {Type: "chat", Endpoints: chat},
			"glm-5-3":          {Type: "chat", Endpoints: chat},
			"nomic-embed-text": {Type: "embedding", Endpoints: []string{"/v1/embeddings"}},
			"amd-only":         {Type: "chat", Endpoints: chat},
		}, nil
	}
	tinfoilEnclaveFetcher = func(_ context.Context, e upstreamattest.TinfoilRouterEntry) ([]byte, error) {
		record("config " + e.Project)
		name := strings.TrimPrefix(e.Project, "tinfoil-inference/")
		return []byte(`{"models":[{"name":"` + name + `","repo":"org/` + name + `@abc"}]}`), nil
	}
	return &asked
}

// End to end: init --tee against a gateway writes a config that loads, serves
// the catalog's chat models under their enclaves' sources, pins their
// projects under tinfoil-gateway/v1, and that tee compose takes. The gateway
// is asked only for its catalog and keyless attestation documents (both
// stubbed), never an inference.
func TestInit_TEEGatewayWritesTheGatewayBlock(t *testing.T) {
	asked := stubGateway(t, nil)

	flags := baseFlags(fakeGateway)
	flags.tee = config.TEEModeDstackTDX
	out := runInitT(t, flags)
	cfg := loadGenerated(t, out)

	ua := cfg.TEE.UpstreamAttestation
	if ua.Protocol != config.TEEUpstreamProtocolTinfoilGatewayV1 {
		t.Errorf("protocol = %q", ua.Protocol)
	}
	if want := []string{"tinfoil-inference/glm-5-3", "tinfoil-inference/gpt-oss-120b"}; !slices.Equal(ua.RequireModelRepos, want) {
		t.Errorf("require_model_repos = %v, want %v", ua.RequireModelRepos, want)
	}
	if cfg.LLM.OpenAI.BaseURL != fakeGateway {
		t.Errorf("base_url = %q", cfg.LLM.OpenAI.BaseURL)
	}
	if _, ok := cfg.Zs.Models["nomic-embed-text"]; ok {
		t.Error("the embedding model was written as a chat model")
	}
	if _, ok := cfg.Zs.Models["amd-only"]; ok {
		t.Error("a model with no Intel enclave was written: the node would not boot")
	}
	for id, src := range map[string]string{"gpt-oss-120b": "hf:org/gpt-oss-120b", "glm-5-3": "hf:org/glm-5-3"} {
		if m, ok := cfg.Zs.Models[id]; !ok || m.Source != src {
			t.Errorf("%s: %+v (present %v), want source %s", id, m, ok, src)
		}
	}
	if m := cfg.Zs.Models["glm-5-3"]; m.Context == nil || m.Context.ContextWindow != 1048576 ||
		!slices.Contains(m.Context.InputModalities, "image") {
		t.Errorf("glm-5-3 context %+v, want the catalog's window and vision", m.Context)
	}
	if v := cfg.LLM.OpenAI.TranslateResponsesToChat; v != nil && *v {
		t.Error("translate_responses_to_chat set, though every model lists /v1/responses")
	}
	if problems := dstackConfigProblems(cfg, dstack.ShapeCPU); len(problems) > 0 {
		t.Errorf("tee compose would refuse what init wrote: %q", problems)
	}
	for _, a := range *asked {
		if strings.HasPrefix(a, "config ") && strings.HasSuffix(a, "small-models") {
			t.Errorf("read the embedding model's enclave config: %v", *asked)
		}
	}

	// A plain --from re-run of a gateway config carries the block, with no
	// --tee to say the backend is one.
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(out), 0o600); err != nil {
		t.Fatal(err)
	}
	again := baseFlags("")
	again.from = path
	again.operatorID, again.nodeID = -1, -1
	rerun := loadGenerated(t, runInitT(t, again))
	if rerun.TEE.UpstreamAttestation.Protocol != config.TEEUpstreamProtocolTinfoilGatewayV1 {
		t.Errorf("--from re-run: protocol %q", rerun.TEE.UpstreamAttestation.Protocol)
	}
}

// A plain --from re-run keeps the gateway block as written, so it offers only
// the models that block admits: declaring another would refuse at boot.
func TestInit_GatewayRerunKeepsToTheCarriedProjects(t *testing.T) {
	stubGateway(t, nil)
	flags := baseFlags(fakeGateway)
	flags.tee = config.TEEModeDstackTDX
	flags.models = "gpt-oss-120b"
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(runInitT(t, flags)), 0o600); err != nil {
		t.Fatal(err)
	}
	again := baseFlags("")
	again.from = path
	again.operatorID, again.nodeID = -1, -1
	cfg := loadGenerated(t, runInitT(t, again))
	if got := slices.Sorted(maps.Keys(cfg.Zs.Models)); !slices.Equal(got, []string{"gpt-oss-120b"}) {
		t.Errorf("re-run declares %v, want only the carried project's model", got)
	}
	if want := []string{"tinfoil-inference/gpt-oss-120b"}; !slices.Equal(cfg.TEE.UpstreamAttestation.RequireModelRepos, want) {
		t.Errorf("require_model_repos = %v", cfg.TEE.UpstreamAttestation.RequireModelRepos)
	}
}

// --tee writes the block again, so a --from gateway config's projects do not
// limit what it offers.
func TestInit_GatewayRerunWithTEEOffersEveryModel(t *testing.T) {
	stubGateway(t, nil)
	flags := baseFlags(fakeGateway)
	flags.tee = config.TEEModeDstackTDX
	flags.models = "gpt-oss-120b"
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(runInitT(t, flags)), 0o600); err != nil {
		t.Fatal(err)
	}
	again := baseFlags("")
	again.from = path
	again.tee = config.TEEModeDstackTDX
	again.operatorID, again.nodeID = -1, -1
	cfg := loadGenerated(t, runInitT(t, again))
	if got := slices.Sorted(maps.Keys(cfg.Zs.Models)); !slices.Equal(got, []string{"glm-5-3", "gpt-oss-120b"}) {
		t.Errorf("--tee re-run declares %v, want every chat model the catalog serves from Intel", got)
	}
}

// A gateway config whose catalog does not answer stops init rather than
// probing the gateway; pointed at another base, it probes that one.
func TestInterrogate_AGatewayConfigWhoseCatalogFails(t *testing.T) {
	prev := tinfoilGatewayFetcher
	t.Cleanup(func() { tinfoilGatewayFetcher = prev })
	tinfoilGatewayFetcher = func(context.Context, string) (map[string]gatewayCatalogEntry, error) {
		return nil, errors.New("catalog down")
	}
	prior := &config.Config{}
	prior.TEE.UpstreamAttestation.Protocol = config.TEEUpstreamProtocolTinfoilGatewayV1
	prior.LLM.OpenAI.BaseURL = fakeGateway
	probed := false
	stub := func(context.Context, probe.Target, probe.Options, *slog.Logger) (*probe.Report, error) {
		probed = true
		return nil, errors.New("probed")
	}
	p := newPrompter(strings.NewReader(""), io.Discard, false, true)

	_, err := interrogateWith(t.Context(), initFlags{baseURL: fakeGateway + "/", offline: true, assumeYes: true, from: "config.yaml"},
		p, &configPlan{}, probe.ModePassive, prior, nil, stub)
	if err == nil || !strings.Contains(err.Error(), "did not answer") || probed {
		t.Fatalf("same base: err = %v, probed %v; want the catalog failure and no probe", err, probed)
	}

	_, err = interrogateWith(t.Context(), initFlags{baseURL: "https://other.example/v1", offline: true, assumeYes: true, from: "config.yaml"},
		p, &configPlan{}, probe.ModePassive, prior, nil, stub)
	if !probed || strings.Contains(fmt.Sprint(err), "did not answer") {
		t.Fatalf("another base: err = %v, probed %v; want the probe", err, probed)
	}
}

// The catalog hangs off the host root, so a bare host is detected, and the
// written base gets the /v1 the node's requests go under.
func TestInit_GatewayBareHostGetsV1(t *testing.T) {
	stubGateway(t, nil)
	prev := tinfoilGatewayFetcher
	tinfoilGatewayFetcher = func(ctx context.Context, base string) (map[string]gatewayCatalogEntry, error) {
		return prev(ctx, strings.TrimRight(base, "/")+"/v1")
	}
	prevP := tinfoilPlatformFetcher
	tinfoilPlatformFetcher = func(ctx context.Context, base, host string) (error, error) {
		if base != fakeGateway {
			t.Errorf("platform asked of %s, not the corrected base", base)
		}
		return prevP(ctx, base, host)
	}
	flags := baseFlags(strings.TrimSuffix(fakeGateway, "/v1"))
	flags.tee = config.TEEModeDstackTDX
	flags.models = "gpt-oss-120b"
	if cfg := loadGenerated(t, runInitT(t, flags)); cfg.LLM.OpenAI.BaseURL != fakeGateway {
		t.Errorf("base_url = %q, want %q", cfg.LLM.OpenAI.BaseURL, fakeGateway)
	}
}

func TestInit_GatewayWithoutTEEIsRefused(t *testing.T) {
	stubGateway(t, nil)
	f := baseFlags(fakeGateway)
	f.offline = false
	var stdout, stderr bytes.Buffer
	err := runInit(t.Context(), f, strings.NewReader(""), &stdout, &stderr)
	if err == nil || !strings.Contains(err.Error(), "--tee "+config.TEEModeDstackTDX) {
		t.Fatalf("err = %v, want a refusal naming --tee", err)
	}
}

func TestLookForGateway(t *testing.T) {
	gw := &config.Config{}
	gw.TEE.UpstreamAttestation.Protocol = config.TEEUpstreamProtocolTinfoilGatewayV1
	for _, tc := range []struct {
		name    string
		offline bool
		tee     string
		prior   *config.Config
		want    bool
	}{
		{"online", false, "", nil, true},
		{"offline", true, "", nil, false},
		{"offline with --tee", true, config.TEEModeDstackTDX, nil, true},
		{"offline from a gateway config", true, "", gw, true},
		{"offline from another config", true, "", &config.Config{}, false},
	} {
		if got := lookForGateway(initFlags{offline: tc.offline, tee: tc.tee}, tc.prior); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestGatewayReport(t *testing.T) {
	catalog := map[string]gatewayCatalogEntry{
		"chat":  {Project: "tinfoil-inference/chat", Hosts: []string{"a.example"}},
		"other": {Project: "tinfoil-inference/other", Hosts: []string{"b.example"}},
		"amd":   {Project: "tinfoil-inference/amd", Hosts: []string{"amd1.example", "amd2.example"}},
	}
	configs := func(_ context.Context, e upstreamattest.TinfoilRouterEntry) ([]byte, error) {
		return []byte(`{"models":[{"name":"x","repo":"org/x"}]}`), nil
	}
	platforms := func(_ context.Context, _, host string) (error, error) {
		if strings.HasPrefix(host, "amd") {
			return errBelowFloor, nil
		}
		return nil, nil
	}
	lookups := func(listed map[string]tinfoilListedModel, listErr error) gatewayLookups {
		return gatewayLookups{listed: listed, listErr: listErr, config: configs, platform: platforms}
	}
	allChat := map[string]tinfoilListedModel{"chat": {Type: "chat"}, "other": {Type: "chat"}, "amd": {Type: "chat"}}
	p := newPrompter(strings.NewReader(""), &bytes.Buffer{}, true, true)
	report := func(t *testing.T, models, carried []string, lk gatewayLookups) ([]string, []string) {
		t.Helper()
		rep, err := gatewayReport(t.Context(), p, fakeGateway, catalog, lk, models, carried)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, m := range rep.Models {
			got = append(got, m.ID)
		}
		return got, rep.Endpoints.ResponsesMissing
	}
	ids := func(t *testing.T, models []string, listed map[string]tinfoilListedModel, listErr error) ([]string, []string) {
		t.Helper()
		return report(t, models, nil, lookups(listed, listErr))
	}
	refused := func(t *testing.T, models []string, lk gatewayLookups, want string) {
		t.Helper()
		_, err := gatewayReport(t.Context(), p, fakeGateway, catalog, lk, models, nil)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("err = %v, want one containing %q", err, want)
		}
	}

	t.Run("a model with no /v1/responses is named", func(t *testing.T) {
		got, missing := ids(t, nil, map[string]tinfoilListedModel{
			"chat":  {Type: "chat", Endpoints: []string{"/v1/chat/completions"}},
			"other": {Type: "audio"},
		}, nil)
		if !slices.Equal(got, []string{"chat"}) || !slices.Equal(missing, []string{"chat"}) {
			t.Errorf("models %v, responses missing %v", got, missing)
		}
	})
	t.Run("a model the list leaves out is not offered", func(t *testing.T) {
		if got, _ := ids(t, nil, map[string]tinfoilListedModel{"chat": {Type: "chat"}}, nil); !slices.Equal(got, []string{"chat"}) {
			t.Errorf("models %v", got)
		}
	})
	t.Run("with no list the operator's --models stand", func(t *testing.T) {
		if got, _ := ids(t, []string{"other"}, nil, errors.New("down")); !slices.Equal(got, []string{"other"}) {
			t.Errorf("models %v", got)
		}
	})
	t.Run("with no list and no --models it refuses", func(t *testing.T) {
		refused(t, nil, lookups(nil, errors.New("down")), "--models")
	})
	t.Run("a --models id the catalog lacks is refused", func(t *testing.T) {
		refused(t, []string{"absent"}, lookups(allChat, nil), `"absent"`)
	})
	t.Run("a --models id the list types otherwise is refused", func(t *testing.T) {
		refused(t, []string{"other"}, lookups(map[string]tinfoilListedModel{"other": {Type: "audio"}}, nil), `type "audio"`)
	})
	t.Run("a model with no appraisable replica is left out", func(t *testing.T) {
		got, missing := ids(t, nil, map[string]tinfoilListedModel{
			"chat": {Type: "chat"}, "other": {Type: "chat"}, "amd": {Type: "chat"},
		}, nil)
		if !slices.Equal(got, []string{"chat", "other"}) || slices.Contains(missing, "amd") {
			t.Errorf("models %v, responses missing %v", got, missing)
		}
	})
	t.Run("a --models id with no appraisable replica is refused", func(t *testing.T) {
		refused(t, []string{"amd"}, lookups(allChat, nil), "firmware at the node's floor")
	})
	t.Run("one appraisable replica among refused ones is enough", func(t *testing.T) {
		c := maps.Clone(catalog)
		c["amd"] = gatewayCatalogEntry{Project: "tinfoil-inference/amd", Hosts: []string{"amd1.example", "turin7.example"}}
		rep, err := gatewayReport(t.Context(), p, fakeGateway, c, lookups(allChat, nil), []string{"amd"}, nil)
		if err != nil || len(rep.Models) != 1 {
			t.Fatalf("models %v, err %v", rep, err)
		}
	})
	t.Run("an unanswered platform keeps the model for boot to judge", func(t *testing.T) {
		lk := lookups(allChat, nil)
		lk.platform = func(context.Context, string, string) (error, error) { return nil, errors.New("down") }
		if got, _ := report(t, nil, nil, lk); !slices.Equal(got, []string{"amd", "chat", "other"}) {
			t.Errorf("models %v", got)
		}
	})
	t.Run("a carried block limits the default selection", func(t *testing.T) {
		got, _ := report(t, nil, []string{"tinfoil-inference/other"}, lookups(allChat, nil))
		if !slices.Equal(got, []string{"other"}) {
			t.Errorf("models %v", got)
		}
		// A --models id the kept block would refuse at boot is refused here.
		_, err := gatewayReport(t.Context(), p, fakeGateway, catalog, lookups(allChat, nil), []string{"chat"},
			[]string{"tinfoil-inference/other"})
		if err == nil || !strings.Contains(err.Error(), "--tee") {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("a model the catalog lists no host for is left out", func(t *testing.T) {
		c := maps.Clone(catalog)
		c["bare"] = gatewayCatalogEntry{Project: "tinfoil-inference/bare", Hosts: []string{"not a host"}}
		lk := lookups(map[string]tinfoilListedModel{"chat": {Type: "chat"}, "bare": {Type: "chat"}}, nil)
		rep, err := gatewayReport(t.Context(), p, fakeGateway, c, lk, nil, nil)
		if err != nil || len(rep.Models) != 1 || rep.Models[0].ID != "chat" {
			t.Fatalf("report %+v, err %v", rep, err)
		}
		// The list names no /v1/responses for it, and a model left out is
		// not reported missing the route.
		if slices.Contains(rep.Endpoints.ResponsesMissing, "bare") {
			t.Errorf("responses missing %v names a model left out", rep.Endpoints.ResponsesMissing)
		}
		if _, err := gatewayReport(t.Context(), p, fakeGateway, c, lk, []string{"bare"}, nil); err == nil ||
			!strings.Contains(err.Error(), "no enclave") {
			t.Errorf("--models bare: err = %v", err)
		}
	})
}

// init asks the platform of exactly the hosts the gate appraises, so a model
// it offers is one boot can admit.
func TestGatewayReport_AsksTheGatesSample(t *testing.T) {
	var hosts []string
	for i := range 70 {
		hosts = append(hosts, fmt.Sprintf("h%02d.example", 69-i))
	}
	hosts = append(hosts, "h00.example", "bad host")
	want, _ := upstreamattest.GatewayReplicaSample(hosts)
	var mu sync.Mutex
	var asked []string
	lk := gatewayLookups{
		listed: map[string]tinfoilListedModel{"m": {Type: "chat"}},
		config: func(context.Context, upstreamattest.TinfoilRouterEntry) ([]byte, error) {
			return nil, errors.New("none")
		},
		platform: func(_ context.Context, _, host string) (error, error) {
			mu.Lock()
			defer mu.Unlock()
			asked = append(asked, host)
			return errBelowFloor, nil
		},
	}
	p := newPrompter(strings.NewReader(""), &bytes.Buffer{}, true, true)
	catalog := map[string]gatewayCatalogEntry{"m": {Project: "tinfoil-inference/m", Hosts: hosts}}
	if _, err := gatewayReport(t.Context(), p, fakeGateway, catalog, lk, nil, nil); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(asked, want) || len(want) >= len(hosts)-1 || want[0] != "h00.example" || slices.Contains(want, "bad host") {
		t.Errorf("asked %v, want the gate's sample %v", asked, want)
	}
}

// Real relayed documents, read the way init reads them: the TDX and the
// SNP-7 Turin hosts pass, the SNP-5 one and a GPU driver below the floor are
// refused, and a body that is not a document is a fetch failure, not a
// refusal.
func TestEnclavePlatformRefusal(t *testing.T) {
	td := filepath.Join("..", "upstreamattest", "testdata")
	for file, refused := range map[string]bool{
		"tinfoil_replica_tdx_glm-5-3_2026-12-14.json":           false,
		"tinfoil_replica_snp_turin7_gemma4-31b_2026-12-14.json": false,
		"tinfoil_replica_snp_turin_glm-5-3_2026-12-10.json":     true,
		"tinfoil_replica_tdx_glm-5-3_2026-12-10.json":           true, // driver 595.71.05
	} {
		body, err := os.ReadFile(filepath.Join(td, file))
		if err != nil {
			t.Fatal(err)
		}
		refusal, err := enclavePlatformRefusal(body)
		if err != nil || (refusal != nil) != refused || (refused && !errors.Is(refusal, upstreamattest.ErrTinfoilPlatformUnsupported)) ||
			(strings.Contains(file, "tdx_glm-5-3_2026-12-10") && !strings.Contains(refusal.Error(), "below the branch's floor")) {
			t.Errorf("%s: refusal %v, err %v", file, refusal, err)
		}
	}
	if refusal, err := enclavePlatformRefusal([]byte("<html>")); err == nil || refusal != nil {
		t.Errorf("not a document: refusal %v, err %v", refusal, err)
	}
}

// errBelowFloor stands in for a replica whose platform the node refuses, a
// Turin host below the firmware floor.
var errBelowFloor = fmt.Errorf("%w: SNP 5", upstreamattest.ErrTinfoilPlatformUnsupported)

func TestHasAppraisableReplica(t *testing.T) {
	var asked []string
	fetch := func(_ context.Context, _, host string) (error, error) {
		asked = append(asked, host)
		switch {
		case strings.HasPrefix(host, "down"):
			return nil, errors.New("down")
		case strings.HasPrefix(host, "ok"):
			return nil, nil
		}
		return errBelowFloor, nil
	}
	for _, tc := range []struct {
		hosts        []string
		ok, answered bool
		asks         int
	}{
		{[]string{"old1", "ok1", "ok2"}, true, true, 2},
		{[]string{"old1", "old2"}, false, true, 2},
		{[]string{"down1", "old1"}, false, false, 2},
		{[]string{"down1", "ok1"}, true, true, 2},
		{nil, false, true, 0},
	} {
		asked = nil
		ok, answered := hasAppraisableReplica(t.Context(), fetch, fakeGateway, tc.hosts)
		if ok != tc.ok || answered != tc.answered || len(asked) != tc.asks {
			t.Errorf("%v: ok %v answered %v after %d asks, want %v %v %d",
				tc.hosts, ok, answered, len(asked), tc.ok, tc.answered, tc.asks)
		}
	}
}

func TestGatewayBase(t *testing.T) {
	for in, want := range map[string]string{
		"https://inference-gateway.tinfoil.sh":     "https://inference-gateway.tinfoil.sh/v1",
		"https://inference-gateway.tinfoil.sh/":    "https://inference-gateway.tinfoil.sh/v1",
		"https://inference-gateway.tinfoil.sh/v1":  "https://inference-gateway.tinfoil.sh/v1",
		"https://inference-gateway.tinfoil.sh/api": "https://inference-gateway.tinfoil.sh/api",
	} {
		if got, _ := gatewayBase(in); got != want {
			t.Errorf("gatewayBase(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestFetchTinfoilGatewayCatalog(t *testing.T) {
	body := ""
	var hits int
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		if r.URL.Path != upstreamattest.TinfoilCatalogPath {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	prev := http.DefaultTransport
	http.DefaultTransport = srv.Client().Transport
	t.Cleanup(func() { http.DefaultTransport = prev })

	body = `{"m":{"project":"tinfoil-inference/m","hosts":["h.example"],"context":4096,"vision":true}}`
	c, err := fetchTinfoilGatewayCatalog(t.Context(), srv.URL+"/v1")
	if err != nil || c["m"].Context != 4096 || !c["m"].Vision {
		t.Fatalf("catalog %+v, err %v", c, err)
	}

	// Any JSON object decodes; only the catalog's shape says it is one.
	for _, b := range []string{`{"data":{"object":"list"}}`, `{"m":{"project":"a/b"}}`, `{"m":{"hosts":["h.example"]}}`} {
		body = b
		if _, err := fetchTinfoilGatewayCatalog(t.Context(), srv.URL+"/v1"); err == nil {
			t.Errorf("%s read as a catalog, with no entry carrying both a project and hosts", b)
		}
	}

	hits = 0
	if _, err := fetchTinfoilGatewayCatalog(t.Context(), strings.Replace(srv.URL, "https://", "http://", 1)); err == nil || hits != 0 {
		t.Errorf("an http base was asked (%d requests, err %v)", hits, err)
	}
}
