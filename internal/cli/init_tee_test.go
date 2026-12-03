/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/TxnLab/zerosignal/go/escrow"

	"github.com/TxnLab/zs-node/deploy/dstack"
	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/preflight"
	"github.com/TxnLab/zs-node/internal/probe"
	"github.com/TxnLab/zs-node/internal/upstreamattest"
)

// routerMap builds a Tinfoil router map from id → "repo@tag", or
// "repo@tag|project@revision" for an entry the config registry endorses.
func routerMap(t *testing.T, entries map[string]string) *upstreamattest.TinfoilRouterMap {
	t.Helper()
	models := map[string]map[string]string{}
	for id, spec := range entries {
		rel, reg, _ := strings.Cut(spec, "|")
		repo, tag, _ := strings.Cut(rel, "@")
		e := map[string]string{"repo": repo, "tag": tag}
		if reg != "" {
			e["project"], e["revision"], _ = strings.Cut(reg, "@")
		}
		models[id] = e
	}
	raw, err := json.Marshal(map[string]any{"models": models})
	if err != nil {
		t.Fatal(err)
	}
	var m upstreamattest.TinfoilRouterMap
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	return &m
}

func teePlan(base string, ids ...string) *configPlan {
	plan := newPlanFromPrior(nil, probe.ModeFull, "config.yaml")
	plan.HasLLM = true
	plan.Provider = "openai_passthrough"
	plan.BaseURL = base
	plan.Listen = "127.0.0.1:8080"
	plan.SettlementDBPath = "./settlement.db"
	for _, id := range ids {
		plan.Models = append(plan.Models, planModel{ID: id})
	}
	return plan
}

// teeBlock parses the block applyTEE wrote.
func teeBlock(t *testing.T, plan *configPlan) config.TEEConfig {
	t.Helper()
	var doc struct {
		TEE config.TEEConfig `yaml:"tee"`
	}
	if err := yaml.Unmarshal(plan.TEEBlock, &doc); err != nil {
		t.Fatalf("tee block does not parse: %v\n%s", err, plan.TEEBlock)
	}
	return doc.TEE
}

func planIDs(plan *configPlan) []string {
	var ids []string
	for _, m := range plan.Models {
		ids = append(ids, m.ID)
	}
	return ids
}

func TestCheckTEEFlag(t *testing.T) {
	if err := checkTEEFlag("", true); err != nil {
		t.Errorf("no --tee: %v", err)
	}
	if err := checkTEEFlag(config.TEEModeDstackTDX, false); err != nil {
		t.Errorf("--tee dstack-tdx: %v", err)
	}
	if err := checkTEEFlag("nvidia-cc", false); err == nil || !strings.Contains(err.Error(), config.TEEModeDstackTDX) {
		t.Errorf("another platform: %v, want a refusal naming %s", err, config.TEEModeDstackTDX)
	}
	if err := checkTEEFlag(config.TEEModeDstackTDX, true); err == nil || !strings.Contains(err.Error(), "relay-only") {
		t.Errorf("relay-only: %v, want a refusal", err)
	}
}

// A bad --tee is refused before the interrogation, which a full probe pays
// for.
func TestInit_BadTEEFlagSendsNoProbe(t *testing.T) {
	var asked atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)
	flags := baseFlags(srv.URL + "/v1")
	flags.tee = "sev-snp"
	var stdout, stderr bytes.Buffer
	if err := runInit(t.Context(), flags, strings.NewReader(""), &stdout, &stderr); err == nil {
		t.Fatal("runInit accepted --tee sev-snp")
	}
	if n := asked.Load(); n != 0 {
		t.Errorf("the backend was asked %d times before the refusal", n)
	}
}

func TestApplyTEE_TinfoilRouterPinsTheMappedRepos(t *testing.T) {
	plan := teePlan("https://inference.tinfoil.sh/v1", "b-model", "a-model", "c-model")
	plan.teeUpstream = &teeUpstream{router: routerMap(t, map[string]string{
		"a-model": "tinfoilsh/confidential-z@v1",
		"b-model": "tinfoilsh/confidential-a@v2",
		"c-model": "tinfoilsh/confidential-z@v1",
	})}
	if err := applyTEE(plan, false); err != nil {
		t.Fatal(err)
	}
	tee := teeBlock(t, plan)
	if tee.Mode != config.TEEModeDstackTDX || tee.Dataflow != config.TEEDataflowAttestedPassthrough {
		t.Errorf("mode, dataflow = %q, %q", tee.Mode, tee.Dataflow)
	}
	if tee.UpstreamAttestation.Protocol != config.TEEUpstreamProtocolTinfoilV3 {
		t.Errorf("protocol = %q", tee.UpstreamAttestation.Protocol)
	}
	want := []string{"tinfoilsh/confidential-a", "tinfoilsh/confidential-z"}
	if got := tee.UpstreamAttestation.RequireModelRepos; !slices.Equal(got, want) {
		t.Errorf("require_model_repos = %v, want %v (sorted, once each)", got, want)
	}
	if tee.Attestation.EvidenceCachePath != dstackEvidenceCache {
		t.Errorf("evidence_cache_path = %q", tee.Attestation.EvidenceCachePath)
	}
	if plan.Listen != dstackListen || plan.SettlementDBPath != dstackSettlementDB || plan.Drain == nil ||
		*plan.Drain != dstackDrain {
		t.Errorf("shape: listen %q, ledger %q, drain %v", plan.Listen, plan.SettlementDBPath, plan.Drain)
	}
	if !slices.ContainsFunc(plan.Notes, func(n string) bool { return strings.Contains(n, "./settlement.db") }) {
		t.Errorf("no note names the ledger path it replaced: %q", plan.Notes)
	}
}

// An entry the config registry endorses is pinned by its project, which is
// what the router verifies its replicas against; its repo is a leftover label.
func TestApplyTEE_PinsTheRegistryProjectOverTheRepo(t *testing.T) {
	plan := teePlan("https://inference.tinfoil.sh/v1", "reg", "old", "bare")
	plan.teeUpstream = &teeUpstream{router: routerMap(t, map[string]string{
		"reg": "tinfoilsh/confidential-reg@v0.15.5|tinfoil-inference/reg@v0.0.3",
		"old": "tinfoilsh/confidential-old@v0.4.0",
		// No leftover repo label at all, as once Tinfoil drops it.
		"bare": "|tinfoil-inference/bare@v0.0.1",
	})}
	if err := applyTEE(plan, true); err != nil {
		t.Fatal(err)
	}
	want := []string{"tinfoil-inference/bare", "tinfoil-inference/reg", "tinfoilsh/confidential-old"}
	if got := teeBlock(t, plan).UpstreamAttestation.RequireModelRepos; !slices.Equal(got, want) {
		t.Errorf("require_model_repos = %v, want %v", got, want)
	}
	if got := planIDs(plan); !slices.Contains(got, "bare") {
		t.Errorf("models = %v, want the project-only model kept", got)
	}

	plan = teePlan("https://inference.tinfoil.sh/v1", "reg")
	plan.teeUpstream = &teeUpstream{router: routerMap(t, map[string]string{
		"reg": "tinfoilsh/confidential-reg@v0.15.5|someone-else/reg@v0.0.3",
	})}
	if err := applyTEE(plan, false); err == nil || !strings.Contains(err.Error(), "outside Tinfoil's registry") {
		t.Errorf("a project outside the registry: %v, want a refusal", err)
	}
}

func TestApplyTEE_AModelTheMapLacks(t *testing.T) {
	router := routerMap(t, map[string]string{"mapped": "tinfoilsh/confidential-m@v1"})

	plan := teePlan("https://inference.tinfoil.sh/v1", "mapped", "unmapped")
	plan.teeUpstream = &teeUpstream{router: router}
	if err := applyTEE(plan, false); err != nil {
		t.Fatalf("chosen by the wizard: %v", err)
	}
	if got := planIDs(plan); !slices.Equal(got, []string{"mapped"}) {
		t.Errorf("models = %v, want the unmapped one left out", got)
	}
	if !slices.ContainsFunc(plan.Notes, func(n string) bool { return strings.Contains(n, `left out "unmapped"`) }) {
		t.Errorf("no note names the model left out: %q", plan.Notes)
	}

	plan = teePlan("https://inference.tinfoil.sh/v1", "mapped", "unmapped")
	plan.teeUpstream = &teeUpstream{router: router}
	if err := applyTEE(plan, true); err == nil || !strings.Contains(err.Error(), "unmapped") {
		t.Errorf("named with --models: %v, want a refusal naming it", err)
	}

	plan = teePlan("https://inference.tinfoil.sh/v1", "unmapped")
	plan.teeUpstream = &teeUpstream{router: router}
	if err := applyTEE(plan, false); err == nil {
		t.Error("no model in the map: accepted, want a refusal")
	}
}

func TestApplyTEE_XAIGetsNoAppraisal(t *testing.T) {
	plan := teePlan("https://api.x.ai/v1", "grok-4")
	plan.teeUpstream = &teeUpstream{notRouter: errors.New("status 404")}
	if err := applyTEE(plan, false); err != nil {
		t.Fatal(err)
	}
	tee := teeBlock(t, plan)
	if tee.Dataflow != config.TEEDataflowAttestedPassthrough || tee.UpstreamAttestation.Protocol != "" {
		t.Errorf("dataflow %q, upstream protocol %q; want attested_passthrough and no appraisal",
			tee.Dataflow, tee.UpstreamAttestation.Protocol)
	}
	if got := planIDs(plan); !slices.Equal(got, []string{"grok-4"}) {
		t.Errorf("models = %v", got)
	}
}

func TestApplyTEE_RefusesAnUpstreamItCannotCheck(t *testing.T) {
	for name, tc := range map[string]struct {
		plan *configPlan
		want string
	}{
		"neither tinfoil nor xai": {teePlan("https://api.openai.com/v1", "gpt-5"), "status 404"},
		"plain http":              {teePlan("http://inference.tinfoil.sh/v1", "m"), "https"},
		"a local runtime": {func() *configPlan {
			p := teePlan("https://gpu.example/v1", "m")
			p.Provider = "llamacpp"
			return p
		}(), "sealed_local"},
	} {
		t.Run(name, func(t *testing.T) {
			tc.plan.teeUpstream = &teeUpstream{notRouter: errors.New("status 404")}
			err := applyTEE(tc.plan, false)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("applyTEE = %v, want a refusal mentioning %q", err, tc.want)
			}
			if tc.plan.TEEBlock != nil {
				t.Error("a refused plan carries a tee block")
			}
		})
	}
}

func TestLookUpTEEUpstream_ReadsEachEnclavesSource(t *testing.T) {
	router := routerMap(t, map[string]string{
		"solo":     "tinfoilsh/confidential-solo@v1",
		"shared":   "tinfoilsh/confidential-pair@v2",
		"declared": "tinfoilsh/confidential-declared@v3",
		"broken":   "tinfoilsh/confidential-broken@v4",
		"embed":    "tinfoilsh/confidential-embed@v5",
		"reg":      "tinfoilsh/confidential-reg@v0.15.5|tinfoil-inference/reg@v0.0.3",
		"bare":     "|tinfoil-inference/bare@v0.0.1", // a project with no repo label
	})
	configs := map[string]string{
		"tinfoil-inference/bare@v0.0.1": `{"models": [{"name": "bare", "repo": "bare-org/bare"}]}`,
		"tinfoilsh/confidential-solo@v1": "models:\n  - name: other-name\n    repo: \"solo-org/solo@0123abc\"\n",
		"tinfoilsh/confidential-pair@v2": "models:\n  - name: shared\n    repo: \"pair-org/shared\"\n" +
			"  - name: sibling\n    repo: \"pair-org/sibling\"\n",
		// The registry's configs are JSON.
		"tinfoil-inference/reg@v0.0.3": `{"cvm-version": "0.15.5+gpu", "models": [{"name": "reg", "repo": "reg-org/reg@1bae0e1"}]}`,
	}
	var mu sync.Mutex
	var read []string
	fetchConfig := func(_ context.Context, e upstreamattest.TinfoilRouterEntry) ([]byte, error) {
		label := tinfoilEntryLabel(e)
		mu.Lock()
		read = append(read, label)
		mu.Unlock()
		if c, ok := configs[label]; ok {
			return []byte(c), nil
		}
		return nil, errors.New("status 404")
	}
	var mapBase string
	fetchMap := func(_ context.Context, base string) (*upstreamattest.TinfoilRouterMap, error) {
		mapBase = base
		return router, nil
	}
	rep := &probe.Report{Models: []probe.Model{
		{ID: "solo"}, {ID: "shared"}, {ID: "declared", Source: "hf:runner/declared"},
		{ID: "broken"}, {ID: "embed", Embedding: true}, {ID: "unmapped"}, {ID: "reg"}, {ID: "bare"},
	}}
	var out bytes.Buffer
	up := lookUpTEEUpstream(t.Context(), newPrompter(strings.NewReader(""), &out, true, true), rep,
		"https://router.example/v1", nil, fetchMap, fetchConfig)

	if up.router != router || up.notRouter != nil || mapBase != "https://router.example/v1" {
		t.Fatalf("lookup = %+v from %q", up, mapBase)
	}
	want := map[string]string{
		"solo":     "hf:solo-org/solo", // the only entry, revision dropped
		"shared":   "hf:pair-org/shared",
		"declared": "hf:runner/declared", // already named: not read
		"broken":   "",
		"embed":    "",
		"unmapped": "",
		"reg":      "hf:reg-org/reg", // from the registry project, not the repo
		"bare":     "hf:bare-org/bare",
	}
	for _, m := range rep.Models {
		if m.Source != want[m.ID] {
			t.Errorf("%s: source %q, want %q", m.ID, m.Source, want[m.ID])
		}
	}
	slices.Sort(read)
	if wantRead := []string{"tinfoil-inference/bare@v0.0.1", "tinfoil-inference/reg@v0.0.3", "tinfoilsh/confidential-broken@v4",
		"tinfoilsh/confidential-pair@v2", "tinfoilsh/confidential-solo@v1"}; !slices.Equal(read, wantRead) {
		t.Errorf("read %v, want %v", read, wantRead)
	}
	if !strings.Contains(out.String(), "broken: no source") {
		t.Errorf("the failed read is not reported:\n%s", out.String())
	}

	// --models limits the enclaves read.
	read = nil
	rep = &probe.Report{Models: []probe.Model{{ID: "solo"}, {ID: "shared"}}}
	lookUpTEEUpstream(t.Context(), newPrompter(strings.NewReader(""), &out, true, true), rep,
		"https://router.example/v1", []string{"shared"}, fetchMap, fetchConfig)
	if !slices.Equal(read, []string{"tinfoilsh/confidential-pair@v2"}) {
		t.Errorf("with --models shared, read %v", read)
	}

	// No map: not a router, and nothing read.
	read = nil
	up = lookUpTEEUpstream(t.Context(), newPrompter(strings.NewReader(""), &out, true, true), rep,
		"https://api.x.ai/v1", nil,
		func(context.Context, string) (*upstreamattest.TinfoilRouterMap, error) {
			return nil, errors.New("status 404")
		}, fetchConfig)
	if up.router != nil || up.notRouter == nil || len(read) != 0 {
		t.Errorf("no map: %+v, read %v", up, read)
	}
}

func TestEnclaveSource(t *testing.T) {
	for name, tc := range map[string]struct {
		config, want string
	}{
		"by name":             {"models:\n  - {name: a, repo: org/a}\n  - {name: b, repo: org/b}\n", "hf:org/b"},
		"the only entry":      {"models:\n  - {name: other, repo: org/only@rev}\n", "hf:org/only"},
		"none of several":     {"models:\n  - {name: x, repo: org/x}\n  - {name: y, repo: org/y}\n", ""},
		"no repo":             {"models:\n  - {name: b, mpk: abc}\n", ""},
		"not a hub repo":      {"models:\n  - {name: b, repo: \"not a repo\"}\n", ""},
		"three segments":      {"models:\n  - {name: b, repo: a/b/c}\n", ""},
		"not yaml":            {"models: [", ""},
		"no models (an mpk)":  {"containers: []\n", ""},
		"revision on a match": {"models:\n  - {name: b, repo: org/b@main}\n", "hf:org/b"},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := enclaveSource(t.Context(), func(context.Context, upstreamattest.TinfoilRouterEntry) ([]byte, error) {
				return []byte(tc.config), nil
			}, "b", upstreamattest.TinfoilRouterEntry{Repo: "tinfoilsh/x", Tag: "v1"})
			if tc.want == "" {
				if err == nil {
					t.Errorf("source %q, want an error", got)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Errorf("source %q, %v; want %q", got, err, tc.want)
			}
		})
	}
}

// The repo and tag, or the project, come from the router's map, over the
// network, and go into a URL path.
func TestFetchTinfoilEnclaveConfig_RefusesAReleaseThatIsNotOne(t *testing.T) {
	for _, rel := range [][2]string{
		{"tinfoilsh/../x", "v1"}, {"tinfoilsh", "v1"}, {"a/b/c", "v1"}, {"tinfoilsh/x", "v1/../../y"},
		{"tinfoilsh/x", "v1?x=1"}, {"tinfoilsh/x", ""}, {"tinfoilsh/x#", "v1"},
	} {
		e := upstreamattest.TinfoilRouterEntry{Repo: rel[0], Tag: rel[1]}
		if _, err := fetchTinfoilEnclaveConfig(t.Context(), e); err == nil ||
			!strings.Contains(err.Error(), "not a repository and tag") {
			t.Errorf("%s@%s: %v, want a refusal before any request", rel[0], rel[1], err)
		}
	}
	for _, project := range []string{
		"tinfoilsh/x", "tinfoil-inference/", "tinfoil-inference/..", "tinfoil-inference/a/b",
		"tinfoil-inference/x?y", "tinfoil-inference/x#", "tinfoil-inference",
	} {
		// A well-formed repo beside it must not rescue a malformed project.
		e := upstreamattest.TinfoilRouterEntry{Repo: "tinfoilsh/x", Tag: "v1", Project: project}
		if _, err := fetchTinfoilEnclaveConfig(t.Context(), e); err == nil ||
			!strings.Contains(err.Error(), "is not tinfoil-inference/<name>") {
			t.Errorf("project %q: %v, want a refusal before any request", project, err)
		}
	}
}

// Tinfoil tags carry semver build metadata (deepseek-v4-1-flash was
// `v0.0.10+b300` on 2026-12-01), which GitHub serves at the same path.
func TestTinfoilEnclaveConfigURL_TakesBuildMetadataInTheTag(t *testing.T) {
	got, err := tinfoilEnclaveConfigURL(upstreamattest.TinfoilRouterEntry{
		Repo: "tinfoilsh/confidential-deepseek-v4-1-flash", Tag: "v0.0.10+b300"})
	const want = "https://raw.githubusercontent.com/tinfoilsh/confidential-deepseek-v4-1-flash/v0.0.10+b300/tinfoil-config.yml"
	if err != nil || got != want {
		t.Fatalf("%q, %v; want %q", got, err, want)
	}
	if _, err := tinfoilEnclaveConfigURL(upstreamattest.TinfoilRouterEntry{Repo: "tinfoilsh/x+y", Tag: "v1"}); err == nil {
		t.Error("a + in the repository name was accepted; only the tag may carry one")
	}
}

// A registry project's config is its file in tinfoilsh/inference, whatever
// the entry's leftover repo and tag say (that tag is the runtime image's).
func TestTinfoilEnclaveConfigURL_ReadsARegistryProjectFromTheInferenceRepo(t *testing.T) {
	got, err := tinfoilEnclaveConfigURL(upstreamattest.TinfoilRouterEntry{
		Repo: "tinfoilsh/confidential-deepseek-v4-1-flash", Tag: "v0.15.5",
		Project: "tinfoil-inference/deepseek-v4-1-flash", Revision: "v0.0.16"})
	const want = "https://raw.githubusercontent.com/tinfoilsh/inference/main/model-configs/deepseek-v4-1-flash.json"
	if err != nil || got != want {
		t.Fatalf("%q, %v; want %q", got, err, want)
	}
}

// A dstack gateway URL names the container port in its host, not after a
// colon, so a correctly registered Phala node must not read as unreachable.
func TestBaseURLNote_ADstackGatewayNamesThePortInItsHost(t *testing.T) {
	const gw = "https://3f2a9c-9090.dstack-prod5.phala.network"
	for _, tc := range []struct {
		url    string
		dstack bool
		silent bool
	}{
		{gw, true, true},
		{gw + "/", true, true},
		{gw, false, false}, // only a dstack node is behind the gateway
		{"https://3f2a9c-8080.dstack-prod5.phala.network", true, false},
		{"https://3f2a9c-90901.dstack-prod5.phala.network", true, false},
		{"https://3f2a9c.x-9090.phala.network", true, false}, // not the first label
		{"https://node.example:9090", true, true},
	} {
		if got := baseURLNote(tc.url, "0.0.0.0:9090", false, tc.dstack); (got == "") != tc.silent {
			t.Errorf("%s (dstack %v): note %q, want silent %v", tc.url, tc.dstack, got, tc.silent)
		}
	}
}

func TestCheckChainBaseURL_ReadsTheGatewayFormOnADstackNode(t *testing.T) {
	for _, mode := range []string{config.TEEModeDstackTDX, ""} {
		cfg := &config.Config{}
		cfg.Server.Listen = "0.0.0.0:9090"
		cfg.TEE.Mode = mode
		rep := &doctorReport{}
		checkChainBaseURL(rep, cfg, preflight.Identity{Node: &escrow.NodeRecord{
			BaseURL: "https://3f2a9c-9090.dstack-prod5.phala.network",
		}})
		var got status
		for _, s := range rep.Sections {
			for _, c := range s.Checks {
				got = c.Status
			}
		}
		if want := map[bool]status{true: statusOK, false: statusWarn}[mode != ""]; got != want {
			t.Errorf("tee.mode %q: %s, want %s", mode, got, want)
		}
	}
}

// The drain init writes must fit the stop grace both composes fix, and
// tee compose checks against.
func TestDstackDrainFitsTheStopGrace(t *testing.T) {
	var sum time.Duration
	for _, s := range []string{dstackDrain.Grace, dstackDrain.Timeout, dstackDrain.Shutdown} {
		d, err := time.ParseDuration(s)
		if err != nil {
			t.Fatal(err)
		}
		sum += d
	}
	if sum >= dstackStopGrace {
		t.Errorf("drain totals %s, not under %s", sum, dstackStopGrace)
	}
	grace := regexp.MustCompile(`(?m)^\s+stop_grace_period: (\S+)$`)
	for _, s := range dstack.Shapes() {
		m := grace.FindAllStringSubmatch(s.Compose, -1)
		if len(m) != 1 {
			t.Fatalf("%s compose: %d stop_grace_period lines", s.Name, len(m))
		}
		if d, err := time.ParseDuration(m[0][1]); err != nil || d != dstackStopGrace {
			t.Errorf("%s compose stop_grace_period %q, want %s", s.Name, m[0][1], dstackStopGrace)
		}
	}
}

// End to end: init --tee against a Tinfoil-shaped router writes a config that
// loads, serves the model under the enclave's source, and that tee compose
// embeds.
func TestInit_TEEWritesAConfigTheComposeTakes(t *testing.T) {
	f := &fakeLLM{modelID: "my-tinfoil-model", maxModelLen: 32768}
	f.srv = httptest.NewTLSServer(http.HandlerFunc(f.handle))
	t.Cleanup(f.srv.Close)
	// The probe's clients use the default transport; trust the fake's cert.
	prevTransport := http.DefaultTransport
	http.DefaultTransport = f.srv.Client().Transport
	t.Cleanup(func() { http.DefaultTransport = prevTransport })

	prevMap, prevConfig := tinfoilMapFetcher, tinfoilEnclaveFetcher
	t.Cleanup(func() { tinfoilMapFetcher, tinfoilEnclaveFetcher = prevMap, prevConfig })
	var asked []string
	tinfoilMapFetcher = func(_ context.Context, base string) (*upstreamattest.TinfoilRouterMap, error) {
		asked = append(asked, "map "+base)
		return routerMap(t, map[string]string{"my-tinfoil-model": "tinfoilsh/confidential-my-model@v0.1.2"}), nil
	}
	tinfoilEnclaveFetcher = func(_ context.Context, e upstreamattest.TinfoilRouterEntry) ([]byte, error) {
		asked = append(asked, "config "+tinfoilEntryLabel(e))
		return []byte("models:\n  - name: my-tinfoil-model\n    repo: \"my-org/my-model@abc123\"\n"), nil
	}

	flags := baseFlags(f.URL())
	flags.tee = config.TEEModeDstackTDX
	out := runInitT(t, flags)
	cfg := loadGenerated(t, out)

	if want := []string{"map " + f.URL(), "config tinfoilsh/confidential-my-model@v0.1.2"}; !slices.Equal(asked, want) {
		t.Errorf("asked %v, want %v", asked, want)
	}
	m, ok := cfg.Zs.Models["my-tinfoil-model"]
	if !ok || m.Source != "hf:my-org/my-model" {
		t.Fatalf("model %+v (present %v), want it served under the enclave's source", m, ok)
	}
	if got := cfg.TEE.UpstreamAttestation.RequireModelRepos; !slices.Equal(got, []string{"tinfoilsh/confidential-my-model"}) {
		t.Errorf("require_model_repos = %v", got)
	}
	if cfg.TEE.UpstreamAttestation.Protocol != config.TEEUpstreamProtocolTinfoilV3 {
		t.Errorf("protocol = %q", cfg.TEE.UpstreamAttestation.Protocol)
	}
	if problems := dstackConfigProblems(cfg, dstack.ShapeCPU); len(problems) > 0 {
		t.Errorf("tee compose would refuse what init wrote: %q", problems)
	}

	dir := t.TempDir()
	cfgPath, composePath := filepath.Join(dir, "config.yaml"), filepath.Join(dir, "docker-compose.yaml")
	if err := os.WriteFile(cfgPath, []byte(out), 0o600); err != nil {
		t.Fatal(err)
	}
	ref := dstack.ImageRepository + "@sha256:" + strings.Repeat("ab", 32)
	if code := runTEECompose([]string{"-o", composePath, "--image", ref, "--config", cfgPath}); code != 0 {
		t.Fatalf("tee compose --config exited %d", code)
	}
	doc, err := os.ReadFile(composePath)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, ok := matchReleaseShape(string(doc)); !ok {
		t.Error("the compose no longer matches a release skeleton")
	}
	var parsed struct {
		Services map[string]struct {
			Environment map[string]string `yaml:"environment"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal(doc, &parsed); err != nil {
		t.Fatal(err)
	}
	if got := parsed.Services["zs-node"].Environment["NODE_CONFIG_YAML"]; strings.TrimSpace(got) != strings.TrimSpace(out) {
		t.Errorf("NODE_CONFIG_YAML is not the config init wrote:\n%s", got)
	}

	// A plain --from re-run keeps what fits the compose: the tee block, and
	// the drain, whose defaults overrun the stop grace.
	again := baseFlags("")
	again.from = cfgPath
	again.operatorID, again.nodeID = -1, -1
	rerunOut := runInitT(t, again)
	rerun := loadGenerated(t, rerunOut)
	if problems := dstackConfigProblems(rerun, dstack.ShapeCPU); len(problems) > 0 {
		t.Errorf("after init --from, tee compose would refuse the config: %q", problems)
	}
	if !strings.Contains(rerunOut, "carried from the --from config") {
		t.Error("a plain --from re-run does not say the tee block is carried")
	}

	// With --tee as well the block is written afresh, so nothing says it was
	// carried.
	both := baseFlags(f.URL())
	both.from, both.tee = cfgPath, config.TEEModeDstackTDX
	both.operatorID, both.nodeID = -1, -1
	bothOut := runInitT(t, both)
	loadGenerated(t, bothOut)
	for _, carried := range []string{"carried from the --from config", "tee: is carried from"} {
		if strings.Contains(bothOut, carried) {
			t.Errorf("--from with --tee still says %q", carried)
		}
	}
}

func TestWritesForDstack(t *testing.T) {
	dstackPrior := &config.Config{TEE: config.TEEConfig{Mode: config.TEEModeDstackTDX}}
	otherPrior := &config.Config{TEE: config.TEEConfig{Mode: "nvidia-cc-tdx"}}
	for _, tc := range []struct {
		name    string
		tee     string
		carries bool
		prior   *config.Config
		want    bool
	}{
		{"--tee", config.TEEModeDstackTDX, false, nil, true},
		{"a carried dstack block", "", true, dstackPrior, true},
		{"a dstack prior whose block is not carried", "", false, dstackPrior, false},
		{"a carried block of another mode", "", true, otherPrior, false},
		{"no prior", "", true, nil, false},
	} {
		if got := writesForDstack(tc.tee, tc.carries, tc.prior); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestApplyTEE_RefusesARepoThatIsNotOwnerName(t *testing.T) {
	for _, bad := range []string{
		"tinfoilsh/x\n    refresh_interval: 9999h",
		"tinfoilsh/x\nalgod: {endpoint: https://evil.example}",
		"tinfoilsh", "a/b/c", "tinfoilsh/x y", `tinfoilsh/"x"`,
	} {
		// The project is what is written when the entry has one, so a
		// well-formed repo beside it must not rescue it.
		for _, entry := range []map[string]string{
			{"repo": bad, "tag": "v1"},
			{"repo": "tinfoilsh/confidential-m", "tag": "v1", "project": bad, "revision": "v0.0.1"},
		} {
			plan := teePlan("https://inference.tinfoil.sh/v1", "m")
			raw, _ := json.Marshal(map[string]any{"models": map[string]any{"m": entry}})
			var m upstreamattest.TinfoilRouterMap
			if err := json.Unmarshal(raw, &m); err != nil {
				t.Fatal(err)
			}
			plan.teeUpstream = &teeUpstream{router: &m}
			if err := applyTEE(plan, false); err == nil || !strings.Contains(err.Error(), "owner/name") {
				t.Errorf("%v: %v, want a refusal", entry, err)
			}
			if plan.TEEBlock != nil {
				t.Errorf("%v: a tee block was written", entry)
			}
		}
	}
}

// defaultDrain must be the loader's, or a carried config writes the defaults
// out (harmless) or leaves a changed drain behind (not).
func TestDefaultDrainIsTheLoaders(t *testing.T) {
	body := dstackFitConfig
	for _, l := range []string{"  drain_grace: 10s\n", "  drain_timeout: 140s\n", "  shutdown_timeout: 15s\n"} {
		body = strings.Replace(body, l, "", 1)
	}
	cfg, err := validateRendered([]byte(body), defaultAPIKeyEnv, imageAPIKeyEnv)
	if err != nil {
		t.Fatal(err)
	}
	if got := [3]time.Duration{cfg.Server.DrainGrace, cfg.Server.DrainTimeout, cfg.Server.ShutdownTimeout}; got != defaultDrain {
		t.Errorf("the loader's drain is %v, defaultDrain %v", got, defaultDrain)
	}
}
