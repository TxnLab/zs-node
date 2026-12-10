/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/TxnLab/zerosignal/go/inject"
	"gopkg.in/yaml.v3"

	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/probe"
	"github.com/TxnLab/zs-node/internal/provenance"
	"github.com/TxnLab/zs-node/internal/upstreamattest"
)

// The dstack deployment shape init writes under --tee. These are the values
// deploy/dstack/docker-compose.yaml.example's config block names as required
// but not enforced, so a config that gets one wrong still boots, in a shape
// that breaks: a loopback listener the gateway cannot reach, a ledger outside
// the named volume that a restart wipes, a drain Phala kills mid-flight.
const (
	dstackListen        = "0.0.0.0:9090"
	dstackSettlementDB  = "/data/settlement.db"
	dstackEvidenceCache = "/data/attestation.json"
)

// dstackDrain sums to 165s, inside the compose's 170s stop_grace_period,
// which is itself inside the ~180s Phala allows a CVM to stop.
var dstackDrain = planDrain{Grace: "10s", Timeout: "140s", Shutdown: "15s"}

// planDrain is server.drain_grace / drain_timeout / shutdown_timeout, written
// as duration strings. nil on the plan writes none of them.
type planDrain struct{ Grace, Timeout, Shutdown string }

// checkTEEFlag refuses a --tee init cannot write.
func checkTEEFlag(mode string, relayOnly bool) error {
	switch {
	case mode == "":
		return nil
	case mode != config.TEEModeDstackTDX:
		return fmt.Errorf("--tee %q: init writes the dstack (Phala) deployment only, --tee %s. "+
			"For another platform, write tee: by hand (docs/tee.md)", mode, config.TEEModeDstackTDX)
	case relayOnly:
		return fmt.Errorf("--tee configures confidential serving, and a relay-only node serves no model")
	}
	return nil
}

// teeUpstream is what --tee learned about the backend: its Tinfoil gateway
// catalog or router map, or why it has neither.
type teeUpstream struct {
	gateway   map[string]gatewayCatalogEntry
	router    *upstreamattest.TinfoilRouterMap
	notRouter error
}

// routerMapFetcher reads a Tinfoil router's published model map, or fails
// when base serves none (it is not a Tinfoil router).
type routerMapFetcher func(ctx context.Context, baseURL string) (*upstreamattest.TinfoilRouterMap, error)

// enclaveConfigFetcher reads the config a router map entry names for a model
// enclave.
type enclaveConfigFetcher func(ctx context.Context, e upstreamattest.TinfoilRouterEntry) ([]byte, error)

// fetchTinfoilRouterMap GETs the map from the base URL's host root. It is
// read unpinned: init only uses it to fill require_model_repos and sources,
// and the node reads it again at startup through the pin the appraisal
// installs.
func fetchTinfoilRouterMap(ctx context.Context, baseURL string) (*upstreamattest.TinfoilRouterMap, error) {
	u, err := url.Parse(baseURL)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("base URL %q has no host", baseURL)
	}
	body, err := getCapped(ctx, u.Scheme+"://"+u.Host+upstreamattest.TinfoilRouterMapPath, 4<<20)
	if err != nil {
		return nil, err
	}
	var m upstreamattest.TinfoilRouterMap
	if err := json.Unmarshal(body, &m); err != nil {
		return nil, fmt.Errorf("GET %s: %w", upstreamattest.TinfoilRouterMapPath, err)
	}
	if len(m.Models) == 0 {
		return nil, fmt.Errorf("GET %s: no models", upstreamattest.TinfoilRouterMapPath)
	}
	return &m, nil
}

// tinfoilReleaseRef is the charset of the repo the router map names, and
// tinfoilTagRef that of its tag, which may also carry semver build metadata
// (Tinfoil tags deepseek-v4-1-flash `v0.0.10+b300`). Both arrive from the
// network and go into a URL path.
var (
	tinfoilReleaseRef = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)
	tinfoilTagRef     = regexp.MustCompile(`^[A-Za-z0-9_.+-]+$`)
)

// fetchTinfoilEnclaveConfig reads the enclave config the entry names.
func fetchTinfoilEnclaveConfig(ctx context.Context, e upstreamattest.TinfoilRouterEntry) ([]byte, error) {
	u, err := tinfoilEnclaveConfigURL(e)
	if err != nil {
		return nil, err
	}
	return getCapped(ctx, u, 1<<20)
}

// tinfoilEnclaveConfigURL is, for a config-registry project, its file in
// tinfoilsh/inference's model-configs on the default branch, and otherwise
// tinfoil-config.yml in the entry's repository at its tag.
//
// The default branch, because a registry revision is not a git ref there: the
// file may be newer than the revision serving. The source is all init takes
// from it, with the Hugging Face revision dropped, and it is a proposal the
// operator attests by serving it, as lookUpTEEUpstream says.
func tinfoilEnclaveConfigURL(e upstreamattest.TinfoilRouterEntry) (string, error) {
	// "." and ".." match the charsets but walk the URL path.
	ref := func(re *regexp.Regexp, s string) bool { return re.MatchString(s) && s != "." && s != ".." }
	if e.Project != "" {
		name, ok := strings.CutPrefix(e.Project, upstreamattest.TinfoilRegistryOwner+"/")
		if !ok || !ref(tinfoilReleaseRef, name) {
			return "", fmt.Errorf("project %s is not %s/<name>", e.Project, upstreamattest.TinfoilRegistryOwner)
		}
		return "https://raw.githubusercontent.com/tinfoilsh/inference/main/model-configs/" + name + ".json", nil
	}
	owner, name, ok := strings.Cut(e.Repo, "/")
	if !ok || !ref(tinfoilReleaseRef, owner) || !ref(tinfoilReleaseRef, name) || !ref(tinfoilTagRef, e.Tag) {
		return "", fmt.Errorf("release %s@%s is not a repository and tag", e.Repo, e.Tag)
	}
	return "https://raw.githubusercontent.com/" + owner + "/" + name + "/" + url.PathEscape(e.Tag) + "/tinfoil-config.yml", nil
}

// tinfoilEntryLabel names where an entry's config comes from, for the
// operator.
func tinfoilEntryLabel(e upstreamattest.TinfoilRouterEntry) string {
	if e.Project != "" {
		return e.Project + "@" + e.Revision
	}
	return e.Repo + "@" + e.Tag
}

func getCapped(ctx context.Context, target string, limit int64) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close() //nolint:errcheck // read-only
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: status %d", req.URL.Path, resp.StatusCode)
	}
	// One byte past the cap tells a full body from a cut one, which can
	// still parse as a shorter document.
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > limit {
		return nil, fmt.Errorf("GET %s: body over %d bytes", req.URL.Path, limit)
	}
	return body, nil
}

// lookUpTEEUpstream reads the backend's router map and, for each mapped model
// with no source yet, the source its enclave loads. models limits the
// enclaves read to the operator's --models.
//
// A Tinfoil router's ids are its own short names, which name no repository,
// so without this the provenance gate drops every one of them. The config the
// map's entry names (tinfoilEnclaveConfigURL) is the one measured into that
// enclave, and it names the Hugging Face repository the enclave loads. It is
// read from GitHub unverified: like the wizard's Hugging
// Face lookup, it proposes a source the operator attests by serving it. The
// revision it pins is left off: it moves with every Tinfoil release and the
// config would not.
//
// --offline does not skip it. That flag names the catalog and Hugging Face
// lookups, and this read is part of what --tee does, as the map is.
func lookUpTEEUpstream(ctx context.Context, p *prompter, rep *probe.Report, base string, models []string,
	fetchMap routerMapFetcher, fetchConfig enclaveConfigFetcher) *teeUpstream {
	m, err := fetchMap(ctx, base)
	if err != nil {
		return &teeUpstream{notRouter: err}
	}

	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	for i := range rep.Models {
		pm := &rep.Models[i]
		entry, mapped := m.Models[pm.ID]
		if !mapped || entry.Identity() == "" || provenance.IsWellFormedRef(pm.Source) ||
			pm.Embedding || pm.UnservableAsChat() || (len(models) > 0 && !slices.Contains(models, pm.ID)) {
			continue
		}
		sem <- struct{}{}
		wg.Go(func() {
			defer func() { <-sem }()
			src, err := enclaveSource(ctx, fetchConfig, pm.ID, entry)
			mu.Lock()
			defer mu.Unlock()
			// %q: the label is the router's, unvetted, and reaches a terminal.
			if err != nil {
				p.printf("  %s: no source from %q: %v\n", pm.ID, tinfoilEntryLabel(entry), err)
				return
			}
			pm.Source = src
			p.printf("  %s: source %s, from the enclave config of %q\n", pm.ID, src, tinfoilEntryLabel(entry))
		})
	}
	wg.Wait()
	return &teeUpstream{router: m}
}

// enclaveSource is the "hf:org/model" the enclave's config loads for id: the
// entry named id, or the only entry, since an enclave serving one model
// serves it under whatever id the router gives it.
//
// The registry's configs are JSON, which yaml.Unmarshal reads too.
func enclaveSource(ctx context.Context, fetch enclaveConfigFetcher, id string, e upstreamattest.TinfoilRouterEntry) (string, error) {
	raw, err := fetch(ctx, e)
	if err != nil {
		return "", err
	}
	var doc struct {
		Models []struct {
			Name string `yaml:"name"`
			Repo string `yaml:"repo"`
		} `yaml:"models"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return "", fmt.Errorf("enclave config: %w", err)
	}
	hf := ""
	for _, e := range doc.Models {
		if e.Name == id {
			hf = e.Repo
		}
	}
	if hf == "" && len(doc.Models) == 1 {
		hf = doc.Models[0].Repo
	}
	hf, _, _ = strings.Cut(hf, "@")
	src := provenance.RefPrefix + hf
	if hf == "" || !provenance.IsWellFormedRef(src) {
		return "", fmt.Errorf("the enclave config names no Hugging Face repository for %s", id)
	}
	return src, nil
}

// applyTEE turns the plan into the dstack (Phala) confidential deployment:
// tee.mode dstack-tdx with attested_passthrough to the interrogated upstream,
// the deployment shape above, and, for Tinfoil's gateway or router, the
// upstream_attestation block with require_model_repos filled from the gateway's
// catalog or the router's map. explicitModels says the operator named the
// models with --models, so a model the map lacks is an error rather than
// something to drop.
//
// It writes confidential mode only for an upstream the node can check: a
// Tinfoil gateway's enclaves or router, which it appraises, or xAI, whose zero
// retention it confirms on every reply. The loader refuses attested_passthrough to anything
// else, and saying so here names the cause where validation would not.
func applyTEE(plan *configPlan, explicitModels bool) error {
	if plan.Provider != "openai_passthrough" {
		return fmt.Errorf("--tee writes attested_passthrough, which forwards to a remote upstream, and this backend "+
			"fingerprints as %q. A sealed_local node, with its engine inside the CVM, is written by hand "+
			"(docs/tee.md, and `zs-node tee compose --gpu`)", plan.Provider)
	}
	if _, ok := inject.HTTPSUpstreamHost(plan.BaseURL); !ok {
		return fmt.Errorf("--tee writes attested_passthrough, which needs an https base URL with a plain host "+
			"name (got %q): it is the upstream the attested posture names", plan.BaseURL)
	}
	up := plan.teeUpstream
	if up == nil {
		up = &teeUpstream{notRouter: fmt.Errorf("not looked up")}
	}

	var upstream string
	llm := config.LLMConfig{Provider: plan.Provider}
	llm.OpenAI.BaseURL = plan.BaseURL
	switch {
	case up.gateway != nil:
		projects, err := tinfoilRepos(plan, "the gateway's catalog", func(id string) (string, bool) {
			e, ok := up.gateway[id]
			return e.Project, ok && e.Project != ""
		}, explicitModels)
		if err != nil {
			return err
		}
		plan.TEEBlock = renderTinfoilTEEBlock(config.TEEUpstreamProtocolTinfoilGatewayV1, projects)
		upstream = "Tinfoil's gateway, sealing each prompt to a model enclave the node appraises at startup and every refresh"
	case up.router != nil:
		repos, err := tinfoilRepos(plan, "the router's model map", func(id string) (string, bool) {
			e := up.router.Models[id]
			return e.Identity(), e.Project != ""
		}, explicitModels)
		if err != nil {
			return err
		}
		plan.TEEBlock = renderTinfoilTEEBlock(config.TEEUpstreamProtocolTinfoilV3, repos)
		upstream = "a Tinfoil router, which the node appraises at startup and every refresh"
	case llm.RequiresZeroDataRetention():
		plan.TEEBlock = renderTEEBlock("")
		upstream = "xAI, whose zero data retention the node confirms on every reply"
	default:
		return fmt.Errorf("--tee needs an upstream the node can check, and %s is not a Tinfoil gateway, a "+
			"Tinfoil router (its model map did not answer: %v) or xAI. A node in a CVM that forwards to any other "+
			"upstream would advertise a confidential route it cannot back", plan.BaseURL, up.notRouter)
	}

	if plan.SettlementDBPath != dstackSettlementDB {
		plan.Notes = append(plan.Notes, fmt.Sprintf(
			"zs.settlement_db_path is %s, on the compose's named volume, in place of %s: a ledger anywhere "+
				"else in the CVM is lost on restart.", dstackSettlementDB, plan.SettlementDBPath))
	}
	plan.Listen = dstackListen
	plan.SettlementDBPath = dstackSettlementDB
	plan.Drain = &dstackDrain
	plan.Notes = append(plan.Notes, fmt.Sprintf(
		"tee: dstack-tdx, attested_passthrough to %s. Listener, ledger path and drain timings fit the "+
			"dstack compose; embed this file with `zs-node tee compose --config`.", upstream))
	return nil
}

// tinfoilRepos is require_model_repos for the plan's text models: each one's
// enclave identity, read off from (the router's map or the gateway's
// catalog) by identityOf, which also says whether it is a registry project.
// A model with no identity would fail the node's startup, so it is dropped
// with a note, or refused when the operator named it.
func tinfoilRepos(plan *configPlan, from string, identityOf func(model string) (id string, project bool),
	explicitModels bool) ([]string, error) {
	var repos, dropped []string
	kept := plan.Models[:0:0]
	for _, pm := range plan.Models {
		if pm.Image != nil {
			kept = append(kept, pm)
			continue
		}
		id, project := identityOf(pm.ID)
		if id == "" {
			dropped = append(dropped, strconv.Quote(pm.ID))
			continue
		}
		// The identity is Tinfoil's, read unpinned, and is written into the
		// measured config: a value that is not owner/name could carry YAML.
		if owner, name, ok := strings.Cut(id, "/"); !ok ||
			!tinfoilReleaseRef.MatchString(owner) || !tinfoilReleaseRef.MatchString(name) {
			return nil, fmt.Errorf("%s sends %q to %q, which is not an owner/name", from, pm.ID, id)
		}
		// Every project Tinfoil publishes is its registry's; one that is not
		// is not something init should propose pinning, and its source
		// lookup has already failed.
		if project && !strings.HasPrefix(id, upstreamattest.TinfoilRegistryOwner+"/") {
			return nil, fmt.Errorf("%s sends %q to project %q, outside Tinfoil's registry (%s/)",
				from, pm.ID, id, upstreamattest.TinfoilRegistryOwner)
		}
		kept = append(kept, pm)
		if !slices.Contains(repos, id) {
			repos = append(repos, id)
		}
	}
	if len(dropped) > 0 && explicitModels {
		return nil, fmt.Errorf("%s has no entry for %s, and the node refuses to start on a "+
			"model it cannot pin to an attested repository. Leave it out of --models", from, strings.Join(dropped, ", "))
	}
	if len(repos) == 0 {
		return nil, fmt.Errorf("none of the selected models is in %s, so the node would "+
			"have nothing it can serve confidentially", from)
	}
	if len(dropped) > 0 {
		plan.Notes = append(plan.Notes, fmt.Sprintf(
			"left out %s: %s has no entry for them, and the node refuses to start on a "+
				"model it cannot pin to an attested repository.", strings.Join(dropped, ", "), from))
	}
	plan.Models = kept
	slices.Sort(repos)
	return repos, nil
}

// renderTinfoilTEEBlock is renderTEEBlock with the Tinfoil appraisal under
// protocol, tinfoil/v3 (the router) or tinfoil-gateway/v1 (the gateway).
func renderTinfoilTEEBlock(protocol string, repos []string) []byte {
	var b strings.Builder
	if protocol == config.TEEUpstreamProtocolTinfoilGatewayV1 {
		b.WriteString("  # The node appraises each model enclave the gateway lists, at startup and\n" +
			"  # every refresh_interval, and seals every prompt to one it admitted.\n" +
			"  upstream_attestation:\n" +
			"    protocol: " + protocol + "\n" +
			"    # The config-registry projects this node's models' enclaves must run,\n" +
			"    # from the gateway's catalog. An enclave running anything else is refused.\n" +
			"    require_model_repos:\n")
	} else {
		b.WriteString("  # The node appraises the Tinfoil router at startup and every\n" +
			"  # refresh_interval, and will not start, or keep serving, while it fails.\n" +
			"  upstream_attestation:\n" +
			"    protocol: " + protocol + "\n" +
			"    # The enclaves the router may send this node's models to, from its\n" +
			"    # published model map: each entry's config-registry project, or its\n" +
			"    # repository where it has none. A model it maps anywhere else is refused.\n" +
			"    require_model_repos:\n")
	}
	for _, r := range repos {
		b.WriteString("      - " + r + "\n")
	}
	return renderTEEBlock(b.String())
}

// renderTEEBlock is the tee: block for a dstack attested_passthrough node,
// with upstream (an indented upstream_attestation block) spliced in.
func renderTEEBlock(upstream string) []byte {
	return []byte("tee:\n" +
		"  # The node decrypts inside its CVM and forwards only to llm.openai.base_url.\n" +
		"  # This forces store: false, so Responses previous_response_id is unavailable.\n" +
		"  mode: " + config.TEEModeDstackTDX + "\n" +
		"  dataflow: " + config.TEEDataflowAttestedPassthrough + "\n" +
		"  attestation:\n" +
		"    # On the compose's named volume, so it survives a restart.\n" +
		"    evidence_cache_path: " + dstackEvidenceCache + "\n" +
		upstream)
}
