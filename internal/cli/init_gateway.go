/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package cli

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/probe"
	"github.com/TxnLab/zs-node/internal/upstreamattest"
)

// tinfoilModelListURL is Tinfoil's public model list, served by its router
// and readable without a key. The gateway publishes no list of its own, and
// its catalog does not say which models are chat models: it lists
// embedding, speech and routing models beside them.
const tinfoilModelListURL = "https://inference.tinfoil.sh/v1/models"

// gatewayCatalogEntry is one model in a Tinfoil gateway's /catalog, with the
// fields init reads beyond what the node's gate does.
type gatewayCatalogEntry struct {
	Project string   `json:"project"`
	Hosts   []string `json:"hosts"`
	Context uint64   `json:"context"`
	Vision  bool     `json:"vision"`
}

// tinfoilListedModel is one entry of Tinfoil's public model list.
type tinfoilListedModel struct {
	Type        string   `json:"type"`
	Endpoints   []string `json:"endpoints"`
	ToolCalling *bool    `json:"tool_calling"`
}

type gatewayCatalogFetcher func(ctx context.Context, baseURL string) (map[string]gatewayCatalogEntry, error)

type tinfoilModelListFetcher func(ctx context.Context) (map[string]tinfoilListedModel, error)

// enclavePlatformFetcher reads the document the gateway relays for host and
// returns upstreamattest.ReplicaPlatformRefusal of it: nil when the node can
// appraise that replica's platform. err is a fetch that did not answer.
type enclavePlatformFetcher func(ctx context.Context, baseURL, host string) (refusal, err error)

// The gateway lookups, variables so a test can run runInit's gateway path
// without the network.
var (
	tinfoilGatewayFetcher  gatewayCatalogFetcher   = fetchTinfoilGatewayCatalog
	tinfoilListFetcher     tinfoilModelListFetcher = fetchTinfoilModelList
	tinfoilPlatformFetcher enclavePlatformFetcher  = fetchTinfoilEnclavePlatform
)

// fetchTinfoilEnclavePlatform reads which platform one replica runs on, from
// the document the gateway relays for it. Nothing is appraised: a model with
// no replica on a platform the node appraises cannot boot, and that is all
// init needs to know.
func fetchTinfoilEnclavePlatform(ctx context.Context, baseURL, host string) (refusal, err error) {
	u, err := url.Parse(baseURL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, fmt.Errorf("base URL %q is not an https URL", baseURL)
	}
	nonce := make([]byte, 32)
	_, _ = rand.Read(nonce) // never fails: crypto/rand aborts the process instead
	q := url.Values{"nonce": {hex.EncodeToString(nonce)}, "enclave": {host}}
	body, err := getCapped(ctx, "https://"+u.Host+upstreamattest.TinfoilAttestationPath+"?"+q.Encode(), 4<<20)
	if err != nil {
		return nil, err
	}
	return enclavePlatformRefusal(body)
}

// enclavePlatformRefusal reads a relayed attestation document's platform.
func enclavePlatformRefusal(body []byte) (refusal, err error) {
	var d upstreamattest.TinfoilDocument
	if err := json.Unmarshal(body, &d); err != nil {
		return nil, fmt.Errorf("the attestation document: %w", err)
	}
	return upstreamattest.ReplicaPlatformRefusal(&d), nil
}

const gatewayPlatformBudget = 45 * time.Second

// quotedList joins ids, each %q.
func quotedList(ids []string) string {
	q := make([]string, len(ids))
	for i, id := range ids {
		q[i] = strconv.Quote(id)
	}
	return strings.Join(q, ", ")
}

// hasAppraisableReplica reports whether one of sample runs on a platform the
// node appraises (Intel TDX, or AMD Turin at the firmware floor), asking one
// at a time and stopping at the first. answered is false when some host could
// not be asked, which leaves the answer open. sample is
// upstreamattest.GatewayReplicaSample's, the hosts the gate appraises.
func hasAppraisableReplica(ctx context.Context, fetch enclavePlatformFetcher, base string, sample []string) (ok, answered bool) {
	// One budget for the model, not one per host: a gateway that stalls on
	// every relay would otherwise hold init for the per-fetch timeout times
	// the whole sample. A host not reached by then reads as unanswered.
	ctx, cancel := context.WithTimeout(ctx, gatewayPlatformBudget)
	defer cancel()
	answered = true
	for _, h := range sample {
		refusal, err := fetch(ctx, base, h)
		if err != nil {
			answered = false
			continue
		}
		if refusal == nil {
			return true, true
		}
	}
	return false, answered
}

// gatewayBase gives a base URL with no path the /v1 the gateway's API sits
// under, as the probe's base resolution does for other backends: the catalog
// hangs off the host root, so a bare host is detected all the same.
func gatewayBase(base string) (string, bool) {
	u, err := url.Parse(base)
	if err != nil || (u.Path != "" && u.Path != "/") {
		return base, false
	}
	return strings.TrimRight(base, "/") + "/v1", true
}

// lookForGateway says whether init asks the backend for a gateway catalog. An
// offline run skips it unless --tee or a gateway config asks for confidential
// mode, where a gateway changes what init writes.
func lookForGateway(f initFlags, prior *config.Config) bool {
	return !f.offline || f.tee != "" || priorIsGateway(prior)
}

// sameHost compares hosts only, so a bare host and its /v1 base, which init
// treats as one gateway, match.
func sameHost(a, b string) bool {
	ua, errA := url.Parse(a)
	ub, errB := url.Parse(b)
	return errA == nil && errB == nil && ua.Host != "" && strings.EqualFold(ua.Host, ub.Host)
}

func priorIsGateway(prior *config.Config) bool {
	return prior != nil && prior.TEE.UpstreamAttestation.Protocol == config.TEEUpstreamProtocolTinfoilGatewayV1
}

// fetchTinfoilGatewayCatalog reads /catalog off the base URL's host root. An
// error means the backend is not a Tinfoil gateway. Only https is asked: the
// gateway serves nothing else, and a local backend should not see the request.
func fetchTinfoilGatewayCatalog(ctx context.Context, baseURL string) (map[string]gatewayCatalogEntry, error) {
	u, err := url.Parse(baseURL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, fmt.Errorf("base URL %q is not an https URL", baseURL)
	}
	body, err := getCapped(ctx, "https://"+u.Host+upstreamattest.TinfoilCatalogPath, 4<<20)
	if err != nil {
		return nil, err
	}
	var c map[string]gatewayCatalogEntry
	if err := json.Unmarshal(body, &c); err != nil {
		return nil, fmt.Errorf("GET %s: %w", upstreamattest.TinfoilCatalogPath, err)
	}
	// Any JSON object decodes into this map, so the shape is what says it is
	// a catalog: a model naming a project and where its replicas are.
	for _, e := range c {
		if e.Project != "" && len(e.Hosts) > 0 {
			return c, nil
		}
	}
	return nil, fmt.Errorf("GET %s: no model names a project and its hosts", upstreamattest.TinfoilCatalogPath)
}

func fetchTinfoilModelList(ctx context.Context) (map[string]tinfoilListedModel, error) {
	body, err := getCapped(ctx, tinfoilModelListURL, 4<<20)
	if err != nil {
		return nil, err
	}
	var doc struct {
		Data []struct {
			ID string `json:"id"`
			tinfoilListedModel
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("Tinfoil's model list: %w", err)
	}
	out := make(map[string]tinfoilListedModel, len(doc.Data))
	for _, m := range doc.Data {
		out[m.ID] = m.tinfoilListedModel
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("Tinfoil's model list is empty")
	}
	return out, nil
}

// checkGatewayMode refuses a gateway init would write a node that cannot
// boot: the node uses the gateway only to reach enclaves it appraises, and
// that appraisal is part of confidential mode.
func checkGatewayMode(f initFlags, prior *config.Config, base string) error {
	if f.tee != "" || priorIsGateway(prior) {
		return nil
	}
	return fmt.Errorf("%s is a Tinfoil inference gateway, which relays each prompt sealed to a model enclave "+
		"the node appraises itself. That appraisal is part of confidential mode: pass --tee %s",
		base, config.TEEModeDstackTDX)
}

// gatewayReport stands in for the probe against a Tinfoil gateway, which the
// probe cannot interrogate: the gateway answers no model list, and refuses any
// request not sealed to an enclave it relays to. The models are the catalog's
// chat models, by Tinfoil's public list, each with the context window and
// vision the catalog gives and the source its enclave config loads.
//
// Without the list, nothing says which catalog models chat, so the operator
// names them with --models.
//
// A model is offered only if one of its replicas runs on a platform the node
// appraises, since boot refuses a declared model with none.
// carried is the require_model_repos of a gateway block a --from run keeps
// as written: with no --models, only models it already admits are offered,
// or the node would declare a model its own block refuses.
func gatewayReport(ctx context.Context, p *prompter, base string, catalog map[string]gatewayCatalogEntry,
	lk gatewayLookups, models, carried []string) (*probe.Report, error) {
	if lk.listErr != nil && len(models) == 0 {
		return nil, fmt.Errorf("Tinfoil's model list did not answer (%v), and the gateway's catalog does not say "+
			"which of its models are chat models. Name them with --models", lk.listErr)
	}
	rep := &probe.Report{
		Target:       strings.TrimRight(base, "/"),
		ResolvedBase: strings.TrimRight(base, "/"),
		Runtime:      probe.RuntimeUnknown,
		Provider:     "openai_passthrough",
		ProbeMode:    probe.ModePassive,
	}
	for _, id := range models {
		if _, ok := catalog[id]; !ok {
			return nil, fmt.Errorf("--models names %q, which the gateway's catalog does not list", id)
		}
		// %q: the type is Tinfoil's, unvetted, and reaches a terminal.
		if l := lk.listed[id]; lk.listErr == nil && l.Type != "chat" {
			return nil, fmt.Errorf("--models names %q, which Tinfoil's model list does not list as a chat model "+
				"(type %q)", id, l.Type)
		}
	}
	var skipped, notCarried []string
	for _, id := range slices.Sorted(maps.Keys(catalog)) {
		e := catalog[id]
		if len(models) > 0 && !slices.Contains(models, id) {
			continue
		}
		l, onList := lk.listed[id]
		if lk.listErr == nil && (!onList || l.Type != "chat") {
			skipped = append(skipped, id)
			continue
		}
		if carried != nil && !slices.Contains(carried, e.Project) {
			if len(models) > 0 {
				// %q: the project is the gateway's, unvetted, and reaches a terminal.
				return nil, fmt.Errorf("--models names %q, whose project %q the kept require_model_repos does not "+
					"list, so the node would not start; pass --tee to write the block again", id, e.Project)
			}
			notCarried = append(notCarried, id)
			continue
		}
		m := probe.Model{ID: id, ContextWindow: e.Context, InputModalities: []string{"text"}}
		if e.Vision {
			m.InputModalities = append(m.InputModalities, "image")
		}
		if onList {
			m.ToolUse = l.ToolCalling
			if !slices.Contains(l.Endpoints, "/v1/responses") {
				rep.Endpoints.ResponsesMissing = append(rep.Endpoints.ResponsesMissing, id)
			}
		}
		rep.Models = append(rep.Models, m)
	}
	// Model ids and projects are the gateway's, unvetted, and reach a
	// terminal, so every one prints %q.
	if len(skipped) > 0 {
		p.printf("  left out %s: Tinfoil's model list does not list them as chat models\n", quotedList(skipped))
	}
	if len(notCarried) > 0 {
		p.printf("  left out %s: the kept require_model_repos does not list their projects (pass --tee to "+
			"write the block again)\n", quotedList(notCarried))
	}

	type lookup struct {
		src          string
		srcErr       error
		noHosts      bool
		ok, answered bool
	}
	found := make([]lookup, len(rep.Models))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	for i, m := range rep.Models {
		e := catalog[m.ID]
		sample, _ := upstreamattest.GatewayReplicaSample(e.Hosts)
		found[i].noHosts = len(sample) == 0
		sem <- struct{}{}
		wg.Go(func() {
			defer func() { <-sem }()
			found[i].ok, found[i].answered = hasAppraisableReplica(ctx, lk.platform, base, sample)
			found[i].src, found[i].srcErr = enclaveSource(ctx, lk.config, m.ID,
				upstreamattest.TinfoilRouterEntry{Project: e.Project})
		})
	}
	wg.Wait()

	var kept []probe.Model
	var unappraisable, unhosted []string
	for i, m := range rep.Models {
		project := catalog[m.ID].Project
		switch r := found[i]; {
		case r.noHosts:
			if len(models) > 0 {
				return nil, fmt.Errorf("--models names %q, for which the gateway's catalog lists no enclave", m.ID)
			}
			unhosted = append(unhosted, m.ID)
			continue
		case !r.ok && r.answered:
			if len(models) > 0 {
				return nil, fmt.Errorf("--models names %q, none of whose enclaves runs on Intel TDX or on AMD "+
					"Turin firmware at the node's floor, so it would not start", m.ID)
			}
			unappraisable = append(unappraisable, m.ID)
			continue
		case !r.ok:
			p.printf("  %q: could not read which platform its enclaves run on; the node's boot checks it\n", m.ID)
		}
		if err := found[i].srcErr; err != nil {
			p.printf("  %q: no source from %q: %v\n", m.ID, project, err)
		} else {
			m.Source = found[i].src
			p.printf("  %q: source %q, from the enclave config of %q\n", m.ID, m.Source, project)
		}
		kept = append(kept, m)
	}
	if len(unappraisable) > 0 {
		p.printf("  left out %s: no enclave runs on Intel TDX or on AMD Turin firmware at the node's floor\n",
			quotedList(unappraisable))
	}
	if len(unhosted) > 0 {
		p.printf("  left out %s: the gateway's catalog lists no enclave for them\n", quotedList(unhosted))
	}
	rep.Endpoints.ResponsesMissing = slices.DeleteFunc(rep.Endpoints.ResponsesMissing, func(id string) bool {
		return slices.Contains(unappraisable, id) || slices.Contains(unhosted, id)
	})
	rep.Models = kept
	return rep, nil
}

// gatewayLookups are gatewayReport's sources beyond the catalog.
type gatewayLookups struct {
	listed   map[string]tinfoilListedModel
	listErr  error
	config   enclaveConfigFetcher
	platform enclavePlatformFetcher
}
