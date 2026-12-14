/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package upstreamattest

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/TxnLab/zerosignal/go/inject"

	"github.com/TxnLab/zs-node/internal/upstreamattest/ehbp"
)

// TinfoilCatalogPath is the gateway's model catalog, off the host root.
const TinfoilCatalogPath = "/catalog"

// TinfoilCatalogEntry is one model in the gateway's catalog: the registry
// project its replicas run, and where they are. The catalog is the gateway's
// claim and nothing more; each replica's own document says what it runs.
type TinfoilCatalogEntry struct {
	Repo    string   `json:"repo"`
	Project string   `json:"project"`
	Hosts   []string `json:"hosts"`
}

// GatewayEnclave is one model enclave a gateway appraisal admitted.
type GatewayEnclave struct {
	Model string // the gateway catalog's name, which is the node's model id
	Host  string // as the catalog lists it

	// Key is the HPKE key the enclave's report_data commits to, the only
	// key a prompt for Model is ever sealed to on its way to Host.
	Key          *ehbp.PublicKey
	KeysetDigest string
	Release      string // project@revision
	NotAfter     time.Time
	AppraisedAt  time.Time
	// GPUs says what the appraisal admitted the model to run on, for logs:
	// the count, chips, driver and VBIOS.
	GPUs string
}

// gatewayMaxReplicasPerModel bounds the appraisals per model per refresh,
// each of which reads the vendor's collateral. It is set above every
// model's replica count rather than at what a model needs to serve, because
// the gateway picks the replica: it answers a request sealed for any other
// with a 412 naming its choice and takes it nowhere else, and the node seals
// only for a replica it appraised. On 2026-12-10 it sent every gemma4-31b
// conversation to one of 35 replicas, the last in sorted order. The bound
// only stops a catalog from growing a refresh without end.
const gatewayMaxReplicasPerModel = 64

// gatewayAppraisalConcurrency bounds the appraisals in flight at once.
const gatewayAppraisalConcurrency = 8

// gatewayHostForm is a lowercase DNS name with no port. A host is sent to the
// gateway in a header and published in the evidence, so anything else is
// refused rather than escaped.
var gatewayHostForm = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)

// TinfoilGatewayGate is one configured tinfoil-gateway/v1 upstream. Run
// appraises the model enclaves behind the gateway itself, for boot and every
// lease refresh, rather than trust the router's choice of replica.
//
// The gateway is no enclave and is not appraised: it relays our nonce to a
// replica and the replica's document back, and every prompt is sealed to a
// key one of those documents attests, so the gateway carries ciphertext.
type TinfoilGatewayGate struct {
	Client         *Client
	Policy         TinfoilPolicy
	DeclaredModels []string

	// KeepFor is how long a replica the gateway stops relaying may stand on
	// its last appraisal: the lease's own staleness bound, 8 × the refresh
	// interval (2h when zero). Without it the other replicas' passes would
	// keep the lease fresh while this one rode its 24h verdict unchecked.
	KeepFor time.Duration

	// Log hears about models that lose every replica after boot. Run
	// succeeds then, so nothing else would report the refusal.
	Log *slog.Logger

	// nonce and appraise are test seams; nil means Nonce and
	// AppraiseTinfoilReplica.
	nonce    func() (string, error)
	appraise func(ctx context.Context, doc *TinfoilDocument, nonceHex, project string, pol TinfoilPolicy, now time.Time) (*Verdict, error)

	mu sync.Mutex
	// admitted is the last set Run returned, keyed by model and host. A
	// replica the gateway could not reach on a refresh keeps its place
	// until its own verdict expires, as a lease does through an outage.
	admitted map[[2]string]GatewayEnclave
	// booted is set by the first Run to pass. That one requires a replica
	// for every declared model; later ones require one for some model.
	booted bool
}

// gatewayAppraisal is one replica's outcome.
type gatewayAppraisal struct {
	model, host string
	enclave     GatewayEnclave
	err         error
}

// Run fetches the catalog and appraises each declared model's replicas.
//
// A model whose replicas all fail is refused at boot, naming the model. After
// boot it drops out of the verdict, so requests for it are refused while the
// other models serve: one model's replicas going stale is no evidence against
// another's. Run fails after boot only when no replica of any model is left,
// as an outage when nothing refused.
func (g *TinfoilGatewayGate) Run(ctx context.Context, now time.Time) (*Verdict, error) {
	if len(g.DeclaredModels) == 0 {
		return nil, errors.New("upstreamattest: no declared models to gate; " +
			"an upstream verifier over an empty catalog asserts nothing")
	}
	catalog, err := g.Client.FetchTinfoilCatalog(ctx)
	if err != nil {
		return nil, err
	}

	var (
		perModel = map[string][]string{}
		project  = map[string]string{}
		reasons  = map[string][]string{}
	)
	models := slices.Compact(slices.Sorted(slices.Values(g.DeclaredModels)))
	for _, m := range models {
		e, ok := catalog[m]
		switch {
		case !ok:
			reasons[m] = append(reasons[m], "the gateway's catalog does not list it")
			continue
		case !slices.Contains(g.Policy.ModelRepos, e.Project):
			reasons[m] = append(reasons[m], fmt.Sprintf("the catalog serves it from %q, which is not in require_model_repos", e.Project))
			continue
		}
		project[m] = e.Project
		var bad []string
		perModel[m], bad = GatewayReplicaSample(e.Hosts)
		for _, h := range bad {
			reasons[m] = append(reasons[m], fmt.Sprintf("the catalog lists a host %q that is not a DNS name", h))
		}
	}
	jobs := interleaveReplicas(models, perModel)

	sem := make(chan struct{}, gatewayAppraisalConcurrency)
	var wg sync.WaitGroup
	for i := range jobs {
		wg.Go(func() {
			sem <- struct{}{}
			defer func() { <-sem }()
			j := &jobs[i]
			j.enclave, j.err = g.appraiseOne(ctx, j.model, j.host, project[j.model], now)
		})
	}
	wg.Wait()

	g.mu.Lock()
	defer g.mu.Unlock()
	keepFor := g.KeepFor
	if keepFor <= 0 {
		keepFor = LeaseStaleAfter(15 * time.Minute)
	}
	// An enclave whose verdict ends inside the lease's renewal margin is not
	// admitted: the lease would renew at once, find it again, and spin.
	usable := func(e GatewayEnclave) bool { return now.Before(e.NotAfter.Add(-leaseExpiryMargin)) }

	next := map[[2]string]GatewayEnclave{}
	refused := false
	for _, j := range jobs {
		k := [2]string{j.model, j.host}
		switch {
		case j.err == nil && usable(j.enclave):
			next[k] = j.enclave
		case j.err == nil:
			refused = true
			reasons[j.model] = append(reasons[j.model], fmt.Sprintf("%s: its appraisal expires at %s, within the lease's renewal margin", j.host, j.enclave.NotAfter.Format(time.RFC3339)))
		case unreachable(j.err):
			if prev, ok := g.admitted[k]; ok && usable(prev) && now.Sub(prev.AppraisedAt) <= keepFor {
				next[k] = prev
			}
			reasons[j.model] = append(reasons[j.model], fmt.Sprintf("%s: %v", j.host, j.err))
		default:
			refused = true
			reasons[j.model] = append(reasons[j.model], fmt.Sprintf("%s: %v", j.host, j.err))
		}
	}

	served := map[string]bool{}
	for k := range next {
		served[k[0]] = true
	}
	var missing []string
	for _, m := range g.DeclaredModels {
		if !served[m] && !slices.Contains(missing, m) {
			missing = append(missing, m)
		}
	}
	slices.Sort(missing)
	if len(missing) > 0 && (!g.booted || len(next) == 0) {
		var b strings.Builder
		for _, m := range missing {
			fmt.Fprintf(&b, "; %s: ", m)
			if len(reasons[m]) == 0 {
				b.WriteString("the catalog lists no host for it")
			} else {
				b.WriteString(strings.Join(reasons[m], "; "))
			}
		}
		msg := "no attested enclave serves " + strings.Join(missing, ", ") + b.String()
		if !refused && len(next) == 0 {
			return nil, fmt.Errorf("%w: %s", ErrUpstreamUnreachable, msg)
		}
		return nil, errors.New("upstreamattest: " + msg)
	}

	v, err := gatewayVerdict(next, now)
	if err != nil {
		return nil, err
	}
	if g.Log != nil {
		wasServed := map[string]bool{}
		for k := range g.admitted {
			wasServed[k[0]] = true
		}
		for _, m := range missing {
			if wasServed[m] {
				g.Log.Warn("tinfoil gateway: a model lost every attested enclave and is withdrawn until one passes again",
					slog.String("model", m), slog.String("reasons", strings.Join(reasons[m], "; ")))
			}
		}
	}
	g.admitted, g.booted = next, true
	return v, nil
}

// GatewayReplicaSample is which of a model's catalog hosts the gate
// appraises: the DNS names among them, sorted and deduplicated, up to
// gatewayMaxReplicasPerModel. bad are the hosts that are not DNS names.
// zs-node init asks the same hosts which platform they run on, so the model
// it offers is one boot can admit.
func GatewayReplicaSample(hosts []string) (sample, bad []string) {
	for _, h := range slices.Compact(slices.Sorted(slices.Values(hosts))) {
		if !gatewayHostForm.MatchString(h) {
			bad = append(bad, h)
			continue
		}
		if len(sample) < gatewayMaxReplicasPerModel {
			sample = append(sample, h)
		}
	}
	return sample, bad
}

// interleaveReplicas orders the appraisals round-robin across models, so a
// refresh that runs out of time has reached every model's first replica
// rather than every replica of the models that sort first.
func interleaveReplicas(models []string, perModel map[string][]string) []gatewayAppraisal {
	var jobs []gatewayAppraisal
	for i := range gatewayMaxReplicasPerModel {
		for _, m := range models {
			if i < len(perModel[m]) {
				jobs = append(jobs, gatewayAppraisal{model: m, host: perModel[m][i]})
			}
		}
	}
	return jobs
}

// appraiseOne fetches one replica's document through the gateway with a
// fresh nonce and appraises it under project.
func (g *TinfoilGatewayGate) appraiseOne(ctx context.Context, model, host, project string, now time.Time) (GatewayEnclave, error) {
	newNonce, appraise := g.nonce, g.appraise
	if newNonce == nil {
		newNonce = Nonce
	}
	if appraise == nil {
		appraise = AppraiseTinfoilReplica
	}
	nonce, err := newNonce()
	if err != nil {
		return GatewayEnclave{}, err
	}
	doc, err := g.Client.FetchTinfoilEnclaveAttestation(ctx, nonce, host)
	if err != nil {
		return GatewayEnclave{}, err
	}
	if doc.Challenge.Nonce != nonce {
		return GatewayEnclave{}, errors.New("upstreamattest: tinfoil document answers another nonce")
	}
	v, err := appraise(ctx, doc, nonce, project, g.Policy, now)
	if err != nil {
		return GatewayEnclave{}, err
	}
	if v.HPKEKey == nil {
		return GatewayEnclave{}, errors.New("upstreamattest: tinfoil replica attests no HPKE key")
	}
	return GatewayEnclave{
		Model: model, Host: host, Key: v.HPKEKey,
		KeysetDigest: v.KeysetDigest, Release: v.RepoCommit, NotAfter: v.NotAfter, AppraisedAt: now,
		GPUs: fmt.Sprintf("%s×%s driver %s VBIOS %s", v.Measurements["gpus"], v.Measurements["gpu_arch"], v.Measurements["gpu_driver"], v.Measurements["gpu_vbios"]),
	}, nil
}

// gatewayVerdict is the lease's view of an admitted set: the earliest
// enclave's expiry, so the lease never outlives a member it lists.
func gatewayVerdict(set map[[2]string]GatewayEnclave, now time.Time) (*Verdict, error) {
	enclaves := make([]GatewayEnclave, 0, len(set))
	for _, e := range set {
		enclaves = append(enclaves, e)
	}
	slices.SortFunc(enclaves, func(a, b GatewayEnclave) int {
		return cmp.Or(strings.Compare(a.Model, b.Model), strings.Compare(a.Host, b.Host))
	})
	pub := make([]inject.UpstreamEnclave, len(enclaves))
	notAfter := enclaves[0].NotAfter
	var releases []string
	for i, e := range enclaves {
		pub[i] = inject.UpstreamEnclave{Model: e.Model, Host: e.Host, KeysetDigest: e.KeysetDigest}
		notAfter = minTime(notAfter, e.NotAfter)
		releases = append(releases, e.Release)
	}
	digest, err := inject.TinfoilGatewayKeysetDigest(pub)
	if err != nil {
		return nil, fmt.Errorf("upstreamattest: %w", err)
	}
	return &Verdict{
		KeysetDigest: digest,
		Enclaves:     enclaves,
		NotAfter:     notAfter,
		RepoCommit:   strings.Join(slices.Compact(slices.Sorted(slices.Values(releases))), ","),
		VerifiedAt:   now,
	}, nil
}

// PublishedEnclaves is the verdict's enclaves in the evidence bundle's form.
func (v *Verdict) PublishedEnclaves() []inject.UpstreamEnclave {
	if len(v.Enclaves) == 0 {
		return nil
	}
	out := make([]inject.UpstreamEnclave, len(v.Enclaves))
	for i, e := range v.Enclaves {
		out[i] = inject.UpstreamEnclave{Model: e.Model, Host: e.Host, KeysetDigest: e.KeysetDigest}
	}
	return out
}

// enclavesFor is the verdict's live enclaves for model.
func (v *Verdict) enclavesFor(model string, now time.Time) []GatewayEnclave {
	var out []GatewayEnclave
	for _, e := range v.Enclaves {
		if e.Model == model && now.Before(e.NotAfter) {
			out = append(out, e)
		}
	}
	return out
}

// TinfoilGatewayAttestor is tinfoil-gateway/v1's per-request half. It is
// TinfoilAttestor's, with one more check before a prompt leaves: that some
// admitted enclave serves the request's model. A model can lose its replicas
// on a refresh while the lease holds for the rest.
type TinfoilGatewayAttestor struct{ *TinfoilAttestor }

// NewTinfoilGatewayAttestor wires the per-request half to a live lease.
func NewTinfoilGatewayAttestor(l *Lease) *TinfoilGatewayAttestor {
	return &TinfoilGatewayAttestor{NewTinfoilAttestor(l)}
}

// PinRequest refuses a model no admitted enclave serves, then sets the
// payer's cache secret, which the gateway transport turns into the enclave's
// cache salt.
func (a *TinfoilGatewayAttestor) PinRequest(payer string, body []byte) ([]byte, error) {
	var head struct {
		Model string `json:"model"`
	}
	_ = json.Unmarshal(body, &head) // TinfoilAttestor.PinRequest refuses a non-object
	v, err := a.lease.Verdict()
	if err != nil {
		return nil, err
	}
	if len(v.enclavesFor(head.Model, a.now())) == 0 {
		return nil, fmt.Errorf("%w: no attested enclave serves %q", ErrNoLease, head.Model)
	}
	return a.TinfoilAttestor.PinRequest(payer, body)
}

// FetchTinfoilCatalog reads the gateway's model catalog. Unpinned: the gateway
// is no enclave and has no attested key to pin, and nothing in the catalog is
// trusted beyond which hosts to ask.
func (c *Client) FetchTinfoilCatalog(ctx context.Context) (map[string]TinfoilCatalogEntry, error) {
	var m map[string]TinfoilCatalogEntry
	if err := c.getJSONUnpinned(ctx, c.hostRoot+TinfoilCatalogPath, TinfoilCatalogPath, &m); err != nil {
		return nil, err
	}
	return m, nil
}

// FetchTinfoilEnclaveAttestation retrieves one replica's document, relayed by
// the gateway and bound to nonce. Unpinned, as FetchTinfoilAttestation is: our
// nonce and the vendor's signature are what bind it.
func (c *Client) FetchTinfoilEnclaveAttestation(ctx context.Context, nonceHex, host string) (*TinfoilDocument, error) {
	var d TinfoilDocument
	q := url.Values{"nonce": []string{nonceHex}, "enclave": []string{host}}
	if err := c.getJSONUnpinned(ctx, c.hostRoot+TinfoilAttestationPath+"?"+q.Encode(), TinfoilAttestationPath, &d); err != nil {
		return nil, err
	}
	return &d, nil
}
