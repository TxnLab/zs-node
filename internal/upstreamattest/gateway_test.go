/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package upstreamattest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TxnLab/zerosignal/go/inject"

	"github.com/TxnLab/zs-node/internal/upstreamattest/ehbp/ehbptest"
)

var gatewayNow = time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

// fakeGateway is Tinfoil's inference gateway as tinfoil-go v0.18.1 speaks to
// it: a catalog, replica documents relayed for the enclave= named, and sealed
// requests relayed to the enclave X-Tinfoil-Seal names.
type fakeGateway struct {
	mu sync.Mutex

	catalog    map[string]TinfoilCatalogEntry
	docStatus  map[string]int  // a host's document answers this status
	wrongNonce map[string]bool // a host's document answers another nonce
	enclaves   map[string]*ehbptest.Enclave

	// plain answers a sealed request in the gateway's own name when it
	// returns a status: the request never reaches an enclave.
	plain func(r *http.Request, host string) (int, http.Header, string)
	// infer is the enclave's answer; nil streams one chunk and [DONE].
	infer func(w http.ResponseWriter, r *http.Request, host string, x *ehbptest.Exchange)

	docFetches []url2
	relayed    []relayed
}

type url2 struct{ enclave, nonce string }

type relayed struct {
	host   string
	header http.Header
	wire   []byte // as it crossed the gateway
	plain  []byte // as the enclave read it
}

func newFakeGateway(t *testing.T) (*fakeGateway, *httptest.Server, *Client) {
	t.Helper()
	f := &fakeGateway{
		catalog:    map[string]TinfoilCatalogEntry{},
		docStatus:  map[string]int{},
		wrongNonce: map[string]bool{},
		enclaves:   map[string]*ehbptest.Enclave{},
	}
	srv := httptest.NewTLSServer(f)
	t.Cleanup(srv.Close)
	c, err := NewClient(srv.URL+"/v1", "test-key")
	if err != nil {
		t.Fatal(err)
	}
	c.unpinned = srv.Client()
	return f, srv, c
}

// add lists host under model and gives it an enclave key.
func (f *fakeGateway) add(t *testing.T, model, project string, hosts ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	e := f.catalog[model]
	e.Project = project
	for _, h := range hosts {
		e.Hosts = append(e.Hosts, h)
		if f.enclaves[h] == nil {
			f.enclaves[h] = ehbptest.New(t)
		}
	}
	f.catalog[model] = e
}

func (f *fakeGateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case TinfoilCatalogPath:
		f.mu.Lock()
		raw, _ := json.Marshal(f.catalog)
		f.mu.Unlock()
		w.Write(raw)
		return
	case TinfoilAttestationPath:
		host, nonce := r.URL.Query().Get("enclave"), r.URL.Query().Get("nonce")
		f.mu.Lock()
		f.docFetches = append(f.docFetches, url2{host, nonce})
		status, wrong := f.docStatus[host], f.wrongNonce[host]
		f.mu.Unlock()
		if status != 0 {
			w.WriteHeader(status)
			return
		}
		var d TinfoilDocument
		// The appraisal seam reads which replica this is from Format.
		d.Format = "host:" + host
		d.Challenge.Nonce = nonce
		if wrong {
			d.Challenge.Nonce = strings.Repeat("0", 64)
		}
		raw, _ := json.Marshal(d)
		w.Write(raw)
		return
	}
	host := r.Header.Get(headerTinfoilSeal)
	wire, _ := io.ReadAll(r.Body)
	r.Body = io.NopCloser(strings.NewReader(string(wire)))
	if f.plain != nil {
		if status, h, body := f.plain(r, host); status != 0 {
			for k, v := range h {
				w.Header()[k] = v
			}
			w.WriteHeader(status)
			io.WriteString(w, body)
			f.record(relayed{host: host, header: r.Header.Clone(), wire: wire})
			return
		}
	}
	f.mu.Lock()
	e := f.enclaves[host]
	f.mu.Unlock()
	if e == nil {
		http.Error(w, "no such enclave", http.StatusBadGateway)
		return
	}
	x, err := e.Open(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	f.record(relayed{host: host, header: r.Header.Clone(), wire: wire, plain: x.Plain})
	if f.infer != nil {
		f.infer(w, r, host, x)
		return
	}
	x.Reply(w, http.StatusOK, "text/event-stream", []byte("data: {\"choices\":[]}\n\n"), []byte("data: [DONE]\n\n"))
}

func (f *fakeGateway) record(r relayed) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.relayed = append(f.relayed, r)
}

// appraisal is the gate's appraise seam: each host passes with its enclave's
// key unless refuse names it.
type appraisal struct {
	f        *fakeGateway
	refuse   map[string]error
	notAfter map[string]time.Time
	noKey    map[string]bool // the appraisal passes but attests no HPKE key
}

func (a *appraisal) run(_ context.Context, doc *TinfoilDocument, nonceHex, project string, _ TinfoilPolicy, now time.Time) (*Verdict, error) {
	host := strings.TrimPrefix(doc.Format, "host:")
	if doc.Challenge.Nonce != nonceHex {
		// Worded apart from the gate's own check, which a test asserts on.
		return nil, errors.New("SEAM: challenge mismatch")
	}
	if err := a.refuse[host]; err != nil {
		return nil, err
	}
	sum := sha256.Sum256([]byte(host))
	na := now.Add(tinfoilVerdictLifetime)
	if t, ok := a.notAfter[host]; ok {
		na = t
	}
	a.f.mu.Lock()
	key := a.f.enclaves[host].Key
	a.f.mu.Unlock()
	if a.noKey[host] {
		key = nil
	}
	return &Verdict{
		HPKEKey: key, KeysetDigest: "sha256:" + hex.EncodeToString(sum[:]),
		NotAfter: na, RepoCommit: project + "@v1", VerifiedAt: now,
	}, nil
}

func newGatewayGate(c *Client, f *fakeGateway, repos []string, models ...string) (*TinfoilGatewayGate, *appraisal) {
	a := &appraisal{f: f, refuse: map[string]error{}, notAfter: map[string]time.Time{}, noKey: map[string]bool{}}
	return &TinfoilGatewayGate{
		Client: c, Policy: TinfoilPolicy{ModelRepos: repos}, DeclaredModels: models,
		appraise: a.run,
	}, a
}

func TestTinfoilGatewayGate_AdmitsEachDeclaredModelsReplicas(t *testing.T) {
	f, _, c := newFakeGateway(t)
	f.add(t, "glm-5-3", "tinfoil-inference/glm-5-3", "inf2.tinfoil.example", "inf1.tinfoil.example")
	f.add(t, "gpt-oss-120b", "tinfoil-inference/gpt-oss-120b", "inf9.tinfoil.example")
	f.add(t, "undeclared", "tinfoil-inference/undeclared", "inf5.tinfoil.example")
	g, a := newGatewayGate(c, f, []string{"tinfoil-inference/glm-5-3", "tinfoil-inference/gpt-oss-120b"}, "gpt-oss-120b", "glm-5-3")
	early := gatewayNow.Add(time.Hour)
	a.notAfter["inf2.tinfoil.example"] = early

	v, err := g.Run(t.Context(), gatewayNow)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range v.Enclaves {
		got = append(got, e.Model+" "+e.Host)
		if e.Key != f.enclaves[e.Host].Key {
			t.Errorf("%s: the enclave's key is not the one its appraisal attested", e.Host)
		}
	}
	want := []string{"glm-5-3 inf1.tinfoil.example", "glm-5-3 inf2.tinfoil.example", "gpt-oss-120b inf9.tinfoil.example"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("enclaves = %v, want %v (the undeclared model's replica is not appraised)", got, want)
	}
	digest, err := inject.TinfoilGatewayKeysetDigest(v.PublishedEnclaves())
	if err != nil || v.KeysetDigest != digest {
		t.Fatalf("keyset digest = %q, want %q (%v)", v.KeysetDigest, digest, err)
	}
	if !v.NotAfter.Equal(early) {
		t.Fatalf("NotAfter = %s, want the earliest enclave's %s", v.NotAfter, early)
	}
	// One document per replica, each fetched with a nonce of its own.
	nonces := map[string]bool{}
	for _, d := range f.docFetches {
		if d.enclave == "inf5.tinfoil.example" {
			t.Error("fetched an undeclared model's replica")
		}
		if nonces[d.nonce] {
			t.Errorf("nonce %s was sent twice", d.nonce)
		}
		nonces[d.nonce] = true
	}
	if len(f.docFetches) != 3 {
		t.Fatalf("fetched %d documents, want 3", len(f.docFetches))
	}
}

func TestTinfoilGatewayGate_BootRefusesAModelWithNoAdmittedReplica(t *testing.T) {
	const project = "tinfoil-inference/glm-5-3"
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, f *fakeGateway, a *appraisal)
		want  string
	}{
		{"absent from the catalog", func(t *testing.T, f *fakeGateway, a *appraisal) {}, "does not list it"},
		{"another project", func(t *testing.T, f *fakeGateway, a *appraisal) {
			f.add(t, "glm-5-3", "tinfoil-inference/other", "inf1.tinfoil.example")
		}, "not in require_model_repos"},
		{"no hosts", func(t *testing.T, f *fakeGateway, a *appraisal) {
			f.add(t, "glm-5-3", project)
		}, "lists no host"},
		{"every replica refused", func(t *testing.T, f *fakeGateway, a *appraisal) {
			f.add(t, "glm-5-3", project, "inf1.tinfoil.example")
			a.refuse["inf1.tinfoil.example"] = errors.New("measurement mismatch")
		}, "measurement mismatch"},
		{"every replica on an unsupported platform", func(t *testing.T, f *fakeGateway, a *appraisal) {
			f.add(t, "glm-5-3", project, "inf1.tinfoil.example")
			a.refuse["inf1.tinfoil.example"] = fmt.Errorf("%w: turin", ErrTinfoilPlatformUnsupported)
		}, "turin"},
		{"a document answering another nonce", func(t *testing.T, f *fakeGateway, a *appraisal) {
			f.add(t, "glm-5-3", project, "inf1.tinfoil.example")
			f.wrongNonce["inf1.tinfoil.example"] = true
		}, "another nonce"},
		// Whatever the appraiser, an enclave with no key to seal to is not
		// admitted: the transport would have nothing to seal a prompt to.
		{"a replica attesting no HPKE key", func(t *testing.T, f *fakeGateway, a *appraisal) {
			f.add(t, "glm-5-3", project, "inf1.tinfoil.example")
			a.noKey["inf1.tinfoil.example"] = true
		}, "HPKE"},
		{"a host that is not a DNS name", func(t *testing.T, f *fakeGateway, a *appraisal) {
			f.add(t, "glm-5-3", project, "inf1.tinfoil.example:8443")
		}, "not a DNS name"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, _, c := newFakeGateway(t)
			f.add(t, "gpt-oss-120b", "tinfoil-inference/gpt-oss-120b", "inf9.tinfoil.example")
			g, a := newGatewayGate(c, f, []string{project, "tinfoil-inference/gpt-oss-120b"}, "glm-5-3", "gpt-oss-120b")
			tc.setup(t, f, a)
			_, err := g.Run(t.Context(), gatewayNow)
			if err == nil {
				t.Fatal("boot passed with a declared model no enclave serves")
			}
			if !strings.Contains(err.Error(), "glm-5-3") || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want it to name glm-5-3 and %q", err, tc.want)
			}
			if errors.Is(err, ErrUpstreamUnreachable) {
				t.Fatalf("a refusal classified as an outage: %v", err)
			}
		})
	}
}

func TestTinfoilGatewayGate_AfterBootAModelDropsOutAlone(t *testing.T) {
	f, _, c := newFakeGateway(t)
	f.add(t, "glm-5-3", "tinfoil-inference/glm-5-3", "inf1.tinfoil.example")
	f.add(t, "gpt-oss-120b", "tinfoil-inference/gpt-oss-120b", "inf9.tinfoil.example")
	g, a := newGatewayGate(c, f, []string{"tinfoil-inference/glm-5-3", "tinfoil-inference/gpt-oss-120b"}, "glm-5-3", "gpt-oss-120b")
	if _, err := g.Run(t.Context(), gatewayNow); err != nil {
		t.Fatal(err)
	}
	a.refuse["inf1.tinfoil.example"] = errors.New("stale approval")
	v, err := g.Run(t.Context(), gatewayNow.Add(15*time.Minute))
	if err != nil {
		t.Fatalf("one model's refusal failed the refresh for the other: %v", err)
	}
	if len(v.Enclaves) != 1 || v.Enclaves[0].Model != "gpt-oss-120b" {
		t.Fatalf("enclaves = %+v, want gpt-oss-120b's alone", v.Enclaves)
	}
	if len(v.enclavesFor("glm-5-3", gatewayNow)) != 0 {
		t.Fatal("the refused model still has an enclave")
	}
}

// The refresh succeeds when one model drops out, so the gate's own log line
// is the only report of the strongest signal it produces.
func TestTinfoilGatewayGate_LogsAModelThatDropsOut(t *testing.T) {
	f, _, c := newFakeGateway(t)
	f.add(t, "glm-5-3", "tinfoil-inference/glm-5-3", "inf1.tinfoil.example")
	f.add(t, "gpt-oss-120b", "tinfoil-inference/gpt-oss-120b", "inf9.tinfoil.example")
	g, a := newGatewayGate(c, f, []string{"tinfoil-inference/glm-5-3", "tinfoil-inference/gpt-oss-120b"}, "glm-5-3", "gpt-oss-120b")
	var buf bytes.Buffer
	g.Log = slog.New(slog.NewTextHandler(&buf, nil))
	if _, err := g.Run(t.Context(), gatewayNow); err != nil {
		t.Fatal(err)
	}
	if buf.Len() != 0 {
		t.Fatalf("logged on a clean boot: %s", buf.String())
	}
	a.refuse["inf1.tinfoil.example"] = errors.New("stale approval")
	if _, err := g.Run(t.Context(), gatewayNow); err != nil {
		t.Fatal(err)
	}
	if out := buf.String(); !strings.Contains(out, "level=WARN") || !strings.Contains(out, "glm-5-3") || !strings.Contains(out, "stale approval") {
		t.Fatalf("log = %q, want a WARN naming the model and why", out)
	}
	buf.Reset()
	if _, err := g.Run(t.Context(), gatewayNow); err != nil {
		t.Fatal(err)
	}
	if buf.Len() != 0 {
		t.Fatalf("logged the same drop twice: %s", buf.String())
	}
}

func TestInterleaveReplicas_ReachesEveryModelFirst(t *testing.T) {
	got := interleaveReplicas([]string{"a", "b", "c"}, map[string][]string{
		"a": {"a1", "a2", "a3"}, "b": {"b1"}, "c": {"c1", "c2"},
	})
	var hosts []string
	for _, j := range got {
		hosts = append(hosts, j.host)
	}
	if want := "[a1 b1 c1 a2 c2 a3]"; fmt.Sprint(hosts) != want {
		t.Fatalf("order = %v, want %s", hosts, want)
	}
}

func TestTinfoilGatewayGate_AnUnreachableReplicaKeepsItsPlaceUntilItExpires(t *testing.T) {
	f, _, c := newFakeGateway(t)
	f.add(t, "glm-5-3", "tinfoil-inference/glm-5-3", "inf1.tinfoil.example", "inf2.tinfoil.example")
	g, a := newGatewayGate(c, f, []string{"tinfoil-inference/glm-5-3"}, "glm-5-3")
	expiry := gatewayNow.Add(2 * time.Hour)
	a.notAfter["inf2.tinfoil.example"] = expiry
	if _, err := g.Run(t.Context(), gatewayNow); err != nil {
		t.Fatal(err)
	}

	f.docStatus["inf2.tinfoil.example"] = http.StatusServiceUnavailable
	v, err := g.Run(t.Context(), gatewayNow.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if len(v.Enclaves) != 2 || !v.NotAfter.Equal(expiry) {
		t.Fatalf("enclaves = %d, NotAfter = %s: an outage dropped the replica or moved its expiry", len(v.Enclaves), v.NotAfter)
	}

	v, err = g.Run(t.Context(), expiry)
	if err != nil {
		t.Fatal(err)
	}
	if len(v.Enclaves) != 1 || v.Enclaves[0].Host != "inf1.tinfoil.example" {
		t.Fatalf("enclaves = %+v: a replica outlived its own verdict", v.Enclaves)
	}

	// A refusal is evidence, and drops the replica at once.
	f.docStatus["inf2.tinfoil.example"] = 0
	if _, err := g.Run(t.Context(), expiry); err != nil {
		t.Fatal(err)
	}
	a.refuse["inf2.tinfoil.example"] = errors.New("refused")
	f.docStatus["inf1.tinfoil.example"] = http.StatusServiceUnavailable
	v, err = g.Run(t.Context(), expiry.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if len(v.Enclaves) != 1 || v.Enclaves[0].Host != "inf1.tinfoil.example" {
		t.Fatalf("enclaves = %+v, want the unreachable replica kept and the refused one dropped", v.Enclaves)
	}
}

// A replica the gateway stops relaying stands on its last appraisal only as
// long as a lease would: the other replicas' passes keep the lease fresh, so
// nothing else bounds it.
func TestTinfoilGatewayGate_AKeptReplicaIsHeldToTheLeasesStaleness(t *testing.T) {
	f, _, c := newFakeGateway(t)
	f.add(t, "glm-5-3", "tinfoil-inference/glm-5-3", "inf1.tinfoil.example", "inf2.tinfoil.example")
	g, _ := newGatewayGate(c, f, []string{"tinfoil-inference/glm-5-3"}, "glm-5-3")
	g.KeepFor = 30 * time.Minute
	if _, err := g.Run(t.Context(), gatewayNow); err != nil {
		t.Fatal(err)
	}
	f.docStatus["inf2.tinfoil.example"] = http.StatusServiceUnavailable
	for _, tc := range []struct {
		at   time.Duration
		want int
	}{{20 * time.Minute, 2}, {30 * time.Minute, 2}, {31 * time.Minute, 1}} {
		v, err := g.Run(t.Context(), gatewayNow.Add(tc.at))
		if err != nil {
			t.Fatal(err)
		}
		if len(v.Enclaves) != tc.want {
			t.Fatalf("at +%s: %d enclaves, want %d", tc.at, len(v.Enclaves), tc.want)
		}
	}
	// Unset, it is the lease's default bound: 8 × 15m.
	g.KeepFor = 0
	f.docStatus["inf2.tinfoil.example"] = 0
	if _, err := g.Run(t.Context(), gatewayNow); err != nil {
		t.Fatal(err)
	}
	f.docStatus["inf2.tinfoil.example"] = http.StatusServiceUnavailable
	if v, _ := g.Run(t.Context(), gatewayNow.Add(2*time.Hour)); len(v.Enclaves) != 2 {
		t.Fatal("dropped a kept replica inside the default bound")
	}
	if v, _ := g.Run(t.Context(), gatewayNow.Add(2*time.Hour+time.Second)); len(v.Enclaves) != 1 {
		t.Fatal("kept a replica past the default bound")
	}
}

// An enclave whose verdict ends inside the lease's renewal margin would set
// the lease's expiry where the lease renews at once: every refresh would find
// it again and the lease would spin at its floor.
func TestTinfoilGatewayGate_NothingExpiringInsideTheRenewalMarginIsAdmitted(t *testing.T) {
	f, _, c := newFakeGateway(t)
	f.add(t, "glm-5-3", "tinfoil-inference/glm-5-3", "inf1.tinfoil.example", "inf2.tinfoil.example")
	g, a := newGatewayGate(c, f, []string{"tinfoil-inference/glm-5-3"}, "glm-5-3")
	a.notAfter["inf2.tinfoil.example"] = gatewayNow.Add(leaseExpiryMargin)
	v, err := g.Run(t.Context(), gatewayNow)
	if err != nil {
		t.Fatal(err)
	}
	if len(v.Enclaves) != 1 || v.Enclaves[0].Host != "inf1.tinfoil.example" {
		t.Fatalf("enclaves = %+v", v.Enclaves)
	}
	a.notAfter["inf2.tinfoil.example"] = gatewayNow.Add(leaseExpiryMargin + time.Second)
	if v, err = g.Run(t.Context(), gatewayNow); err != nil || len(v.Enclaves) != 2 {
		t.Fatalf("an enclave just outside the margin was not admitted: %v", err)
	}

	// Kept through an outage, it leaves once it enters the margin.
	f.docStatus["inf2.tinfoil.example"] = http.StatusServiceUnavailable
	if v, _ = g.Run(t.Context(), gatewayNow.Add(time.Second)); len(v.Enclaves) != 1 {
		t.Fatalf("kept an enclave inside the renewal margin: %+v", v.Enclaves)
	}

	// And under the lease the expiry it sets is one the lease can renew
	// before: the refresh is scheduled ahead, not at the floor.
	l := NewLease(g, v, 15*time.Minute, nil)
	l.now = func() time.Time { return gatewayNow.Add(time.Second) }
	if d := l.nextSleep(); d <= leaseFloor {
		t.Fatalf("the lease renews in %s, at its floor", d)
	}
}

func TestTinfoilGatewayGate_AfterBootNothingLeft(t *testing.T) {
	setup := func(t *testing.T) (*fakeGateway, *TinfoilGatewayGate, *appraisal) {
		f, _, c := newFakeGateway(t)
		f.add(t, "glm-5-3", "tinfoil-inference/glm-5-3", "inf1.tinfoil.example")
		g, a := newGatewayGate(c, f, []string{"tinfoil-inference/glm-5-3"}, "glm-5-3")
		a.notAfter["inf1.tinfoil.example"] = gatewayNow.Add(time.Hour)
		if _, err := g.Run(t.Context(), gatewayNow); err != nil {
			t.Fatal(err)
		}
		return f, g, a
	}
	t.Run("refused is a refusal", func(t *testing.T) {
		_, g, a := setup(t)
		a.refuse["inf1.tinfoil.example"] = errors.New("refused")
		_, err := g.Run(t.Context(), gatewayNow)
		if err == nil || errors.Is(err, ErrUpstreamUnreachable) {
			t.Fatalf("err = %v, want a refusal the lease revokes on", err)
		}
	})
	// A replica moved onto a platform the node cannot appraise is no outage:
	// riding the old verdict would keep sealing to a key it can no longer
	// vouch for.
	t.Run("an unsupported platform is a refusal", func(t *testing.T) {
		_, g, a := setup(t)
		a.refuse["inf1.tinfoil.example"] = fmt.Errorf("%w: turin", ErrTinfoilPlatformUnsupported)
		_, err := g.Run(t.Context(), gatewayNow)
		if err == nil || errors.Is(err, ErrUpstreamUnreachable) {
			t.Fatalf("err = %v, want a refusal the lease revokes on", err)
		}
	})
	// A rate limit says the gateway would not answer now, not that the
	// document is gone; a refresh's fan-out invites one.
	for _, status := range []int{http.StatusTooManyRequests, http.StatusRequestTimeout} {
		t.Run(fmt.Sprintf("a %d is an outage", status), func(t *testing.T) {
			f, g, _ := setup(t)
			f.docStatus["inf1.tinfoil.example"] = status
			_, err := g.Run(t.Context(), gatewayNow.Add(2*time.Hour))
			if !errors.Is(err, ErrUpstreamUnreachable) {
				t.Fatalf("err = %v, want an outage", err)
			}
		})
	}
	t.Run("a 404 is a refusal", func(t *testing.T) {
		f, g, _ := setup(t)
		f.docStatus["inf1.tinfoil.example"] = http.StatusNotFound
		_, err := g.Run(t.Context(), gatewayNow)
		if err == nil || errors.Is(err, ErrUpstreamUnreachable) {
			t.Fatalf("err = %v, want a refusal", err)
		}
	})
	t.Run("unreachable past expiry is an outage", func(t *testing.T) {
		f, g, _ := setup(t)
		f.docStatus["inf1.tinfoil.example"] = http.StatusBadGateway
		_, err := g.Run(t.Context(), gatewayNow.Add(2*time.Hour))
		if !errors.Is(err, ErrUpstreamUnreachable) {
			t.Fatalf("err = %v, want an outage the lease rides out", err)
		}
	})
	t.Run("the catalog unreachable is an outage", func(t *testing.T) {
		_, g, _ := setup(t)
		g.Client.hostRoot = "https://127.0.0.1:1"
		_, err := g.Run(t.Context(), gatewayNow)
		if !errors.Is(err, ErrUpstreamUnreachable) {
			t.Fatalf("err = %v", err)
		}
	})
}

func TestTinfoilGatewayGate_BoundsTheReplicasAppraisedPerModel(t *testing.T) {
	// The gateway serves a model only at the replica it picks, so the bound
	// must sit above every model's replica count: 35 for gemma4-31b on
	// 2026-12-10, whose traffic all went to the last in sorted order.
	if gatewayMaxReplicasPerModel < 35 {
		t.Fatalf("gatewayMaxReplicasPerModel = %d, below the 35 replicas gemma4-31b had", gatewayMaxReplicasPerModel)
	}
	f, _, c := newFakeGateway(t)
	var hosts []string
	for i := range gatewayMaxReplicasPerModel + 3 {
		hosts = append(hosts, fmt.Sprintf("inf%02d.tinfoil.example", i))
	}
	f.add(t, "glm-5-3", "tinfoil-inference/glm-5-3", hosts...)
	g, _ := newGatewayGate(c, f, []string{"tinfoil-inference/glm-5-3"}, "glm-5-3")
	v, err := g.Run(t.Context(), gatewayNow)
	if err != nil {
		t.Fatal(err)
	}
	if len(v.Enclaves) != gatewayMaxReplicasPerModel || len(f.docFetches) != gatewayMaxReplicasPerModel {
		t.Fatalf("admitted %d and fetched %d, want %d of each", len(v.Enclaves), len(f.docFetches), gatewayMaxReplicasPerModel)
	}
}

func TestGatewayReplicaSample(t *testing.T) {
	var hosts []string
	for i := range gatewayMaxReplicasPerModel + 1 {
		hosts = append(hosts, fmt.Sprintf("h%03d.example", gatewayMaxReplicasPerModel-i))
	}
	sample, bad := GatewayReplicaSample(hosts)
	if len(sample) != gatewayMaxReplicasPerModel || sample[0] != "h000.example" || len(bad) != 0 {
		t.Fatalf("%d hosts sampled from %d (first %q), bad %v", len(sample), len(hosts), sample[0], bad)
	}
	sample, bad = GatewayReplicaSample([]string{"b.example", "a.example", "b.example", "not a host", "a.example"})
	if !slices.Equal(sample, []string{"a.example", "b.example"}) || !slices.Equal(bad, []string{"not a host"}) {
		t.Fatalf("sample %v, bad %v: want each host once, sorted, and the malformed one reported", sample, bad)
	}
}

func TestTinfoilGatewayGate_AppraisesARealReplica(t *testing.T) {
	doc := loadTinfoilDoc(t, replicaHeadedGLM)
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case TinfoilCatalogPath:
			io.WriteString(w, `{"glm-5-3":{"repo":"","project":"tinfoil-inference/glm-5-3","hosts":["inf1.tinfoil.example"]}}`)
		case TinfoilAttestationPath:
			w.Write(raw)
		}
	}))
	t.Cleanup(srv.Close)
	c, err := NewClient(srv.URL+"/v1", "")
	if err != nil {
		t.Fatal(err)
	}
	c.unpinned = srv.Client()
	pol := replicaPolicy("tinfoil-inference/glm-5-3")
	pol.noDriverFloor = false
	g := &TinfoilGatewayGate{
		Client: c, Policy: pol, DeclaredModels: []string{"glm-5-3"},
		nonce: func() (string, error) { return doc.Challenge.Nonce, nil },
	}
	v, err := g.Run(t.Context(), replicaCapturedAt(replicaHeadedGLM))
	if err != nil {
		t.Fatal(err)
	}
	e := v.Enclaves[0]
	// The document's hpke-pq key, which wins over its hpke one.
	keyHash := sha256.Sum256(e.Key.Bytes())
	if e.Release != "tinfoil-inference/glm-5-3@v0.0.17" ||
		hex.EncodeToString(keyHash[:]) != "9e2c28ea3fb358747016392a7004e8dfc5c39450a9fbff69063fd1c258871c5f" ||
		e.GPUs != "4×GB110 driver 595.112.13 VBIOS 97.10.64.00.0C" {
		t.Fatalf("enclave = %+v", e)
	}
}
