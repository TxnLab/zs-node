//go:build scale

/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

// Mesh scale test: a network of K node servers, each of which can also relay.
// This is the end-to-end realization of "distinct payers at distinct IPs into a
// relay → target node, across a ~1K-node network". Two fidelities:
//
//   - TestScale_Mesh_Relay (light, default story): each request is a
//     byte-transparent relay of a discovery GET (/v1/models) from a random relay
//     to a random target, with a distinct client IP per request. Measures
//     aggregate resident memory of K live nodes, goroutine growth, the relaySem
//     (256) busy/503 rate, per-IP limiter growth, and connection reuse to
//     targets. Set SCALE_NODES=1000 for the full mesh.
//   - TestScale_Mesh_Inference (heavy): each request does a real sealed reserve
//     + sealed inference at a random target THROUGH a random relay hop, so the
//     full per-request crypto (age seal/open + ed25519 ticket sign + admission
//     HMAC + response seal) runs. EscrowAppID stays 0 so no algod is needed;
//     the payer-signature verify is the one omitted op (kept unsigned for
//     robustness at scale — that verify is characterized separately). Practical
//     K is lower here.
//
// The relay→target hop is a REAL loopback socket (httptest.Server); the
// client→relay hop is in-process (ServeHTTP) to avoid a client-side socket per
// request. AllowPrivateRelayTargets is on so the relay's SSRF guard permits the
// 127.0.0.1 httptest targets.
//
//	SCALE_NODES=1000 go test -tags=scale -run TestScale_Mesh_Relay ./node/internal/server -v -timeout 30m
//	go test -tags=scale -run TestScale_Mesh_Inference ./node/internal/server -v

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"filippo.io/age"

	protorelay "github.com/TxnLab/zerosignal/go/relay"
	"github.com/TxnLab/zerosignal/go/ticket"
	"github.com/TxnLab/zerosignal/go/wire"
	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/ratelimit"
	"github.com/TxnLab/zs-node/internal/scaletest"
)

// meshDirectory is a test RelayDirectory: an (operator,node) → base URL map
// populated after the httptest servers are up. It implements the one-method
// RelayDirectory interface the relay handler resolves targets through.
type meshDirectory struct {
	mu     sync.RWMutex
	byNode map[nodeRef]string
}

func newMeshDirectory() *meshDirectory {
	return &meshDirectory{byNode: make(map[nodeRef]string)}
}

func (d *meshDirectory) set(operatorID, nodeID uint64, baseURL string) {
	d.mu.Lock()
	d.byNode[nodeRef{operatorID: operatorID, nodeID: nodeID}] = baseURL
	d.mu.Unlock()
}

func (d *meshDirectory) BaseURL(_ context.Context, operatorID, nodeID uint64) (string, bool) {
	d.mu.RLock()
	u, ok := d.byNode[nodeRef{operatorID: operatorID, nodeID: nodeID}]
	d.mu.RUnlock()
	return u, ok
}

type meshNode struct {
	srv      *Server
	ts       *httptest.Server
	op, node uint64
}

// meshLimiterPolicies mirrors the per-IP buckets the node's middleware charges
// on the relay + reserve paths, so distinct client IPs actually populate the
// limiter (otherwise a nil limiter is pass-through and the distinct IPs leave no
// trace on the relay path).
func meshLimiterPolicies() map[string]ratelimit.Policy {
	return map[string]ratelimit.Policy{
		"relay_per_ip":        {RPS: 1e9, Burst: 1_000_000},
		"reserve_per_ip":      {RPS: 1e9, Burst: 1_000_000},
		"llm_per_ip":          {RPS: 1e9, Burst: 1_000_000},
		"discovery_per_ip":    {RPS: 1e9, Burst: 1_000_000},
		"reserve_per_account": {RPS: 1e9, Burst: 1_000_000},
	}
}

// newMeshNode builds one node with relay forwarding enabled (private targets
// allowed), a shared directory + limiter, and a fake provider that answers both
// discovery and a non-stream chat completion.
func newMeshNode(t *testing.T, operatorID, nodeID uint64, dir RelayDirectory, lim ratelimit.Limiter) *Server {
	t.Helper()
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	signingAddr, _, priv, err := ticket.GenerateAlgorandKeypair()
	if err != nil {
		t.Fatal(err)
	}
	ownerAddr, _, _, err := ticket.GenerateAlgorandKeypair()
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{
		Zs: config.HayaiConfig{
			OperatorID:               operatorID,
			NodeID:                   nodeID,
			OwnerAddr:                ownerAddr,
			SigningAddr:              signingAddr,
			MaxActiveTickets:         64,
			TicketTTL:                30 * time.Second,
			AllowPrivateRelayTargets: true, // reach 127.0.0.1 httptest targets
			Models: map[string]config.ModelConfig{
				"gpt-test": {Pricing: &config.ModelPricing{
					InputRate:  config.Rate(testInputRateUSDPer1M),
					OutputRate: config.Rate(testOutputRateUSDPer1M),
				}},
			},
			MinCharge: config.MinChargeConfig{OutputTokens: 1000},
		},
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	ks := testKeystoreFromPrivKey(t, priv)
	provider := &fakeProvider{chatResp: []byte(`{"id":"mesh","object":"chat.completion","choices":[]}`)}
	return NewWithOptions(cfg, log, provider, ks, Options{
		Oracle:         newFakeOracle(testAlgoUSD),
		Ephemeral:      newSealOnlyEphemeral(id),
		RelayDirectory: dir,
		Limiter:        lim,
		Deployment:     testDeployment(t, 1),
	})
}

// buildMesh stands up k nodes wired to a shared directory + limiter. The
// directory is filled after the httptest servers are up (each node is
// constructed with the non-nil directory so its relay route registers, then the
// URL is back-filled). Returns the nodes and a cleanup func.
func buildMesh(t *testing.T, k int, dir *meshDirectory, lim ratelimit.Limiter) ([]meshNode, func()) {
	t.Helper()
	nodes := make([]meshNode, k)
	for i := 0; i < k; i++ {
		op, node := uint64(i+1), uint64(1)
		srv := newMeshNode(t, op, node, dir, lim)
		ts := httptest.NewServer(srv.Handler())
		nodes[i] = meshNode{srv: srv, ts: ts, op: op, node: node}
		dir.set(op, node, ts.URL)
	}
	cleanup := func() {
		for _, n := range nodes {
			n.ts.Close()
		}
	}
	return nodes, cleanup
}

// relayRequest builds a client→relay request. The OUTER request is always a
// POST to the relay's RelayPath (the relay endpoint is POST-only; the inner
// method rides in the X-Zs-Relay-Method header). The routing headers name the
// target + inner path/method, and a distinct client IP is set per request. body
// is nil for an inner GET (the relay never reads the body in that case).
func relayRequest(target meshNode, innerPath, innerMethod string, body []byte, contentType string, i int) *http.Request {
	rr := protorelay.BuildRequest("", target.op, target.node, innerPath, innerMethod)
	var r *http.Request
	if body != nil {
		r = httptest.NewRequest(http.MethodPost, wire.RelayPath, bytes.NewReader(body))
		r.Header.Set("Content-Type", contentType)
	} else {
		r = httptest.NewRequest(http.MethodPost, wire.RelayPath, nil)
	}
	r.Header.Set(wire.RelayTargetHeader, rr.Target)
	r.Header.Set(wire.RelayTargetNodeHeader, rr.TargetNode)
	r.Header.Set(wire.RelayPathHeader, rr.Path)
	r.Header.Set(wire.RelayMethodHeader, rr.Method)
	r.Header.Set("X-Forwarded-For", scaletest.DistinctIP(i)) // distinct client IP per request
	return r
}

// TestScale_Mesh_Relay drives M byte-transparent relay forwards (discovery GET)
// across the mesh, each from a random relay to a random target with a distinct
// client IP. Reports aggregate node memory, goroutine growth, the relaySem
// busy/503 rate, and traffic-induced growth (the per-IP limiter).
func TestScale_Mesh_Relay(t *testing.T) {
	k := scaletest.EnvInt("SCALE_NODES", 100)
	m := scaletest.EnvInt("SCALE_N", 50_000)
	if k < 2 {
		k = 2
	}

	dir := newMeshDirectory()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	lim, err := ratelimit.NewLocal(ctx, meshLimiterPolicies(), ratelimit.LocalConfig{
		MaxKeys:      m + 1000, // hold the distinct IPs so we can measure their cost
		IdleEviction: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer lim.Close()

	beforeBuild := scaletest.MemSnapshot()
	gBefore := scaletest.Goroutines()
	nodes, cleanup := buildMesh(t, k, dir, lim)
	defer cleanup()
	afterBuild := scaletest.MemSnapshot()
	scaletest.ReportMem(t, "mesh nodes resident", beforeBuild, afterBuild, k)
	t.Logf("mesh built: %d nodes, goroutines %d → %d (%.1f/node)",
		k, gBefore, scaletest.Goroutines(), float64(scaletest.Goroutines()-gBefore)/float64(k))

	var ok200, busy503, other atomic.Int64
	beforeDrive := scaletest.MemSnapshot()
	drove := scaletest.TimeIt(func() {
		scaletest.Drive(scaletest.EnvInt("SCALE_WORKERS", 0), m, func(i int) {
			relay := nodes[i%k]
			target := nodes[(i+1)%k] // relay ≠ target
			req := relayRequest(target, "/v1/models", http.MethodGet, nil, "", i)
			rec := httptest.NewRecorder()
			relay.srv.Handler().ServeHTTP(rec, req)
			switch rec.Code {
			case http.StatusOK:
				ok200.Add(1)
			case http.StatusServiceUnavailable:
				busy503.Add(1)
			default:
				other.Add(1)
			}
		})
	})
	afterDrive := scaletest.MemSnapshot()

	t.Logf("relay flood: %d forwards in %v (%v/req) ok=%d relay_busy_503=%d other=%d",
		m, drove, drove/time.Duration(max(m, 1)), ok200.Load(), busy503.Load(), other.Load())
	t.Logf("goroutines after drive: %d", scaletest.Goroutines())
	scaletest.ReportMem(t, "mesh traffic growth (per-IP limiter + transient)", beforeDrive, afterDrive, m)
	scaletest.DumpHeapProfile(t, "scale_mesh_relay.pprof")
}

// TestScale_Mesh_Inference drives M full sealed reserve+inference exchanges,
// each at a random target through a random relay hop, so the per-request crypto
// runs end to end. Reports aggregate node memory and per-exchange latency; a
// non-200 rate that isn't ~0 signals the pipeline broke.
func TestScale_Mesh_Inference(t *testing.T) {
	k := scaletest.EnvInt("SCALE_NODES", 50)
	m := scaletest.EnvInt("SCALE_N", 5_000)
	if k < 2 {
		k = 2
	}

	dir := newMeshDirectory()
	nodes, cleanup := buildMesh(t, k, dir, nil) // limiter off: measuring crypto, not per-IP map
	defer cleanup()

	var ok, bad atomic.Int64
	var once sync.Once
	var firstReason string
	before := scaletest.MemSnapshot()
	drove := scaletest.TimeIt(func() {
		scaletest.Drive(scaletest.EnvInt("SCALE_WORKERS", 0), m, func(i int) {
			relay := nodes[i%k]
			target := nodes[(i+1)%k]
			if okd, reason := meshReserveAndInfer(relay, target, i); okd {
				ok.Add(1)
			} else {
				bad.Add(1)
				once.Do(func() { firstReason = reason })
			}
		})
	})
	after := scaletest.MemSnapshot()

	t.Logf("inference flood: %d exchanges in %v (%v/exchange) ok=%d bad=%d",
		m, drove, drove/time.Duration(max(m, 1)), ok.Load(), bad.Load())
	scaletest.ReportMem(t, "mesh inference growth", before, after, m)
	if bad.Load() > 0 {
		t.Fatalf("%d/%d sealed reserve+inference exchanges failed (first: %s)", bad.Load(), m, firstReason)
	}
}

// meshReserveAndInfer performs one sealed reserve then one sealed inference at
// target, both routed through relay. Returns (true, "") on a 200 inference, or
// (false, reason) on any failure — NEVER t.Fatal, because it runs inside Drive's
// worker goroutines where t.Fatal is illegal (it must be called from the test
// goroutine). The caller aggregates failures and fails the test on the main
// goroutine. The reserve is unsigned (a fresh proxy recipient per call so the
// replay guard sees a cold claim every time); the target short-circuits payment
// verification with EscrowAppID == 0.
func meshReserveAndInfer(relay, target meshNode, i int) (bool, string) {
	proxyID, err := age.GenerateX25519Identity()
	if err != nil {
		return false, "gen proxy id: " + err.Error()
	}
	rr := ticket.ReserveRequest{
		Model:          "gpt-test",
		InputCount:     10,
		MaxOutputCount: 10,
		ProxyRecipient: proxyID.Recipient().String(),
		Deployment:     target.srv.deployment,
	}
	rb, _ := json.Marshal(rr)
	sealed, err := wire.SealReserveRequest(rb, nodeSealRecipient(target.srv))
	if err != nil {
		return false, "seal reserve: " + err.Error()
	}
	rec := httptest.NewRecorder()
	relay.srv.Handler().ServeHTTP(rec,
		relayRequest(target, "/v1/zs/reserve", http.MethodPost, sealed, wire.SealedReserveContentType, i))
	if rec.Code != http.StatusOK {
		return false, "reserve status " + strconv.Itoa(rec.Code)
	}

	// Open + parse the sealed reserve response (inlined decodeReserveWith so no
	// t.Fatal reaches a worker goroutine).
	plaintext, err := wire.OpenReserveResponse(rec.Body.Bytes(), proxyID)
	if err != nil {
		return false, "open reserve response: " + err.Error()
	}
	var resp ticket.ReserveResponse
	if err := json.Unmarshal(plaintext, &resp); err != nil {
		return false, "parse reserve response: " + err.Error()
	}
	tk := resp.Ticket

	// Build the sealed inference envelope (inlined wrapWithTicket).
	txID := "TX-" + strconv.Itoa(i)
	innerBody := []byte(`{"model":"gpt-test","messages":[{"role":"user","content":"hi"}]}`)
	peeked, err := target.srv.tickets.Peek(tk.TicketID)
	if err != nil {
		return false, "peek ticket: " + err.Error()
	}
	tag := wire.ComputeAdmissionTag(peeked.Key, tk.TicketID, txID, innerBody)
	// Reply-to must be the identity declared as proxy_recipient at reserve —
	// the node enforces it (verifyReplyTo), and a real proxy holds one
	// ephemeral across both legs.
	ephemeral := proxyID
	env, err := wire.WrapRequestWithIdentity(innerBody, txID, tk.TicketID, tag, ephemeral, nodeSealRecipient(target.srv))
	if err != nil {
		return false, "wrap request: " + err.Error()
	}
	rec2 := httptest.NewRecorder()
	relay.srv.Handler().ServeHTTP(rec2,
		relayRequest(target, "/v1/chat/completions", http.MethodPost, env, wire.EncryptedContentType, i))
	if rec2.Code != http.StatusOK {
		return false, "inference status " + strconv.Itoa(rec2.Code)
	}
	return true, ""
}
