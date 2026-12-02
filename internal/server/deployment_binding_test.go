/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/TxnLab/zerosignal/go/keystore"
	"github.com/TxnLab/zerosignal/go/ticket"

	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/llm"
)

func testDeployment(t *testing.T, appID uint64) ticket.DeploymentID {
	t.Helper()
	genesis := make([]byte, 32)
	for i := range genesis {
		genesis[i] = 0x07
	}
	d, err := ticket.AlgorandDeploymentID(genesis, appID)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// newBoundReserveServer is newSignedReserveServer with the node's deployment
// set, as main.go sets it from the genesis hash at boot.
func newBoundReserveServer(t *testing.T, dep ticket.DeploymentID) (*Server, uint64, uint64, ed25519.PublicKey) {
	t.Helper()
	s, opID, nodeID := newSignedReserveServer(t)
	s.deployment = dep
	pub, err := ticket.DecodeAlgorandAddress(s.cfg.Zs.SigningAddr)
	if err != nil {
		t.Fatal(err)
	}
	return s, opID, nodeID, pub
}

func boundReserve(t *testing.T, signer edSigner, payerAddr string, opID, nodeID uint64, dep ticket.DeploymentID) ticket.ReserveRequest {
	t.Helper()
	req := ticket.ReserveRequest{
		Model:          "gpt-test",
		InputCount:     100,
		MaxOutputCount: 50,
		ProxyRecipient: testProxyIdentity().Recipient().String(),
		PayerIssuedAt:  time.Now().Unix(),
		Deployment:     dep,
	}
	if err := req.Sign(context.Background(), signer, payerAddr, opID, nodeID); err != nil {
		t.Fatalf("sign reserve: %v", err)
	}
	return req
}

// The refusal must come before the signature check, so a payer on the wrong
// network reads deployment_mismatch rather than invalid_payer_sig. A forged
// signature proves the order: checked first, it would answer 401.
func TestReserve_ForeignDeploymentRefusedBeforeSignature(t *testing.T) {
	mine, theirs := testDeployment(t, 1), testDeployment(t, 2)
	for _, tc := range []struct {
		name    string
		payer   ticket.DeploymentID
		message string
	}{
		{"reserve naming another deployment", theirs, "names a different escrow deployment"},
		// SPEC § 3a "Deployment binding": an unbound reserve would get an
		// unbound ticket, which no payer accepts any more.
		{"reserve naming no deployment", ticket.DeploymentID{}, "names no escrow deployment"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, opID, nodeID, _ := newBoundReserveServer(t, mine)
			payerAddr, signer := newPayer(t)
			req := boundReserve(t, signer, payerAddr, opID, nodeID, tc.payer)
			req.PayerSig = req.PayerSig[:len(req.PayerSig)-4] + "AAAA"

			rec := postReserve(t, s, req)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400, body = %s", rec.Code, rec.Body.String())
			}
			if !strings.Contains(rec.Body.String(), `"code":"deployment_mismatch"`) {
				t.Fatalf("want deployment_mismatch, got %s", rec.Body.String())
			}
			// The two refusals share a code, so the message is what tells an
			// operator whether the payer named none or another network's.
			if !strings.Contains(rec.Body.String(), tc.message) {
				t.Fatalf("want message %q, got %s", tc.message, rec.Body.String())
			}
			if got := s.tickets.Active(); got != 0 {
				t.Fatalf("a refused reserve must not hold a slot; Active() = %d", got)
			}
			// Same proxy_recipient, so a nonce spent by the refusal would
			// answer 409 here.
			if rec := postReserve(t, s, boundReserve(t, signer, payerAddr, opID, nodeID, mine)); rec.Code != http.StatusOK {
				t.Fatalf("follow-up reserve: status = %d, body = %s", rec.Code, rec.Body.String())
			}
		})
	}
}

// An unsigned reserve is refused the same way when it names no deployment:
// on Algorand a payer signature is optional, and the binding is not.
func TestReserve_UnsignedUnboundReserveRefused(t *testing.T) {
	s, _, _, _ := newBoundReserveServer(t, testDeployment(t, 1))
	b, err := json.Marshal(ticket.ReserveRequest{
		Model:          "gpt-test",
		InputCount:     100,
		MaxOutputCount: 50,
		ProxyRecipient: testProxyIdentity().Recipient().String(),
	})
	if err != nil {
		t.Fatal(err)
	}
	rec := postReserveRaw(t, s, b)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `"code":"deployment_mismatch"`) {
		t.Fatalf("status = %d, body = %s; want 400 deployment_mismatch", rec.Code, rec.Body.String())
	}
	if got := s.tickets.Active(); got != 0 {
		t.Fatalf("a refused reserve must not hold a slot; Active() = %d", got)
	}
}

// Options.Deployment is how main.go hands the server its id; the other tests
// set the field directly, so this one pins the hand-off.
func TestReserve_DeploymentFromOptions(t *testing.T) {
	dep := testDeployment(t, 1)
	s, opID, nodeID, _, _ := newEscrowServerWith(t, 987654, func(o *Options) { o.Deployment = dep })
	s.escrow.TicketMbr = 60_900
	s.escrow.UsdcAssetID = 31566704
	s.escrow.Algod = validParamsAlgod{&fakeAlgodClient{}}
	payerAddr, signer := newPayer(t)

	rec := postReserve(t, s, boundReserve(t, signer, payerAddr, opID, nodeID, dep))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if got := decodeReserve(t, rec).Ticket.Deployment; got != dep {
		t.Fatalf("ticket deployment = %s, want %s", got, dep)
	}
}

// A reserve naming the node's deployment is verified in the bound layout and
// gets a bound ticket, and the receipt for it is bound to the same id. The
// payer refuses a receipt in a different layout from its ticket, so the
// receipt half is what keeps a bound request payable.
func TestReserve_BoundReserveBindsTicketAndReceipt(t *testing.T) {
	dep := testDeployment(t, 1)
	s, opID, nodeID, nodePub := newBoundReserveServer(t, dep)
	payerAddr, signer := newPayer(t)

	rec := postReserve(t, s, boundReserve(t, signer, payerAddr, opID, nodeID, dep))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	tkt := decodeReserve(t, rec).Ticket
	if tkt.Deployment != dep {
		t.Fatalf("ticket deployment = %s, want %s", tkt.Deployment, dep)
	}
	if err := tkt.VerifyFor(nodePub, dep); err != nil {
		t.Fatalf("bound ticket does not verify: %v", err)
	}

	consumed, err := s.tickets.Consume(tkt.TicketID)
	if err != nil {
		t.Fatalf("consume: %v", err)
	}
	rc := &requestContext{ticketID: tkt.TicketID, requestStart: time.Now(), admitted: consumed}
	receipt, err := s.buildReceipt(context.Background(), rc, receiptInputs{})
	if err != nil {
		t.Fatalf("buildReceipt: %v", err)
	}
	if receipt.Deployment != dep {
		t.Fatalf("receipt deployment = %s, want %s", receipt.Deployment, dep)
	}
	if err := receipt.VerifyFor(nodePub, dep); err != nil {
		t.Fatalf("bound receipt does not verify: %v", err)
	}
}

// A bound node publishes only the v2 ephemeral signature on /v1/zs/details. A
// legacy one beside it is what a relay stripping the bound fields would hand a
// payer that still accepted it.
func TestDetails_PublishesOnlyTheBoundEphemeralSignature(t *testing.T) {
	dep := testDeployment(t, 1)
	s, opID, nodeID, nodePub := newBoundReserveServer(t, dep)
	m, err := NewEphemeralManager(s.keystore, s.cfg.Zs.SigningAddr, opID, nodeID, dep, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	s.ephemeral = m

	got := getDetails(t, s, "/v1/zs/details")
	if got.EphemeralDeployment != dep.String() {
		t.Fatalf("ephemeral_deployment = %q, want %q", got.EphemeralDeployment, dep.String())
	}
	if got.Deployment != dep.String() {
		t.Fatalf("deployment = %q, want %q", got.Deployment, dep.String())
	}
	if got.EphemeralSig != "" {
		t.Fatalf("legacy ephemeral_sig published: %q", got.EphemeralSig)
	}
	adv := ticket.EphemeralAdvertisement{
		AgePubkey:  got.EphemeralAgePubkey,
		Expiry:     got.EphemeralExpiry,
		IssuedAt:   got.EphemeralIssuedAt,
		SigV2:      got.EphemeralSigV2,
		Deployment: dep,
	}
	if err := adv.VerifyFor(nodePub, time.Now(), opID, nodeID, ticket.DefaultEphemeralSkew, dep); err != nil {
		t.Fatalf("v2 signature does not verify: %v", err)
	}
}

// A manager with no deployment could sign only the legacy layout, which every
// payer refuses, so the constructor refuses it and the daemon fails its boot
// instead of serving a key no one seals to.
func TestNewEphemeralManager_RefusesNoDeployment(t *testing.T) {
	s, opID, nodeID, _ := newBoundReserveServer(t, ticket.DeploymentID{})
	m, err := NewEphemeralManager(s.keystore, s.cfg.Zs.SigningAddr, opID, nodeID, ticket.DeploymentID{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err == nil || m != nil {
		t.Fatalf("NewEphemeralManager with no deployment = (%v, %v), want an error and no manager", m, err)
	}
}

// The deployment main.go derives reaches details through the constructor, for
// a serving node and a relay-only one (no provider, no ephemeral manager), and
// stays there through a drain. Dropping the Options copy would leave every
// node naming none, and every payer would drop the whole fleet.
func TestDetails_DeploymentFromOptions(t *testing.T) {
	dep := testDeployment(t, 1)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	ks, _ := keystore.New(context.Background())
	for _, tc := range []struct {
		name     string
		provider llm.Provider
	}{
		{"serving", &fakeProvider{discovered: map[string]llm.DiscoveredModel{"alpha": {ContextWindow: 8192}}}},
		{"relay-only", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &config.Config{Zs: config.HayaiConfig{
				OperatorID:  1,
				OwnerAddr:   "OWNER",
				SigningAddr: "SIGNING",
				Models: map[string]config.ModelConfig{
					"alpha": {Pricing: &config.ModelPricing{InputRate: config.Rate(0.10), OutputRate: config.Rate(0.30)}},
				},
			}}
			s := NewWithOptions(cfg, log, tc.provider, ks, Options{Deployment: dep})
			if got := getDetails(t, s, "/v1/zs/details"); got.Deployment != dep.String() {
				t.Fatalf("deployment = %q, want %q", got.Deployment, dep.String())
			}
			s.StartDrain(time.Hour)
			if got := getDetails(t, s, "/v1/zs/details"); got.Deployment != dep.String() {
				t.Fatalf("draining: deployment = %q, want %q", got.Deployment, dep.String())
			}
		})
	}
}

// The handler names the deployment apart from the ephemeral block: a node
// with no manager still names it.
func TestDetails_NodeWithoutEphemeralNamesItsDeployment(t *testing.T) {
	dep := testDeployment(t, 1)
	s, _, _, _ := newBoundReserveServer(t, dep)
	s.ephemeral = nil

	got := getDetails(t, s, "/v1/zs/details")
	if got.Deployment != dep.String() {
		t.Fatalf("deployment = %q, want %q", got.Deployment, dep.String())
	}
	if got.EphemeralAgePubkey != "" {
		t.Fatalf("no manager, yet an ephemeral was advertised: %q", got.EphemeralAgePubkey)
	}
}
