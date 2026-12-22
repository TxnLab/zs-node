/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/TxnLab/zerosignal/go/ticket"
	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/server"
)

type fakeGenesis struct {
	hash []byte
	err  error
}

func (f fakeGenesis) SuggestedParams(context.Context) (types.SuggestedParams, error) {
	return types.SuggestedParams{GenesisHash: f.hash}, f.err
}

type rawSigner struct {
	addr string
	priv ed25519.PrivateKey
}

func (s rawSigner) SignBytes(_ context.Context, addr string, msg []byte) ([]byte, error) {
	if addr != s.addr {
		return nil, errors.New("unknown address")
	}
	return ed25519.Sign(s.priv, msg), nil
}

// The node must derive the same id as the payer SDK, which hashes the
// genesis hash from algod with the app id; a mismatch refuses every bound
// reserve.
func TestReadDeploymentID(t *testing.T) {
	genesis := make([]byte, 32)
	genesis[0] = 0x42
	want, err := ticket.AlgorandDeploymentID(genesis, 777)
	if err != nil {
		t.Fatal(err)
	}
	got, err := readDeploymentID(fakeGenesis{hash: genesis}, 777)
	if err != nil {
		t.Fatalf("readDeploymentID: %v", err)
	}
	if got != want {
		t.Fatalf("deployment = %s, want %s", got, want)
	}

	if _, err := readDeploymentID(fakeGenesis{err: errors.New("algod down")}, 777); err == nil {
		t.Fatal("an algod failure must fail the read, not yield a zero id")
	}
}

// The server must issue tickets under the genesis-derived id, and the
// ephemeral manager must sign for that same id, or every payer refuses to
// seal to the node.
func TestBindDeployment(t *testing.T) {
	addr, pub, priv, err := ticket.GenerateAlgorandKeypair()
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Zs: config.HayaiConfig{SigningAddr: addr, OperatorID: 11, NodeID: 3, EscrowAppID: 777}}
	genesis := make([]byte, 32)
	genesis[0] = 0x42
	want, err := ticket.AlgorandDeploymentID(genesis, 777)
	if err != nil {
		t.Fatal(err)
	}
	signer := rawSigner{addr: addr, priv: priv}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	var opts server.Options
	if err := bindDeployment(fakeGenesis{hash: genesis}, signer, cfg, &opts, false, log); err != nil {
		t.Fatalf("bindDeployment: %v", err)
	}
	if opts.Deployment != want {
		t.Fatalf("server deployment = %s, want %s", opts.Deployment, want)
	}
	adv := opts.Ephemeral.Advertisement()
	if adv.Deployment != want {
		t.Fatalf("advertisement deployment = %s, want %s", adv.Deployment, want)
	}
	if err := adv.VerifyFor(pub, time.Now(), 11, 3, ticket.DefaultEphemeralSkew, want); err != nil {
		t.Fatalf("v2 signature does not verify: %v", err)
	}

	// A relay still names its deployment but builds no manager.
	var relay server.Options
	if err := bindDeployment(fakeGenesis{hash: genesis}, signer, cfg, &relay, true, log); err != nil {
		t.Fatalf("bindDeployment relay-only: %v", err)
	}
	if relay.Deployment != want || relay.Ephemeral != nil {
		t.Fatalf("relay-only: deployment = %s, manager = %v; want the id and no manager", relay.Deployment, relay.Ephemeral)
	}
	// Both sign their details: payers drop a node, or a relay, that doesn't.
	for name, o := range map[string]server.Options{"serving": opts, "relay-only": relay} {
		signed, err := ticket.SignDetails(t.Context(), o.AnswerSigner, addr, o.Deployment, 11, 3, "nonce=ab", []byte("{}"))
		if err != nil {
			t.Fatalf("%s: SignDetails: %v", name, err)
		}
		if err := signed.VerifyFor(pub, 11, 3, want, "nonce=ab"); err != nil {
			t.Fatalf("%s: details signature: %v", name, err)
		}
	}

	if err := bindDeployment(fakeGenesis{err: errors.New("down")}, signer, cfg, &server.Options{}, false, log); err == nil {
		t.Fatal("a failed genesis read must fail the boot")
	}

	// A manager that cannot sign its first advertisement fails the boot rather
	// than leaving the serving node without one.
	var broken server.Options
	if err := bindDeployment(fakeGenesis{hash: genesis}, rawSigner{addr: "OTHER", priv: priv}, cfg, &broken, false, log); err == nil {
		t.Fatal("a manager that cannot sign must fail the boot")
	}
	if broken.Ephemeral != nil {
		t.Fatal("a failed manager must not be left in opts")
	}

	// With no escrow app there is no deployment to read, so a serving node
	// fails the boot rather than advertise a key no payer seals to.
	noApp := &config.Config{Zs: config.HayaiConfig{SigningAddr: addr, OperatorID: 11, NodeID: 3}}
	var unbound server.Options
	if err := bindDeployment(fakeGenesis{err: errors.New("unreached")}, signer, noApp, &unbound, false, log); err == nil {
		t.Fatal("no escrow app: a serving node must fail the boot")
	}
	if unbound.Ephemeral != nil {
		t.Fatal("no escrow app: no manager may be left in opts")
	}

	// A relay builds no manager, so it has nothing to refuse there.
	var unboundRelay server.Options
	if err := bindDeployment(fakeGenesis{err: errors.New("unreached")}, signer, noApp, &unboundRelay, true, log); err != nil {
		t.Fatalf("no escrow app, relay-only: %v", err)
	}
	if unboundRelay.Ephemeral != nil {
		t.Fatal("no escrow app, relay-only: want no manager")
	}
}
