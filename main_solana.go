/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package main

import (
	"context"
	"fmt"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/TxnLab/zerosignal/go/keystore"
	"github.com/TxnLab/zerosignal/go/solana"
	"github.com/TxnLab/zerosignal/go/solana/rpc"
	"github.com/TxnLab/zerosignal/go/ticket"

	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/oracle"
	"github.com/TxnLab/zs-node/internal/preflight"
	"github.com/TxnLab/zs-node/internal/server"
)

// signingKeys is the part of the Solana keystore the boot reads.
type signingKeys interface {
	HasAccount(addr string) bool
	Addresses() []string
}

// solanaBoot is what a Solana node knows once its startup checks pass.
type solanaBoot struct {
	identity   preflight.SolanaIdentity
	deployment ticket.DeploymentID
}

// solanaWiring is what a Solana node's boot hands the rest of runDaemon, in
// place of the Algorand node's algod, escrow client and keystore.
type solanaWiring struct {
	// rail is the server's Solana escrow; runDaemon adds its SOL/USD price.
	rail       server.SolanaRail
	deployment ticket.DeploymentID
	keys       *keystore.SolanaKeys
}

// loadSolana is runDaemon's chain load and keystore check for a node on the
// Solana rail.
func loadSolana(cfg *config.Config, log *slog.Logger) (*solanaWiring, error) {
	c, err := rpc.NewClient(cfg.Chain.ResolvedRPCURL)
	if err != nil {
		return nil, fmt.Errorf("solana rpc client: %w", err)
	}
	var keys *keystore.SolanaKeys
	loadKeys := func() (signingKeys, error) {
		k, err := keystore.LoadSolanaFromEnv(context.Background())
		if err != nil {
			return nil, err
		}
		keys = k
		return k, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	b, err := bootSolana(ctx, cfg, c, loadKeys, log)
	if err != nil {
		return nil, err
	}
	return newSolanaWiring(cfg, c, b, keys)
}

// newSolanaWiring builds the rail from what the boot checked.
func newSolanaWiring(cfg *config.Config, c rpc.Client, b solanaBoot, keys *keystore.SolanaKeys) (*solanaWiring, error) {
	signing, err := solana.ParsePublicKey(cfg.Zs.SigningAddr)
	if err != nil {
		return nil, fmt.Errorf("zs.signing_addr: %w", err)
	}
	// A relay sends no transaction, so it holds no socket to watch one.
	pubsub := cfg.Chain.ResolvedWSURL
	if cfg.Zs.RelayOnly {
		pubsub = ""
	}
	return &solanaWiring{
		rail: server.SolanaRail{
			RPC:                 c,
			PubSubURL:           pubsub,
			Program:             cfg.Chain.ResolvedProgram,
			Config:              b.identity.Config,
			Signing:             signing,
			Keys:                keys,
			Strict:              cfg.Chain.ResolvedOpenStrict,
			Commitment:          rpc.Commitment(cfg.Chain.ResolvedOpenCommitment),
			FreeDailyTokens:     cfg.Chain.ResolvedFreeDailyTokens,
			FreeMaxInFlight:     cfg.Chain.ResolvedFreeMaxInFlight,
			FreeCreditIssuers:   cfg.Chain.ResolvedFreeCreditIssuers,
			FreeUncreditedShare: cfg.Chain.ResolvedFreeUncreditedShare,
		},
		deployment: b.deployment,
		keys:       keys,
	}, nil
}

// options hands the Server the rail, the deployment the boot derived, the key
// that signs the node's details, and the nudger that reaches the driver once
// it is built.
func (w *solanaWiring) options(opts *server.Options, nudger *solanaNudger) {
	opts.Solana = &w.rail
	opts.Deployment = w.deployment
	opts.AnswerSigner = w.keys
	opts.Nudger = nudger
}

// oracleCoin is the coin a node's oracle reads: the one its rail's network
// fees are paid in.
func oracleCoin(sol *solanaWiring) string {
	if sol != nil {
		return oracle.CoinSolana
	}
	return oracle.CoinAlgorand
}

// attachOracle hands the price to the rail it prices: on Solana the lamport
// component of the minimum charge, on Algorand the µALGO one.
func attachOracle(sol *solanaWiring, opts *server.Options, price oracle.Client) {
	if sol != nil {
		sol.rail.SOLUSD = price
		return
	}
	opts.Oracle = price
}

// solanaNudger passes markServed's nudge to the Solana driver, which is
// built over the Server and so after the Options that carry the nudger.
type solanaNudger struct {
	d atomic.Pointer[server.SolanaDriver]
}

func (n *solanaNudger) Nudge() {
	if d := n.d.Load(); d != nil {
		d.Nudge()
	}
}

// solanaSettlement is a Solana node's background settlement: the driver
// over the ledger and the payout cadence.
type solanaSettlement struct {
	driver   settlementLoop
	payouts  settlementLoop
	interval time.Duration
	min      uint64
}

// settlementLoop is a background loop over the rail.
type settlementLoop interface {
	Start(ctx context.Context)
	Stop()
}

// startSolanaSettlement reconciles the rows a previous process left
// mid-ending, then starts the driver on ctx. It runs before the listeners
// open, so no row is served meanwhile. The payouts are built but started by
// startPayouts, once the boot's checks pass: their first pass sends at once.
func startSolanaSettlement(ctx context.Context, s *server.Server, cfg *config.Config, nudger *solanaNudger, log *slog.Logger) (*solanaSettlement, error) {
	d, err := s.NewSolanaDriver(server.SolanaDriverConfig{
		Log:          log.With(slog.String("component", "settlement")),
		PollInterval: 2 * time.Second,
		MaxAttempts:  30,
		RetryDelay:   30 * time.Second,
	})
	if err != nil {
		return nil, err
	}
	p, err := s.NewSolanaPayouts(cfg.Chain.ResolvedPayoutInterval, cfg.Chain.ResolvedPayoutMinMicroUSDC,
		log.With(slog.String("component", "payouts")))
	if err != nil {
		return nil, err
	}
	if err := d.Recover(ctx); err != nil {
		return nil, fmt.Errorf("settlement recover: %w", err)
	}
	nudger.d.Store(d)
	d.Start(ctx)
	log.Info("solana settlement driver started")
	return &solanaSettlement{driver: d, payouts: p, interval: cfg.Chain.ResolvedPayoutInterval, min: cfg.Chain.ResolvedPayoutMinMicroUSDC}, nil
}

// startPayouts starts the payout cadence on ctx.
func (ss *solanaSettlement) startPayouts(ctx context.Context, log *slog.Logger) {
	ss.payouts.Start(ctx)
	log.Info("solana payouts started",
		slog.Duration("payout_interval", ss.interval), slog.Uint64("payout_min_micro_usdc", ss.min))
}

// stop waits for the driver and the payouts, whose ctx has ended, before
// the rail they send on closes.
func (ss *solanaSettlement) stop() {
	if ss == nil {
		return
	}
	ss.driver.Stop()
	ss.payouts.Stop()
}

// bootSolana runs a Solana node's startup checks, in the Algorand boot's
// order: the chain load gap-fills signing_addr before the keystore is
// loaded and checked for it.
func bootSolana(ctx context.Context, cfg *config.Config, c rpc.Client, loadKeys func() (signingKeys, error), log *slog.Logger) (solanaBoot, error) {
	var b solanaBoot
	var err error
	if b.identity, err = preflight.LoadSolanaNode(ctx, cfg, c); err != nil {
		return b, fmt.Errorf("operator chain load failed: %w", err)
	}
	log.Info("operator loaded from chain",
		slog.Uint64("operator_id", cfg.Zs.OperatorID),
		slog.Uint64("node_id", cfg.Zs.NodeID),
		slog.String("owner_addr", cfg.Zs.OwnerAddr),
		slog.String("signing_addr", cfg.Zs.SigningAddr),
		slog.String("program", cfg.Chain.ResolvedProgram.String()),
	)
	if b.identity.Config.Paused {
		// The program refuses new opens while paused but still settles, so a
		// node that started would only wait out the pause.
		log.Warn("the escrow is paused: payers cannot open tickets until its admin unpauses it")
	}
	keys, err := loadKeys()
	if err != nil {
		return b, fmt.Errorf("keystore load failed: %w", err)
	}
	if !keys.HasAccount(cfg.Zs.SigningAddr) {
		return b, preflight.SolanaSigningKeyMissing(cfg.Zs.SigningAddr, keys.Addresses())
	}
	genesis, err := c.GetGenesisHash(ctx)
	if err != nil {
		return b, fmt.Errorf("read genesis hash: %w", err)
	}
	// Acks sign over the Config's genesis and payers bind the RPC's, so a
	// node whose RPC serves another cluster than the Config was made on
	// would advertise one deployment and settle under another.
	if b.identity.Config.GenesisHash != genesis {
		return b, fmt.Errorf("program %s's Config is for the cluster with genesis %s, but %s serves genesis %s",
			cfg.Chain.ResolvedProgram, solana.Hash(b.identity.Config.GenesisHash), cfg.Chain.ResolvedRPCURL, genesis)
	}
	program := cfg.Chain.ResolvedProgram
	if b.deployment, err = ticket.SolanaDeploymentID(genesis[:], program[:]); err != nil {
		return b, fmt.Errorf("escrow deployment id: %w", err)
	}
	log.Info("escrow deployment", slog.String("deployment_id", b.deployment.String()))
	return b, nil
}
