/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package config

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/TxnLab/zerosignal/go/algod"
)

// RailsConfig names a rail a node serves beside chain.rail's. Only Solana
// beside Algorand today: the node serves Algorand payers at its base URL and
// Solana payers under rails.solana.base_path, and each chain registers the
// node at its own URL, so neither rail's payers need to know the other exists.
type RailsConfig struct {
	Solana *SolanaRailConfig `yaml:"solana,omitempty"`
}

// SolanaRailConfig is the Solana rail of a node whose chain.rail is
// Algorand. It holds only what differs between the rails: the chain, the
// node's identity on it, and the settings Solana sizes differently. The
// models, prices, backend, limits and server settings are the node's own,
// shared by both rails.
type SolanaRailConfig struct {
	// BasePath is the path prefix the rail is served under, so the node's
	// Solana registration carries https://<host><base_path> (default /sol).
	BasePath string `yaml:"base_path,omitempty"`
	// Chain is the rail's chain block, as on a Solana node; rail may be
	// omitted.
	Chain ChainConfig     `yaml:"chain"`
	Zs    SolanaRailIdent `yaml:"zs"`
}

// SolanaRailIdent is the rail's zs settings, named as a Solana node names
// them.
type SolanaRailIdent struct {
	OperatorID  uint64 `yaml:"operator_id"`
	NodeID      uint64 `yaml:"node_id"`
	OwnerAddr   string `yaml:"owner_addr,omitempty"`
	SigningAddr string `yaml:"signing_addr,omitempty"`
	// SettlementDBPath is the rail's own ledger. Required when the node's
	// zs.settlement_db_path is set: one file would hand each rail's driver
	// the other rail's rows.
	SettlementDBPath string `yaml:"settlement_db_path,omitempty"`
	// TicketTTL overrides zs.ticket_ttl for the rail, which caps it at
	// MaxSolanaTicketTTL.
	TicketTTL time.Duration       `yaml:"ticket_ttl,omitempty"`
	MinCharge SolanaRailMinCharge `yaml:"min_charge,omitempty"`
	// MaxActiveTickets, when set, gives the rail tickets of its own: at most
	// this many per model, and never more than the node allows the model, in
	// a slot pool apart from the Algorand rail's. Unset, both rails count
	// against one pool under zs.max_active_tickets. Set, the backend may run
	// both rails' caps at once; the point is that the rail can't take the
	// Algorand rail's slots, as a devnet rail beside a mainnet one must not.
	MaxActiveTickets int `yaml:"max_active_tickets,omitempty"`
}

// SolanaRailMinCharge is the rail's network-fee component of the minimum
// charge. zs.min_charge.output_tokens applies to both rails.
type SolanaRailMinCharge struct {
	Lamports uint64 `yaml:"lamports,omitempty"`
}

// DefaultSolanaRailBasePath is rails.solana.base_path when unset.
const DefaultSolanaRailBasePath = "/sol"

// basePathRE is one lowercase path segment: the node strips it before the
// rail's own routes, so a second segment would be read as a route.
var basePathRE = regexp.MustCompile(`^/[a-z0-9][a-z0-9._-]*$`)

// reservedBaseSegments are the first segments of the node's own routes, which
// a base path would shadow.
var reservedBaseSegments = map[string]bool{"/v1": true, "/healthz": true, "/livez": true, "/metrics": true}

// SolanaRail is the config the node's Solana rail runs on: this config with
// rails.solana's chain and identity in place of the Algorand rail's. nil when
// the node serves one rail.
func (c *Config) SolanaRail() *Config { return c.solanaRail }

// SolanaRailBasePath is the prefix the Solana rail is served under, "" when
// the node serves one rail.
func (c *Config) SolanaRailBasePath() string {
	if c.solanaRail == nil {
		return ""
	}
	return c.Rails.Solana.BasePath
}

// applyRailsEnv applies the rail's chain overrides, which carry a paid RPC's
// key as NODE_CHAIN_* does for a one-rail node. Applied only to a block the
// config declares, so the environment alone can't add a rail.
func applyRailsEnv(cfg *Config) {
	r := cfg.Rails.Solana
	if r == nil {
		return
	}
	if v, ok := os.LookupEnv("NODE_RAILS_SOLANA_CHAIN_NETWORK"); ok {
		r.Chain.Network = v
	}
	if v, ok := os.LookupEnv("NODE_RAILS_SOLANA_CHAIN_RPC_URL"); ok {
		r.Chain.RPCURL = v
	}
	if v, ok := os.LookupEnv("NODE_RAILS_SOLANA_CHAIN_WS_URL"); ok {
		r.Chain.WSURL = v
	}
	if v, ok := os.LookupEnv("NODE_RAILS_SOLANA_CHAIN_PROGRAM_ID"); ok {
		r.Chain.ProgramID = v
	}
}

// SharesSlotPool reports whether this config's tickets count against the
// pool every rail shares: false only for a rail given its own cap
// (rails.solana.zs.max_active_tickets).
func (c *Config) SharesSlotPool() bool { return !c.ownSlots }

// AdmittedTickets is how many tickets the node can run on its backend at
// once: zs.max_active_tickets, plus a Solana rail's own cap, whose pool runs
// beside the node's. A backend the node sizes for itself (llm.local's
// parallel_slots) is sized to this.
func (c *Config) AdmittedTickets() int {
	n := c.Zs.MaxActiveTickets
	if sol := c.solanaRail; sol != nil && !sol.SharesSlotPool() {
		n += sol.Zs.MaxActiveTickets
	}
	return n
}

// capRailTickets caps every model at n, keeping a lower per-model cap: those
// describe what the backend runs, which a rail's own pool must not exceed.
// The models map is copied, since the rail's view shares the node's.
func capRailTickets(z *HayaiConfig, n int) {
	z.MaxActiveTickets = min(z.MaxActiveTickets, n)
	models := make(map[string]ModelConfig, len(z.Models))
	for id, m := range z.Models {
		if m.MaxActiveTickets > 0 {
			m.MaxActiveTickets = min(m.MaxActiveTickets, n)
		}
		models[id] = m
	}
	z.Models = models
}

// railCachePath is path with the rail's name before its extension
// (evidence.json → evidence.solana.json), "" for "".
func railCachePath(path, rail string) string {
	if path == "" {
		return ""
	}
	ext := filepath.Ext(path)
	return strings.TrimSuffix(path, ext) + "." + rail + ext
}

// resolveRails builds and validates the Solana rail's config. Load runs it
// after validating the node's own config, which is the Algorand rail's.
func resolveRails(cfg *Config) error {
	r := cfg.Rails.Solana
	if r == nil {
		return nil
	}
	if cfg.Chain.Solana() {
		return fmt.Errorf("rails.solana is a second rail beside Algorand; chain.rail is already %s", RailSolana)
	}
	if r.BasePath == "" {
		r.BasePath = DefaultSolanaRailBasePath
	}
	if !basePathRE.MatchString(r.BasePath) || reservedBaseSegments[r.BasePath] {
		return fmt.Errorf("rails.solana.base_path %q must be one lowercase path segment such as %s, and not one of the node's own routes",
			r.BasePath, DefaultSolanaRailBasePath)
	}
	if rail := strings.ToLower(strings.TrimSpace(r.Chain.Rail)); rail != "" && rail != RailSolana {
		return fmt.Errorf("rails.solana.chain.rail must be %s or unset, got %q", RailSolana, r.Chain.Rail)
	}
	switch db := r.Zs.SettlementDBPath; {
	case cfg.Zs.SettlementDBPath != "" && db == "":
		return fmt.Errorf("rails.solana.zs.settlement_db_path is required when zs.settlement_db_path is set: each rail keeps its own ledger")
	case db != "" && db == cfg.Zs.SettlementDBPath:
		return fmt.Errorf("rails.solana.zs.settlement_db_path must differ from zs.settlement_db_path: each rail's driver settles every row of its ledger")
	}
	if r.Zs.MaxActiveTickets < 0 {
		return fmt.Errorf("rails.solana.zs.max_active_tickets must be positive, or unset to share zs.max_active_tickets, got %d", r.Zs.MaxActiveTickets)
	}
	// zs.models is both rails' catalog, so a free image route the Algorand
	// rail serves is refused here, with the way out a one-rail node lacks.
	if err := refuseFreeImageRoutes(&cfg.Zs); err != nil {
		return fmt.Errorf("rails.solana: %w; both rails serve zs.models, so price the route or serve it from a node without rails.solana", err)
	}

	v := *cfg
	v.diags = nil
	v.Rails = RailsConfig{}
	v.solanaRail = nil
	v.railView = true
	v.Chain = r.Chain
	v.Chain.Rail = RailSolana
	v.Algod = algod.Config{}
	// TLS is the node's listener's, which the Algorand rail's NFD backs.
	v.Server.TLS = TLSConfig{}
	v.Zs.OperatorID, v.Zs.NodeID = r.Zs.OperatorID, r.Zs.NodeID
	v.Zs.OwnerAddr, v.Zs.SigningAddr = r.Zs.OwnerAddr, r.Zs.SigningAddr
	v.Zs.EscrowAppID, v.Zs.NFDAppID, v.Zs.NFDRecordName = 0, 0, ""
	v.Zs.SettlementDBPath = r.Zs.SettlementDBPath
	if r.Zs.TicketTTL != 0 {
		v.Zs.TicketTTL = r.Zs.TicketTTL
	}
	v.Zs.MinCharge.AlgoTxns, v.Zs.MinCharge.Lamports = 0, r.Zs.MinCharge.Lamports
	if n := r.Zs.MaxActiveTickets; n > 0 {
		capRailTickets(&v.Zs, n)
		v.ownSlots = true
	}
	// Under tee.mode each rail mints its own evidence, bound to its own
	// sealing key, operator and node, from the same enclave. The two
	// refreshers would overwrite each other's cache in one file.
	v.TEE.Attestation.EvidenceCachePath = railCachePath(cfg.TEE.Attestation.EvidenceCachePath, RailSolana)

	chainDiags, err := v.Chain.Resolve()
	if err != nil {
		return fmt.Errorf("rails.solana: %w", err)
	}
	// The rest of the config was validated as the Algorand rail's; this pass
	// adds the Solana rail's own refusals (its ticket lifetime, its free tier)
	// and repeats the shared checks.
	if err := validate(&v); err != nil {
		if v.Zs.TicketTTL > MaxSolanaTicketTTL && r.Zs.TicketTTL == 0 {
			return fmt.Errorf("rails.solana: %w (set rails.solana.zs.ticket_ttl)", err)
		}
		return fmt.Errorf("rails.solana: %w", err)
	}
	cfg.diags = append(cfg.diags, chainDiags...)
	// The shared checks repeat the Algorand pass's notices; only the rail's
	// own (its signing balance, its free tier) are new.
	seen := make(map[string]bool, len(cfg.diags))
	for _, d := range cfg.diags {
		seen[d.Msg] = true
	}
	for _, d := range v.diags {
		if !seen[d.Msg] {
			d.Msg = "rails.solana: " + d.Msg
			cfg.diags = append(cfg.diags, d)
		}
	}
	cfg.solanaRail = &v
	// The node's own pass sized llm.local's KV cache for its cap alone; the
	// rail's own pool runs beside it, so check the sum.
	if v.ownSlots && cfg.LLM.Provider == "local" {
		if err := validateLocalLLM(cfg); err != nil {
			cfg.solanaRail = nil
			return fmt.Errorf("rails.solana.zs.max_active_tickets: %w", err)
		}
	}
	return nil
}
