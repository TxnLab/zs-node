/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const solanaRailBlock = `
rails:
  solana:
    chain:
      network: devnet
    zs:
      operator_id: 3
      node_id: 2
      ticket_ttl: 20s
      min_charge:
        lamports: 10000
`

func TestRails_AbsentServesOneRail(t *testing.T) {
	cfg, err := loadYAML(t, servingYAML("", ""))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.SolanaRail() != nil || cfg.SolanaRailBasePath() != "" {
		t.Errorf("a config with no rails block has a Solana rail at %q", cfg.SolanaRailBasePath())
	}
}

func TestRails_SolanaBesideAlgorand(t *testing.T) {
	cfg, err := loadYAML(t, servingYAML("algod:\n  network: testnet\n", solanaRailBlock))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Chain.Solana() || cfg.Zs.OperatorID != 1 || cfg.Zs.EscrowAppID == 0 || cfg.Zs.TicketTTL != 30*time.Second {
		t.Errorf("the Algorand rail moved: solana %v, operator %d, escrow %d, ttl %s",
			cfg.Chain.Solana(), cfg.Zs.OperatorID, cfg.Zs.EscrowAppID, cfg.Zs.TicketTTL)
	}
	sol := cfg.SolanaRail()
	if sol == nil {
		t.Fatal("no Solana rail")
	}
	if cfg.SolanaRailBasePath() != DefaultSolanaRailBasePath {
		t.Errorf("base path %q, want the default %q", cfg.SolanaRailBasePath(), DefaultSolanaRailBasePath)
	}
	if !sol.Chain.Solana() || sol.Chain.ResolvedRPCURL == "" || sol.Chain.ResolvedProgram.IsZero() {
		t.Errorf("rail chain %+v, want devnet's preset resolved", sol.Chain)
	}
	if sol.Zs.OperatorID != 3 || sol.Zs.NodeID != 2 || sol.Zs.TicketTTL != 20*time.Second || sol.Zs.MinCharge.Lamports != 10000 {
		t.Errorf("rail identity %d/%d ttl %s lamports %d, want 3/2 20s 10000",
			sol.Zs.OperatorID, sol.Zs.NodeID, sol.Zs.TicketTTL, sol.Zs.MinCharge.Lamports)
	}
	if sol.Zs.EscrowAppID != 0 || sol.Algod.Network != "" || sol.Algod.ResolvedEndpoint != "" || sol.Zs.MinCharge.AlgoTxns != 0 {
		t.Errorf("the Algorand rail's chain leaked into Solana's: escrow %d, algod %+v, algo_txns %d",
			sol.Zs.EscrowAppID, sol.Algod, sol.Zs.MinCharge.AlgoTxns)
	}
	if _, ok := sol.Zs.Models["gpt-test"]; !ok || sol.LLM.OpenAI.BaseURL != cfg.LLM.OpenAI.BaseURL {
		t.Error("the rail does not serve the node's models and backend")
	}
	if sol.SolanaRail() != nil || sol.Rails.Solana != nil {
		t.Error("the rail's config names a rail of its own")
	}
}

// rails.solana.zs.max_active_tickets gives the rail its own pool, capped at
// that number per model and never above the node's own cap for the model.
func TestRails_OwnTicketCap(t *testing.T) {
	const models = "  models:\n" +
		"    big:\n      max_active_tickets: 3\n      pricing: {input_rate: 0.1, output_rate: 0.2}\n" +
		"    small:\n      max_active_tickets: 1\n      pricing: {input_rate: 0.1, output_rate: 0.2}\n"
	load := func(t *testing.T, railCap string) *Config {
		t.Helper()
		block := solanaRailBlock
		if railCap != "" {
			block = strings.Replace(block, "      node_id: 2\n", "      node_id: 2\n      max_active_tickets: "+railCap+"\n", 1)
		}
		cfg, err := loadYAML(t, strings.Replace(servingYAML("", block), "  models:\n", models, 1))
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		return cfg
	}
	node := map[string]int{"gpt-test": 4, "big": 3, "small": 1}
	for _, tc := range []struct {
		name, railCap string
		shares        bool
		want          map[string]int
		admitted      int
	}{
		{"unset", "", true, node, 4},
		{"below the node's", "2", false, map[string]int{"gpt-test": 2, "big": 2, "small": 1}, 6},
		{"above the node's", "10", false, node, 8},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := load(t, tc.railCap)
			sol := cfg.SolanaRail()
			// What llm.local's auto parallel_slots and its KV check size for.
			if got := cfg.AdmittedTickets(); got != tc.admitted {
				t.Errorf("the node admits %d at once, want %d", got, tc.admitted)
			}
			if !cfg.SharesSlotPool() || sol.SharesSlotPool() != tc.shares {
				t.Errorf("shares the pool: node %v, rail %v; want true, %v", cfg.SharesSlotPool(), sol.SharesSlotPool(), tc.shares)
			}
			for m, want := range tc.want {
				if got := sol.Zs.MaxActiveTicketsFor(m); got != want {
					t.Errorf("rail caps %s at %d, want %d", m, got, want)
				}
				if got := cfg.Zs.MaxActiveTicketsFor(m); got != node[m] {
					t.Errorf("the rail's cap moved the node's %s to %d, want %d", m, got, node[m])
				}
			}
		})
	}
}

// llm.local sizes its KV cache for every ticket the node runs at once, so a
// rail's own cap counts: 4 × 800k fits the ceiling, 6 × 800k doesn't.
func TestRails_OwnTicketCapCountsInTheLocalKVCache(t *testing.T) {
	dir := t.TempDir()
	bin, model := filepath.Join(dir, "llama-server"), filepath.Join(dir, "m.gguf")
	for _, p := range []string{bin, model} {
		if err := os.WriteFile(p, nil, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	yaml := func(railCap string) string {
		block := solanaRailBlock
		if railCap != "" {
			block = strings.Replace(block, "      node_id: 2\n", "      node_id: 2\n      max_active_tickets: "+railCap+"\n", 1)
		}
		return `
server:
  listen: "0.0.0.0:7777"
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  models:
    org/m:
      source: hf:org/m
      pricing: {input_rate: 0.1, output_rate: 0.2}
llm:
  provider: local
  local:
    binary_path: ` + bin + `
    models:
      - id: org/m
        model_path: ` + model + `
        context_window: 800000
` + block
	}
	if _, err := loadYAML(t, yaml("")); err != nil {
		t.Fatalf("one pool of 4: %v", err)
	}
	_, err := loadYAML(t, yaml("2"))
	if err == nil || !strings.Contains(err.Error(), "rails.solana.zs.max_active_tickets") || !strings.Contains(err.Error(), "(6)") {
		t.Fatalf("err %v, want the KV check refusing 6 slots, naming the rail's cap", err)
	}
}

// The rail's lifetime defaults to the node's, which Solana caps.
func TestRails_TicketTTLAboveSolanasCapNamesTheRailsKnob(t *testing.T) {
	block := strings.Replace(solanaRailBlock, "      ticket_ttl: 20s\n", "", 1)
	yaml := strings.Replace(servingYAML("", block), `ticket_ttl: "30s"`, `ticket_ttl: "60s"`, 1)
	_, err := loadYAML(t, yaml)
	if err == nil || !strings.Contains(err.Error(), "rails.solana.zs.ticket_ttl") {
		t.Fatalf("err %v, want a refusal naming rails.solana.zs.ticket_ttl", err)
	}
}

func TestRails_ChainOverridesFromEnv(t *testing.T) {
	const program = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"
	t.Setenv("NODE_RAILS_SOLANA_CHAIN_NETWORK", "localnet")
	t.Setenv("NODE_RAILS_SOLANA_CHAIN_RPC_URL", "https://rpc.example.com/key/")
	t.Setenv("NODE_RAILS_SOLANA_CHAIN_PROGRAM_ID", program)
	t.Setenv("NODE_RAILS_SOLANA_CHAIN_WS_URL", "wss://ws.example.com/key")
	cfg, err := loadYAML(t, servingYAML("", solanaRailBlock))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	chain := cfg.Rails.Solana.Chain
	if chain.Network != "localnet" || chain.RPCURL != "https://rpc.example.com/key/" || chain.ProgramID != program || chain.WSURL != "wss://ws.example.com/key" {
		t.Errorf("rail chain network %q, rpc %q, program %q, ws %q; want each env value in its own field", chain.Network, chain.RPCURL, chain.ProgramID, chain.WSURL)
	}
	rail := cfg.SolanaRail().Chain
	if rail.ResolvedRPCURL != "https://rpc.example.com/key" || rail.ResolvedWSURL != "wss://ws.example.com/key" {
		t.Errorf("rail rpc %q, ws %q; want the env's", rail.ResolvedRPCURL, rail.ResolvedWSURL)
	}
	if cfg.Chain.RPCURL != "" || cfg.Chain.WSURL != "" {
		t.Errorf("the env's rail endpoints reached the Algorand rail's chain: %q, %q", cfg.Chain.RPCURL, cfg.Chain.WSURL)
	}
}

func TestRails_Refusals(t *testing.T) {
	cases := map[string]struct{ chain, block, want string }{
		"beside a Solana node": {
			chain: "chain:\n  rail: solana\n  network: devnet\n", block: solanaRailBlock,
			want: "chain.rail is already solana",
		},
		"a route's segment": {
			block: strings.Replace(solanaRailBlock, "    chain:", "    base_path: /v1\n    chain:", 1), want: "base_path",
		},
		"two segments": {
			block: strings.Replace(solanaRailBlock, "    chain:", "    base_path: /a/b\n    chain:", 1), want: "base_path",
		},
		"the readiness route": {
			block: strings.Replace(solanaRailBlock, "    chain:", "    base_path: /healthz\n    chain:", 1), want: "base_path",
		},
		"the liveness route": {
			block: strings.Replace(solanaRailBlock, "    chain:", "    base_path: /livez\n    chain:", 1), want: "base_path",
		},
		"the metrics route": {
			block: strings.Replace(solanaRailBlock, "    chain:", "    base_path: /metrics\n    chain:", 1), want: "base_path",
		},
		"a dot first": {
			block: strings.Replace(solanaRailBlock, "    chain:", "    base_path: /.x\n    chain:", 1), want: "base_path",
		},
		"a dash first": {
			block: strings.Replace(solanaRailBlock, "    chain:", "    base_path: /-x\n    chain:", 1), want: "base_path",
		},
		"uppercase": {
			block: strings.Replace(solanaRailBlock, "    chain:", "    base_path: /Sol\n    chain:", 1), want: "base_path",
		},
		"no slash": {
			block: strings.Replace(solanaRailBlock, "    chain:", "    base_path: sol\n    chain:", 1), want: "base_path",
		},
		"another rail": {
			block: strings.Replace(solanaRailBlock, "      network: devnet", "      rail: algorand\n      network: devnet", 1), want: "rails.solana.chain.rail",
		},
		"no ledger beside a durable one": {
			chain: "", block: solanaRailBlock, want: "rails.solana.zs.settlement_db_path is required",
		},
		"the same ledger": {
			block: strings.Replace(solanaRailBlock, "      node_id: 2", "      node_id: 2\n      settlement_db_path: /data/ledger.db", 1),
			want:  "must differ",
		},
		"an unknown cluster": {
			block: strings.Replace(solanaRailBlock, "      network: devnet", "      network: mainnet-beta-typo", 1), want: "rails.solana: chain.network",
		},
		"a free image route": {
			block: solanaRailBlock + "image_llm:\n  provider: comfyui\n  comfyui:\n    base_url: http://127.0.0.1:8188\n",
			want:  "both rails serve zs.models",
		},
		"a negative ticket cap": {
			block: strings.Replace(solanaRailBlock, "      node_id: 2", "      node_id: 2\n      max_active_tickets: -1", 1),
			want:  "rails.solana.zs.max_active_tickets must be positive",
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			yaml := servingYAML(c.chain, c.block)
			if strings.Contains(c.want, "settlement_db_path") || c.want == "must differ" {
				yaml = strings.Replace(yaml, "  ticket_ttl: \"30s\"\n", "  ticket_ttl: \"30s\"\n  settlement_db_path: /data/ledger.db\n", 1)
			}
			if name == "a free image route" {
				yaml = strings.Replace(yaml, "  models:\n", "  models:\n    img:\n      image:\n        backend: comfyui\n        image_rate: 0\n        defaults:\n          width: 1024\n          height: 1024\n          steps: 20\n          cfg: 7.0\n        comfyui:\n          template_internal: zimage\n", 1)
			}
			_, err := loadYAML(t, yaml)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err %v, want one containing %q", err, c.want)
			}
			t.Log(err)
		})
	}
}

// Under TEE each rail mints its own evidence from the one enclave, so each
// needs its own cache: in one file the two refreshers overwrite each other.
func TestRails_UnderTEEEachRailCachesItsOwnEvidence(t *testing.T) {
	binaryPath, modelPath := writeLocalFixtures(t)
	cache := filepath.Join(t.TempDir(), "evidence.json")
	yaml := `
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "20s"
  models:
    qwen-stub:
      pricing:
        input_rate: 0.00015
        output_rate: 0.0006
      context:
        context_window: 4096
llm:
  provider: "local"
  local:
    binary_path: "` + binaryPath + `"
    models:
      - id: "qwen-stub"
        model_path: "` + modelPath + `"
        context_window: 4096
tee:
  mode: "stub"
  dataflow: "sealed_local"
  attestation:
    evidence_cache_path: "` + cache + `"
` + solanaRailBlock
	cfg, err := loadYAML(t, yaml)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	sol := cfg.SolanaRail()
	if sol == nil || sol.TEE.Mode != TEEModeStub {
		t.Fatalf("the Solana rail runs without the node's TEE: %+v", sol)
	}
	if cfg.TEE.Attestation.EvidenceCachePath != cache {
		t.Errorf("the Algorand rail's cache moved to %q", cfg.TEE.Attestation.EvidenceCachePath)
	}
	if want := filepath.Join(filepath.Dir(cache), "evidence.solana.json"); sol.TEE.Attestation.EvidenceCachePath != want {
		t.Errorf("the Solana rail caches at %q, want %q", sol.TEE.Attestation.EvidenceCachePath, want)
	}
}

func TestRailCachePath(t *testing.T) {
	for in, want := range map[string]string{
		"":                       "",
		"/data/evidence.json":    "/data/evidence.solana.json",
		"/data/evidence":         "/data/evidence.solana",
		"/data/v1.2/evidence.gz": "/data/v1.2/evidence.solana.gz",
	} {
		if got := railCachePath(in, RailSolana); got != want {
			t.Errorf("railCachePath(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestRails_OwnLedgers(t *testing.T) {
	yaml := strings.Replace(servingYAML("", strings.Replace(solanaRailBlock, "      node_id: 2", "      node_id: 2\n      settlement_db_path: /data/sol.db", 1)),
		"  ticket_ttl: \"30s\"\n", "  ticket_ttl: \"30s\"\n  settlement_db_path: /data/algo.db\n", 1)
	cfg, err := loadYAML(t, yaml)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Zs.SettlementDBPath != "/data/algo.db" || cfg.SolanaRail().Zs.SettlementDBPath != "/data/sol.db" {
		t.Errorf("ledgers %q and %q", cfg.Zs.SettlementDBPath, cfg.SolanaRail().Zs.SettlementDBPath)
	}
}

// The listener's TLS and the NFD record are the Algorand rail's, backed by its
// NFD; the Solana rail's view clears them, or its validation would refuse
// them as Algorand settings on Solana.
func TestRails_BesideAnAlgorandNodeOnACMEAndIPSync(t *testing.T) {
	yaml := strings.Replace(servingYAML("algod:\n  network: testnet\n", solanaRailBlock),
		"server:\n  listen: \"0.0.0.0:7777\"\n",
		"server:\n  listen: \"0.0.0.0:7777\"\n  tls:\n    mode: acme\n    ip_sync:\n      enabled: true\n", 1)
	yaml = strings.Replace(yaml, "  ticket_ttl: \"30s\"\n", "  ticket_ttl: \"30s\"\n  nfd_record_name: node1\n", 1)
	cfg, err := loadYAML(t, yaml)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Server.TLS.Mode != "acme" || !cfg.Server.TLS.IPSync.Enabled || cfg.Zs.NFDRecordName != "node1" {
		t.Errorf("the Algorand rail lost its TLS or NFD record: %+v, %q", cfg.Server.TLS, cfg.Zs.NFDRecordName)
	}
	sol := cfg.SolanaRail()
	if sol == nil {
		t.Fatal("no Solana rail")
	}
	if sol.Server.TLS.Mode == "acme" || sol.Server.TLS.IPSync.Enabled || sol.Zs.NFDRecordName != "" {
		t.Errorf("the Solana rail carries the Algorand rail's TLS or NFD record: %+v, %q", sol.Server.TLS, sol.Zs.NFDRecordName)
	}
}

// Each rail reads its own signing-balance threshold, so on a node serving both
// neither is "the other rail's", and the Solana rail's own notices name it.
func TestRails_SigningBalanceNotices(t *testing.T) {
	yaml := strings.Replace(servingYAML("", solanaRailBlock),
		"  ticket_ttl: \"30s\"\n", "  ticket_ttl: \"30s\"\n  signing_balance:\n    warn_below_algos: 12\n    warn_below_sol: 0.000001\n", 1)
	cfg, err := loadYAML(t, yaml)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	var sawFloor bool
	for _, d := range cfg.Diagnostics() {
		if strings.Contains(d.Msg, "does nothing on") {
			t.Errorf("a node serving both rails is told a threshold does nothing: %q", d.Msg)
		}
		if strings.HasPrefix(d.Msg, "rails.solana: ") && strings.Contains(d.Msg, "warn_below_sol") {
			sawFloor = true
		}
	}
	if !sawFloor {
		t.Errorf("no rails.solana notice that warn_below_sol sits under the routing floor; got %+v", cfg.Diagnostics())
	}
}

// The rail's pass repeats the node's shared checks, so their notices would be
// raised twice, once prefixed as the Solana rail's.
func TestRails_SharedNoticesAreRaisedOnce(t *testing.T) {
	yaml := strings.Replace(servingYAML("", solanaRailBlock),
		"  ticket_ttl: \"30s\"\n", "  ticket_ttl: \"30s\"\n  signing_balance:\n    poll_interval: 0s\n", 1)
	yaml = strings.Replace(yaml, "    gpt-test:\n", "    gpt-test:\n      context:\n        context_window: 1000\n        max_output_tokens: 1000\n", 1)
	cfg, err := loadYAML(t, yaml)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	count := map[string]int{}
	for _, d := range cfg.Diagnostics() {
		count[strings.TrimPrefix(d.Msg, "rails.solana: ")]++
	}
	var shared bool
	for msg, n := range count {
		if strings.Contains(msg, "max_output_tokens") {
			shared = true
			if n != 1 {
				t.Errorf("%d copies of %q, want 1", n, msg)
			}
		}
	}
	if !shared {
		t.Fatalf("no max_output_tokens notice to dedupe; got %+v", cfg.Diagnostics())
	}
}

// The rail's identity is its own block's: its owner and signer are Solana
// keys, and the Algorand rail's NFD and network-fee count stay off it.
func TestRails_TheRailKeepsItsOwnIdentity(t *testing.T) {
	const algoAddr = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAY5HFKQ"
	const solOwner, solSigner = "So11111111111111111111111111111111111111112", "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"
	t.Setenv("NODE_ZS_OWNER_ADDR", algoAddr)
	t.Setenv("NODE_ZS_SIGNING_ADDR", algoAddr)
	t.Setenv("NODE_ZS_NFD_APP_ID", "12345")
	block := strings.Replace(solanaRailBlock, "      node_id: 2\n",
		"      node_id: 2\n      owner_addr: "+solOwner+"\n      signing_addr: "+solSigner+"\n", 1)
	yaml := strings.Replace(servingYAML("algod:\n  network: testnet\n", block),
		"  ticket_ttl: \"30s\"\n", "  ticket_ttl: \"30s\"\n  min_charge:\n    algo_txns: 7\n", 1)
	cfg, err := loadYAML(t, yaml)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Zs.OwnerAddr != algoAddr || cfg.Zs.SigningAddr != algoAddr || cfg.Zs.NFDAppID != 12345 || cfg.Zs.MinCharge.AlgoTxns != 7 {
		t.Errorf("the Algorand rail's identity moved: %q %q nfd %d algo_txns %d",
			cfg.Zs.OwnerAddr, cfg.Zs.SigningAddr, cfg.Zs.NFDAppID, cfg.Zs.MinCharge.AlgoTxns)
	}
	sol := cfg.SolanaRail()
	if sol.Zs.OwnerAddr != solOwner || sol.Zs.SigningAddr != solSigner {
		t.Errorf("the Solana rail's owner %q and signer %q, want its block's", sol.Zs.OwnerAddr, sol.Zs.SigningAddr)
	}
	if sol.Zs.NFDAppID != 0 || sol.Zs.MinCharge.AlgoTxns != 0 {
		t.Errorf("the Algorand rail's nfd %d or algo_txns %d leaked into the Solana rail's", sol.Zs.NFDAppID, sol.Zs.MinCharge.AlgoTxns)
	}
}
