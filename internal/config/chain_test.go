/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package config

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"log/slog"
	"math"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TxnLab/zerosignal/go/selection"
	"github.com/TxnLab/zerosignal/go/solana/zsescrow"
	"github.com/TxnLab/zerosignal/go/ticket"
)

// servingYAML is a minimal serving node with chain and extra appended under
// their own top-level keys, so a case adds a block without restating the rest.
func servingYAML(chain, extra string) string {
	return `
server:
  listen: "0.0.0.0:7777"
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  models:
    gpt-test:
      pricing:
        input_rate: 0.00015
        output_rate: 0.0006
llm:
  provider: "openai_passthrough"
  openai:
    base_url: "https://example.com/v1/"
    api_key: "sk-yaml"
` + chain + extra
}

// A config with no chain block is the Algorand node it always was: the
// mainnet default and its escrow preset still apply.
func TestChain_AbsentIsAlgorandUnchanged(t *testing.T) {
	cfg, err := loadYAML(t, servingYAML("", ""))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Chain.ResolvedRail != ticket.RailAlgorand || cfg.Chain.Solana() {
		t.Errorf("rail = %v, want Algorand", cfg.Chain.ResolvedRail)
	}
	if cfg.Algod.Network != "mainnet" || cfg.Zs.EscrowAppID != 3628061142 {
		t.Errorf("algod.network = %q, escrow_app_id = %d; want mainnet's defaults", cfg.Algod.Network, cfg.Zs.EscrowAppID)
	}
}

func TestChain_SolanaPreset(t *testing.T) {
	cfg, err := loadYAML(t, servingYAML("chain:\n  rail: Solana\n  network: Devnet\n", ""))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	devnet, _ := zsescrow.ClusterPreset(zsescrow.ClusterDevnet)
	if !cfg.Chain.Solana() || cfg.Chain.ResolvedRPCURL != devnet.RPCEndpoint || cfg.Chain.ResolvedProgram != devnet.Program {
		t.Errorf("chain = %+v, want devnet's preset", cfg.Chain)
	}
	// Algorand's defaults must not reach a Solana node.
	if cfg.Algod.Network != "" || cfg.Algod.ResolvedEndpoint != "" || cfg.Zs.EscrowAppID != 0 {
		t.Errorf("algod = %+v, escrow_app_id = %d; want none on Solana", cfg.Algod, cfg.Zs.EscrowAppID)
	}
}

// Parity at finality unless the operator says otherwise.
func TestChain_SolanaOpenPolicy(t *testing.T) {
	cfg, err := loadYAML(t, servingYAML("chain:\n  rail: solana\n  network: devnet\n", ""))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Chain.ResolvedOpenStrict || cfg.Chain.ResolvedOpenCommitment != OpenCommitFinalized {
		t.Errorf("strict %v at %q, want parity at finalized", cfg.Chain.ResolvedOpenStrict, cfg.Chain.ResolvedOpenCommitment)
	}
	cfg, err = loadYAML(t, servingYAML("chain:\n  rail: solana\n  network: devnet\n  open_policy: Strict\n  open_commitment: Confirmed\n", ""))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.Chain.ResolvedOpenStrict || cfg.Chain.ResolvedOpenCommitment != OpenCommitConfirmed {
		t.Errorf("strict %v at %q, want strict at confirmed", cfg.Chain.ResolvedOpenStrict, cfg.Chain.ResolvedOpenCommitment)
	}
}

// Hourly above one USDC unless the operator says otherwise.
func TestChain_SolanaPayoutCadence(t *testing.T) {
	cfg, err := loadYAML(t, servingYAML("chain:\n  rail: solana\n  network: devnet\n", ""))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Chain.ResolvedPayoutInterval != time.Hour || cfg.Chain.ResolvedPayoutMinMicroUSDC != 1_000_000 {
		t.Errorf("payout every %s above %d, want hourly above 1,000,000", cfg.Chain.ResolvedPayoutInterval, cfg.Chain.ResolvedPayoutMinMicroUSDC)
	}
	cfg, err = loadYAML(t, servingYAML("chain:\n  rail: solana\n  network: devnet\n  payout_interval: 1m\n  payout_min_micro_usdc: 5\n", ""))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Chain.ResolvedPayoutInterval != time.Minute || cfg.Chain.ResolvedPayoutMinMicroUSDC != 5 {
		t.Errorf("payout every %s above %d, want 1m above 5", cfg.Chain.ResolvedPayoutInterval, cfg.Chain.ResolvedPayoutMinMicroUSDC)
	}
}

// The websocket is the RPC's own URL under ws:// or wss://, except on the
// validator's default port, whose websocket is one up; chain.ws_url replaces
// it. The URLs carry no key here, but a real one does, so no refusal may
// spell the URL.
func TestChain_SolanaWebsocket(t *testing.T) {
	devnet, _ := zsescrow.ClusterPreset(zsescrow.ClusterDevnet)
	for _, tc := range []struct {
		name, chain, want, wantErr, wantWarn string
	}{
		{name: "devnet preset", chain: "network: devnet", want: "wss" + strings.TrimPrefix(devnet.RPCEndpoint, "https")},
		{name: "localnet preset", chain: "network: localnet", want: "ws://127.0.0.1:8900"},
		{name: "key in the query", chain: "rpc_url: https://devnet.example.com/?api-key=k\n  program_id: TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",
			want: "wss://devnet.example.com/?api-key=k"},
		{name: "a proxy's own port stays", chain: "rpc_url: http://127.0.0.1:18601\n  program_id: TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",
			want: "ws://127.0.0.1:18601"},
		{name: "configured", chain: "network: devnet\n  ws_url: wss://ws.example.com/k", want: "wss://ws.example.com/k"},
		{name: "credentials in rpc_url poll", chain: "rpc_url: https://u:secret@rpc.example.com\n  program_id: TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",
			wantWarn: "polls for its transactions' status"},
		{name: "none polls", chain: "network: devnet\n  ws_url: None", want: ""},
		{name: "ws_url not a websocket", chain: "network: devnet\n  ws_url: https://secret.example.com", wantErr: "must start with ws:// or wss://"},
		{name: "ws_url without a host", chain: "network: devnet\n  ws_url: ws:///secret", wantErr: "names no host"},
		{name: "ws_url with credentials", chain: "network: devnet\n  ws_url: wss://u:secret@ws.example.com", wantErr: "carries credentials"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := loadYAML(t, servingYAML("chain:\n  rail: solana\n  "+tc.chain+"\n", ""))
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want one saying %q", err, tc.wantErr)
				}
				if strings.Contains(err.Error(), "secret") {
					t.Fatalf("the refusal spells the URL: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			if cfg.Chain.ResolvedWSURL != tc.want {
				t.Errorf("ws url = %q, want %q", cfg.Chain.ResolvedWSURL, tc.want)
			}
			var warned bool
			for _, d := range cfg.Diagnostics() {
				warned = warned || (d.Level == slog.LevelWarn && strings.Contains(d.Msg, tc.wantWarn))
			}
			if tc.wantWarn != "" && !warned {
				t.Errorf("no warning saying %q in %+v", tc.wantWarn, cfg.Diagnostics())
			}
		})
	}
	t.Run("an Algorand node refuses it", func(t *testing.T) {
		if _, err := loadYAML(t, servingYAML("chain:\n  ws_url: wss://ws.example.com\n", "")); err == nil || !strings.Contains(err.Error(), "chain.ws_url") {
			t.Fatalf("err = %v, want chain.ws_url refused on Algorand", err)
		}
	})
}

func TestChain_SolanaOverrides(t *testing.T) {
	const program = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"
	t.Run("endpoint and program", func(t *testing.T) {
		cfg, err := loadYAML(t, servingYAML("chain:\n  rail: solana\n  rpc_url: http://10.0.0.5:8899/\n  program_id: "+program+"\n", ""))
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if cfg.Chain.ResolvedRPCURL != "http://10.0.0.5:8899" || cfg.Chain.ResolvedProgram.String() != program {
			t.Errorf("chain = %+v", cfg.Chain)
		}
	})
	t.Run("endpoint over a preset warns", func(t *testing.T) {
		cfg, err := loadYAML(t, servingYAML("chain:\n  rail: solana\n  network: devnet\n  rpc_url: https://rpc.example.com\n", ""))
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if cfg.Chain.ResolvedRPCURL != "https://rpc.example.com" {
			t.Errorf("rpc = %q", cfg.Chain.ResolvedRPCURL)
		}
		var warned bool
		for _, d := range cfg.Diagnostics() {
			warned = warned || (d.Level == slog.LevelWarn && strings.Contains(d.Msg, "chain.rpc_url overrides the devnet preset"))
		}
		if !warned {
			t.Errorf("no warning that the program is still devnet's: %+v", cfg.Diagnostics())
		}
	})
	t.Run("env", func(t *testing.T) {
		t.Setenv("NODE_CHAIN_RAIL", "solana")
		t.Setenv("NODE_CHAIN_NETWORK", "localnet")
		t.Setenv("NODE_CHAIN_RPC_URL", "http://127.0.0.1:9999")
		t.Setenv("NODE_CHAIN_PROGRAM_ID", program)
		cfg, err := loadYAML(t, servingYAML("", ""))
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if !cfg.Chain.Solana() || cfg.Chain.ResolvedRPCURL != "http://127.0.0.1:9999" || cfg.Chain.ResolvedProgram.String() != program {
			t.Errorf("chain = %+v", cfg.Chain)
		}
	})
}

func TestChain_Refusals(t *testing.T) {
	const solana = "chain:\n  rail: solana\n  network: devnet\n"
	cases := map[string]struct{ chain, extra, want string }{
		"unknown rail":              {"chain:\n  rail: ethereum\n", "", "chain.rail must be"},
		"unknown cluster":           {"chain:\n  rail: solana\n  network: mainnet\n", "", "chain.network must be one of devnet|localnet"},
		"no network or endpoint":    {"chain:\n  rail: solana\n", "", "chain.network or chain.rpc_url is required"},
		"endpoint, no program":      {"chain:\n  rail: solana\n  rpc_url: http://127.0.0.1:8899\n", "", "chain.program_id is required"},
		"bad program":               {"chain:\n  rail: solana\n  network: devnet\n  program_id: not-a-key\n", "", "chain.program_id"},
		"bad endpoint scheme":       {"chain:\n  rail: solana\n  rpc_url: ws://127.0.0.1:8900\n  program_id: TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA\n", "", "chain.rpc_url must start with"},
		"solana fields on algorand": {"chain:\n  network: devnet\n", "", "are the Solana rail's"},
		"endpoint on algorand":      {"chain:\n  rail: algorand\n  rpc_url: http://127.0.0.1:8899\n", "", "are the Solana rail's"},
		"program on algorand":       {"chain:\n  rail: algorand\n  program_id: TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA\n", "", "are the Solana rail's"},
		"open policy on algorand":   {"chain:\n  open_policy: strict\n", "", "are the Solana rail's"},
		"commitment on algorand":    {"chain:\n  open_commitment: confirmed\n", "", "are the Solana rail's"},
		"payout every on algorand":  {"chain:\n  payout_interval: 2h\n", "", "are the Solana rail's"},
		"payout floor on algorand":  {"chain:\n  payout_min_micro_usdc: 1\n", "", "are the Solana rail's"},
		"payout every 59s":          {"chain:\n  rail: solana\n  network: devnet\n  payout_interval: 59s\n", "", "chain.payout_interval 59s is under 1m0s"},
		"unknown open policy":       {"chain:\n  rail: solana\n  network: devnet\n  open_policy: eager\n", "", "chain.open_policy must be parity or strict"},
		"unknown commitment":        {"chain:\n  rail: solana\n  network: devnet\n  open_commitment: processed\n", "", "chain.open_commitment must be confirmed or finalized"},
		"algod on solana":           {solana, "algod:\n  network: testnet\n", "algod.* is the Algorand rail's"},
		"algod typo on solana":      {solana, "algod:\n  network: mainet\n", "algod.* is the Algorand rail's"},
		"algod endpoint on solana":  {solana, "algod:\n  endpoint: http://127.0.0.1:4001\n", "algod.* is the Algorand rail's"},
		"algod token on solana":     {solana, "algod:\n  token: secret\n", "algod.* is the Algorand rail's"},
		"zero program":              {"chain:\n  rail: solana\n  network: devnet\n  program_id: \"11111111111111111111111111111111\"\n", "", "all-zero key"},
		"nfd record on solana":      {solana, "", "zs.nfd_record_name is the Algorand rail's"},
		"ip_sync on solana":         {solana, "", "server.tls.ip_sync is the Algorand rail's"},
		"escrow app on solana":      {solana, "", "zs.escrow_app_id is the Algorand rail's"},
		"nfd on solana":             {solana, "", "zs.nfd_app_id is the Algorand rail's"},
		"acme on solana":            {solana, "", `server.tls.mode "acme" is the Algorand rail's`},
		"algorand signer on solana": {solana, "", "zs.signing_addr"},
		"algo_txns on solana":       {solana, "", "zs.min_charge.algo_txns is the Algorand rail's"},
		"lamports on algorand":      {"", "", "zs.min_charge.lamports is the Solana rail's"},
		"free budget on algorand":   {"chain:\n  free_daily_tokens: 5\n", "", "are the Solana rail's"},
		"free cap on algorand":      {"chain:\n  free_max_in_flight: 1\n", "", "are the Solana rail's"},
		"negative free cap":         {"chain:\n  rail: solana\n  network: devnet\n  free_max_in_flight: -1\n", "", "chain.free_max_in_flight -1 is negative"},
		"issuers on algorand":       {"chain:\n  free_credit_issuers: []\n", "", "are the Solana rail's"},
		"share on algorand":         {"chain:\n  free_uncredited_share: 0.5\n", "", "are the Solana rail's"},
		"zero share":                {"chain:\n  rail: solana\n  network: localnet\n  free_uncredited_share: 0\n", "", "chain.free_uncredited_share 0 must be above 0"},
		"free image on solana":      {solana, "", "zs.models.img is a free image route"},
		"free image edit on solana": {solana, "", "zs.models.img is a free image route"},
		"long ticket_ttl on solana": {solana, "", "zs.ticket_ttl 30.001s is past 30s"},
	}
	// The zs and server settings sit inside blocks servingYAML already
	// opens, so those cases set them through the environment.
	env := map[string][2]string{
		"escrow app on solana":      {"NODE_ZS_ESCROW_APP_ID", "765860477"},
		"nfd on solana":             {"NODE_ZS_NFD_APP_ID", "12345"},
		"nfd record on solana":      {"NODE_ZS_NFD_RECORD_NAME", "node1"},
		"algorand signer on solana": {"NODE_ZS_SIGNING_ADDR", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAY5HFKQ"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if kv, ok := env[name]; ok {
				t.Setenv(kv[0], kv[1])
			}
			yaml := servingYAML(tc.chain, tc.extra)
			// Settings inside a block servingYAML already opens go in by
			// rewriting the line they belong under.
			const listen, zs, rates = "  listen: \"0.0.0.0:7777\"\n", "zs:\n", "input_rate: 0.00015\n        output_rate: 0.0006\n"
			const img = "  models:\n    img:\n      image:\n        backend: comfy\n"
			edit, ok := map[string][2]string{
				// A bad interval too: the refusal must come before the TLS
				// checks, whose own error would name the wrong fix.
				"acme on solana":            {listen, listen + "  tls:\n    mode: acme\n"},
				"ip_sync on solana":         {listen, listen + "  tls:\n    mode: manual\n    ip_sync:\n      enabled: true\n      interval: \"-1s\"\n"},
				"algo_txns on solana":       {zs, zs + "  min_charge:\n    algo_txns: 7\n"},
				"lamports on algorand":      {zs, zs + "  min_charge:\n    lamports: 20000\n"},
				"free image on solana":      {"  models:\n", img + "        image_rate: 0\n        image_edit_rate: 0.04\n"},
				"free image edit on solana": {"  models:\n", img + "        image_rate: 0.04\n        image_edit_rate: 0\n"},
				"long ticket_ttl on solana": {"  ticket_ttl: \"30s\"\n", "  ticket_ttl: \"30001ms\"\n"},
			}[name]
			if ok {
				if !strings.Contains(yaml, edit[0]) {
					t.Fatalf("servingYAML has no %q to rewrite", edit[0])
				}
				yaml = strings.Replace(yaml, edit[0], edit[1], 1)
			}
			_, err := loadYAML(t, yaml)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("Load error = %v, want one containing %q", err, tc.want)
			}
		})
	}
}

// Naming the Algorand rail is the same as naming none.
func TestChain_ExplicitAlgorandIsTheDefault(t *testing.T) {
	cfg, err := loadYAML(t, servingYAML("chain:\n  rail: Algorand\n", ""))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Chain.Solana() || cfg.Algod.Network != "mainnet" || cfg.Zs.EscrowAppID != 3628061142 {
		t.Errorf("chain = %+v, algod.network = %q, escrow_app_id = %d; want mainnet's Algorand defaults",
			cfg.Chain, cfg.Algod.Network, cfg.Zs.EscrowAppID)
	}
}

func TestChain_SchemeIsCaseInsensitive(t *testing.T) {
	cfg, err := loadYAML(t, servingYAML("chain:\n  rail: solana\n  network: devnet\n  rpc_url: HTTPS://rpc.example.com\n", ""))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Chain.ResolvedRPCURL != "HTTPS://rpc.example.com" {
		t.Errorf("rpc = %q", cfg.Chain.ResolvedRPCURL)
	}
}

// The lamports floor is the Solana rail's own, and a priced image route
// is not a free one.
func TestChain_SolanaLamportsAndPricedImage(t *testing.T) {
	yaml := strings.Replace(servingYAML("chain:\n  rail: solana\n  network: devnet\n", ""), "zs:\n",
		"zs:\n  min_charge:\n    lamports: 20000\n", 1)
	cfg, err := loadYAML(t, yaml)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Zs.MinCharge.Lamports != 20000 {
		t.Errorf("min_charge.lamports = %d, want 20000", cfg.Zs.MinCharge.Lamports)
	}
	h := HayaiConfig{Models: map[string]ModelConfig{"img": {Image: &ImageConfig{Rate: new(0.04), EditRate: new(0.04)}}}}
	if err := refuseFreeImageRoutes(&h); err != nil {
		t.Errorf("a priced image route refused: %v", err)
	}
}

// A free token model is served on Solana, under a daily token budget and a
// cap on free turns in flight.
func TestChain_SolanaFreeTier(t *testing.T) {
	const solana = "chain:\n  rail: solana\n  network: devnet\n"
	free := strings.Replace(servingYAML(solana, ""), "input_rate: 0.00015\n        output_rate: 0.0006\n",
		"input_rate: 0\n        output_rate: 0\n", 1)
	freeDefault := strings.Replace(servingYAML(solana, ""), "zs:\n",
		"zs:\n  default_pricing:\n    input_rate: 0\n    output_rate: 0\n", 1)
	for name, yaml := range map[string]string{"free model": free, "free default": freeDefault} {
		cfg, err := loadYAML(t, yaml)
		if err != nil {
			t.Fatalf("%s: Load: %v", name, err)
		}
		if cfg.Chain.ResolvedFreeDailyTokens != DefaultFreeDailyTokens || cfg.Chain.ResolvedFreeMaxInFlight != DefaultFreeMaxInFlight {
			t.Errorf("%s: %d tokens a day, %d in flight; want the defaults", name, cfg.Chain.ResolvedFreeDailyTokens, cfg.Chain.ResolvedFreeMaxInFlight)
		}
	}
	cfg, err := loadYAML(t, servingYAML(solana+"  free_daily_tokens: 5000\n  free_max_in_flight: 7\n", ""))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Chain.ResolvedFreeDailyTokens != 5000 || cfg.Chain.ResolvedFreeMaxInFlight != 7 {
		t.Errorf("%d tokens a day, %d in flight; want 5000 and 7", cfg.Chain.ResolvedFreeDailyTokens, cfg.Chain.ResolvedFreeMaxInFlight)
	}
}

// A node trusts the preset's free-credit issuers unless it names its own,
// and the localnet issuer, whose private key is public, only on a loopback
// RPC.
func TestChain_FreeCreditIssuers(t *testing.T) {
	localnet, _ := zsescrow.ClusterPreset(zsescrow.ClusterLocalnet)
	testKey := localnet.FreeCreditIssuers[0].Key
	other := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, ed25519.PublicKeySize))
	list := func(keys ...string) *[]string { return &keys }
	for name, tc := range map[string]struct {
		network, rpcURL string
		issuers         *[]string
		want            []string
		err             string
	}{
		"localnet preset on loopback":     {network: "localnet", want: []string{testKey}},
		"localnet preset on localhost":    {network: "localnet", rpcURL: "http://localhost:8899", want: []string{testKey}},
		"localnet preset on a remote RPC": {network: "localnet", rpcURL: "https://rpc.example.com"},
		"devnet preset":                   {network: "devnet"},
		"no preset":                       {rpcURL: "http://127.0.0.1:8899"},
		"named":                           {network: "devnet", issuers: list(other), want: []string{other}},
		"none":                            {network: "localnet", issuers: list()},
		"the test key on loopback":        {network: "devnet", rpcURL: "http://127.0.0.1:8899", issuers: list(testKey, other), want: []string{testKey, other}},
		"the test key on a remote RPC":    {network: "devnet", issuers: list(other, testKey), err: "chain.free_credit_issuers[1] is a test issuer whose private key is public"},
		"a bad key":                       {network: "devnet", issuers: list(other, "AAAA"), err: "chain.free_credit_issuers[1]"},
		"a repeat":                        {network: "devnet", issuers: list(other, other), err: "chain.free_credit_issuers[1] repeats"},
	} {
		t.Run(name, func(t *testing.T) {
			c := ChainConfig{Rail: RailSolana, Network: tc.network, RPCURL: tc.rpcURL, FreeCreditIssuers: tc.issuers}
			if tc.network == "" {
				c.ProgramID = zsescrow.ProgramID.String()
			}
			_, err := c.Resolve()
			if tc.err != "" {
				if err == nil || !strings.Contains(err.Error(), tc.err) {
					t.Fatalf("Resolve: %v, want %q", err, tc.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, k := range c.ResolvedFreeCreditIssuers {
				got = append(got, base64.StdEncoding.EncodeToString(k))
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("trusts %v, want %v", got, tc.want)
			}
		})
	}
	// YAML tells an empty list from an absent one.
	cfg, err := loadYAML(t, servingYAML("chain:\n  rail: solana\n  network: localnet\n  free_credit_issuers: []\n", ""))
	if err != nil {
		t.Fatal(err)
	}
	if n := len(cfg.Chain.ResolvedFreeCreditIssuers); n != 0 {
		t.Errorf("free_credit_issuers: [] trusts %d issuers, want none", n)
	}
	if cfg, err = loadYAML(t, servingYAML("chain:\n  rail: solana\n  network: localnet\n", "")); err != nil {
		t.Fatal(err)
	}
	if n := len(cfg.Chain.ResolvedFreeCreditIssuers); n != 1 {
		t.Errorf("no free_credit_issuers trusts %d issuers, want the preset's one", n)
	}
}

// Turns without a credit get half the free tier by default and any share
// above 0, up to 1, as set; an explicit 0 is refused rather than read as
// unset, and a share is noted as idle on a node that trusts no issuer.
func TestChain_FreeUncreditedShare(t *testing.T) {
	share := func(v float64) *float64 { return &v }
	for name, tc := range map[string]struct {
		network string
		share   *float64
		want    float64
		err     string
		idle    bool
	}{
		"default":         {network: "localnet", want: DefaultFreeUncreditedShare},
		"set":             {network: "localnet", share: share(0.25), want: 0.25},
		"all":             {network: "localnet", share: share(1), want: 1},
		"zero":            {network: "localnet", share: share(0), err: "chain.free_uncredited_share 0 must be above 0 and at most 1"},
		"negative":        {network: "localnet", share: share(-0.1), err: "chain.free_uncredited_share -0.1 must be above 0"},
		"above one":       {network: "localnet", share: share(1.5), err: "must be above 0 and at most 1"},
		"not a number":    {network: "localnet", share: share(math.NaN()), err: "must be above 0 and at most 1"},
		"idle":            {network: "devnet", share: share(0.25), want: 0.25, idle: true},
		"default, unused": {network: "devnet", want: DefaultFreeUncreditedShare},
	} {
		t.Run(name, func(t *testing.T) {
			c := ChainConfig{Rail: RailSolana, Network: tc.network, FreeUncreditedShare: tc.share}
			diags, err := c.Resolve()
			if tc.err != "" {
				if err == nil || !strings.Contains(err.Error(), tc.err) {
					t.Fatalf("Resolve: %v, want %q", err, tc.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if c.ResolvedFreeUncreditedShare != tc.want {
				t.Errorf("share %v, want %v", c.ResolvedFreeUncreditedShare, tc.want)
			}
			idle := slices.ContainsFunc(diags, func(d Diagnostic) bool {
				return d.Level == slog.LevelWarn && strings.Contains(d.Msg, "chain.free_uncredited_share has no effect")
			})
			if idle != tc.idle {
				t.Errorf("idle warning %v, want %v: %+v", idle, tc.idle, diags)
			}
		})
	}
}

// A Solana node's addresses are base58 keys, which the Algorand check would
// refuse.
func TestChain_SolanaSigningAddr(t *testing.T) {
	t.Setenv("NODE_ZS_SIGNING_ADDR", "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA")
	if _, err := loadYAML(t, servingYAML("chain:\n  rail: solana\n  network: devnet\n", "")); err != nil {
		t.Fatalf("Load: %v", err)
	}
}

// A Solana relay reads the program the chain block names, so it needs no
// escrow_app_id, which Solana refuses.
func TestChain_SolanaRelayOnly(t *testing.T) {
	cfg, err := loadYAML(t, "server:\n  listen: \"0.0.0.0:7777\"\nzs:\n  operator_id: 1\n  node_id: 1\n  relay_only: true\n"+
		"chain:\n  rail: solana\n  network: devnet\n")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.Zs.RelayOnly || cfg.LLM.Provider != "" || !cfg.Chain.Solana() {
		t.Errorf("relay_only %v, provider %q, solana %v", cfg.Zs.RelayOnly, cfg.LLM.Provider, cfg.Chain.Solana())
	}
}

func TestSigningBalance_SolanaDefaultWarnAboveRoutingFloor(t *testing.T) {
	sb := defaults().Zs.SigningBalance
	if sb.WarnBelowSOL != 0.05 || sb.WarnBelowLamports() != 50_000_000 {
		t.Errorf("default warn_below_sol = %v (%d lamports), want 0.05", sb.WarnBelowSOL, sb.WarnBelowLamports())
	}
	if sb.WarnBelowLamports() <= selection.MinSignerSpendableLamports {
		t.Errorf("default warn_below_sol is not above the routing floor")
	}
	for _, tc := range []struct {
		sol  float64
		want uint64
	}{{0, 0}, {-1, 0}, {0.0000000009, 0}, {0.00001012, 10_120}, {1.5, 1_500_000_000}} {
		if got := (SigningBalanceConfig{WarnBelowSOL: tc.sol}).WarnBelowLamports(); got != tc.want {
			t.Errorf("WarnBelowLamports(%v) = %d, want %d", tc.sol, got, tc.want)
		}
	}
	if err := validateSigningBalanceConfig(&SigningBalanceConfig{WarnBelowSOL: -0.1}); err == nil {
		t.Error("a negative warn_below_sol was accepted")
	}
}

// Each rail compares its own threshold with its own floor, and says so when
// the other rail's is set.
func TestWarnSigningBalanceBelowRoutingFloor_PerRail(t *testing.T) {
	for _, tc := range []struct {
		name   string
		solana bool
		sb     SigningBalanceConfig
		want   []string
	}{
		{"solana at the floor", true, SigningBalanceConfig{PollInterval: time.Minute, WarnBelowSOL: 0.00001012},
			[]string{"warn_below_sol (1.012e-05) is at or below the 1.012e-05 SOL spendable floor", "(the default is 0.05)"}},
		{"solana above it", true, SigningBalanceConfig{PollInterval: time.Minute, WarnBelowSOL: 0.00001013}, nil},
		{"solana's poller off", true, SigningBalanceConfig{WarnBelowSOL: 0.05}, []string{"below the 1.012e-05 SOL spendable floor"}},
		{"solana ignores the ALGO default", true, SigningBalanceConfig{PollInterval: time.Minute, WarnBelowAlgos: 10, WarnBelowSOL: 0.05}, nil},
		{"solana with an ALGO threshold", true, SigningBalanceConfig{PollInterval: time.Minute, WarnBelowAlgos: 5, WarnBelowSOL: 0.05},
			[]string{"warn_below_algos is the Algorand rail's and does nothing on Solana"}},
		{"algorand ignores the SOL default", false, SigningBalanceConfig{PollInterval: time.Minute, WarnBelowAlgos: 10, WarnBelowSOL: 0.05}, nil},
		{"algorand with a SOL threshold", false, SigningBalanceConfig{PollInterval: time.Minute, WarnBelowAlgos: 10, WarnBelowSOL: 1},
			[]string{"warn_below_sol is the Solana rail's and does nothing on Algorand"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &Config{}
			if tc.solana {
				cfg.Chain.ResolvedRail = ticket.RailSolana
			}
			cfg.Zs.SigningBalance = tc.sb
			warnSigningBalanceBelowRoutingFloor(cfg)
			var msgs []string
			for _, d := range cfg.Diagnostics() {
				msgs = append(msgs, d.Msg)
			}
			all := strings.Join(msgs, "\n")
			if len(tc.want) == 0 && len(msgs) != 0 {
				t.Errorf("unexpected notices:\n%s", all)
			}
			for _, w := range tc.want {
				if !strings.Contains(all, w) {
					t.Errorf("notices lack %q:\n%s", w, all)
				}
			}
		})
	}
}
