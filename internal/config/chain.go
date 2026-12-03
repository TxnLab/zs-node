/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package config

import (
	"crypto/ed25519"
	"fmt"
	"log/slog"
	"maps"
	"math"
	"net"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/TxnLab/zerosignal/go/freecredit"
	"github.com/TxnLab/zerosignal/go/solana"
	"github.com/TxnLab/zerosignal/go/solana/zsescrow"
	"github.com/TxnLab/zerosignal/go/ticket"
)

// Rail names as chain.rail spells them.
const (
	RailAlgorand = "algorand"
	RailSolana   = "solana"
)

// ChainConfig names the rail the node settles on. Algorand's settings stay
// where they always were (algod.*, zs.escrow_app_id), so a config with no
// chain block loads exactly as before; network, rpc_url and program_id are
// the Solana rail's.
type ChainConfig struct {
	Rail string `yaml:"rail,omitempty"`
	// Network is a Solana cluster preset (devnet, localnet), which supplies
	// rpc_url and program_id when they are unset.
	Network string `yaml:"network,omitempty"`
	RPCURL  string `yaml:"rpc_url,omitempty"`
	// WSURL is the RPC's websocket, where the node watches its transactions
	// land rather than polling each one's status. Unset is rpc_url under
	// ws:// or wss://, with the validator's default port 8899 moved to 8900;
	// none polls instead.
	WSURL     string `yaml:"ws_url,omitempty"`
	ProgramID string `yaml:"program_id,omitempty"`
	// OpenPolicy is when a paid request starts its work: parity (the
	// default) once the RPC's preflight accepts the payer's open, with a
	// watchdog that stops the work if the open fails to land, or strict
	// once the open reaches open_commitment, so no work is ever served for
	// an open that never lands. Strict costs each request the landing time.
	OpenPolicy string `yaml:"open_policy,omitempty"`
	// OpenCommitment is when an open counts as landed: finalized (the
	// default) or confirmed, the faster choice on a cluster whose
	// finality is slow.
	OpenCommitment string `yaml:"open_commitment,omitempty"`
	// PayoutInterval is how often the node sends its accrued payout to the
	// operator owner and its accrued protocol fee to the treasury (default
	// 1h). A Solana settle pays the node's vault, not the owner, so this is
	// what moves the money; each send costs the node a transaction fee.
	PayoutInterval time.Duration `yaml:"payout_interval,omitempty"`
	// PayoutMinMicroUSDC is the least either accrual is sent at (default
	// 1,000,000, one USDC). Each transfer costs the node a transaction fee
	// in SOL, so a minimum near zero spends more than it moves.
	PayoutMinMicroUSDC uint64 `yaml:"payout_min_micro_usdc,omitempty"`
	// FreeDailyTokens is how many tokens the node's free models serve per
	// UTC day (default 1,000,000), counted from each free receipt's input
	// and output tokens. A free Solana turn opens nothing, so this budget,
	// not the chain, bounds what the node gives away.
	FreeDailyTokens uint64 `yaml:"free_daily_tokens,omitempty"`
	// FreeMaxInFlight caps the free turns running at once (default 2),
	// checked at reserve against the turns already running. The budget is
	// checked at reserve and spent at the receipt, so the turns in flight
	// overrun it by what they produce: up to this many turns (plus reserves
	// pending when it was checked), each up to its own context window and,
	// in a tool loop, its iterations.
	FreeMaxInFlight int `yaml:"free_max_in_flight,omitempty"`
	// FreeCreditIssuers are the free-credit issuers the node trusts, each
	// an Ed25519 public key in standard base64. Unset trusts the cluster
	// preset's; [] trusts none. A pointer, so the two can be told apart.
	FreeCreditIssuers *[]string `yaml:"free_credit_issuers,omitempty"`
	// FreeUncreditedShare is the part of the free budget, and of the free
	// turns in flight, that turns carrying no credit may use (default 0.5),
	// while the node trusts an issuer. A payer key costs nothing to make,
	// so without the share one payer could spend the whole budget; with it,
	// the rest is kept for payers an issuer's gate let through. Above 0 and
	// at most 1: payers without a credit are always served on some of the
	// budget. A pointer, so an explicit 0 is refused rather than read as
	// unset.
	FreeUncreditedShare *float64 `yaml:"free_uncredited_share,omitempty"`

	ResolvedRail                ticket.Rail         `yaml:"-"`
	ResolvedRPCURL              string              `yaml:"-"`
	ResolvedWSURL               string              `yaml:"-"`
	ResolvedProgram             solana.PublicKey    `yaml:"-"`
	ResolvedOpenStrict          bool                `yaml:"-"`
	ResolvedOpenCommitment      string              `yaml:"-"`
	ResolvedPayoutInterval      time.Duration       `yaml:"-"`
	ResolvedPayoutMinMicroUSDC  uint64              `yaml:"-"`
	ResolvedFreeDailyTokens     uint64              `yaml:"-"`
	ResolvedFreeMaxInFlight     int                 `yaml:"-"`
	ResolvedFreeCreditIssuers   []ed25519.PublicKey `yaml:"-"`
	ResolvedFreeUncreditedShare float64             `yaml:"-"`
}

// The payout cadence's defaults.
const (
	DefaultPayoutInterval     = time.Hour
	DefaultPayoutMinMicroUSDC = 1_000_000
	// minPayoutInterval keeps a typo'd interval from sending a transaction
	// a second.
	minPayoutInterval = time.Minute
)

// The free tier's defaults on the Solana rail.
const (
	DefaultFreeDailyTokens     = 1_000_000
	DefaultFreeMaxInFlight     = 2
	DefaultFreeUncreditedShare = 0.5
)

// Open policies and commitments as chain.open_policy and
// chain.open_commitment spell them.
const (
	OpenPolicyParity    = "parity"
	OpenPolicyStrict    = "strict"
	OpenCommitConfirmed = "confirmed"
	OpenCommitFinalized = "finalized"
)

// WSURLNone is the chain.ws_url that turns the websocket off.
const WSURLNone = "none"

// Solana reports whether the node settles on the Solana rail.
func (c *ChainConfig) Solana() bool { return c.ResolvedRail == ticket.RailSolana }

// railOf is chain.rail's rail, before Resolve has run: Load reads it to
// decide whether Algorand's defaults apply.
func railOf(raw string) (ticket.Rail, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", RailAlgorand:
		return ticket.RailAlgorand, nil
	case RailSolana:
		return ticket.RailSolana, nil
	}
	return 0, fmt.Errorf("chain.rail must be %s or %s, got %q", RailAlgorand, RailSolana, raw)
}

// Resolve applies the cluster preset. It returns the operator notices to log,
// as the payer SDK's ResolveNetwork does for the same overrides.
func (c *ChainConfig) Resolve() ([]Diagnostic, error) {
	rail, err := railOf(c.Rail)
	if err != nil {
		return nil, err
	}
	c.ResolvedRail, c.ResolvedRPCURL, c.ResolvedWSURL, c.ResolvedProgram = rail, "", "", solana.PublicKey{}
	c.ResolvedOpenStrict, c.ResolvedOpenCommitment = false, ""
	c.ResolvedPayoutInterval, c.ResolvedPayoutMinMicroUSDC = 0, 0
	c.ResolvedFreeDailyTokens, c.ResolvedFreeMaxInFlight = 0, 0
	c.ResolvedFreeCreditIssuers, c.ResolvedFreeUncreditedShare = nil, 0
	if rail == ticket.RailAlgorand {
		if c.Network != "" || c.RPCURL != "" || c.WSURL != "" || c.ProgramID != "" || c.OpenPolicy != "" || c.OpenCommitment != "" ||
			c.PayoutInterval != 0 || c.PayoutMinMicroUSDC != 0 || c.FreeDailyTokens != 0 || c.FreeMaxInFlight != 0 ||
			c.FreeCreditIssuers != nil || c.FreeUncreditedShare != nil {
			return nil, fmt.Errorf("chain.network, chain.rpc_url, chain.ws_url, chain.program_id, chain.open_policy, chain.open_commitment, " +
				"chain.payout_* and chain.free_* are the Solana rail's; an Algorand node sets algod.* and zs.escrow_app_id, " +
				"and the escrow contract rations its free tickets")
		}
		return nil, nil
	}
	c.ResolvedFreeDailyTokens = c.FreeDailyTokens
	if c.ResolvedFreeDailyTokens == 0 {
		c.ResolvedFreeDailyTokens = DefaultFreeDailyTokens
	}
	switch {
	case c.FreeMaxInFlight < 0:
		return nil, fmt.Errorf("chain.free_max_in_flight %d is negative", c.FreeMaxInFlight)
	case c.FreeMaxInFlight == 0:
		c.ResolvedFreeMaxInFlight = DefaultFreeMaxInFlight
	default:
		c.ResolvedFreeMaxInFlight = c.FreeMaxInFlight
	}
	c.ResolvedFreeUncreditedShare = DefaultFreeUncreditedShare
	if p := c.FreeUncreditedShare; p != nil {
		if s := *p; math.IsNaN(s) || s <= 0 || s > 1 {
			return nil, fmt.Errorf("chain.free_uncredited_share %v must be above 0 and at most 1", s)
		}
		c.ResolvedFreeUncreditedShare = *p
	}
	switch {
	case c.PayoutInterval == 0:
		c.ResolvedPayoutInterval = DefaultPayoutInterval
	case c.PayoutInterval < minPayoutInterval:
		return nil, fmt.Errorf("chain.payout_interval %s is under %s", c.PayoutInterval, minPayoutInterval)
	default:
		c.ResolvedPayoutInterval = c.PayoutInterval
	}
	c.ResolvedPayoutMinMicroUSDC = c.PayoutMinMicroUSDC
	if c.ResolvedPayoutMinMicroUSDC == 0 {
		c.ResolvedPayoutMinMicroUSDC = DefaultPayoutMinMicroUSDC
	}
	switch p := strings.ToLower(strings.TrimSpace(c.OpenPolicy)); p {
	case "", OpenPolicyParity:
	case OpenPolicyStrict:
		c.ResolvedOpenStrict = true
	default:
		return nil, fmt.Errorf("chain.open_policy must be %s or %s, got %q", OpenPolicyParity, OpenPolicyStrict, c.OpenPolicy)
	}
	switch cm := strings.ToLower(strings.TrimSpace(c.OpenCommitment)); cm {
	case "":
		c.ResolvedOpenCommitment = OpenCommitFinalized
	case OpenCommitConfirmed, OpenCommitFinalized:
		c.ResolvedOpenCommitment = cm
	default:
		return nil, fmt.Errorf("chain.open_commitment must be %s or %s, got %q", OpenCommitConfirmed, OpenCommitFinalized, c.OpenCommitment)
	}

	network := strings.ToLower(strings.TrimSpace(c.Network))
	if network == "" && c.RPCURL == "" {
		return nil, fmt.Errorf("chain.network or chain.rpc_url is required on the Solana rail")
	}
	var preset zsescrow.Cluster
	if network != "" {
		var ok bool
		if preset, ok = zsescrow.ClusterPreset(network); !ok {
			return nil, fmt.Errorf("chain.network must be one of %s (case-insensitive), got %q",
				strings.Join(zsescrow.Clusters(), "|"), c.Network)
		}
	}
	var diags []Diagnostic
	program := preset.Program
	if c.ProgramID != "" {
		if program, err = solana.ParsePublicKey(c.ProgramID); err != nil {
			return nil, fmt.Errorf("chain.program_id: %w", err)
		}
		if program.IsZero() {
			return nil, fmt.Errorf("chain.program_id is the all-zero key, which no program has")
		}
	} else if network != "" && c.RPCURL != "" && strings.TrimRight(c.RPCURL, "/") != preset.RPCEndpoint {
		diags = append(diags, Diagnostic{Level: slog.LevelWarn, Msg: fmt.Sprintf(
			"chain.rpc_url overrides the %s preset but the program is still that preset's (%s); set chain.program_id if the endpoint is another cluster",
			network, program)})
	}
	if program.IsZero() {
		return nil, fmt.Errorf("chain.program_id is required when chain.network is unset")
	}
	rpcURL := preset.RPCEndpoint
	if c.RPCURL != "" {
		rpcURL = strings.TrimRight(c.RPCURL, "/")
	}
	if lower := strings.ToLower(rpcURL); !strings.HasPrefix(lower, "http://") && !strings.HasPrefix(lower, "https://") {
		return nil, fmt.Errorf("chain.rpc_url must start with http:// or https://")
	}
	if c.ResolvedFreeCreditIssuers, err = resolveFreeCreditIssuers(c.FreeCreditIssuers, preset, rpcURL); err != nil {
		return nil, err
	}
	if len(c.ResolvedFreeCreditIssuers) == 0 && c.FreeUncreditedShare != nil {
		diags = append(diags, Diagnostic{Level: slog.LevelWarn, Msg: "chain.free_uncredited_share has no effect: " +
			"the node trusts no free-credit issuer, so every free turn draws on the whole budget"})
	}
	wsURL, diag, err := resolveWSURL(c.WSURL, rpcURL)
	if err != nil {
		return nil, err
	}
	if diag != "" {
		diags = append(diags, Diagnostic{Level: slog.LevelWarn, Msg: diag})
	}
	c.ResolvedRPCURL, c.ResolvedWSURL, c.ResolvedProgram = rpcURL, wsURL, program
	return diags, nil
}

// resolveWSURL is the websocket the node watches its transactions on:
// configured, or derived from rpcURL. Hosted RPCs, devnet's public one among
// them, take websockets on the RPC's own URL; a validator takes them one port
// up, so the default RPC port 8899 maps to 8900, as the Solana CLI's does. It
// moves no other port: a proxy in front of the RPC, on a port of its own,
// takes both on the one. Empty, with a notice, when the URL carries
// credentials in its userinfo, which a websocket handshake can't send; the
// node then polls. "none" polls too, for a provider whose websocket
// misbehaves.
func resolveWSURL(configured, rpcURL string) (wsURL, notice string, err error) {
	if strings.EqualFold(strings.TrimSpace(configured), WSURLNone) {
		return "", "", nil
	}
	if configured != "" {
		u, err := url.Parse(configured)
		// The parse error spells the URL, which may carry an API key.
		if err != nil {
			return "", "", fmt.Errorf("chain.ws_url is not a URL")
		}
		switch strings.ToLower(u.Scheme) {
		case "ws", "wss":
		default:
			return "", "", fmt.Errorf("chain.ws_url must start with ws:// or wss://, or be %s", WSURLNone)
		}
		if u.Host == "" {
			return "", "", fmt.Errorf("chain.ws_url names no host")
		}
		if u.User != nil {
			return "", "", fmt.Errorf("chain.ws_url carries credentials, which a websocket handshake can't send; use a URL that takes the key in its path or query")
		}
		return configured, "", nil
	}
	u, err := url.Parse(rpcURL)
	if err != nil {
		return "", "", fmt.Errorf("chain.rpc_url is not a URL")
	}
	if u.User != nil {
		return "", "chain.rpc_url carries credentials, which a websocket handshake can't send, so the node polls for its transactions' status; " +
			"set chain.ws_url to a websocket URL that takes the key in its path or query to watch them instead", nil
	}
	if strings.EqualFold(u.Scheme, "https") {
		u.Scheme = "wss"
	} else {
		u.Scheme = "ws"
	}
	if u.Port() == "8899" {
		u.Host = net.JoinHostPort(u.Hostname(), "8900")
	}
	return u.String(), "", nil
}

// resolveFreeCreditIssuers is the issuers a node trusts: the preset's when
// chain.free_credit_issuers is unset, less those whose private key is public
// unless the RPC is on this machine. An operator who names one of those keys
// off a loopback RPC is refused rather than filtered: anyone can sign with
// it, so trusting it would serve every free turn on a credit anyone can
// make.
func resolveFreeCreditIssuers(configured *[]string, preset zsescrow.Cluster, rpcURL string) ([]ed25519.PublicKey, error) {
	if configured == nil {
		var out []ed25519.PublicKey
		for _, iss := range zsescrow.TrustedFreeCreditIssuers(preset.FreeCreditIssuers, rpcURL) {
			k, err := freecredit.ParseIssuerKey(iss.Key)
			if err != nil {
				return nil, fmt.Errorf("the preset's free-credit issuer %q: %w", iss.Key, err)
			}
			out = append(out, k)
		}
		return out, nil
	}
	var public []ed25519.PublicKey
	for _, name := range zsescrow.Clusters() {
		p, _ := zsescrow.ClusterPreset(name)
		for _, iss := range p.FreeCreditIssuers {
			if !iss.LoopbackOnly {
				continue
			}
			if k, err := freecredit.ParseIssuerKey(iss.Key); err == nil {
				public = append(public, k)
			}
		}
	}
	// The preset's own rule for a loopback RPC, asked of a lone loopback-only
	// issuer, so the two can't disagree on what counts as this machine.
	local := len(zsescrow.TrustedFreeCreditIssuers([]zsescrow.FreeCreditIssuer{{LoopbackOnly: true}}, rpcURL)) > 0
	out := make([]ed25519.PublicKey, 0, len(*configured))
	for i, s := range *configured {
		k, err := freecredit.ParseIssuerKey(s)
		if err != nil {
			return nil, fmt.Errorf("chain.free_credit_issuers[%d]: %w", i, err)
		}
		same := func(o ed25519.PublicKey) bool { return k.Equal(o) }
		if slices.ContainsFunc(out, same) {
			return nil, fmt.Errorf("chain.free_credit_issuers[%d] repeats %s", i, s)
		}
		if !local && slices.ContainsFunc(public, same) {
			return nil, fmt.Errorf("chain.free_credit_issuers[%d] is a test issuer whose private key is public; "+
				"a node trusts it only on an RPC on this machine", i)
		}
		out = append(out, k)
	}
	return out, nil
}

// MaxSolanaTicketTTL bounds zs.ticket_ttl on the Solana rail. A blockhash
// lasts 150 blocks, about 60 s; the offer's may already be 15 s old
// (the server's cache), and the open must still land after the payer hands
// it back within ticket_ttl.
const MaxSolanaTicketTTL = 30 * time.Second

// validateChain refuses, on the Solana rail, the Algorand-only settings a
// Solana node would otherwise act on: each is read by a feature that talks to
// algod or an NFD. Algorand-only settings that carry defaults (payer opt-in,
// the mempool poll interval) can't be told apart from unset here, and a
// Solana node skips the steps that read them; each is refused or ported
// where its Solana step lands. Shared: the zs.oracle knobs, which price SOL
// on Solana, zs.self_eviction, mempool_poll_timeout, which Solana admission
// reads, and zs.signing_balance, whose threshold each rail names its own.
func validateChain(cfg *Config) error {
	if !cfg.Chain.Solana() {
		if cfg.Zs.MinCharge.Lamports != 0 {
			return fmt.Errorf("zs.min_charge.lamports is the Solana rail's; an Algorand node sets zs.min_charge.algo_txns")
		}
		return nil
	}
	refuse := func(field string) error {
		return fmt.Errorf("%s is the Algorand rail's; chain.rail is %s", field, RailSolana)
	}
	switch {
	case cfg.Algod.Network != "" || cfg.Algod.Endpoint != "" || cfg.Algod.Token != "":
		return refuse("algod.*")
	case cfg.Zs.EscrowAppID != 0:
		return refuse("zs.escrow_app_id")
	case cfg.Zs.MinCharge.AlgoTxns != 0:
		return refuse("zs.min_charge.algo_txns")
	case cfg.Zs.NFDAppID != 0:
		return refuse("zs.nfd_app_id")
	case strings.TrimSpace(cfg.Zs.NFDRecordName) != "":
		return refuse("zs.nfd_record_name")
	case cfg.Server.TLS.Mode == TLSModeACME:
		// ACME proves the domain through an NFD's DNS records.
		return refuse(`server.tls.mode "acme"`)
	case cfg.Server.TLS.IPSync.Enabled:
		return refuse("server.tls.ip_sync")
	case cfg.Zs.TicketTTL > MaxSolanaTicketTTL:
		return fmt.Errorf("zs.ticket_ttl %s is past %s, the most the Solana rail allows: "+
			"the open offer's blockhash lasts about a minute from reserve, and the node sends the open within ticket_ttl",
			cfg.Zs.TicketTTL, MaxSolanaTicketTTL)
	}
	for _, a := range []struct{ field, addr string }{
		{"zs.owner_addr", cfg.Zs.OwnerAddr}, {"zs.signing_addr", cfg.Zs.SigningAddr},
	} {
		if a.addr == "" {
			continue
		}
		if _, err := solana.ParsePublicKey(a.addr); err != nil {
			return fmt.Errorf("%s: %w", a.field, err)
		}
	}
	return refuseFreeImageRoutes(&cfg.Zs)
}

// refuseFreeImageRoutes refuses, on the Solana rail, an image route with a
// free image or edit rate. A free Solana turn opens nothing, and what
// rations it is the node's daily token budget (chain.free_daily_tokens),
// which an image route produces no tokens to count against. Free token
// models are served under that budget.
func refuseFreeImageRoutes(h *HayaiConfig) error {
	for _, id := range slices.Sorted(maps.Keys(h.Models)) {
		m := h.Models[id]
		if m.Image != nil && ((m.Image.Rate != nil && *m.Image.Rate == 0) || (m.Image.EditRate != nil && *m.Image.EditRate == 0)) {
			return fmt.Errorf("zs.models.%s is a free image route, which the Solana rail does not serve: "+
				"its free tier is a daily token budget, and an image route produces no tokens", id)
		}
	}
	return nil
}
