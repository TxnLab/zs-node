/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TxnLab/zerosignal/go/solana"
	"github.com/TxnLab/zerosignal/go/solana/rpc"
	"github.com/TxnLab/zerosignal/go/solana/zsescrow"

	"github.com/TxnLab/zs-node/internal/balance"
	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/solanafake"
)

// fundCluster is a registered node's cluster whose faucet credits the key it
// is asked to fund, and counts its requests.
type fundCluster struct {
	*sweepCluster
	node     solanafake.Node
	signing  solana.PublicKey
	cfg      *config.Config
	requests []uint64
	faucet   error

	// status, when set, answers every signature's status (nil for none).
	status    func() *rpc.SignatureStatus
	heights   []uint64 // successive block heights; the last repeats
	nodeErr   error    // the Node account's read
	heightErr error
}

func (f *fundCluster) GetSignatureStatuses(ctx context.Context, sigs []solana.Signature, search bool) ([]*rpc.SignatureStatus, error) {
	if f.status == nil {
		return f.sweepCluster.GetSignatureStatuses(ctx, sigs, search)
	}
	return []*rpc.SignatureStatus{f.status()}, nil
}

func (f *fundCluster) GetBlockHeight(ctx context.Context, cm rpc.Commitment) (uint64, error) {
	switch {
	case f.heightErr != nil:
		return 0, f.heightErr
	case len(f.heights) == 0:
		return f.sweepCluster.GetBlockHeight(ctx, cm)
	}
	h := f.heights[0]
	if len(f.heights) > 1 {
		f.heights = f.heights[1:]
	}
	return h, nil
}

func (f *fundCluster) GetAccountInfo(ctx context.Context, key solana.PublicKey, cm rpc.Commitment) (*rpc.Account, error) {
	if f.nodeErr != nil && key == (zsescrow.Deployment{Program: f.cfg.Chain.ResolvedProgram}).Node(f.cfg.Zs.OperatorID, f.cfg.Zs.NodeID) {
		return nil, f.nodeErr
	}
	return f.sweepCluster.GetAccountInfo(ctx, key, cm)
}

func newFundCluster(t *testing.T, spendable uint64, rpcURL string) *fundCluster {
	t.Helper()
	signing := newSweepKey(t).pub
	n := solanafake.Node{
		Program: newSweepKey(t).pub, Mint: newSweepKey(t).pub, Owner: newSweepKey(t).pub,
		Signing: signing, Vault: newSweepKey(t).pub, OperatorID: 7, NodeID: 2,
	}
	c := &sweepCluster{Chain: solanafake.Healthy(n)}
	c.Balances = map[solana.PublicKey]uint64{signing: balance.SolanaSignerReserveLamports + spendable}
	cfg := &config.Config{}
	cfg.Zs.OperatorID, cfg.Zs.NodeID = n.OperatorID, n.NodeID
	cfg.Zs.SigningBalance.WarnBelowSOL = 0.05
	cfg.Chain.ResolvedProgram, cfg.Chain.ResolvedRPCURL = n.Program, rpcURL
	return &fundCluster{sweepCluster: c, node: n, signing: signing, cfg: cfg}
}

func (f *fundCluster) request(_ context.Context, to solana.PublicKey, lamports uint64) (solana.Signature, error) {
	f.requests = append(f.requests, lamports)
	if f.faucet != nil {
		return solana.Signature{}, f.faucet
	}
	f.Balances[to] += lamports
	return solana.Signature{3}, nil
}

func (f *fundCluster) run(airdrop bool, want uint64) (int, string, string) {
	var out, errOut bytes.Buffer
	code := fundSignerWith(context.Background(), &out, &errOut, f.cfg, f, f.request, airdrop, want)
	return code, out.String(), errOut.String()
}

func mustGenesis(t *testing.T, s string) solana.Hash {
	t.Helper()
	h, err := solana.ParseHash(s)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// The report: each floor against the spendable lamports, and what to send to
// reach warn_below_sol. A cluster with no faucet gets no airdrop hint.
func TestFundSigner_ReportsTheFloorsAndTheShortfall(t *testing.T) {
	f := newFundCluster(t, 7_000, "https://rpc.example")
	code, out, errOut := f.run(false, 0)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	out = strings.Join(strings.Fields(out), " ")
	for _, part := range []string{
		"signing key " + f.signing.String(),
		"0.000897880 SOL; 7000 lamports spendable above the 890880-lamport reserve",
		"boot floor 5060 lamports ok",
		"routing floor 10120 lamports short by 3120",
		"warn_below_sol 50000000 lamports short by 49993000",
		"send at least 0.049993000 SOL to " + f.signing.String() + " to reach zs.signing_balance.warn_below_sol.",
	} {
		if !strings.Contains(out, part) {
			t.Errorf("output lacks %q:\n%s", part, out)
		}
	}
	if strings.Contains(out, "--airdrop") || len(f.requests) != 0 {
		t.Errorf("an airdrop offered or asked off devnet:\n%s", out)
	}
}

// A key under the rent-exempt reserve, a new one included, needs the reserve
// filled before any of it is spendable.
func TestFundSigner_ShortfallFillsTheReserve(t *testing.T) {
	f := newFundCluster(t, 0, "http://127.0.0.1:8899")
	f.Balances[f.signing] = 0
	code, out, errOut := f.run(false, 0)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	out = strings.Join(strings.Fields(out), " ")
	for _, part := range []string{"boot floor 5060 lamports short by 895940", "send at least 0.050890880 SOL"} {
		if !strings.Contains(out, part) {
			t.Errorf("output lacks %q:\n%s", part, out)
		}
	}
	if code, out, _ := f.run(true, 0); code != 0 || !strings.Contains(out, "50000000 lamports spendable") {
		t.Errorf("exit %d after the airdrop:\n%s", code, out)
	}
}

func TestFundSigner_NothingToSend(t *testing.T) {
	f := newFundCluster(t, 50_000_000, "https://rpc.example")
	if code, out, _ := f.run(false, 0); code != 0 || !strings.Contains(out, "nothing to send") {
		t.Errorf("exit %d:\n%s", code, out)
	}
	// With the WARN off, the target is the routing floor.
	f = newFundCluster(t, 10_120, "https://rpc.example")
	f.cfg.Zs.SigningBalance.WarnBelowSOL = 0
	if code, out, _ := f.run(false, 0); code != 0 || !strings.Contains(out, "warn_below_sol  off") ||
		!strings.Contains(out, "nothing to send: the key holds the payers' routing floor") {
		t.Errorf("exit %d:\n%s", code, out)
	}
}

// A warn_below_sol under the routing floor doesn't lower the target under it.
func TestFundSigner_TargetIsAtLeastTheRoutingFloor(t *testing.T) {
	f := newFundCluster(t, 10_000, "https://rpc.example")
	f.cfg.Zs.SigningBalance.WarnBelowSOL = 0.00001
	if code, out, _ := f.run(false, 0); code != 0 ||
		!strings.Contains(out, "send at least 0.000000120 SOL to "+f.signing.String()+" to reach the payers' routing floor.") {
		t.Errorf("exit %d:\n%s", code, out)
	}
}

// A relay sends no transaction, so it is told it needs no SOL, and no faucet
// is asked for it.
func TestFundSigner_RelayOnlyNeedsNoSOL(t *testing.T) {
	f := newFundCluster(t, 0, "http://127.0.0.1:8899")
	f.cfg.Zs.RelayOnly = true
	code, out, _ := f.run(false, 0)
	if code != 0 || !strings.Contains(out, "needs no SOL") || strings.Contains(out, "floor") || strings.Contains(out, "send at least") {
		t.Errorf("exit %d:\n%s", code, out)
	}
	if code, _, errOut := f.run(true, 0); code != 1 || len(f.requests) != 0 || !strings.Contains(errOut, "needs no SOL") {
		t.Errorf("--airdrop on a relay: exit %d, requests %v: %s", code, f.requests, errOut)
	}
}

// devnet and a local validator have a faucet, which --airdrop asks for the
// shortfall or for the amount given, and the new balance is read back.
func TestFundSigner_AirdropsOnDevnetAndLocalnet(t *testing.T) {
	devnet := newFundCluster(t, 0, "https://api.devnet.solana.com")
	devnet.Genesis = mustGenesis(t, rpc.DevnetGenesis)
	if _, out, _ := devnet.run(false, 0); !strings.Contains(out, "rerun with --airdrop") || len(devnet.requests) != 0 {
		t.Errorf("devnet without --airdrop:\n%s", out)
	}
	code, out, errOut := devnet.run(true, 0)
	if code != 0 || len(devnet.requests) != 1 || devnet.requests[0] != 50_000_000 {
		t.Fatalf("exit %d, requests %v: %s%s", code, devnet.requests, out, errOut)
	}
	if !strings.Contains(out, "confirmed") || !strings.Contains(out, "50000000 lamports spendable") {
		t.Errorf("output:\n%s", out)
	}
	// Already at the target: nothing asked.
	if code, out, _ := devnet.run(true, 0); code != 0 || !strings.Contains(out, "nothing to request") || len(devnet.requests) != 1 {
		t.Errorf("exit %d, requests %v:\n%s", code, devnet.requests, out)
	}

	local := newFundCluster(t, 0, "http://127.0.0.1:8899")
	if code, _, errOut := local.run(true, 2_000_000_000); code != 0 || len(local.requests) != 1 || local.requests[0] != 2_000_000_000 {
		t.Errorf("localnet: exit %d, requests %v: %s", code, local.requests, errOut)
	}
}

// No faucet is asked on any other cluster: mainnet's and testnet's genesis
// are refused even behind a loopback URL, which can be a tunnel.
func TestFundSigner_RefusesTheAirdropElsewhere(t *testing.T) {
	for _, c := range []struct{ url, genesis string }{
		{"https://api.mainnet-beta.solana.com", rpc.MainnetGenesis},
		{"http://127.0.0.1:8899", rpc.MainnetGenesis},
		{"http://localhost:8899", rpc.TestnetGenesis},
		{"https://rpc.example", "8TYJXvS3ae24xkjeH1XzZB5KWnzFJVNav6pd9a7uUS2v"},
	} {
		f := newFundCluster(t, 0, c.url)
		f.Genesis = mustGenesis(t, c.genesis)
		if _, out, _ := f.run(false, 0); strings.Contains(out, "--airdrop") {
			t.Errorf("%s serving %s: a faucet offered:\n%s", c.url, c.genesis, out)
		}
		code, _, errOut := f.run(true, 1_000)
		if code != 1 || len(f.requests) != 0 || !strings.Contains(errOut, "send the SOL from a wallet") {
			t.Errorf("%s serving %s: exit %d, requests %v: %s", c.url, c.genesis, code, f.requests, errOut)
		}
	}
}

// The airdrop is reported only once it lands at confirmed.
func TestFundSigner_AirdropThatDoesNotLand(t *testing.T) {
	landedFailed := func(f *fundCluster) {
		f.status = func() *rpc.SignatureStatus {
			return &rpc.SignatureStatus{Slot: 1, ConfirmationStatus: rpc.Confirmed, Err: json.RawMessage(`"InsufficientFundsForFee"`)}
		}
	}
	expired := func(f *fundCluster) {
		f.status = func() *rpc.SignatureStatus { return nil }
		f.heights = []uint64{1, 1_000}
	}
	for name, c := range map[string]struct {
		set  func(*fundCluster)
		want string
	}{
		"landed and failed": {landedFailed, "failed: \"InsufficientFundsForFee\""},
		"expired":           {expired, "not confirmed: " + rpc.ErrExpired.Error()},
		"height unread":     {func(f *fundCluster) { f.heightErr = errors.New("rpc down") }, "read the block height: rpc down"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFundCluster(t, 0, "http://127.0.0.1:8899")
			c.set(f)
			code, out, errOut := f.run(true, 0)
			if code != 1 || !strings.Contains(errOut, c.want) || strings.Contains(out, "confirmed.") {
				t.Errorf("exit %d:\n%s\n%s", code, out, errOut)
			}
		})
	}
}

func TestFundSigner_FaucetRefusal(t *testing.T) {
	f := newFundCluster(t, 0, "https://api.devnet.solana.com")
	f.Genesis = mustGenesis(t, rpc.DevnetGenesis)
	f.faucet = errors.New("429 Too Many Requests")
	code, _, errOut := f.run(true, 0)
	if code != 1 || !strings.Contains(errOut, "429 Too Many Requests") || !strings.Contains(errOut, "faucet.solana.com") {
		t.Errorf("exit %d: %s", code, errOut)
	}
}

// The key shown is the node's on chain, which the node runs with; before the
// node is registered, it is zs.signing_addr, and a node that can't be read
// shows none.
func TestFundSigner_WhichKey(t *testing.T) {
	f := newFundCluster(t, 0, "https://rpc.example")
	f.cfg.Zs.SigningAddr = newSweepKey(t).pub.String()
	if code, out, _ := f.run(false, 0); code != 0 || !strings.Contains(out, "is not node 7/2's key on chain") ||
		!strings.Contains(out, "signing key  "+f.signing.String()) {
		t.Errorf("a stale signing_addr: exit %d:\n%s", code, out)
	}
	f.nodeErr = errors.New("rpc down")
	if code, out, errOut := f.run(false, 0); code != 1 || !strings.Contains(errOut, "read node 7/2: rpc down") || strings.Contains(out, "signing key") {
		t.Errorf("an unread node: exit %d:\n%s%s", code, out, errOut)
	}

	// Doctor reports the rest of the node's accounts; their faults don't
	// hide its key.
	vaultless := newFundCluster(t, 0, "https://rpc.example")
	delete(vaultless.Accounts, vaultless.node.Vault)
	if code, out, errOut := vaultless.run(false, 0); code != 0 || !strings.Contains(out, "signing key  "+vaultless.signing.String()) {
		t.Errorf("a node with no vault: exit %d:\n%s%s", code, out, errOut)
	}

	unregistered := newFundCluster(t, 0, "https://rpc.example")
	unregistered.cfg.Zs.NodeID = 9
	if code, _, errOut := unregistered.run(false, 0); code != 1 || !strings.Contains(errOut, "zs.signing_addr is unset") {
		t.Errorf("exit %d: %s", code, errOut)
	}
	pinned := newSweepKey(t).pub
	unregistered.cfg.Zs.SigningAddr = pinned.String()
	if code, out, _ := unregistered.run(false, 0); code != 0 || !strings.Contains(out, "showing zs.signing_addr") ||
		!strings.Contains(out, "signing key  "+pinned.String()) {
		t.Errorf("exit %d:\n%s", code, out)
	}
}

func TestRunFundSigner_Flags(t *testing.T) {
	for _, args := range [][]string{
		{"--sol=1"}, {"--airdrop", "--sol=-1"}, {"--airdrop", "--sol=+Inf"}, {"--airdrop", "--sol=NaN"},
		{"--airdrop", "--sol=1e-12"}, {"--airdrop", "extra"},
	} {
		_ = captureStderr(t, func() {
			if code := RunFundSigner(args); code != 2 {
				t.Errorf("%v: exit %d, want 2", args, code)
			}
		})
	}
}

func TestRedactURL(t *testing.T) {
	if got := redactURL("https://user:pw@devnet.helius-rpc.com/v1?api-key=secret"); got != "https://devnet.helius-rpc.com" {
		t.Errorf("redactURL = %q", got)
	}
}

func TestFundSigner_RefusesAnAlgorandConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	yaml := `server:
  listen: "127.0.0.1:0"
algod:
  network: testnet
zs:
  operator_id: 7
  node_id: 1
  relay_only: true
  escrow_app_id: 1234
`
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	stderr := captureStderr(t, func() {
		if code := RunFundSigner([]string{"--config=" + path}); code != 1 {
			t.Errorf("exit %d, want 1", code)
		}
	})
	if !strings.Contains(stderr, "fund-signer is not available on the Algorand rail") {
		t.Errorf("stderr %q", stderr)
	}
}
