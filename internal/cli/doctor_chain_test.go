/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package cli

import (
	"strings"
	"testing"

	"github.com/algorand/go-algorand-sdk/v2/crypto"
	"github.com/algorand/go-algorand-sdk/v2/mnemonic"

	"github.com/TxnLab/zerosignal/go/escrow"
	"github.com/TxnLab/zerosignal/go/keystore"

	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/preflight"
)

// A pinned zs.signing_addr that is not the node box's key, with a keystore
// holding only the pinned key: the case an operator mid rotation hits. The
// daemon refuses to start on the mismatch, so the pinned-key row must FAIL,
// and the keystore row, which checks the box key the daemon signs with, must
// FAIL too. A keystore row wired to the pinned key passes here, and a dropped
// pinned-key call leaves no row — the two wiring mistakes the unit tests
// can't see.
func TestCheckChainIdentity_PinnedKeyDiffersFromNodeBox(t *testing.T) {
	box := crypto.GenerateAccount()
	pinned := crypto.GenerateAccount()
	mn, err := mnemonic.FromPrivateKey(pinned.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("DOCTORCHAINTEST_MNEMONIC", mn)
	t.Setenv(keystore.MnemonicURLsEnv, "")

	ac, _ := signerAlgod(t, 10_000_000, 100_000)
	id := preflight.Identity{
		Operator: &escrow.OperatorRecord{OwnerAddr: testSigner},
		Node:     &escrow.NodeRecord{SigningAddr: box.Address.String(), BaseURL: "https://node.example"},
	}
	cfg := &config.Config{}
	cfg.Zs.EscrowAppID = 1
	cfg.Zs.SigningAddr = pinned.Address.String()

	var rep doctorReport
	checkChainIdentity(t.Context(), &rep, cfg, ac, id)

	if st, ok := chainStatusOf(&rep, "keystore holds the signing key"); !ok || st != statusFail {
		t.Errorf("keystore row = %q (present %v), want fail — the keystore lacks the node box's key the daemon signs with", st, ok)
	}
	if st, ok := chainStatusOf(&rep, "configured signing_addr is the node's current key"); !ok || st != statusFail {
		t.Errorf("pinned-key row = %q (present %v), want fail — the daemon refuses to start on it", st, ok)
	}
}

// The keystore row must check the key the daemon signs with, which is the
// node box's whether or not one is pinned: a pinned key that differs stops
// the boot before the keystore check.
func TestDaemonSigningAddr(t *testing.T) {
	id := preflight.Identity{Node: &escrow.NodeRecord{SigningAddr: "CHAINKEY"}}
	cfg := &config.Config{}
	if got := daemonSigningAddr(cfg, id); got != "CHAINKEY" {
		t.Errorf("unpinned: got %q, want the node box's key", got)
	}
	cfg.Zs.SigningAddr = "PINNEDKEY"
	if got := daemonSigningAddr(cfg, id); got != "CHAINKEY" {
		t.Errorf("pinned: got %q, want the node box's key", got)
	}
}

func TestCheckPinnedSigningAddr(t *testing.T) {
	const chain = "CHAINKEY"
	tests := []struct {
		name     string
		pinned   string
		wantFail bool
	}{
		{"not pinned: the daemon gap-fills from the node box", "", false},
		{"pinned to the current key", chain, false},
		{"pinned to a rotated-out key", "OLDKEY", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &config.Config{}
			cfg.Zs.SigningAddr = tt.pinned
			rep := &doctorReport{}
			checkPinnedSigningAddr(rep, cfg, chain)

			var rows []check
			for _, s := range rep.Sections {
				if s.Name == secChain {
					rows = s.Checks
				}
			}
			if !tt.wantFail {
				if len(rows) != 0 {
					t.Fatalf("want no row, got %+v", rows)
				}
				return
			}
			if len(rows) != 1 || rows[0].Status != statusFail {
				t.Fatalf("want one fail row, got %+v", rows)
			}
			if !strings.Contains(rows[0].Detail, tt.pinned) || !strings.Contains(rows[0].Detail, chain) {
				t.Errorf("detail %q should name both keys", rows[0].Detail)
			}
		})
	}
}
