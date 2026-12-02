/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package preflight

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/TxnLab/zerosignal/go/algod"
	"github.com/TxnLab/zerosignal/go/escrow"

	"github.com/TxnLab/zs-node/internal/config"
)

// The contract forfeits a payout to an owner that can't hold USDC, so a frozen
// holding must stop boot exactly as a missing opt-in does.
func TestVerifyOwnerUSDCOptIn(t *testing.T) {
	const usdc = 31566704
	const owner = "OWNERADDRESS"
	for _, tc := range []struct {
		name    string
		assets  string
		wantErr string
	}{
		{"opted in", fmt.Sprintf(`[{"asset-id":%d,"amount":5,"is-frozen":false}]`, usdc), ""},
		{"not opted in", `[{"asset-id":7,"amount":5,"is-frozen":false}]`, "not opted into USDC"},
		{"frozen", fmt.Sprintf(`[{"asset-id":%d,"amount":5,"is-frozen":true}]`, usdc), "frozen"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if !strings.HasSuffix(r.URL.Path, "/v2/accounts/"+owner) {
					http.NotFound(w, r)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprintf(w, `{"address":%q,"amount":1000000,"assets":%s}`, owner, tc.assets)
			}))
			defer srv.Close()
			ac, err := algod.NewClient(srv.URL, "")
			if err != nil {
				t.Fatal(err)
			}
			cfg := &config.Config{}
			cfg.Zs.OwnerAddr = owner

			err = VerifyOwnerUSDCOptIn(context.Background(), cfg, ac, usdc)
			switch {
			case tc.wantErr == "" && err != nil:
				t.Fatalf("want nil, got %v", err)
			case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)):
				t.Fatalf("want error containing %q, got %v", tc.wantErr, err)
			}
		})
	}
}

// Apply is the gap-fill the daemon depends on at boot: chain values populate
// empty config fields, but an explicit config value always wins. Both halves
// matter — a wrong precedence would either ignore an operator's override or
// leave a required field empty.
func TestApply_FillsEmptyFieldsOnly(t *testing.T) {
	id := Identity{
		Operator: &escrow.OperatorRecord{OwnerAddr: "OWNER_FROM_CHAIN", NFDAppID: 999},
		Node:     &escrow.NodeRecord{SigningAddr: "SIGNER_FROM_CHAIN"},
	}

	t.Run("empty config is filled from chain", func(t *testing.T) {
		cfg := &config.Config{}
		Apply(cfg, id)
		if cfg.Zs.OwnerAddr != "OWNER_FROM_CHAIN" {
			t.Errorf("owner = %q, want the chain value", cfg.Zs.OwnerAddr)
		}
		if cfg.Zs.NFDAppID != 999 {
			t.Errorf("nfd app id = %d, want 999", cfg.Zs.NFDAppID)
		}
		if cfg.Zs.SigningAddr != "SIGNER_FROM_CHAIN" {
			t.Errorf("signing = %q, want the chain value", cfg.Zs.SigningAddr)
		}
	})

	t.Run("explicit config wins", func(t *testing.T) {
		cfg := &config.Config{}
		cfg.Zs.OwnerAddr = "OWNER_FROM_CONFIG"
		cfg.Zs.NFDAppID = 1
		cfg.Zs.SigningAddr = "SIGNER_FROM_CONFIG"
		Apply(cfg, id)
		if cfg.Zs.OwnerAddr != "OWNER_FROM_CONFIG" {
			t.Errorf("owner = %q, want the config value to survive", cfg.Zs.OwnerAddr)
		}
		if cfg.Zs.NFDAppID != 1 {
			t.Errorf("nfd app id = %d, want the config value 1 to survive", cfg.Zs.NFDAppID)
		}
		if cfg.Zs.SigningAddr != "SIGNER_FROM_CONFIG" {
			t.Errorf("signing = %q, want the config value to survive", cfg.Zs.SigningAddr)
		}
	})
}

// stubIdentity makes the chain read answer id for the rest of the test.
func stubIdentity(t *testing.T, id Identity) {
	t.Helper()
	prev := readIdentity
	readIdentity = func(context.Context, uint64, uint64, uint64, algod.Client) (Identity, error) { return id, nil }
	t.Cleanup(func() { readIdentity = prev })
}

var chainIdentity = Identity{
	Operator: &escrow.OperatorRecord{OwnerAddr: "OWNER_FROM_CHAIN"},
	Node:     &escrow.NodeRecord{SigningAddr: "SIGNER_FROM_CHAIN"},
}

func chainConfig(signing string) *config.Config {
	cfg := &config.Config{}
	cfg.Zs.EscrowAppID, cfg.Zs.OperatorID, cfg.Zs.NodeID = 1, 7, 2
	cfg.Zs.SigningAddr = signing
	return cfg
}

// The daemon's load refuses a configured signing address that is not the
// node box's, since the contract would refuse every open and settle it
// signs. The gap-filled case, and a matching explicit one, pass.
func TestLoadOperatorFromChain_SigningAddrMustMatchTheNodeBox(t *testing.T) {
	stubIdentity(t, chainIdentity)
	for _, tc := range []struct {
		name, signing string
		ok            bool
	}{
		{"filled from chain", "", true},
		{"the box's", "SIGNER_FROM_CHAIN", true},
		{"another key", "SIGNER_FROM_CONFIG", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := chainConfig(tc.signing)
			err := LoadOperatorFromChain(context.Background(), cfg, nil)
			if tc.ok && (err != nil || cfg.Zs.SigningAddr != "SIGNER_FROM_CHAIN") {
				t.Errorf("err = %v, signing = %q; want the box's signer", err, cfg.Zs.SigningAddr)
			}
			if !tc.ok && (err == nil || !strings.Contains(err.Error(), "is not node 7/2's signing address on chain (SIGNER_FROM_CHAIN)")) {
				t.Errorf("err = %v, want the configured signer refused", err)
			}
		})
	}
}

// The settlement subcommands load without the signing-key refusal: they sign
// nothing or call permissionless methods, and warn per ticket instead.
func TestFillOperatorFromChain_KeepsAnExplicitSigner(t *testing.T) {
	stubIdentity(t, chainIdentity)
	cfg := chainConfig("SIGNER_FROM_CONFIG")
	if _, err := FillOperatorFromChain(context.Background(), cfg, nil); err != nil {
		t.Fatalf("FillOperatorFromChain: %v", err)
	}
	if cfg.Zs.SigningAddr != "SIGNER_FROM_CONFIG" || cfg.Zs.OwnerAddr != "OWNER_FROM_CHAIN" {
		t.Errorf("signing %q, owner %q; want the configured signer kept and the owner filled", cfg.Zs.SigningAddr, cfg.Zs.OwnerAddr)
	}
}

func TestFillOperatorFromChain_MissingBoxes(t *testing.T) {
	for _, tc := range []struct {
		name string
		id   Identity
		want string
	}{
		{"no operator", Identity{}, "operator 7 not found on chain"},
		{"no node", Identity{Operator: chainIdentity.Operator}, "node 7/2 not found on chain"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stubIdentity(t, tc.id)
			_, err := FillOperatorFromChain(context.Background(), chainConfig(""), nil)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want one containing %q", err, tc.want)
			}
		})
	}
}

// A nil record fills nothing — the reporting path (ReadIdentity) returns nil
// fields for a box that doesn't exist on chain, and Apply must not panic or
// invent values from them.
func TestApply_NilRecordsAreSafe(t *testing.T) {
	cfg := &config.Config{}
	Apply(cfg, Identity{}) // both nil
	if cfg.Zs.OwnerAddr != "" || cfg.Zs.SigningAddr != "" || cfg.Zs.NFDAppID != 0 {
		t.Errorf("nil records populated fields: %+v", cfg.Zs)
	}

	// Operator present, node absent: owner/nfd fill, signing stays empty.
	cfg = &config.Config{}
	Apply(cfg, Identity{Operator: &escrow.OperatorRecord{OwnerAddr: "O", NFDAppID: 5}})
	if cfg.Zs.OwnerAddr != "O" || cfg.Zs.NFDAppID != 5 {
		t.Errorf("operator fields not filled: %+v", cfg.Zs)
	}
	if cfg.Zs.SigningAddr != "" {
		t.Errorf("signing = %q, want empty when the node box is absent", cfg.Zs.SigningAddr)
	}
}
