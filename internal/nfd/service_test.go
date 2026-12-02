/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package nfd

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/algorand/go-algorand-sdk/v2/client/v2/common/models"
	"github.com/algorand/go-algorand-sdk/v2/encoding/msgpack"

	"github.com/TxnLab/zerosignal/go/algod"
	"github.com/TxnLab/zerosignal/go/keystore"
)

// fakeAlgodAndAPI starts both an algod fake (signer-friendly) and an
// NFD-API fake. Returns the algod.Client + the API base URL the
// service should target. The API handler is supplied by the caller.
func fakeAlgodAndAPI(t *testing.T, apiHandler http.HandlerFunc) (algod.Client, string) {
	t.Helper()
	algodSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v2/transactions":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"txId":"FAKETX"}`))
		case r.URL.Path == "/v2/status":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"last-round":1}`))
		case strings.HasPrefix(r.URL.Path, "/v2/transactions/pending/"):
			resp := models.PendingTransactionInfoResponse{ConfirmedRound: 2}
			w.Header().Set("Content-Type", "application/msgpack")
			_, _ = w.Write(msgpack.Encode(&resp))
		case strings.HasPrefix(r.URL.Path, "/v2/status/wait-for-block-after/"):
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"last-round":2}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(algodSrv.Close)
	c, err := algod.NewClient(algodSrv.URL, "")
	if err != nil {
		t.Fatalf("algod.NewClient: %v", err)
	}
	apiSrv := httptest.NewServer(apiHandler)
	t.Cleanup(apiSrv.Close)
	return c, apiSrv.URL
}

func mustService(t *testing.T, ks *keystore.KeyStore, ac algod.Client, apiURL, signingAddr string) *Service {
	t.Helper()
	s, err := NewService(Options{
		APIURL:      apiURL,
		Algod:       ac,
		Keystore:    ks,
		SigningAddr: signingAddr,
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	return s
}

func TestNewService_RequiresAlgodAndKeystore(t *testing.T) {
	if _, err := NewService(Options{}); err == nil {
		t.Fatal("expected error when Algod is nil")
	}
	algodSrv := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(algodSrv.Close)
	ac, _ := algod.NewClient(algodSrv.URL, "")
	if _, err := NewService(Options{Algod: ac}); err == nil {
		t.Fatal("expected error when Keystore is nil")
	}
	mn, _ := freshAccount(t)
	ks := loadKeystore(t, mn)
	if _, err := NewService(Options{Algod: ac, Keystore: ks, Network: "garbage"}); err == nil {
		t.Fatal("expected error for unknown network")
	}
}

func TestService_Resolve_PassesThrough(t *testing.T) {
	mn, addr := freshAccount(t)
	ks := loadKeystore(t, mn)
	body := `{"name":"x.algo","appID":42,"owner":"` + addr + `"}`
	ac, apiURL := fakeAlgodAndAPI(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/nfd/x.algo" {
			t.Errorf("path = %s", r.URL.Path)
		}
		_, _ = w.Write([]byte(body))
	})
	svc := mustService(t, ks, ac, apiURL, "")
	nfd, err := svc.Resolve(context.Background(), "x.algo", "")
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if nfd.AppID != 42 || nfd.Owner != addr {
		t.Errorf("got %+v", nfd)
	}
}

func TestService_Mint_RejectsMissingBuyerKey(t *testing.T) {
	_, addrA := freshAccount(t)
	mnB, addrB := freshAccount(t)
	ks := loadKeystore(t, mnB)
	if ks.HasAccount(addrA) {
		t.Fatal("setup")
	}

	ac, apiURL := fakeAlgodAndAPI(t, func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("API was called — pre-flight should reject first (path=%s)", r.URL.Path)
	})
	// Default signing addr is addrA but keystore only has addrB.
	svc := mustService(t, ks, ac, apiURL, addrA)
	_, err := svc.Mint(context.Background(), "n.algo", "", 1)
	if err == nil {
		t.Fatal("expected error")
	}
	if !strings.Contains(err.Error(), addrA) {
		t.Errorf("error must cite missing buyer %s: %v", addrA, err)
	}
	_ = addrB
}

func TestService_Mint_HappyPath(t *testing.T) {
	mn, addr := freshAccount(t)
	ks := loadKeystore(t, mn)

	// Pre-bake a payment txn signed-by addr; encode as the mint
	// "u" entry. The API handler returns this group string.
	txn := makePaymentTxn(t, addr)
	group := `[["u","` + encodeUnsigned(t, txn) + `"]]`

	ac, apiURL := fakeAlgodAndAPI(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/nfd/mint" || r.Method != http.MethodPost {
			t.Errorf("expected POST /nfd/mint, got %s %s", r.Method, r.URL.Path)
		}
		var body MintRequest
		raw, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(raw, &body); err != nil {
			t.Fatalf("decode body: %v", err)
		}
		if body.Buyer != addr {
			t.Errorf("Buyer = %q, want %q", body.Buyer, addr)
		}
		// The API returns the txn-group as a JSON-quoted string.
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(quickJSON(t, group)))
	})
	svc := mustService(t, ks, ac, apiURL, addr)
	txID, err := svc.Mint(context.Background(), "n.algo", "", 2)
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}
	if txID != "FAKETX" {
		t.Errorf("txID = %q", txID)
	}
}

func TestService_UpdateFields_ChecksOwnerKey(t *testing.T) {
	// Resolve returns owner=addrOwner; keystore lacks addrOwner →
	// service rejects without dispatching the PATCH.
	_, addrOwner := freshAccount(t)
	mnOther, _ := freshAccount(t)
	ks := loadKeystore(t, mnOther)

	patchHits := 0
	ac, apiURL := fakeAlgodAndAPI(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPatch {
			patchHits++
			t.Errorf("PATCH dispatched despite missing owner key")
			return
		}
		// Resolve
		if r.URL.Path == "/nfd/x.algo" && r.Method == http.MethodGet {
			fmt.Fprintf(w, `{"name":"x.algo","owner":%q}`, addrOwner)
			return
		}
		http.NotFound(w, r)
	})
	svc := mustService(t, ks, ac, apiURL, "")
	_, err := svc.UpdateFields(context.Background(), "x.algo", UpdateFields{
		UserDefined: map[string]string{"bio": "hi"},
	})
	if err == nil {
		t.Fatal("expected error for missing owner key")
	}
	if !strings.Contains(err.Error(), addrOwner) {
		t.Errorf("error must cite owner %s: %v", addrOwner, err)
	}
	if patchHits != 0 {
		t.Errorf("patch hits = %d, want 0", patchHits)
	}
}

func TestService_UpdateFields_HappyPath(t *testing.T) {
	mn, addr := freshAccount(t)
	ks := loadKeystore(t, mn)

	// Pre-bake the "u" entry the PATCH would return. The same address
	// is owner and signer.
	txn := makePaymentTxn(t, addr)
	group := `[["u","` + encodeUnsigned(t, txn) + `"]]`

	var sawPatch bool
	ac, apiURL := fakeAlgodAndAPI(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/nfd/x.algo":
			fmt.Fprintf(w, `{"name":"x.algo","owner":%q}`, addr)
		case r.Method == http.MethodPatch && r.URL.Path == "/nfd/update/x.algo":
			sawPatch = true
			body, _ := io.ReadAll(r.Body)
			var got UpdatePartialRequest
			if err := json.Unmarshal(body, &got); err != nil {
				t.Fatalf("decode patch body: %v", err)
			}
			if got.Sender != addr {
				t.Errorf("Sender = %q, want %q", got.Sender, addr)
			}
			if got.Properties.UserDefined["bio"] != "hi" {
				t.Errorf("UserDefined.bio = %q", got.Properties.UserDefined["bio"])
			}
			if v, ok := got.Properties.Verified["twitter"]; !ok || v != "" {
				t.Errorf("Verified.twitter must be present and empty (clear), got %q ok=%v", v, ok)
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(quickJSON(t, group)))
		default:
			http.NotFound(w, r)
		}
	})
	svc := mustService(t, ks, ac, apiURL, "")
	txID, err := svc.UpdateFields(context.Background(), "x.algo", UpdateFields{
		UserDefined:   map[string]string{"bio": "hi"},
		ClearVerified: []string{"twitter"},
	})
	if err != nil {
		t.Fatalf("UpdateFields: %v", err)
	}
	if !sawPatch {
		t.Fatal("PATCH was not dispatched")
	}
	if txID != "FAKETX" {
		t.Errorf("txID = %q", txID)
	}
}

func TestService_UpdateFields_RejectsEmptyFields(t *testing.T) {
	mn, _ := freshAccount(t)
	ks := loadKeystore(t, mn)
	ac, apiURL := fakeAlgodAndAPI(t, func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("API was called for empty UpdateFields (path=%s)", r.URL.Path)
	})
	svc := mustService(t, ks, ac, apiURL, "")
	if _, err := svc.UpdateFields(context.Background(), "x.algo", UpdateFields{}); err == nil {
		t.Fatal("expected error")
	}
}

func TestService_Mint_RequiresName(t *testing.T) {
	mn, addr := freshAccount(t)
	ks := loadKeystore(t, mn)
	ac, apiURL := fakeAlgodAndAPI(t, func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("API was called (path=%s)", r.URL.Path)
	})
	svc := mustService(t, ks, ac, apiURL, addr)
	if _, err := svc.Mint(context.Background(), "", "", 1); err == nil {
		t.Fatal("expected error")
	}
}
