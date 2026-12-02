/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package nfd

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/algorand/go-algorand-sdk/v2/client/v2/common/models"
	algodcrypto "github.com/algorand/go-algorand-sdk/v2/crypto"
	"github.com/algorand/go-algorand-sdk/v2/encoding/msgpack"
	algomnemonic "github.com/algorand/go-algorand-sdk/v2/mnemonic"
	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/TxnLab/zerosignal/go/algod"
	"github.com/TxnLab/zerosignal/go/keystore"
	"github.com/TxnLab/zerosignal/go/ticket"
)

// freshAccount mints a brand-new Algorand keypair and returns the
// 25-word mnemonic plus the derived address. Each call independent.
func freshAccount(t *testing.T) (mnemonic string, address string) {
	t.Helper()
	_, _, priv, err := ticket.GenerateAlgorandKeypair()
	if err != nil {
		t.Fatal(err)
	}
	mn, err := algomnemonic.FromPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	acct, err := algodcrypto.AccountFromPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return mn, acct.Address.String()
}

// staticProvider is the same shape used in keystore_test.go: a
// SecretProvider that returns a fixed slice with no I/O.
type staticProvider struct{ entries []keystore.MnemonicEntry }

func (s staticProvider) Mnemonics(_ context.Context) ([]keystore.MnemonicEntry, error) {
	return s.entries, nil
}

// loadKeystore builds a KeyStore from a list of mnemonic strings.
func loadKeystore(t *testing.T, mnemonics ...string) *keystore.KeyStore {
	t.Helper()
	entries := make([]keystore.MnemonicEntry, len(mnemonics))
	for i, mn := range mnemonics {
		entries[i] = keystore.MnemonicEntry{Name: "test", Mnemonic: mn}
	}
	ks, err := keystore.New(context.Background(), staticProvider{entries: entries})
	if err != nil {
		t.Fatal(err)
	}
	return ks
}

// makePaymentTxn builds a minimal valid Transaction with the given
// sender address. Used to fabricate the "u" entries the signer
// decodes.
func makePaymentTxn(t *testing.T, senderAddr string) types.Transaction {
	t.Helper()
	a, err := types.DecodeAddress(senderAddr)
	if err != nil {
		t.Fatal(err)
	}
	var gh types.Digest
	copy(gh[:], "test-genesis-hash-32-bytes_______")
	return types.Transaction{
		Type: types.PaymentTx,
		Header: types.Header{
			Sender:      a,
			Fee:         1000,
			FirstValid:  1,
			LastValid:   100,
			GenesisID:   "test-v1",
			GenesisHash: gh,
		},
		PaymentTxnFields: types.PaymentTxnFields{
			Receiver: a,
			Amount:   1000,
		},
	}
}

// encodeUnsigned msgpack-encodes a Transaction and base64-encodes the
// result the same way the NFD API does for "u" entries.
func encodeUnsigned(t *testing.T, txn types.Transaction) string {
	t.Helper()
	return base64.StdEncoding.EncodeToString(msgpack.Encode(&txn))
}

// fakeAlgodSubmitOnly returns an algod.Client backed by an httptest
// server that accepts the submit + WaitForConfirmation polling. The
// pending lookup immediately returns a confirmed round so
// WaitForConfirmation completes on the first poll.
func fakeAlgodSubmitOnly(t *testing.T) (algod.Client, *httptest.Server, *int) {
	t.Helper()
	submitCount := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v2/transactions":
			submitCount++
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"txId":"FAKETX"}`))
		case r.URL.Path == "/v2/status":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"last-round":1}`))
		case strings.HasPrefix(r.URL.Path, "/v2/transactions/pending/"):
			// SDK requests format=msgpack; reply with msgpack-encoded
			// PendingTransactionInfoResponse{ConfirmedRound: 2} so
			// WaitForConfirmation completes on the first poll.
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
	t.Cleanup(srv.Close)
	c, err := algod.NewClient(srv.URL, "test-token")
	if err != nil {
		t.Fatalf("algod.NewClient: %v", err)
	}
	return c, srv, &submitCount
}

func TestSigner_PreFlightRejectsMissingKey(t *testing.T) {
	// Keystore loaded with addrA's key, but the txn group's "u" entry
	// is signed by addrB → pre-flight must error before any submit.
	mnA, addrA := freshAccount(t)
	_, addrB := freshAccount(t)
	ks := loadKeystore(t, mnA)

	if !ks.HasAccount(addrA) {
		t.Fatal("setup: missing addrA")
	}
	if ks.HasAccount(addrB) {
		t.Fatal("setup: addrB unexpectedly present")
	}

	txnB := makePaymentTxn(t, addrB)
	group := `[["u","` + encodeUnsigned(t, txnB) + `"]]`

	algodClient, _, submitCount := fakeAlgodSubmitOnly(t)
	signer, err := NewSigner(ks, algodClient)
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}
	_, err = signer.SignAndSubmit(context.Background(), group)
	if err == nil {
		t.Fatal("expected pre-flight error")
	}
	if !strings.Contains(err.Error(), addrB) {
		t.Errorf("error missing addrB %q: %v", addrB, err)
	}
	if *submitCount != 0 {
		t.Errorf("submit was called %d times — pre-flight should short-circuit", *submitCount)
	}
}

func TestSigner_HappyPath_SignsAndSubmits(t *testing.T) {
	mn, addr := freshAccount(t)
	ks := loadKeystore(t, mn)

	txn := makePaymentTxn(t, addr)
	group := `[["u","` + encodeUnsigned(t, txn) + `"]]`

	algodClient, _, submitCount := fakeAlgodSubmitOnly(t)
	signer, err := NewSigner(ks, algodClient)
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}
	txID, err := signer.SignAndSubmit(context.Background(), group)
	if err != nil {
		t.Fatalf("SignAndSubmit: %v", err)
	}
	if txID != "FAKETX" {
		t.Errorf("txID = %q, want FAKETX", txID)
	}
	if *submitCount != 1 {
		t.Errorf("submit called %d times, want 1", *submitCount)
	}
}

func TestSigner_PassesThroughSignedEntries(t *testing.T) {
	mn, addr := freshAccount(t)
	ks := loadKeystore(t, mn)

	uTxn := makePaymentTxn(t, addr)
	uEntry := encodeUnsigned(t, uTxn)
	// A pretend-signed entry: just arbitrary bytes in the "s" slot.
	// The signer must concatenate it after the signed "u" entry, not
	// re-sign it.
	sBytes := []byte("pretend-signed-bytes")
	sEntry := base64.StdEncoding.EncodeToString(sBytes)

	group := `[["u","` + uEntry + `"],["s","` + sEntry + `"]]`

	var gotBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/v2/transactions" {
			gotBody, _ = io.ReadAll(r.Body)
			_, _ = w.Write([]byte(`{"txId":"FAKETX"}`))
			return
		}
		if r.URL.Path == "/v2/status" {
			_, _ = w.Write([]byte(`{"last-round":1}`))
			return
		}
		if strings.HasPrefix(r.URL.Path, "/v2/transactions/pending/") {
			resp := models.PendingTransactionInfoResponse{ConfirmedRound: 2}
			w.Header().Set("Content-Type", "application/msgpack")
			_, _ = w.Write(msgpack.Encode(&resp))
			return
		}
		if strings.HasPrefix(r.URL.Path, "/v2/status/wait-for-block-after/") {
			_, _ = w.Write([]byte(`{"last-round":2}`))
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)
	algodClient, err := algod.NewClient(srv.URL, "")
	if err != nil {
		t.Fatalf("algod.NewClient: %v", err)
	}
	signer, err := NewSigner(ks, algodClient)
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}
	if _, err := signer.SignAndSubmit(context.Background(), group); err != nil {
		t.Fatalf("SignAndSubmit: %v", err)
	}
	// The submitted body must contain the signed-pretend bytes verbatim,
	// proving the "s" entry was passed through rather than re-encoded.
	if !strings.Contains(string(gotBody), string(sBytes)) {
		t.Errorf("submitted body did not preserve s-entry bytes")
	}
}

func TestSigner_RejectsEmptyGroup(t *testing.T) {
	ks := loadKeystore(t)
	algodClient, _, _ := fakeAlgodSubmitOnly(t)
	signer, err := NewSigner(ks, algodClient)
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}
	if _, err := signer.SignAndSubmit(context.Background(), `[]`); err == nil {
		t.Fatal("expected error for empty group")
	}
}

func TestNewSigner_RequiresDeps(t *testing.T) {
	if _, err := NewSigner(nil, nil); err == nil {
		t.Fatal("expected error when keystore is nil")
	}
	mn, _ := freshAccount(t)
	ks := loadKeystore(t, mn)
	if _, err := NewSigner(ks, nil); err == nil {
		t.Fatal("expected error when algod is nil")
	}
}

// quickJSON marshals a value to a JSON string for inline test fixtures.
func quickJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
