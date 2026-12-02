/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"context"
	"crypto/ed25519"
	"testing"

	"github.com/algorand/go-algorand-sdk/v2/mnemonic"

	"github.com/TxnLab/zerosignal/go/keystore"
)

// testKeystoreFromPrivKey builds a single-key proto/keystore.KeyStore for
// tests by converting the supplied raw ed25519 private key into its 25-word
// Algorand mnemonic and feeding it through the standard provider chain. The
// resulting keystore is functionally identical to one built from a real
// secret backend — exercising the same code path keeps the production and
// test wiring in sync.
//
// Returns a keystore even on error so callers can pass it directly; t.Fatal
// on the wrapping side already prevents any further assertions if the
// conversion fails.
func testKeystoreFromPrivKey(t *testing.T, priv ed25519.PrivateKey) *keystore.KeyStore {
	t.Helper()
	mn, err := mnemonic.FromPrivateKey(priv)
	if err != nil {
		t.Fatalf("mnemonic.FromPrivateKey: %v", err)
	}
	ks, err := keystore.New(context.Background(), staticTestProvider{name: "TEST", mnemonic: mn})
	if err != nil {
		t.Fatalf("keystore.New: %v", err)
	}
	return ks
}

// staticTestProvider returns a fixed mnemonic without any I/O.
type staticTestProvider struct {
	name     string
	mnemonic string
}

func (s staticTestProvider) Mnemonics(_ context.Context) ([]keystore.MnemonicEntry, error) {
	return []keystore.MnemonicEntry{{Name: s.name, Mnemonic: s.mnemonic}}, nil
}
