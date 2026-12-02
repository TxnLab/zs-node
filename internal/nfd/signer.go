/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package nfd

import (
	"context"
	"errors"
	"fmt"
	"sort"

	"github.com/algorand/go-algorand-sdk/v2/encoding/msgpack"
	"github.com/algorand/go-algorand-sdk/v2/transaction"
	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/TxnLab/zerosignal/go/algod"
	"github.com/TxnLab/zerosignal/go/keystore"
)

// waitRounds bounds how long the signer will wait for the submitted
// group to appear in a block before returning an error. Mirrors the
// nfd-cli default; 5 rounds is roughly 15s on MainNet.
const waitRounds = 5

// Signer parses an NFD-API transaction group, signs the unsigned
// entries with the node's keystore, and submits the combined group to
// the node's algod client.
//
// Both dependencies are shared with the rest of the node — the keystore
// is the same one that signs tickets and settlement claims, and the
// algod client is the one built once in main.go.
type Signer struct {
	keystore *keystore.KeyStore
	algod    algod.Client
}

// NewSigner constructs a Signer. Returns an error when either
// dependency is nil so misconfiguration surfaces at startup rather
// than at the first sign attempt.
func NewSigner(ks *keystore.KeyStore, ac algod.Client) (*Signer, error) {
	if ks == nil {
		return nil, errors.New("nfd signer: keystore is required")
	}
	if ac == nil {
		return nil, errors.New("nfd signer: algod client is required")
	}
	return &Signer{keystore: ks, algod: ac}, nil
}

// SignAndSubmit signs the unsigned entries in the supplied transaction
// group, submits the combined group to algod, and waits for
// confirmation. On success it returns the on-chain txID.
//
// SignAndSubmit performs an up-front pre-flight that decodes every
// unsigned entry's sender and verifies the keystore holds a key for
// each before any signing is attempted. This guarantees a half-signed
// group is never submitted, and surfaces missing-key configuration
// errors with the full set of offending addresses (not just the first).
func (s *Signer) SignAndSubmit(ctx context.Context, txnGroup string) (string, error) {
	entries, err := ParseTxnGroup(txnGroup)
	if err != nil {
		return "", fmt.Errorf("nfd signer: %w", err)
	}
	if len(entries) == 0 {
		return "", errors.New("nfd signer: transaction group is empty")
	}

	// Pre-flight: decode every "u" entry, collect its sender, and
	// verify the keystore can sign for it.
	decoded := make([]*types.Transaction, len(entries))
	missing := map[string]struct{}{}
	for i, entry := range entries {
		if entry.Type != TxnTypeUnsigned {
			continue
		}
		var txn types.Transaction
		if err := msgpack.Decode(entry.Data, &txn); err != nil {
			return "", fmt.Errorf("nfd signer: decode txn %d: %w", i, err)
		}
		decoded[i] = &txn
		sender := txn.Sender.String()
		if !s.keystore.HasAccount(sender) {
			missing[sender] = struct{}{}
		}
	}
	if len(missing) > 0 {
		addrs := make([]string, 0, len(missing))
		for a := range missing {
			addrs = append(addrs, a)
		}
		sort.Strings(addrs)
		return "", fmt.Errorf("nfd signer: keystore has no key for sender(s): %v", addrs)
	}

	// Sign / pass through in group order.
	signed := make([][]byte, len(entries))
	for i, entry := range entries {
		switch entry.Type {
		case TxnTypeUnsigned:
			_, sig, err := s.keystore.SignWithAccount(ctx, *decoded[i], decoded[i].Sender.String())
			if err != nil {
				return "", fmt.Errorf("nfd signer: sign txn %d: %w", i, err)
			}
			signed[i] = sig
		case TxnTypeSigned:
			signed[i] = entry.Data
		default:
			return "", fmt.Errorf("nfd signer: unexpected txn type %q at index %d", entry.Type, i)
		}
	}

	var combined []byte
	for _, b := range signed {
		combined = append(combined, b...)
	}

	txID, err := s.algod.SendRawTransactionGroup(ctx, combined)
	if err != nil {
		return "", fmt.Errorf("nfd signer: submit group: %w", err)
	}
	// transaction.WaitForConfirmation requires the concrete SDK client;
	// proto/algod exposes it via SDKClient() for exactly this kind of
	// SDK-only call site.
	if _, err := transaction.WaitForConfirmation(s.algod.SDKClient(), txID, waitRounds, ctx); err != nil {
		return "", fmt.Errorf("nfd signer: wait for confirmation of %s: %w", txID, err)
	}
	return txID, nil
}
