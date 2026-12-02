/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package nfd

import (
	"encoding/base64"
	"testing"
)

func TestParseTxnGroup_ValidPairs(t *testing.T) {
	txn1 := base64.StdEncoding.EncodeToString([]byte("txn1-data"))
	txn2 := base64.StdEncoding.EncodeToString([]byte("txn2-data"))
	txn3 := base64.StdEncoding.EncodeToString([]byte("txn3-data"))

	raw := `[["u","` + txn1 + `"],["s","` + txn2 + `"],["u","` + txn3 + `"]]`

	entries, err := ParseTxnGroup(raw)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(entries) != 3 {
		t.Fatalf("expected 3 entries, got %d", len(entries))
	}
	if entries[0].Type != TxnTypeUnsigned {
		t.Errorf("entry 0: type = %q, want %q", entries[0].Type, TxnTypeUnsigned)
	}
	if string(entries[0].Data) != "txn1-data" {
		t.Errorf("entry 0: data = %q, want txn1-data", entries[0].Data)
	}
	if entries[1].Type != TxnTypeSigned {
		t.Errorf("entry 1: type = %q, want %q", entries[1].Type, TxnTypeSigned)
	}
	if string(entries[1].Data) != "txn2-data" {
		t.Errorf("entry 1: data = %q, want txn2-data", entries[1].Data)
	}
	if entries[2].Type != TxnTypeUnsigned {
		t.Errorf("entry 2: type = %q, want %q", entries[2].Type, TxnTypeUnsigned)
	}
	if string(entries[2].Data) != "txn3-data" {
		t.Errorf("entry 2: data = %q, want txn3-data", entries[2].Data)
	}
}

func TestParseTxnGroup_EmptyArray(t *testing.T) {
	entries, err := ParseTxnGroup(`[]`)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected 0 entries, got %d", len(entries))
	}
}

func TestParseTxnGroup_InvalidPairLength(t *testing.T) {
	txn := base64.StdEncoding.EncodeToString([]byte("data"))
	if _, err := ParseTxnGroup(`[["u","` + txn + `","extra"]]`); err == nil {
		t.Fatal("expected error for pair with wrong number of elements")
	}
}

func TestParseTxnGroup_InvalidType(t *testing.T) {
	txn := base64.StdEncoding.EncodeToString([]byte("data"))
	if _, err := ParseTxnGroup(`[["x","` + txn + `"]]`); err == nil {
		t.Fatal("expected error for invalid type")
	}
}

func TestParseTxnGroup_InvalidBase64(t *testing.T) {
	if _, err := ParseTxnGroup(`[["u","not-valid-base64!!!"]]`); err == nil {
		t.Fatal("expected error for invalid base64")
	}
}

func TestParseTxnGroup_InvalidJSON(t *testing.T) {
	if _, err := ParseTxnGroup(`not json`); err == nil {
		t.Fatal("expected error for invalid JSON")
	}
}
