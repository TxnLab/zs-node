/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package nfd

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
)

// TxnType indicates whether a transaction in a group needs signing or is
// already signed when returned by the NFD API.
type TxnType string

const (
	TxnTypeUnsigned TxnType = "u"
	TxnTypeSigned   TxnType = "s"
)

// TxnEntry is a single transaction in a group returned by the NFD API.
type TxnEntry struct {
	Type TxnType
	Data []byte // raw msgpack bytes (unsigned txn for "u", signed txn for "s")
}

// ParseTxnGroup parses the JSON-encoded transaction group string returned
// by NFD API mutating operations. The format is a JSON array of [type,
// data] pairs: [["u","base64..."],["s","base64..."],...]
func ParseTxnGroup(raw string) ([]TxnEntry, error) {
	var arr [][]string
	if err := json.Unmarshal([]byte(raw), &arr); err != nil {
		return nil, fmt.Errorf("parsing transaction group JSON: %w", err)
	}

	entries := make([]TxnEntry, 0, len(arr))
	for i, pair := range arr {
		if len(pair) != 2 {
			return nil, fmt.Errorf("transaction entry %d must have 2 elements [type, data], got %d", i, len(pair))
		}

		txnType := TxnType(pair[0])
		if txnType != TxnTypeUnsigned && txnType != TxnTypeSigned {
			return nil, fmt.Errorf("unexpected transaction type %q at index %d, expected 'u' or 's'", pair[0], i)
		}

		data, err := base64.StdEncoding.DecodeString(pair[1])
		if err != nil {
			return nil, fmt.Errorf("decoding base64 transaction at index %d: %w", i, err)
		}

		entries = append(entries, TxnEntry{
			Type: txnType,
			Data: data,
		})
	}

	return entries, nil
}
