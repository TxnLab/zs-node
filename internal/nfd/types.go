/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package nfd

import (
	"encoding/json"
	"time"
)

// View controls how much of an NFD record the API returns. The empty
// string is treated as the API default (brief on /nfd/{nameOrID}, tiny
// on /nfd/lookup).
type View string

const (
	ViewTiny      View = "tiny"
	ViewThumbnail View = "thumbnail" // valid on /nfd/lookup only
	ViewBrief     View = "brief"
	ViewFull      View = "full"
)

// NFD is the subset of the NFD record the node actively consumes. The
// full upstream record has dozens of fields; we type only the ones DNS /
// cert / operator-self-care code reads from. Anything not pre-typed is
// preserved in Raw so future code can extract additional fields without
// an API change.
type NFD struct {
	Name             string         `json:"name,omitempty"`
	AppID            uint64         `json:"appID,omitempty"`
	ASAID            uint64         `json:"asaID,omitempty"`
	Owner            string         `json:"owner,omitempty"`
	DepositAccount   string         `json:"depositAccount,omitempty"`
	NFDAccount       string         `json:"nfdAccount,omitempty"`
	SigNameAddress   string         `json:"sigNameAddress,omitempty"`
	Category         string         `json:"category,omitempty"`
	State            string         `json:"state,omitempty"`
	ReservedFor      string         `json:"reservedFor,omitempty"`
	ParentAppID      uint64         `json:"parentAppID,omitempty"`
	CaAlgo           []string       `json:"caAlgo,omitempty"`
	UnverifiedCaAlgo []string       `json:"unverifiedCaAlgo,omitempty"`
	Properties       *NFDProperties `json:"properties,omitempty"`
	Expired          bool           `json:"expired,omitempty"`
	TimeCreated      time.Time      `json:"timeCreated,omitempty"`
	TimeChanged      time.Time      `json:"timeChanged,omitempty"`
	TimeExpires      time.Time      `json:"timeExpires,omitempty"`
	TimePurchased    time.Time      `json:"timePurchased,omitempty"`
	CurrentAsOfBlock uint64         `json:"currentAsOfBlock,omitempty"`

	// Raw holds the full unparsed JSON body so callers can recover
	// fields the typed shape doesn't carry (avatar, metaTags, sale
	// fields, etc.) without forcing every consumer to re-fetch.
	Raw json.RawMessage `json:"-"`
}

// NFDProperties mirrors the NFD contract's property buckets:
// internal (system-set), userDefined (owner-controlled), verified
// (proven-by-protocol).
type NFDProperties struct {
	Internal    map[string]string `json:"internal,omitempty"`
	UserDefined map[string]string `json:"userDefined,omitempty"`
	Verified    map[string]string `json:"verified,omitempty"`
}

// LookupRecord is a per-address entry in the /nfd/lookup response. The
// upstream type is NfdRecordinaddress; we reuse the NFD shape since the
// fields the node cares about overlap.
type LookupRecord = NFD

// Quote is the response from /nfd/getQuote/{name}.
type Quote struct {
	Price     int64 `json:"price"`
	CarryCost int64 `json:"carryCost"`
	Exists    bool  `json:"exists"`
	IsExpired bool  `json:"isExpired"`
	InAuction bool  `json:"inAuction"`
}

// MintRequest is the JSON body for POST /nfd/mint. Years and AlgoOffer
// are pointers so the caller can omit them; AlgoOffer is rarely set
// (the API computes price from years).
type MintRequest struct {
	Name        string `json:"name"`
	Buyer       string `json:"buyer"`
	Years       *int64 `json:"years,omitempty"`
	AlgoOffer   *int64 `json:"algoOffer,omitempty"`
	ReservedFor string `json:"reservedFor,omitempty"`
}

// RenewRequest is the JSON body for POST /nfd/renew.
type RenewRequest struct {
	Name      string `json:"name"`
	Buyer     string `json:"buyer"`
	Years     *int64 `json:"years,omitempty"`
	AlgoOffer *int64 `json:"algoOffer,omitempty"`
}

// UpdatePartialRequest is the JSON body for PATCH /nfd/update/{name}.
// The owner can set arbitrary userDefined entries and clear verified
// entries (by setting them to ""); the API rejects any attempt to set
// (rather than clear) a verified entry.
type UpdatePartialRequest struct {
	Sender     string        `json:"sender"`
	Properties NFDProperties `json:"properties"`
}
