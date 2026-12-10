/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

// Command theirs runs tinfoil-go's verifier over captured documents for the
// differential test. It is a separate binary because tinfoil-go's fork of
// go-sev-guest and the upstream one node links register the same protobuf
// files and the same global flag, so the two cannot share a process.
//
// Input, one JSON object per line on stdin: {"file","project"}. Output, one
// per line on stdout: the verdict and the facts the test compares.
package main

import (
	"bufio"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	tfverify "github.com/tinfoilsh/tinfoil-go/verify"
)

type request struct {
	File    string `json:"file"`
	Project string `json:"project"`
}

type Result struct {
	File         string `json:"file"`
	Err          string `json:"err,omitempty"`
	ConfigDigest string `json:"config_digest,omitempty"`
	ConfigName   string `json:"config_name,omitempty"`
	TLSKeyFP     string `json:"tls_key_fp,omitempty"`
	HPKEKey      string `json:"hpke_key,omitempty"`
	HPKEFormat   string `json:"hpke_format,omitempty"`
	HPKEPQKey    string `json:"hpke_pq_key,omitempty"`
	Measurement  string `json:"measurement,omitempty"`
	RuntimeRepo  string `json:"runtime_repo,omitempty"`
	RuntimeTag   string `json:"runtime_tag,omitempty"`
	PlatformTag  string `json:"platform_tag,omitempty"`
}

func main() {
	at := flag.String("now", "", "RFC 3339 instant to verify at")
	flag.Parse()
	now, err := time.Parse(time.RFC3339, *at)
	if err != nil {
		fmt.Fprintln(os.Stderr, "-now:", err)
		os.Exit(2)
	}
	v, err := tfverify.NewVerifier(nil, tfverify.Policy{})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	in := bufio.NewScanner(os.Stdin)
	in.Buffer(nil, 1<<20)
	out := json.NewEncoder(os.Stdout)
	for in.Scan() {
		var req request
		if err := json.Unmarshal(in.Bytes(), &req); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		_ = out.Encode(verify(v, req, now))
	}
}

func verify(v *tfverify.Verifier, req request, now time.Time) Result {
	r := Result{File: req.File}
	raw, err := os.ReadFile(req.File)
	if err != nil {
		r.Err = err.Error()
		return r
	}
	var doc struct {
		Challenge struct {
			Nonce string `json:"nonce"`
		} `json:"challenge"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		r.Err = err.Error()
		return r
	}
	nonce, err := hex.DecodeString(doc.Challenge.Nonce)
	if err != nil {
		r.Err = err.Error()
		return r
	}
	rep, err := v.VerifyV3At(raw, nonce, tfverify.Pin{Project: req.Project}, now)
	if err != nil {
		r.Err = err.Error()
		return r
	}
	f := rep.VerifiedFacts
	if c, ok := f.Config(); ok {
		r.ConfigDigest, r.ConfigName = c.Digest, c.Name
	}
	r.TLSKeyFP, _ = f.TLSPublicKeyFP()
	r.HPKEKey, _ = f.HPKEPublicKey()
	r.HPKEFormat, _ = f.HPKEPublicKeyFormat()
	r.HPKEPQKey, _ = f.HPKEPQPublicKey()
	r.Measurement = f.EnclaveMeasurement().String()
	if rt, ok := f.Runtime(); ok {
		r.RuntimeRepo, r.RuntimeTag = rt.Repo, rt.Tag
	}
	if pl, ok := f.Platform(); ok {
		r.PlatformTag = pl.Tag
	}
	return r
}
