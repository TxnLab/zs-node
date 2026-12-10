/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

// Package ehbptest is the enclave side of EHBP, for tests of code that sends
// through ehbp.Transport. It derives the response keys on its own rather than
// through package ehbp, so a test using it does not grade ehbp against itself;
// ehbp's vectors and ../../tinfoildiff tie both to Tinfoil's implementation.
package ehbptest

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"testing"

	"github.com/TxnLab/zs-node/internal/upstreamattest/ehbp"
)

// Enclave holds an X25519 HPKE key pair and opens requests sealed to it.
type Enclave struct {
	priv hpke.PrivateKey
	Key  *ehbp.PublicKey
}

// New makes an enclave with a fresh key.
func New(t testing.TB) *Enclave {
	t.Helper()
	priv, err := hpke.DHKEM(ecdh.X25519()).GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	pk, err := ehbp.NewPublicKey(ehbp.KEMX25519, priv.PublicKey().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	return &Enclave{priv: priv, Key: pk}
}

// Exchange is one opened request and the keys its response is sealed under.
type Exchange struct {
	Plain []byte
	nonce []byte
	aead  cipher.AEAD
	base  []byte
	seq   uint64
}

// Open reads and opens a sealed request.
func (e *Enclave) Open(r *http.Request) (*Exchange, error) {
	enc, err := hex.DecodeString(r.Header.Get(ehbp.HeaderEncapsulatedKey))
	if err != nil {
		return nil, err
	}
	rc, err := hpke.NewRecipient(enc, e.priv, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte("ehbp request"))
	if err != nil {
		return nil, err
	}
	var plain []byte
	for {
		var hdr [4]byte
		if _, err := io.ReadFull(r.Body, hdr[:]); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, err
		}
		ct := make([]byte, binary.BigEndian.Uint32(hdr[:]))
		if _, err := io.ReadFull(r.Body, ct); err != nil {
			return nil, err
		}
		pt, err := rc.Open(nil, ct)
		if err != nil {
			return nil, err
		}
		plain = append(plain, pt...)
	}
	secret, err := rc.Export("ehbp response", 32)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, 32)
	_, _ = rand.Read(nonce)
	prk, err := hkdf.Extract(sha256.New, secret, append(append([]byte{}, enc...), nonce...))
	if err != nil {
		return nil, err
	}
	key, _ := hkdf.Expand(sha256.New, prk, "key", 32)
	base, _ := hkdf.Expand(sha256.New, prk, "nonce", 12)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Exchange{Plain: plain, nonce: nonce, aead: aead, base: base}, nil
}

// SetNonce puts the response nonce on w's headers; call it before WriteHeader.
func (x *Exchange) SetNonce(w http.ResponseWriter) {
	w.Header().Set(ehbp.HeaderResponseNonce, hex.EncodeToString(x.nonce))
}

// Frame seals the next response frame.
func (x *Exchange) Frame(pt []byte) []byte {
	n := make([]byte, 12)
	copy(n, x.base)
	for i := range 8 {
		n[11-i] ^= byte(x.seq >> (8 * i))
	}
	x.seq++
	ct := x.aead.Seal(nil, n, pt, nil)
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(ct))), ct...)
}

// Reply writes a whole sealed response: the nonce, status and content type,
// then each chunk as a frame.
func (x *Exchange) Reply(w http.ResponseWriter, status int, contentType string, chunks ...[]byte) {
	x.SetNonce(w)
	w.Header().Set("Content-Type", contentType)
	w.WriteHeader(status)
	for _, c := range chunks {
		_, _ = w.Write(x.Frame(c))
	}
}
