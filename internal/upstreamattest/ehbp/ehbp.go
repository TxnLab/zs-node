// Package ehbp is a client for Tinfoil's Encrypted HTTP Body Protocol (the
// specification at encrypted-http-body-protocol v0.8.0, SPEC.md). It seals a
// request body to an enclave's attested HPKE key and opens the response, so a
// gateway relaying the exchange reads neither.
//
// It is written against the specification on crypto/hpke rather than taken
// from Tinfoil's library, for the reason the attestation verifier is our own:
// what decides that a prompt reaches only the enclave we appraised must not
// change underneath us. The cross-check against Tinfoil's own server is in
// ../tinfoildiff.
//
// Two parts of the specification are left out. Key discovery
// (/.well-known/hpke-keys) is unauthenticated, and the key here comes from the
// appraised attestation instead. Session-recovery tokens exist to decrypt a
// response in another process, which a node never does.
package ehbp

import (
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hpke"
	"crypto/sha256"
	"errors"
	"fmt"
)

// The two headers EHBP adds. A caller may set neither.
const (
	HeaderEncapsulatedKey = "Ehbp-Encapsulated-Key"
	HeaderResponseNonce   = "Ehbp-Response-Nonce"
)

// The KEMs of SPEC §3.2. The KDF and AEAD are fixed: HKDF-SHA256 and
// AES-256-GCM.
const (
	KEMX25519         uint16 = 0x0020
	KEMMLKEM768X25519 uint16 = 0x647a
)

const (
	requestInfo   = "ehbp request"
	exportLabel   = "ehbp response"
	secretLen     = 32
	nonceLen      = 32 // max(Nn, Nk) for AES-256-GCM
	aeadKeyLen    = 32
	aeadNonceLen  = 12
	aeadTagLen    = 16
	lengthLen     = 4
	maxFrameLen   = 64 << 20
	plainFrameLen = 16 << 10
)

// kemSizes are Npk and Nenc per KEM. They are distinct across KEMs, which is
// what lets a request's enc length name its KEM.
var kemSizes = map[uint16]struct{ npk, nenc int }{
	KEMX25519:         {32, 32},
	KEMMLKEM768X25519: {1216, 1120},
}

// Code is a failure class of SPEC §5.5. Only the client-side classes appear.
type Code string

const (
	InvalidKeyConfig       Code = "INVALID_KEY_CONFIG"
	UnsupportedSuite       Code = "UNSUPPORTED_SUITE"
	HPKESetupFailed        Code = "HPKE_SETUP_FAILED"
	MissingResponseNonce   Code = "MISSING_RESPONSE_NONCE"
	UnexpectedRedirect     Code = "UNEXPECTED_REDIRECT"
	InvalidResponseNonce   Code = "INVALID_RESPONSE_NONCE"
	DuplicateResponseNonce Code = "DUPLICATE_RESPONSE_NONCE"
	KeyConfigMismatch      Code = "KEY_CONFIG_MISMATCH"
	FramingTruncated       Code = "FRAMING_TRUNCATED"
	ChunkTooLarge          Code = "CHUNK_TOO_LARGE"
	AEADDecryptFailed      Code = "AEAD_DECRYPT_FAILED"
	SequenceOverflow       Code = "SEQUENCE_OVERFLOW"
	InvalidInput           Code = "INVALID_INPUT"
)

// Error is a protocol failure. Its message never quotes a body.
type Error struct {
	Code   Code
	Detail string
	err    error
}

func (e *Error) Error() string { return string(e.Code) + ": " + e.Detail }
func (e *Error) Unwrap() error { return e.err }

func failf(c Code, format string, args ...any) *Error {
	return &Error{Code: c, Detail: fmt.Sprintf(format, args...)}
}

func wrapf(c Code, err error, format string, args ...any) *Error {
	return &Error{Code: c, Detail: fmt.Sprintf(format, args...) + ": " + err.Error(), err: err}
}

// CodeOf returns err's class, or "" for an error outside the protocol (a
// transport failure, say).
func CodeOf(err error) Code {
	if e, ok := errors.AsType[*Error](err); ok {
		return e.Code
	}
	return ""
}

// PublicKey is an enclave's HPKE key for one KEM.
type PublicKey struct {
	kem uint16
	key hpke.PublicKey
}

// NewPublicKey takes the key as the attestation states it: its KEM and its
// raw bytes. An ML-KEM key's coefficients are checked by crypto/mlkem.
func NewPublicKey(kem uint16, raw []byte) (*PublicKey, error) {
	var k hpke.KEM
	switch kem {
	case KEMX25519:
		k = hpke.DHKEM(ecdh.X25519())
	case KEMMLKEM768X25519:
		k = hpke.MLKEM768X25519()
	default:
		return nil, failf(UnsupportedSuite, "KEM 0x%04x", kem)
	}
	if len(raw) != kemSizes[kem].npk {
		return nil, failf(InvalidKeyConfig, "KEM 0x%04x key is %d bytes, want %d", kem, len(raw), kemSizes[kem].npk)
	}
	pk, err := k.NewPublicKey(raw)
	if err != nil {
		return nil, wrapf(InvalidKeyConfig, err, "KEM 0x%04x key", kem)
	}
	return &PublicKey{kem: kem, key: pk}, nil
}

// KEM names the key's KEM.
func (k *PublicKey) KEM() uint16 { return k.kem }

// Bytes is the key as the attestation states it.
func (k *PublicKey) Bytes() []byte { return k.key.Bytes() }

// newSender sets up the request context and exports the response secret
// (SPEC §4.4.1 step 1) at once, so the context itself need not outlive the
// request body.
func (k *PublicKey) newSender() (enc []byte, s *hpke.Sender, secret []byte, err error) {
	enc, s, err = hpke.NewSender(k.key, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(requestInfo))
	if err != nil {
		return nil, nil, nil, wrapf(HPKESetupFailed, err, "request context")
	}
	secret, err = s.Export(exportLabel, secretLen)
	if err != nil {
		return nil, nil, nil, wrapf(HPKESetupFailed, err, "response secret")
	}
	return enc, s, secret, nil
}

// deriveResponseKeys is SPEC §4.4.1 steps 3 and 4, OHTTP's derivation.
func deriveResponseKeys(secret, enc, nonce []byte) (key, nonceBase []byte, err error) {
	if len(secret) != secretLen {
		return nil, nil, failf(InvalidInput, "exported secret is %d bytes, want %d", len(secret), secretLen)
	}
	if !validEncLen(len(enc)) {
		return nil, nil, failf(InvalidInput, "request enc is %d bytes, the Nenc of no supported KEM", len(enc))
	}
	if len(nonce) != nonceLen {
		return nil, nil, failf(InvalidInput, "response nonce is %d bytes, want %d", len(nonce), nonceLen)
	}
	salt := make([]byte, 0, len(enc)+len(nonce))
	salt = append(append(salt, enc...), nonce...)
	prk, err := hkdf.Extract(sha256.New, secret, salt)
	if err != nil {
		return nil, nil, wrapf(HPKESetupFailed, err, "response PRK")
	}
	if key, err = hkdf.Expand(sha256.New, prk, "key", aeadKeyLen); err != nil {
		return nil, nil, wrapf(HPKESetupFailed, err, "response key")
	}
	if nonceBase, err = hkdf.Expand(sha256.New, prk, "nonce", aeadNonceLen); err != nil {
		return nil, nil, wrapf(HPKESetupFailed, err, "response nonce base")
	}
	return key, nonceBase, nil
}

func validEncLen(n int) bool {
	for _, s := range kemSizes {
		if s.nenc == n {
			return true
		}
	}
	return false
}

// chunkNonce XORs the sequence number into the last eight bytes of the base,
// big-endian: a 64-bit counter, as the vectors above 2^32 require.
func chunkNonce(dst *[aeadNonceLen]byte, base []byte, seq uint64) []byte {
	copy(dst[:], base)
	for i := range 8 {
		dst[aeadNonceLen-1-i] ^= byte(seq >> (8 * i))
	}
	return dst[:]
}
