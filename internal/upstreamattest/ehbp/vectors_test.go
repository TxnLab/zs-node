package ehbp

import (
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"strconv"
	"testing"
)

// The crypto vectors Tinfoil publishes with EHBP v0.8.0
// (test-vectors/conformance/crypto.json, MIT, LICENSE.ehbp beside it). They
// pin the derivation and the framing against an implementation other than
// ours; the end-to-end cases run against Tinfoil's own server in
// ../tinfoildiff.
type cryptoCase struct {
	ID        string            `json:"id"`
	Operation string            `json:"operation"`
	Inputs    map[string]string `json:"inputs"`
	Chunking  []int             `json:"chunking"`
	Expect    struct {
		Outcome   string `json:"outcome"`
		BodyHex   string `json:"body_hex"`
		ErrorCode Code   `json:"error_code"`
		Emitted   *int   `json:"bytes_emitted_before_error"`
	} `json:"expect"`
}

func TestCryptoVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/ehbp-v0.8.0-crypto.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []cryptoCase
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	ran := 0
	for _, c := range cases {
		in := func(k string) []byte {
			b, err := hex.DecodeString(c.Inputs[k])
			if err != nil {
				t.Fatalf("%s: input %s: %v", c.ID, k, err)
			}
			return b
		}
		t.Run(c.ID, func(t *testing.T) {
			var got []byte
			var err error
			switch c.Operation {
			case "derive_keys":
				var key, base []byte
				key, base, err = deriveResponseKeys(in("exportedSecret"), in("requestEnc"), in("responseNonce"))
				got = append(key, base...)
			case "compute_nonce":
				seq, perr := strconv.ParseUint(c.Inputs["seqHex"], 16, 64)
				if perr != nil {
					t.Fatal(perr)
				}
				var n [aeadNonceLen]byte
				got = chunkNonce(&n, in("nonceBase"), seq)
			case "decrypt_response", "decrypt_response_streaming":
				var body *openBody
				body, err = newOpenBody(io.NopCloser(&fragments{b: in("encryptedResponse"), sizes: c.Chunking}),
					in("exportedSecret"), in("requestEnc"), in("responseNonce"))
				if err != nil {
					t.Fatal(err)
				}
				got, err = io.ReadAll(body)
			case "token_roundtrip":
				t.Skip("session-recovery tokens are not implemented")
			default:
				t.Fatalf("unknown operation %q", c.Operation)
			}
			ran++
			if c.Expect.Outcome == "ok" {
				if err != nil {
					t.Fatalf("err = %v", err)
				}
				if hex.EncodeToString(got) != c.Expect.BodyHex {
					t.Fatalf("got %x, want %s", got, c.Expect.BodyHex)
				}
				return
			}
			if CodeOf(err) != c.Expect.ErrorCode {
				t.Fatalf("err = %v, want %s", err, c.Expect.ErrorCode)
			}
			if c.Expect.Emitted != nil && len(got) != *c.Expect.Emitted {
				t.Fatalf("released %d bytes before the error, want %d", len(got), *c.Expect.Emitted)
			}
		})
	}
	if ran < 27 {
		t.Fatalf("ran %d vectors; the file has 27 outside the token cases", ran)
	}
}

// fragments hands its bytes out in the vector's fragment sizes, cycling, so
// a frame and its length prefix arrive split across reads.
type fragments struct {
	b     []byte
	sizes []int
	i     int
}

func (f *fragments) Read(p []byte) (int, error) {
	if len(f.b) == 0 {
		return 0, io.EOF
	}
	n := len(p)
	if len(f.sizes) > 0 {
		n = min(n, f.sizes[f.i%len(f.sizes)])
		f.i++
	}
	n = copy(p, f.b[:min(n, len(f.b))])
	f.b = f.b[n:]
	return n, nil
}
