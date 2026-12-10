//go:build tinfoildiff

/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

// Our EHBP client (upstreamattest/ehbp) against Tinfoil's conformance server
// for EHBP v0.8.0, over the end-to-end cases Tinfoil publishes with it
// (test-vectors/conformance/e2e.json). The server runs as its own process, as
// Tinfoil's harness runs it.
//
//	cd internal/upstreamattest/tinfoildiff
//	GOWORK=off go test -tags tinfoildiff -run EHBP -v .
package tinfoildiff

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/TxnLab/zs-node/internal/upstreamattest/ehbp"
)

const ehbpModule = "github.com/tinfoilsh/encrypted-http-body-protocol"

type e2eCase struct {
	ID        string   `json:"id"`
	Operation string   `json:"operation"`
	Runners   []string `json:"runners"`
	Request   struct {
		Method  string            `json:"method"`
		Path    string            `json:"path"`
		BodyHex *string           `json:"body_hex"`
		Headers map[string]string `json:"headers"`
	} `json:"request"`
	Expect struct {
		Outcome     string    `json:"outcome"`
		Status      int       `json:"status"`
		BodyHex     string    `json:"body_hex"`
		ErrorCode   ehbp.Code `json:"error_code"`
		Passthrough bool      `json:"passthrough"`
	} `json:"expect"`
}

func TestEHBPConformance(t *testing.T) {
	dir := goOut(t, "list", "-m", "-f", "{{.Dir}}", ehbpModule)
	raw, err := os.ReadFile(filepath.Join(dir, "test-vectors", "conformance", "e2e.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cases []e2eCase
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	base := startOracle(t)
	keys := oracleKeys(t, base)

	for _, kem := range []uint16{ehbp.KEMX25519, ehbp.KEMMLKEM768X25519} {
		pk, err := ehbp.NewPublicKey(kem, keys[kem])
		if err != nil {
			t.Fatal(err)
		}
		// Pass-through is the specification's behaviour (SPEC §5.3) and the
		// gateway gate's setting; off, a no-nonce 502 is an error instead.
		client := &http.Client{Transport: &ehbp.Transport{Key: pk, PassThroughErrors: true}}
		ran := 0
		for _, c := range cases {
			t.Run(c.ID+"/"+hex.EncodeToString([]byte{byte(kem >> 8), byte(kem)}), func(t *testing.T) {
				// A case naming its runners applies to those clients only: the
				// coalesced-nonce case is for stacks that merge repeated headers,
				// which Go's does not.
				if len(c.Runners) > 0 && !slices.Contains(c.Runners, "go") {
					t.Skipf("for %v", c.Runners)
				}
				var body io.Reader
				switch {
				case c.Operation == "request" && c.Request.BodyHex != nil:
					b, _ := hex.DecodeString(*c.Request.BodyHex)
					body = bytes.NewReader(b)
				case c.Operation == "request_stream":
					// A reader of unknown length: Content-Length cannot be set.
					b, _ := hex.DecodeString(*c.Request.BodyHex)
					body = io.MultiReader(bytes.NewReader(b))
				case c.Operation == "request":
					body = nil
				default:
					t.Skipf("%s: session tokens and multi-GiB bodies are outside the client", c.Operation)
				}
				if c.ID == "e2e-hybrid-kem-used" && kem == ehbp.KEMX25519 {
					t.Skip("asserts the hybrid KEM was chosen")
				}
				req, err := http.NewRequestWithContext(t.Context(), c.Request.Method, base+c.Request.Path, body)
				if err != nil {
					t.Fatal(err)
				}
				for k, v := range c.Request.Headers {
					req.Header.Set(k, v)
				}
				ran++
				resp, err := client.Do(req)
				var got []byte
				if err == nil {
					got, err = io.ReadAll(resp.Body)
					resp.Body.Close()
				}

				// Where the client departs from the specification on purpose:
				// it never sends a request in the clear (SPEC §7.4 would).
				if c.ID == "e2e-bodyless-passthrough" || c.ID == "e2e-unknown-length-empty" {
					if ehbp.CodeOf(err) != ehbp.InvalidInput {
						t.Fatalf("err = %v, want the bodyless refusal", err)
					}
					return
				}
				if c.Expect.Outcome == "error" {
					if ehbp.CodeOf(err) != c.Expect.ErrorCode {
						t.Fatalf("err = %v, want %s", err, c.Expect.ErrorCode)
					}
					return
				}
				if err != nil {
					t.Fatalf("err = %v", err)
				}
				if resp.StatusCode != c.Expect.Status || hex.EncodeToString(got) != c.Expect.BodyHex {
					t.Fatalf("status %d body %x, want %d %s", resp.StatusCode, got, c.Expect.Status, c.Expect.BodyHex)
				}
				if ehbp.Authenticated(resp) == c.Expect.Passthrough {
					t.Fatalf("authenticated = %v, passthrough = %v", ehbp.Authenticated(resp), c.Expect.Passthrough)
				}
			})
		}
		if ran < 27 {
			t.Fatalf("KEM %04x: ran %d cases", kem, ran)
		}
	}
}

func goOut(t *testing.T, args ...string) string {
	t.Helper()
	cmd := exec.Command("go", args...)
	cmd.Env = append(os.Environ(), "GOWORK=off")
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go %s: %v", strings.Join(args, " "), err)
	}
	return strings.TrimSpace(string(out))
}

// startOracle builds and starts Tinfoil's conformance server on a free port
// and returns its base URL.
func startOracle(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "oracle")
	goOut(t, "build", "-o", bin, ehbpModule+"/conformance/server")
	cmd := exec.Command(bin, "-l", "127.0.0.1:0", "-i", filepath.Join(t.TempDir(), "identity.json"))
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil {
		t.Fatalf("oracle: %v", err)
	}
	for f := range strings.FieldsSeq(line) {
		if addr, ok := strings.CutPrefix(f, "main="); ok {
			return "http://" + addr
		}
	}
	t.Fatalf("oracle announced %q", line)
	return ""
}

// oracleKeys reads the server's key configs (RFC 9458 §3, concatenated). The
// client takes its key from an attestation, never from discovery, so the
// parser lives here and not in the package.
func oracleKeys(t *testing.T, base string) map[uint16][]byte {
	t.Helper()
	resp, err := http.Get(base + "/.well-known/hpke-keys")
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	npk := map[uint16]int{ehbp.KEMX25519: 32, ehbp.KEMMLKEM768X25519: 1216}
	keys := map[uint16][]byte{}
	for len(b) > 0 {
		kem := binary.BigEndian.Uint16(b[1:3])
		n, ok := npk[kem]
		if !ok {
			t.Fatalf("KEM %04x", kem)
		}
		keys[kem] = b[3 : 3+n]
		b = b[3+n:]
		b = b[2+int(binary.BigEndian.Uint16(b)):]
	}
	if len(keys) != 2 {
		t.Fatalf("keys for %d KEMs", len(keys))
	}
	return keys
}
