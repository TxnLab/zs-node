//go:build csprobe

/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

// Probe for GCP Confidential Space, run INSIDE a Confidential Space CVM to
// settle questions that cannot be answered from Google's documentation. It is
// a test file only so that `go test -c` gives us a self-contained binary with
// pass/fail semantics and stdout logging for free — the container ENTRYPOINT is
// the compiled binary, and `tee-container-log-redirect=cloud_logging` carries
// the results out. Nothing here is part of the node.
//
//	go test -c -tags csprobe -o csprobe ./internal/tee/
//
// Container: csprobe.Dockerfile beside this file.
//
// Two of the open questions this probe answers decide whether a node
// can run here at all:
//
//   - TestCS_ServeAndSignalWindow measures the real SIGTERM→SIGKILL interval.
//     ANSWERED 2026-08-24: ~120s, enforced (last heartbeat SIGTERM+1m59s). The
//     node's drain defaults are DrainGrace 20s + DrainTimeout 5m +
//     ShutdownTimeout 30s = 350s (internal/config/config.go), and config.go's
//     own comment says an orchestrator's kill deadline MUST exceed that sum or
//     it SIGKILLs mid-drain — so default config is killed mid-drain here. Fit
//     it with e.g. 10s/85s/15s, which caps the longest safely-servable response
//     at ~85s. Re-run this after any Confidential Space image update; the
//     number is load-bearing for what a node on this platform may serve.
//   - TestCS_ForkExec checks that a workload may spawn a child at all.
//     Confidential Space runs exactly ONE container, so `llm.provider: local`
//     is only possible if LocalLlamaProvider's plain exec.CommandContext child
//     (no Setpgid, no PID-1 assumption) is permitted by the hardened image.
//   - TestCS_Persistence decides the DEPLOYMENT SHAPE rather than a config
//     default: with no durable path the node forfeits in-flight settlement on
//     every bounce (survivable) and re-registers with Let's Encrypt on every
//     boot (not). It needs TWO boots to answer.
//
// Convention borrowed from internal/llm/kronk_live_test.go: when a check cannot
// be exercised in this environment, log `NOTE:` and say why rather than passing
// quietly. A silent pass here would be read as a confirmed answer, and these
// answers are going into a design document.
package tee

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"testing"
	"time"
)

var (
	csSocket = flag.String("cs-socket", "/run/container_launcher/teeserver.sock",
		"launcher attestation socket")
	csAudience = flag.String("cs-audience", "zerosignal-probe",
		"audience claim to request")
	// Falls back to $ZS_CS_SERVE_FOR for the same reason as the digest: the
	// entrypoint is locked under allow_cmd_override=false, so a flag cannot be
	// changed at deploy time without rebuilding and re-pushing the image. The
	// window has to be long enough for an operator to notice the container is
	// up, curl it, and then stop the instance — checks 8 and 2 both need action
	// while the process is alive, and a window that expires first silently
	// costs a whole deployment.
	csServeFor = flag.Duration("cs-serve-for", 30*time.Minute,
		"how long to keep the HTTP listener up so the runbook can curl it and then "+
			"stop the instance (falls back to $ZS_CS_SERVE_FOR)")
	csListen = flag.String("cs-listen", ":9090",
		"address the reachability check binds")
	csRootURL = flag.String("cs-root-url",
		"https://confidentialcomputing.googleapis.com/.well-known/confidential_space_root.crt",
		"Confidential Space PKI root")
	// Flag OR the ZS_CS_EXPECT_DIGEST env var, because the digest is
	// chicken-and-egg: it is not known until after the image is pushed, so it
	// cannot be baked into ENTRYPOINT. Passing it via tee-cmd is the wrong
	// lever — tee-cmd overrides Docker CMD, not ENTRYPOINT, so an image whose
	// args live in ENTRYPOINT receives them twice. tee-env- is the right lever,
	// and it keeps the entrypoint locked under allow_cmd_override=false.
	csExpectDigest = flag.String("cs-expect-digest", "",
		"image digest this container was pushed as, compared to the token claim "+
			"(falls back to $ZS_CS_EXPECT_DIGEST)")
	// Env fallback, like the digest and serve window: the entrypoint is locked
	// under allow_cmd_override=false, so without this the GPU run would need a
	// separately-built image — and forgetting it makes TestCS_GPU pass without
	// asserting anything, which is the one outcome worse than failing.
	csExpectGPU = flag.Bool("cs-expect-gpu", false,
		"assert the GPU claims rather than skipping them; set on the a3-highgpu-1g "+
			"run (falls back to $ZS_CS_EXPECT_GPU)")
)

// csRootSHA1 is the fingerprint Google publishes for the PKI root. Pinned so a
// substituted root is caught here rather than silently trusted — the whole
// point of the PKI token type is that a verifier needs nothing but this root,
// so if we cannot pin it we have not demonstrated the property.
const csRootSHA1 = "B9:51:20:74:2C:24:E3:AA:34:04:2E:1C:3B:A3:AA:D2:8B:21:23:21"

// childEnv makes the fork/exec check self-contained. Spawning /bin/sleep would
// assume a shell and coreutils in the base image, which we deliberately do not
// want to require; re-execing this same binary works on any base.
const childEnv = "ZS_CS_PROBE_CHILD"

func TestMain(m *testing.M) {
	if os.Getenv(childEnv) != "" {
		// The child half of TestCS_ForkExec. Must not run the suite.
		fmt.Printf("cs-probe-child: alive pid=%d ppid=%d\n", os.Getpid(), os.Getppid())
		if os.Getenv(childEnv+"_SLEEP") != "" {
			// Stay alive so the parent has a live process to signal. Without
			// this the child is already reaped and Signal returns "process
			// already finished", which would read as a restricted kill(2).
			time.Sleep(60 * time.Second)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// ---------------------------------------------------------------------------
// Check 1 — the one-container process model
// ---------------------------------------------------------------------------

func TestCS_ForkExec(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, self)
	cmd.Env = append(os.Environ(), childEnv+"=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("fork/exec of a child process FAILED: %v\noutput: %s\n"+
			"This is decisive: llm.provider=local spawns llama-server exactly this way "+
			"(exec.CommandContext, internal/llm/local_supervisor.go), so a node cannot "+
			"serve inference on Confidential Space.", err, out)
	}
	t.Logf("child ran and was reaped: %s", bytes.TrimSpace(out))

	// The supervisor terminates llama-server with SIGTERM via cmd.Cancel and
	// falls back to SIGKILL after WaitDelay. Confirm signalling a child works,
	// since a hardened image could permit exec but restrict kill(2).
	long := exec.Command(self)
	long.Env = append(os.Environ(), childEnv+"=1", childEnv+"_SLEEP=1")
	if err := long.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	// Let it reach the sleep before signalling, or Signal races the exec and
	// reports "process already finished" for a reason unrelated to permissions.
	time.Sleep(500 * time.Millisecond)
	if err := long.Process.Signal(syscall.SIGTERM); err != nil {
		t.Errorf("signalling a live child FAILED: %v — the supervisor tears "+
			"llama-server down with exactly this call", err)
	}
	_ = long.Wait()
}

// ---------------------------------------------------------------------------
// Checks 3-6 — the attestation token, its nonce channel, and offline verification
// ---------------------------------------------------------------------------

type csTokenReq struct {
	Audience  string   `json:"audience"`
	Nonces    []string `json:"nonces"`
	TokenType string   `json:"token_type"`
}

func csClient() *http.Client {
	return &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", *csSocket)
			},
		},
	}
}

func csRequestToken(t *testing.T, tokenType string, nonces []string) (string, error) {
	t.Helper()
	body, err := json.Marshal(csTokenReq{
		Audience:  *csAudience,
		Nonces:    nonces,
		TokenType: tokenType,
	})
	if err != nil {
		return "", err
	}
	req, err := http.NewRequest(http.MethodPost, "http://localhost/v1/token", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := csClient().Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	raw, _ := readAllLimited(resp.Body, 1<<20)
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("status %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	return strings.TrimSpace(string(raw)), nil
}

// bindingNonce is what a real Confidential Space tee.Provider would send: the
// node's existing 32-byte key-binding hash. Unlike the Akash sidecar, which
// demands exactly 64 bytes because the value lands in a hardware REPORT_DATA
// field, `nonces` here is a token claim — so ReportDataB64 should go in as-is,
// with no padding. TestCS_TokenNonceLimits is what confirms that.
func bindingNonce() string {
	return ReportDataB64("age1probeplaceholderrecipientvalue000000000000000000", 42)
}

func TestCS_TokenPKI(t *testing.T) {
	tok, err := csRequestToken(t, "PKI", []string{bindingNonce()})
	if err != nil {
		t.Fatalf("PKI token request FAILED: %v\n"+
			"socket=%s — if this is 'no such file or directory', the documented socket "+
			"path is wrong.", err, *csSocket)
	}
	if tok == "" {
		t.Fatal("PKI token was empty")
	}
	// Logged whole so the runbook can lift it out of Cloud Logging into a
	// testdata fixture. There is no volume mounted and no GCS write permission
	// on the probe's service account by design — keep it that way.
	t.Logf("=== BEGIN CS_TOKEN_PKI ===\n%s\n=== END CS_TOKEN_PKI ===", tok)

	claims := csDecodeClaims(t, tok)
	csAssertClaims(t, claims)
	csVerifyChainOffline(t, tok)
}

func TestCS_TokenOIDC(t *testing.T) {
	tok, err := csRequestToken(t, "OIDC", []string{bindingNonce()})
	if err != nil {
		t.Fatalf("OIDC token request FAILED: %v", err)
	}
	t.Logf("=== BEGIN CS_TOKEN_OIDC ===\n%s\n=== END CS_TOKEN_OIDC ===", tok)
	csAssertClaims(t, csDecodeClaims(t, tok))
}

// TestCS_TokenNonceLimits establishes what the nonce channel will actually
// carry, which is what a Confidential Space provider binds evidence with.
//
// Measured 2026-08-24: the service enforces "each nonce must be between 8 bytes
// and 88 bytes long, inclusive" (INVALID_NONCE_LENGTH) and rejects repeats
// within one request (DUPLICATE_NONCE). The 32-byte ReportData goes in
// unpadded; the 64-byte Akash-style padding also fits. Whether the bound is on
// decoded bytes or the base64 string is not resolved by these cases — 32B/44ch
// and 64B/88ch both pass, 256B/344ch fails, which is consistent with either.
func TestCS_TokenNonceLimits(t *testing.T) {
	// distinct from bindingNonce() so the multiplicity case is not silently a
	// duplicate case — sending the same value twice tests DUPLICATE_NONCE and
	// leaves "are multiple nonces accepted at all" unanswered.
	other := ReportDataB64("age1probeplaceholderrecipientvalue000000000000000001", 43)

	cases := []struct {
		name   string
		nonces []string
	}{
		{"one 32-byte binding hash", []string{bindingNonce()}},
		{"two DISTINCT nonces", []string{bindingNonce(), other}},
		{"two IDENTICAL nonces", []string{bindingNonce(), bindingNonce()}},
		{"minimum 8-byte value", []string{base64.StdEncoding.EncodeToString(make([]byte, 8))}},
		{"7-byte value (just under the floor)", []string{base64.StdEncoding.EncodeToString(make([]byte, 7))}},
		{"64-byte value (Akash-style padded)", []string{base64.StdEncoding.EncodeToString(make([]byte, 64))}},
		{"88-byte value (the documented ceiling)", []string{base64.StdEncoding.EncodeToString(make([]byte, 88))}},
		{"89-byte value (just over)", []string{base64.StdEncoding.EncodeToString(make([]byte, 89))}},
		{"oversized 256-byte value", []string{base64.StdEncoding.EncodeToString(make([]byte, 256))}},
		{"no nonce at all", nil},
	}
	for _, tc := range cases {
		tok, err := csRequestToken(t, "PKI", tc.nonces)
		switch {
		case err != nil:
			t.Logf("REJECTED %s: %v", tc.name, err)
		default:
			claims := csDecodeClaims(t, tok)
			t.Logf("ACCEPTED %s — eat_nonce claim: %v", tc.name, claims["eat_nonce"])
		}
	}
	t.Log("NOTE: this check reports rather than asserts — the accepted shape is the " +
		"finding. Record it before writing a provider.")
}

func csDecodeClaims(t *testing.T, tok string) map[string]any {
	t.Helper()
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		t.Fatalf("token is not a 3-part JWT (%d parts)", len(parts))
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("decode claims: %v", err)
	}
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatalf("unmarshal claims: %v", err)
	}
	pretty, _ := json.MarshalIndent(claims, "", "  ")
	t.Logf("claims:\n%s", pretty)
	return claims
}

// csAssertClaims pins the claims our verifier would actually read. dbgstat is
// the one with teeth: a debug image reports "enabled", and a verifier that does
// not check it would accept an image whose hardening guarantees do not hold.
func csAssertClaims(t *testing.T, claims map[string]any) {
	t.Helper()

	for _, k := range []string{"dbgstat", "swname", "swversion", "hwmodel"} {
		if _, ok := claims[k]; !ok {
			t.Errorf("claim %q absent — the platform assessment assumes it is present", k)
		}
	}
	if got, _ := claims["dbgstat"].(string); got != "disabled-since-boot" {
		t.Logf("NOTE: dbgstat=%q (production images report %q). Expected on the "+
			"confidential-space-debug family; this run does NOT establish the "+
			"production-image behaviour.", got, "disabled-since-boot")
	}

	// The container submod attests the operator's DEPLOYMENT CONFIG, not just
	// which image ran: `args` is the resolved entrypoint and `env_override`
	// names exactly which env vars the operator injected at deploy time.
	// Measured 2026-08-24. That is what lets a verifier detect an operator
	// changing the invocation even where a launch policy permits it, so treat
	// their disappearance as a regression worth failing on.
	if c := csContainerSubmod(claims); c != nil {
		for _, k := range []string{"args", "env_override", "image_reference"} {
			v, ok := c[k]
			if !ok {
				t.Errorf("container.%s claim absent — a verifier can no longer see "+
					"what the operator changed about the invocation", k)
				continue
			}
			t.Logf("container.%s = %v", k, v)
		}
	} else {
		t.Error("no container submod in the token")
	}

	digest := csDigestClaim(claims)
	if digest == "" {
		t.Error("no container image digest claim found — this is the claim the whole " +
			"platform recommendation rests on")
		return
	}
	t.Logf("container image digest claim: %s", digest)

	want := *csExpectDigest
	if want == "" {
		want = os.Getenv("ZS_CS_EXPECT_DIGEST")
	}
	if want == "" {
		t.Log("NOTE: neither -cs-expect-digest nor $ZS_CS_EXPECT_DIGEST is set, so the " +
			"digest was NOT compared against the image actually pushed. Re-run with " +
			"it; an unequal digest would invalidate the recommendation.")
		return
	}
	if digest != want {
		t.Errorf("digest claim %q != pushed image %q", digest, want)
	}
}

// csDigestClaim walks the documented nesting
// (submods.container.image_digest) but tolerates a flattened shape, since the
// exact nesting is what this probe exists to observe.
func csDigestClaim(claims map[string]any) string {
	if v, ok := claims["container.image_digest"].(string); ok {
		return v
	}
	if c := csContainerSubmod(claims); c != nil {
		v, _ := c["image_digest"].(string)
		return v
	}
	return ""
}

func csContainerSubmod(claims map[string]any) map[string]any {
	subs, ok := claims["submods"].(map[string]any)
	if !ok {
		return nil
	}
	c, _ := subs["container"].(map[string]any)
	return c
}

// csVerifyChainOffline is the check that substantiates the claim
// that a PKI token verifies against a pinned root
// with no callout, so a payer's client never leaks its IP to Google. The root
// is fetched once here only to obtain the bytes; a real verifier embeds them.
func csVerifyChainOffline(t *testing.T, tok string) {
	t.Helper()

	parts := strings.Split(tok, ".")
	hdrRaw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatalf("decode header: %v", err)
	}
	var hdr struct {
		Alg string   `json:"alg"`
		X5c []string `json:"x5c"`
	}
	if err := json.Unmarshal(hdrRaw, &hdr); err != nil {
		t.Fatalf("unmarshal header: %v", err)
	}
	if hdr.Alg != "RS256" {
		t.Errorf("alg=%q, expected RS256", hdr.Alg)
	}
	if len(hdr.X5c) < 2 {
		t.Fatalf("x5c carries %d certs; expected leaf+intermediate+root", len(hdr.X5c))
	}
	t.Logf("x5c chain length: %d", len(hdr.X5c))

	var chain []*x509.Certificate
	for i, b64 := range hdr.X5c {
		der, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			t.Fatalf("x5c[%d] decode: %v", i, err)
		}
		crt, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatalf("x5c[%d] parse: %v", i, err)
		}
		chain = append(chain, crt)
	}

	tokenRoot := chain[len(chain)-1]
	fp := sha1.Sum(tokenRoot.Raw)
	t.Logf("token root SHA-1: %s", colonHex(fp[:]))
	if !strings.EqualFold(colonHex(fp[:]), csRootSHA1) {
		t.Errorf("token root fingerprint %s != pinned %s", colonHex(fp[:]), csRootSHA1)
	}

	if published := csFetchRoot(t); published != nil {
		if !bytes.Equal(published.Raw, tokenRoot.Raw) {
			t.Error("published root != the root in the token's x5c chain")
		} else {
			t.Log("published root matches the token's chain root")
		}
	}

	roots := x509.NewCertPool()
	roots.AddCert(tokenRoot)
	inter := x509.NewCertPool()
	for _, c := range chain[1 : len(chain)-1] {
		inter.AddCert(c)
	}
	if _, err := chain[0].Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: inter,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); err != nil {
		t.Errorf("x5c chain verification FAILED: %v", err)
	} else {
		t.Log("x5c chain verified to the pinned root")
	}

	pub, ok := chain[0].PublicKey.(*rsa.PublicKey)
	if !ok {
		t.Fatalf("leaf key is %T, expected *rsa.PublicKey", chain[0].PublicKey)
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatalf("decode signature: %v", err)
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], sig); err != nil {
		t.Errorf("token signature FAILED under the leaf cert: %v", err)
	} else {
		t.Log("token signature verified — offline PKI verification works end to end")
	}
}

func csFetchRoot(t *testing.T) *x509.Certificate {
	t.Helper()
	resp, err := http.Get(*csRootURL)
	if err != nil {
		t.Logf("NOTE: could not fetch the published root (%v), so this run compared "+
			"the token's chain against the pinned FINGERPRINT only, not the "+
			"published bytes.", err)
		return nil
	}
	defer resp.Body.Close()
	raw, _ := readAllLimited(resp.Body, 1<<20)
	if blk, _ := pem.Decode(raw); blk != nil {
		raw = blk.Bytes
	}
	crt, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Logf("NOTE: published root did not parse (%v); fingerprint check only.", err)
		return nil
	}
	return crt
}

// ---------------------------------------------------------------------------
// Checks 7, 9 — what the workload can see and do, and what the operator can inject
// ---------------------------------------------------------------------------

func TestCS_Environment(t *testing.T) {
	t.Logf("uid=%d euid=%d gid=%d pid=%d", os.Getuid(), os.Geteuid(), os.Getgid(), os.Getpid())
	// This was a NOTE for two runs, which is why open question 2 stayed open:
	// csprobe.Dockerfile set no USER, so every run reported uid=0 and nothing
	// was ever asked. The image now sets USER 1000:1000, so root here is a real
	// finding — either the directive was lost or the launcher overrode it.
	if os.Getuid() == 0 {
		t.Error("running as root despite USER 1000:1000 in csprobe.Dockerfile — either " +
			"the image lost the directive or the launcher overrides it. A real node " +
			"image must not run as root; open question 2 stays open if this fires.")
	} else {
		t.Log("running as a numeric non-root UID — settles open question 2, which two " +
			"earlier runs left untested rather than answered")
	}

	// If either device node is present, the "token-only, no raw quote" finding
	// is wrong and needs correcting.
	for _, dev := range []string{"/dev/tdx_guest", "/dev/sev-guest", "/dev/tpm0", "/dev/tpmrm0"} {
		if _, err := os.Stat(dev); err == nil {
			t.Errorf("%s EXISTS — raw hardware evidence may be reachable after all; "+
				"the platform assessment says it is not", dev)
		} else {
			t.Logf("%s absent (%v)", dev, err)
		}
	}

	if _, err := os.Stat(*csSocket); err != nil {
		t.Errorf("attestation socket %s not present: %v", *csSocket, err)
	}

	// The node needs somewhere to put the settlement DB and the evidence cache.
	f, err := os.CreateTemp("", "cs-probe-*")
	if err != nil {
		t.Errorf("no writable temp dir: %v — the node needs one for settlement state", err)
	} else {
		name := f.Name()
		_ = f.Close()
		_ = os.Remove(name)
		t.Logf("writable temp dir OK (%s)", name)
	}

	// Check 9, runtime half. The interesting half is NOT observable here:
	// measured 2026-08-24, the launcher enforces allow_env_override at
	// container-prep time by REFUSING TO START the container —
	//
	//	ERROR env var {ZS_CS_PROBE_BLOCKED should-not-arrive} is not allowed to
	//	be overridden on this image; allowed envs to be overridden: [...]
	//	INFO  Workload completed
	//
	// — rather than by dropping the variable. So a deployment that violates the
	// allowlist produces no probe run at all, and any assertion here about a
	// blocked variable's absence is unreachable by construction. The negative
	// half is a deployment-time test, and it has
	// been run. What is left to confirm at runtime is that an ALLOWLISTED
	// variable actually reaches the process.
	if os.Getenv("ZS_CS_PROBE_ALLOWED") == "" {
		t.Error("the allowlisted env var did not reach the process — allow_env_override " +
			"admits a variable at prep time but does not deliver it")
	} else {
		t.Log("allowlisted env var reached the process")
	}
	if blocked := os.Getenv("ZS_CS_PROBE_BLOCKED"); blocked != "" {
		t.Errorf("ZS_CS_PROBE_BLOCKED=%q reached the process despite being absent "+
			"from allow_env_override — enforcement has REGRESSED to permissive since "+
			"2026-08-24, and the platform assessment needs correcting", blocked)
	}
}

// ---------------------------------------------------------------------------
// Checks 10, 11 — GPU
// ---------------------------------------------------------------------------

func TestCS_GPU(t *testing.T) {
	expectGPU := *csExpectGPU || os.Getenv("ZS_CS_EXPECT_GPU") != ""

	// nvidia-smi is REPORTED, never gating. The driver is installed host-side by
	// tee-install-gpu-driver, and whether the binary is mounted into the
	// workload container is itself unknown — so returning early here would lose
	// the token-claims answer (check 10), which is the question this whole probe
	// exists to settle, on an incidental tooling detail (check 11).
	if out, err := exec.Command("nvidia-smi", "conf-compute", "-f").CombinedOutput(); err != nil {
		t.Logf("NOTE: nvidia-smi unavailable (%v). On a GPU instance that means the "+
			"driver tooling is not exposed to the container, NOT that CC is off — "+
			"the token claims below are the authoritative answer either way.", err)
	} else {
		t.Logf("nvidia-smi conf-compute -f: %s", bytes.TrimSpace(out))
	}

	if !expectGPU {
		t.Log("NOTE: neither -cs-expect-gpu nor $ZS_CS_EXPECT_GPU is set, so this is " +
			"treated as the CPU-only run and GPU claims were NOT asserted. The GPU " +
			"run must set it, or this test passes without checking anything.")
		return
	}

	tok, err := csRequestToken(t, "PKI", []string{bindingNonce()})
	if err != nil {
		t.Fatalf("token request on the GPU instance FAILED: %v", err)
	}
	t.Logf("=== BEGIN CS_TOKEN_PKI_GPU ===\n%s\n=== END CS_TOKEN_PKI_GPU ===", tok)

	claims := csDecodeClaims(t, tok)
	// The key open question: does the token
	// carry GPU attestation at all? If it does not, GPUEAT is unused on this
	// platform and the GPU's confidentiality is asserted by nothing a payer
	// can check.
	found := csFindGPUClaims(claims)
	if len(found) == 0 {
		t.Logf("NOTE: no GPU-related claim found in the token. That is a PUBLISHABLE " +
			"ANSWER, not a failure: it means TEEEvidenceBundle.GPUEAT has no source " +
			"on Confidential Space.")
		return
	}
	t.Logf("GPU-related claims present: %v", found)
}

func csFindGPUClaims(claims map[string]any) []string {
	var found []string
	var walk func(prefix string, m map[string]any)
	walk = func(prefix string, m map[string]any) {
		for k, v := range m {
			path := k
			if prefix != "" {
				path = prefix + "." + k
			}
			lk := strings.ToLower(k)
			if strings.Contains(lk, "gpu") || strings.Contains(lk, "nvidia") {
				found = append(found, path)
			}
			if sub, ok := v.(map[string]any); ok {
				walk(path, sub)
			}
		}
	}
	walk("", claims)
	return found
}

// ---------------------------------------------------------------------------
// Check 12 — durable state across a restart (open question 1)
//
// The numbering diverges from the dstack probe deliberately: this is check 11
// there (TestDS_VolumePersistence), where one named volume in the measured
// compose answered it outright. Here the expected answer is "no", so the check
// is in three parts — a bare "no" would not say which fix applies:
//
//  1. a marker on the container's own writable layer, which needs no mount at
//     all. Under tee-restart-policy=Always it answers the CONTAINER-restart
//     case (undocumented); across csprobe.sh stop/start it answers the
//     VM-restart case, which Google documents as re-encrypting the disk under
//     a new ephemeral key.
//  2. the mount table and block devices, which separate "a persistent disk
//     cannot be attached" from "attached to the VM but never surfaced to the
//     container". Those look identical from inside and have different
//     remediations — the first is a platform limit to design around, the
//     second is a launcher gap worth filing.
//  3. a marker under ZS_CS_STATE_PATH, for a deployment that did get something
//     mounted. Absence is a NOTE, not a failure: absence is the expected
//     answer.
//
// What rides on it, in ascending order of damage:
//
//   - zs.settlement_db_path. An empty ledger makes settlement.Driver.Recover a
//     no-op by construction (its work-list IS a store query), so tickets served
//     before the bounce are never settled, the box passes its settle deadline,
//     and refundInactive makes the PAYER whole while the operator eats the
//     compute. Bounded to in-flight work per bounce, and recoverable
//     out-of-band with `zs-node settlement sweep`, which reads chain rather
//     than the lost ledger.
//   - server.tls.acme.cache_dir. certmagic re-registers the ACME account and
//     re-issues on every boot, which rate-limits the node out of Let's Encrypt
//     entirely. config.go says so at the field. This is the one that decides a
//     deployment shape rather than a config default.
// ---------------------------------------------------------------------------

// csWritableLayerMarker sits in a directory the IMAGE creates, so it is always
// present and always on the container's own writable layer — never a mount.
// Keeping it separate from csStatePath is the point of the whole check: a
// single marker under a path that MIGHT be mounted cannot distinguish "the
// writable layer persisted" from "the mount persisted", and those have
// opposite consequences for how a node is deployed here.
const csWritableLayerMarker = "/state/cs-probe-writable-layer.txt"

// Env fallback for the same reason as the digest and the serve window: the
// entrypoint is locked under allow_cmd_override=false, so a deployment that
// mounts something somewhere else cannot say so with a flag.
var csStatePath = flag.String("cs-state-path", "/data/cs-probe-persistence.txt",
	"a path this deployment mounted, checked for durability across a restart "+
		"(falls back to $ZS_CS_STATE_PATH)")

func TestCS_Persistence(t *testing.T) {
	t.Log("NOTE: a SINGLE boot cannot answer this check. This boot writes the markers; " +
		"only a SECOND boot's log reports a verdict — after `csprobe.sh restart` for " +
		"the VM case, or after the launcher restarts the container under " +
		"tee-restart-policy=Always. Read both boots.")

	csReportMounts(t)
	csReportBlockDevices(t)

	// /state is created by the image, so a write failure here is a real defect
	// rather than a platform answer.
	csMarker(t, csWritableLayerMarker, "writable layer", true)

	statePath := *csStatePath
	if env := os.Getenv("ZS_CS_STATE_PATH"); env != "" {
		statePath = env
	}
	csMarker(t, statePath, "mounted state path", false)
}

// csMarker reads a marker if one is there, then writes a fresh one. The verdict
// is a log line rather than an assertion on purpose: on the first boot there is
// nothing to find, and on the second boot "absent" is a legitimate answer —
// it is the answer Google's documentation predicts, since tee-mount documents
// type and source as tmpfs-only and a VM restart re-encrypts the disk with a
// new ephemeral key. mustWrite marks the one shape that IS a defect: a path
// that exists and cannot be written, which would fail a node for a reason
// unrelated to the platform's storage model.
func csMarker(t *testing.T, path, label string, mustWrite bool) {
	t.Helper()

	switch prior, err := os.ReadFile(path); {
	case err == nil:
		t.Logf("%s: PERSISTENCE CONFIRMED at %s — a prior boot's marker survived: %s",
			label, path, strings.TrimSpace(string(prior)))
	case os.IsNotExist(err):
		t.Logf("%s: no prior marker at %s. Either this is the first boot or the state "+
			"did NOT survive — only the previous boot's log says which.", label, path)
	default:
		t.Logf("%s: cannot read %s: %v", label, path, err)
	}

	marker := fmt.Sprintf("boot marker pid=%d uid=%d\n", os.Getpid(), os.Getuid())
	if err := os.WriteFile(path, []byte(marker), 0o600); err != nil {
		if mustWrite {
			t.Errorf("%s: write %s: %v — the node needs a writable path for the "+
				"settlement DB and the ACME cache", label, path, err)
			return
		}
		t.Logf("NOTE: %s: nothing usable at %s (%v). Expected on a deployment that "+
			"mounted nothing; if this run passed --create-disk, compare against the "+
			"mount and block-device listings above to tell 'cannot attach' from "+
			"'attached but not surfaced to the container'.", label, path, err)
		return
	}
	t.Logf("%s: wrote a marker at %s — restart and read the next boot's log", label, path)
}

// csReportMounts prints the mount table the launcher actually gave the
// container. This is the direct test of the tee-mount documentation, which
// says type and source must both be tmpfs: if a persistent disk can never be
// mounted here, that shows up as its absence from this table rather than as a
// failed write, and the two readings would otherwise be indistinguishable.
func csReportMounts(t *testing.T) {
	t.Helper()

	b, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		t.Logf("NOTE: cannot read /proc/self/mountinfo: %v — the mount surface is "+
			"unobservable on this image, so only the marker halves of this check "+
			"carry an answer", err)
		return
	}
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		t.Logf("mountinfo: %s", line)
	}
}

// csReportBlockDevices answers the half of open question 1 that a failed write
// cannot: whether a disk attached with `gcloud compute instances create
// --create-disk` is visible to the workload at all. "Not attachable" and
// "attached to the VM but never surfaced to the container" look identical from
// inside unless you look here, and they have different remediations — the first
// is a platform limit we design around, the second is a launcher gap.
func csReportBlockDevices(t *testing.T) {
	t.Helper()

	if ents, err := os.ReadDir("/dev/disk/by-id"); err != nil {
		t.Logf("NOTE: cannot list /dev/disk/by-id: %v", err)
	} else if len(ents) == 0 {
		t.Log("/dev/disk/by-id is empty")
	} else {
		for _, e := range ents {
			t.Logf("/dev/disk/by-id: %s", e.Name())
		}
	}

	ents, err := os.ReadDir("/dev")
	if err != nil {
		t.Logf("NOTE: cannot list /dev: %v", err)
		return
	}
	var disks []string
	for _, e := range ents {
		n := e.Name()
		if strings.HasPrefix(n, "sd") || strings.HasPrefix(n, "vd") || strings.HasPrefix(n, "nvme") {
			disks = append(disks, n)
		}
	}
	if len(disks) == 0 {
		t.Log("no sd*/vd*/nvme* block devices in /dev — a persistent disk attached to " +
			"the VM is not reaching the container")
		return
	}
	t.Logf("block devices visible in /dev: %v", disks)
}

// ---------------------------------------------------------------------------
// Checks 8, 2 — inbound reachability, then the drain window. Runs LAST because
// the signal half only ends when the launcher kills the container.
// ---------------------------------------------------------------------------

func TestCS_ServeAndSignalWindow(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "cs-probe alive uid=%d pid=%d\n", os.Getuid(), os.Getpid())
	})
	srv := &http.Server{Addr: *csListen, Handler: mux}

	ln, err := net.Listen("tcp", *csListen)
	if err != nil {
		t.Fatalf("bind %s FAILED: %v — the node binds its public listener the same "+
			"way, so inbound serving is impossible here", *csListen, err)
	}
	t.Logf("listening on %s — curl the instance's external IP now (firewall rule must "+
		"allow this port)", ln.Addr())
	go func() { _ = srv.Serve(ln) }()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	defer signal.Stop(sigCh)

	serveFor := *csServeFor
	if v := os.Getenv("ZS_CS_SERVE_FOR"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			t.Fatalf("ZS_CS_SERVE_FOR=%q is not a Go duration: %v", v, err)
		}
		serveFor = d
	}
	t.Logf("serving for %s — curl the external IP, THEN stop the instance to measure "+
		"the SIGTERM window. Both checks need the process alive.", serveFor)

	deadline := time.After(serveFor)
	select {
	case s := <-sigCh:
		csMeasureKillWindow(t, s)
	case <-deadline:
		t.Logf("NOTE: served %s without receiving SIGTERM, so the SIGKILL window was "+
			"NOT measured and neither was inbound reachability if nothing curled it. "+
			"Stop the instance while the probe is up to measure the window — that "+
			"number decides whether the node's 350s drain default can work here. "+
			"Raise ZS_CS_SERVE_FOR if this keeps expiring first.", serveFor)
	}
	_ = srv.Close()
}

// csMeasureKillWindow deliberately refuses to exit after SIGTERM. The last line
// this emits before the process dies IS the measurement: the interval the
// launcher actually allows between SIGTERM and SIGKILL. Compare it against
// DrainGrace+DrainTimeout+ShutdownTimeout (350s by default).
func csMeasureKillWindow(t *testing.T, s os.Signal) {
	start := time.Now()
	t.Logf("received %v at %s — NOT exiting; will log each second until SIGKILL. "+
		"The final line before the container dies is the observed window.",
		s, start.Format(time.RFC3339))

	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	// 600s is well past the documented 120s; if we reach it the launcher is not
	// killing us at all, which is itself the answer.
	for range tick.C {
		elapsed := time.Since(start).Round(time.Second)
		fmt.Printf("cs-probe: SIGTERM+%s still alive\n", elapsed)
		if elapsed > 600*time.Second {
			t.Logf("NOTE: still alive %s after SIGTERM — no enforced kill window "+
				"observed up to this bound.", elapsed)
			return
		}
	}
}

// ---------------------------------------------------------------------------

func colonHex(b []byte) string {
	parts := make([]string, len(b))
	for i, c := range b {
		parts[i] = fmt.Sprintf("%02X", c)
	}
	return strings.Join(parts, ":")
}

func readAllLimited(r io.Reader, max int64) ([]byte, error) {
	return io.ReadAll(io.LimitReader(r, max))
}
