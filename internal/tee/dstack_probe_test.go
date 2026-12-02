//go:build dstackprobe

/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

// Probe for Phala Cloud / dstack, run INSIDE a dstack CVM to settle questions
// that cannot be answered from Phala's documentation. Structured as a test file
// only so `go test -c` gives a self-contained binary with pass/fail semantics
// and stdout logging for free — the container ENTRYPOINT is the compiled
// binary and `docker compose logs` carries the results out. Nothing here is
// part of the node.
//
//	go test -c -tags dstackprobe -o dstackprobe ./internal/tee/
//
// Container: dstackprobe.Dockerfile beside this file. Compose (the artifact
// Phala hashes into RTMR3): dstackprobe.compose.yaml.
//
// This is the Phala twin of confidentialspace_probe_test.go, and the contrast
// with that platform is the point of several checks. Confidential Space hands
// the workload ONE signed JWT covering CPU TEE + GPU CC + workload digest +
// operator config, and no raw hardware evidence at all. dstack is the opposite
// on every axis: a raw Intel TDX quote the workload fetches itself, an event
// log it can replay, and GPU evidence behind a SEPARATE call that answers 501
// when there is no GPU. So the evidence a node would publish genuinely differs
// by CVM type here, which is why the bundle needs a GPU block rather than a
// second mode string.
//
// Three checks decide whether a node can run here at all:
//
//   - TestDS_ServeAndSignalWindow measures the real SIGTERM→SIGKILL interval.
//     ANSWERED 2026-08-25 on tdx.small: **~180s, and NOT operator-controlled.**
//     The compose asked for stop_grace_period: 400s and the last heartbeat was
//     `ds-probe: SIGTERM+3m0s still alive`, so the platform kills at three
//     minutes regardless of what the compose declares — most likely because the
//     CVM itself is force-stopped, which no container-level setting can
//     outlive. The hypothesis this check was written to test (plain
//     docker-compose ⇒ the operator owns the window) is therefore WRONG, and
//     anyone reading the compose's 400s would otherwise believe it.
//
//     What it costs: the node's drain defaults are DrainGrace 20s +
//     DrainTimeout 5m + ShutdownTimeout 30s = 350s (internal/config/config.go),
//     and that file's own comment says an orchestrator's kill deadline must
//     exceed the sum or it SIGKILLs mid-drain. 350 > 180, so default config is
//     killed mid-drain here. Fit it with e.g. 10s/150s/15s = 175s, which caps
//     the longest safely-servable response at ~150s. Better than Confidential
//     Space's ~85s, but a real ceiling all the same — long streams, image
//     renders, and video still want a platform without one.
//
//   - TestDS_EnvDisclosure looks for the blocker that gates attested
//     passthrough. On Confidential Space the attestation token publishes
//     container.env VALUES to every payer, so an operator's provider key would
//     be handed to every relying party. Phala encrypts env at provisioning —
//     but app-compose.json embeds the compose file and /Info returns vm_config
//     and tcb_info, so "encrypted at provisioning" does not by itself mean
//     "absent from the attested artifacts". This check answers it with a
//     canary rather than an argument.
//
//   - TestDS_ForkExec checks a workload may spawn a child at all, which is
//     what llm.provider=local needs (LocalLlamaProvider's plain
//     exec.CommandContext child).
//
// Convention borrowed from internal/llm/kronk_live_test.go and the CS probe:
// when a check cannot be exercised in this environment, log `NOTE:` and say
// why rather than passing quietly. A silent pass here would be read as a
// confirmed answer, and these answers are going into a design document.
package tee

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"testing"
	"time"

	// Check 18 runs the daemon's OWN boot gate, so it uses the daemon's code
	// rather than reproducing the request. This is the only node package the
	// probe imports; everything else here talks to the platform.
	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/llm"
)

var (
	dsSocket = flag.String("ds-socket", "/var/run/dstack.sock",
		"dstack guest-agent socket (must be bind-mounted by the compose)")
	// Falls back to $ZS_DS_SERVE_FOR. Unlike Confidential Space the entrypoint
	// is NOT locked here (dstack has no launch-policy equivalent), so a flag
	// would work — but the env fallback keeps the runbook's knobs uniform with
	// csprobe.sh and lets the window change without a rebuild. Checks 9 and 12
	// both need action while the process is alive, and a window that expires
	// first silently costs a whole deployment.
	dsServeFor = flag.Duration("ds-serve-for", 45*time.Minute,
		"how long to keep the HTTP listener up so the runbook can curl it and then "+
			"stop the CVM (falls back to $ZS_DS_SERVE_FOR)")
	dsListen = flag.String("ds-listen", ":9090",
		"address the reachability check binds")
	// The canary value for check 3. Supplied at deploy time because a value
	// baked into the image would also be baked into the image digest, which is
	// exactly the artifact we are searching — a constant would make the search
	// trivially self-satisfying.
	dsCanaryEnv = flag.String("ds-canary-env", "ZS_DS_PROBE_CANARY",
		"env var whose VALUE must not appear in any attested artifact "+
			"(value comes from the environment at deploy time)")
	// Set on the GPU run. Without it TestDS_GPU reports rather than asserts,
	// and forgetting it makes the test pass without checking anything — the one
	// outcome worse than failing.
	dsExpectGPU = flag.Bool("ds-expect-gpu", false,
		"assert GPU evidence rather than expecting 501; set on the h200 run "+
			"(falls back to $ZS_DS_EXPECT_GPU)")
	// Set on the two-service run. Same reasoning as dsExpectGPU: without it the
	// check reports rather than asserts, because a deployment whose second
	// service never started would otherwise pass by not looking.
	dsExpectSidecar = flag.Bool("ds-expect-sidecar", false,
		"assert that a second compose service is answering on this CVM's loopback; "+
			"set on the network_mode run (falls back to $ZS_DS_EXPECT_SIDECAR)")
	// The compose file this CVM was deployed from, mounted read-only, so the
	// probe can recompute what it believes the compose hash should be. Empty
	// skips check 2's recompute half.
	dsComposePath = flag.String("ds-compose-path", "",
		"path to the deployed app-compose.json / compose file inside the container, "+
			"for the compose_hash recompute (falls back to $ZS_DS_COMPOSE_PATH)")
	// Check 17. Same report-vs-assert reasoning as dsExpectGPU: empty skips the
	// engine check entirely, because the GPU compose is deployable for a
	// GPU-only question with no inference in it. A run meant to answer the
	// weights-digest half must set it.
	dsEngineModel = flag.String("ds-engine-model", "",
		"model id the in-CVM engine must pull and serve; empty skips check 17 "+
			"(falls back to $ZS_DS_ENGINE_MODEL)")
	// Weights are tens of GB and this is the FIRST pull onto a fresh volume, so
	// the budget has to cover a real download rather than a warm start — but it
	// must also stay inside the serve window, or the check dies mid-pull and
	// reports nothing about a CVM that was working. Deliberately a flag: the
	// number is a property of the model chosen, not of the platform.
	// 45m rather than 25m because the GPU run pulls H200-scale weights, not the
	// toy the CPU rehearsal used. Kronk's catalog tops out around 37GB, so any
	// model that actually exercises this hardware arrives by URL at 48-90GB, and
	// HuggingFace throughput to a CVM is not something we control. This is a
	// client-side ceiling on a request that is idle-waiting, not a budget being
	// spent — too low turns a working pull into a timeout, too high costs
	// nothing on a healthy run. Kronk's own write deadline for this endpoint is
	// 6h, so it is not the binding constraint.
	dsEnginePull = flag.Duration("ds-engine-pull-timeout", 45*time.Minute,
		"how long check 17 waits for the engine to have the model available")
	// FOR LOCAL REHEARSAL ONLY. In the CVM the address is not a choice — it is
	// the property under test, since `network_mode: "service:…"` is what makes
	// the engine reachable on the probe's own loopback and nowhere else. On a
	// laptop it IS a choice, and the default collides with any Kronk the
	// developer already has on the stock port. Overriding it there beats
	// stopping their engine, and the GPU compose passes nothing, so the CVM
	// keeps the address the check exists to prove.
	dsEngineAddr = flag.String("ds-engine-addr", dsSidecarProbeAddr,
		"host:port of the engine check 17 dials; leave at the default in a CVM "+
			"(falls back to $ZS_DS_ENGINE_ADDR)")
)

// dsMaxBody bounds every guest-agent read. The quote is a few KB and /Info is
// smaller; 8 MiB is far past anything legitimate and stops a wedged agent from
// exhausting the probe's memory.
const dsMaxBody = 8 << 20

// childEnv is defined in confidentialspace_probe_test.go, which cannot be
// compiled at the same time (different build tags), so it is redeclared here.
const dsChildEnv = "ZS_DS_PROBE_CHILD"

// dsSidecarEnv puts this binary into ENGINE-STAND-IN mode for check 16: rather
// than running the suite it serves one line on the address named, forever.
//
// Reusing the probe image for the second service keeps the experiment to ONE
// variable. A separate image would put a second digest in the compose, and a
// failed deployment could then be either "the platform refused a two-service
// compose" or "the second pull failed" — indistinguishable from outside, on a
// run that costs a CVM boot to repeat.
const dsSidecarEnv = "ZS_DS_SIDECAR"

// dsSidecarBody is what the stand-in serves. The probe's own listener answers
// "ds-probe alive" on :9090, so a response carrying THIS token cannot have come
// from the probe's own process.
//
// That is deliberately the whole discriminator, and the reason the check does
// not compare pids: with `network_mode: service:` the two containers share a
// NETWORK namespace and nothing else, so both are pid 1 in their own pid
// namespace and a pid comparison would prove nothing while looking rigorous.
const dsSidecarBody = "ds-sidecar alive"

func TestMain(m *testing.M) {
	// FIRST line of every run, in both modes, before anything can fail.
	//
	// It exists because "the deployed image is older than the source" is this
	// harness's most expensive failure and its symptoms all point elsewhere: a
	// check added since the build simply does not appear, which reads as the
	// platform declining to do the thing. Twice now that was diagnosed by
	// comparing t.Logf LINE NUMBERS in the log against the source — forensics
	// that works but that nobody thinks to do until the second wasted CVM.
	// ZS_DS_BUILD_ID is baked in by dstackprobe.sh at build time and is exactly
	// what its pre-deploy freshness guard compares, so printing it here makes
	// the same answer readable by eye.
	fmt.Printf("ds-probe: build=%s sidecar=%q\n", dsBuildID(), os.Getenv(dsSidecarEnv))

	if addr := strings.TrimSpace(os.Getenv(dsSidecarEnv)); addr != "" {
		// The second container's whole job. Must not run the suite: it shares
		// the probe's network namespace, so binding :9090 would race the
		// reachability check for the one port the compose publishes.
		dsServeSidecar(addr)
	}
	if os.Getenv(dsChildEnv) != "" {
		// The child half of TestDS_ForkExec. Must not run the suite.
		fmt.Printf("ds-probe-child: alive pid=%d ppid=%d\n", os.Getpid(), os.Getppid())
		if os.Getenv(dsChildEnv+"_SLEEP") != "" {
			// Stay alive so the parent has a live process to signal. Without
			// this the child is already reaped and Signal returns "process
			// already finished", which would read as a restricted kill(2).
			time.Sleep(60 * time.Second)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// dsServeSidecar is the engine stand-in for check 16. It never returns: a
// failure to bind exits non-zero so the second container dies visibly under
// `restart: "no"`, rather than lingering as a process that answers nothing —
// which would read from the probe side exactly like a network namespace that
// was never shared.
func dsServeSidecar(addr string) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, "%s pid=%d build=%s\n", dsSidecarBody, os.Getpid(), dsBuildID())
	})
	fmt.Printf("ds-sidecar: listening on %s build=%s\n", addr, dsBuildID())
	err := (&http.Server{Addr: addr, Handler: mux}).ListenAndServe()
	fmt.Printf("ds-sidecar: ListenAndServe returned: %v\n", err)
	os.Exit(1)
}

// ---------------------------------------------------------------------------
// Guest-agent transport
// ---------------------------------------------------------------------------

func dsClient() *http.Client {
	return &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", *dsSocket)
			},
		},
	}
}

// dsCall issues one guest-agent request. path is the method path ("/Info",
// "/GetQuote", "/v1/AttestGpu"); a nil body makes it a GET. It returns the
// status alongside the body because several checks treat a specific non-2xx as
// THE answer — most importantly 501 from /v1/AttestGpu on a CPU-only CVM,
// which is what proves the GPU axis is detectable at all.
func dsCall(path string, body any) (int, []byte, error) {
	var (
		req *http.Request
		err error
	)
	if body == nil {
		req, err = http.NewRequest(http.MethodGet, "http://dstack"+path, nil)
	} else {
		var raw []byte
		if raw, err = json.Marshal(body); err != nil {
			return 0, nil, err
		}
		req, err = http.NewRequest(http.MethodPost, "http://dstack"+path, bytes.NewReader(raw))
		if err == nil {
			req.Header.Set("Content-Type", "application/json")
		}
	}
	if err != nil {
		return 0, nil, err
	}
	resp, err := dsClient().Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, dsMaxBody))
	return resp.StatusCode, raw, err
}

// ---------------------------------------------------------------------------
// Check 1 — socket presence and agent version
// ---------------------------------------------------------------------------

func TestDS_SocketAndVersion(t *testing.T) {
	st, err := os.Stat(*dsSocket)
	if err != nil {
		t.Fatalf("guest-agent socket %s ABSENT: %v\n"+
			"This is decisive and it is almost certainly a compose defect rather than a "+
			"platform limit: dstack does not inject the socket automatically, so the "+
			"compose must carry `- /var/run/dstack.sock:/var/run/dstack.sock` under "+
			"volumes. Every attestation check below depends on it.", *dsSocket, err)
	}
	t.Logf("socket present: mode=%s", st.Mode())

	// Version is informational, but it pins WHICH API generation answered the
	// rest of this run. /v1/* is current; /v0/* and the unversioned paths are
	// the frozen v0.5.11 surface, and a provider written against the wrong one
	// derives different key material with no compatibility mode.
	code, raw, err := dsCall("/v1/Version", nil)
	if err != nil {
		t.Errorf("GET /v1/Version: %v", err)
		return
	}
	t.Logf("GET /v1/Version -> %d %s", code, strings.TrimSpace(string(raw)))
	if code == http.StatusNotFound {
		t.Log("NOTE: /v1/Version 404s — this agent may predate the v1 surface. " +
			"Record the version; a dstack tee.Provider must target v1, not the frozen v0.")
	}
}

// ---------------------------------------------------------------------------
// Check 2 — /Info, and whether compose_hash is recomputable
// ---------------------------------------------------------------------------

// dsInfo mirrors the documented /Info response. Every field is a string on the
// wire (hex or embedded JSON), so this decodes loosely and the probe dumps the
// raw body too — a field Phala adds later should show up in the dump rather
// than being silently dropped by this struct.
type dsInfo struct {
	AppID           string `json:"app_id"`
	InstanceID      string `json:"instance_id"`
	AppName         string `json:"app_name"`
	DeviceID        string `json:"device_id"`
	MRAggregated    string `json:"mr_aggregated"`
	OSImageHash     string `json:"os_image_hash"`
	ComposeHash     string `json:"compose_hash"`
	KeyProviderInfo string `json:"key_provider_info"`
	TCBInfo         string `json:"tcb_info"`
	VMConfig        string `json:"vm_config"`
	AppCert         string `json:"app_cert"`
	CloudVendor     string `json:"cloud_vendor"`
	CloudProduct    string `json:"cloud_product"`
}

func dsFetchInfo(t *testing.T) (dsInfo, []byte) {
	t.Helper()
	code, raw, err := dsCall("/Info", nil)
	if err != nil {
		t.Fatalf("GET /Info: %v", err)
	}
	if code != http.StatusOK {
		t.Fatalf("GET /Info -> %d: %s", code, strings.TrimSpace(string(raw)))
	}
	var info dsInfo
	if err := json.Unmarshal(raw, &info); err != nil {
		t.Fatalf("decode /Info: %v\nbody: %s", err, raw)
	}
	return info, raw
}

// dsAppCompose is the app-compose.json dstack hashes into compose_hash. It
// arrives as a STRING nested inside /Info's tcb_info, which is itself a string
// of JSON — two levels of embedding, which is why check 2 originally could not
// find the artifact it was trying to reproduce and settled for hashing whatever
// file the runbook happened to mount.
//
// Only the fields a verifier would gate on are named. Everything else is left
// to the raw string, which is what gets hashed and what the probe dumps — a
// field Phala adds later must not be silently dropped by this struct, because
// the whole point is that the hash covers bytes this struct does not model.
type dsAppCompose struct {
	// Raw because dstack 0.6 writes it as a string ("3") where 0.5.x wrote a
	// number, and decoding it as either would fail the probe on the other.
	ManifestVersion json.RawMessage `json:"manifest_version"`
	Runner          string          `json:"runner"`
	DockerCompose   string          `json:"docker_compose_file"`
	AllowedEnvs     []string        `json:"allowed_envs"`
	PreLaunchScript string          `json:"pre_launch_script"`
	KMSEnabled      bool            `json:"kms_enabled"`
	GatewayEnabled  bool            `json:"gateway_enabled"`
	LocalKeyProv    bool            `json:"local_key_provider_enabled"`
	NoInstanceID    bool            `json:"no_instance_id"`
	SecureTime      bool            `json:"secure_time"`
	PublicLogs      bool            `json:"public_logs"`
	PublicSysinfo   bool            `json:"public_sysinfo"`
	PublicTCBInfo   bool            `json:"public_tcbinfo"`
	StorageFS       string          `json:"storage_fs"`
	// dstack 0.6 only. init_script is one script or a list of them, so it
	// stays raw like ManifestVersion.
	InitScript    json.RawMessage `json:"init_script"`
	KeyProvider   string          `json:"key_provider"`
	KeyProviderID string          `json:"key_provider_id"`
}

// dsFetchAppCompose returns the raw app-compose string alongside the parsed
// form. The RAW is the one that matters: it is the preimage of compose_hash,
// and re-marshalling the parsed struct would produce different bytes.
//
// It t.Fatals rather than returning an error on an absent or empty app_compose.
// An empty preimage hashes to a perfectly well-formed digest, so a caller that
// tolerated it would go on to compare two values that disagree for a reason
// that has nothing to do with the deployment.
func dsFetchAppCompose(t *testing.T, info dsInfo) (string, dsAppCompose) {
	t.Helper()
	if strings.TrimSpace(info.TCBInfo) == "" {
		t.Fatal("tcb_info is empty, so app_compose cannot be recovered — every " +
			"measurement check below would be comparing against nothing")
	}
	var tcb struct {
		AppCompose string `json:"app_compose"`
	}
	if err := json.Unmarshal([]byte(info.TCBInfo), &tcb); err != nil {
		t.Fatalf("decode tcb_info: %v", err)
	}
	if strings.TrimSpace(tcb.AppCompose) == "" {
		t.Fatal("tcb_info carries no app_compose — this agent does not publish the " +
			"compose_hash preimage, which is the whole basis of the content check")
	}
	var parsed dsAppCompose
	if err := json.Unmarshal([]byte(tcb.AppCompose), &parsed); err != nil {
		t.Fatalf("decode app_compose: %v\nbody: %s", err, tcb.AppCompose)
	}
	return tcb.AppCompose, parsed
}

// dsBuildID reports the build stamped into the image at docker-build time. The
// literal "unset" matters: it is what an image built without the ARG reports,
// and check 13 refuses to draw a conclusion from two sides that both say it —
// "unset == unset" is the vacuous pass this whole check exists to avoid.
func dsBuildID() string {
	if v := strings.TrimSpace(os.Getenv("ZS_DS_BUILD_ID")); v != "" {
		return v
	}
	return "unset"
}

func TestDS_Info(t *testing.T) {
	info, raw := dsFetchInfo(t)

	// Dumped whole between markers so the runbook can lift it into testdata/
	// without re-running. Read it before committing — app_id, instance_id and
	// device_id identify this deployment.
	t.Logf("=== BEGIN DS_INFO ===\n%s\n=== END DS_INFO ===", raw)

	t.Logf("app_id=%s instance_id=%s app_name=%s", info.AppID, info.InstanceID, info.AppName)
	t.Logf("compose_hash=%s", info.ComposeHash)

	// Check 13, the in-place-update half. One line, fixed field order, so
	// `dstackprobe.sh stability` can diff it across an update without parsing
	// the log. build_id comes from the IMAGE (see the Dockerfile ARG), so a
	// change in it is proof the container was actually replaced — as opposed to
	// compose_hash moving, which only proves the control plane accepted a new
	// compose. Both must move together, while app_id must not move at all.
	t.Logf("DS_IDENTITY build_id=%s app_id=%s instance_id=%s compose_hash=%s",
		dsBuildID(), info.AppID, info.InstanceID, info.ComposeHash)
	t.Logf("os_image_hash=%s", info.OSImageHash)
	t.Logf("mr_aggregated=%s device_id=%s", info.MRAggregated, info.DeviceID)
	t.Logf("cloud_vendor=%s cloud_product=%s", info.CloudVendor, info.CloudProduct)
	t.Logf("key_provider_info=%s", info.KeyProviderInfo)

	if info.ComposeHash == "" {
		t.Error("compose_hash is EMPTY — it is the workload-identity field this whole " +
			"platform assessment rests on")
	}
	if info.OSImageHash == "" {
		t.Error("os_image_hash is EMPTY — without it a verifier cannot tie the CVM to a " +
			"published dstack image, which is criterion 3")
	}

	// The recompute half, and it is an ASSERTION now rather than the report it
	// used to be. This check previously hashed whatever file the runbook
	// mounted and only t.Logf'd on mismatch, on the reasoning that the right
	// construction was unknown. It was hashing the wrong artifact: the
	// preimage is tcb_info's app_compose, which WRAPS the compose file
	// alongside allowed_envs, pre_launch_script and the public_* toggles.
	// Against that, the construction is a plain sha256 and it matches exactly.
	//
	// This is criterion 3, and it is what makes a content check possible at
	// all: a verifier can be handed the preimage, recompute the hash, and only
	// then read fields out of it. Without this equality the preimage is just
	// another self-report.
	appComposeRaw, appCompose := dsFetchAppCompose(t, info)
	sum := sha256.Sum256([]byte(appComposeRaw))
	got := hex.EncodeToString(sum[:])
	want := strings.TrimPrefix(strings.ToLower(info.ComposeHash), "0x")
	if got != want {
		t.Errorf("sha256(app_compose)=%s but compose_hash=%s — the preimage does not "+
			"hash to the measurement, so nothing recovered from it can be trusted. "+
			"Resolve against dstack's source before any verifier reads a field out "+
			"of app_compose.", got, want)
	} else {
		t.Logf("compose_hash REPRODUCED from tcb_info.app_compose (sha256=%s, %d bytes) "+
			"— criterion 3 is satisfiable by any third party holding the preimage",
			got, len(appComposeRaw))
	}

	// Dumped whole so the runbook can lift it into testdata/ beside DS_INFO.
	t.Logf("=== BEGIN DS_APP_COMPOSE ===\n%s\n=== END DS_APP_COMPOSE ===", appComposeRaw)

	// The other end of the chain: does the file the operator deployed appear
	// VERBATIM inside the measured wrapper? Equality here plus the hash above
	// closes "the compose I wrote" → "the bytes dstack measured" → "the digest
	// the hardware signed", which is the full provenance a payer needs and
	// which neither half establishes alone.
	path := *dsComposePath
	if path == "" {
		path = os.Getenv("ZS_DS_COMPOSE_PATH")
	}
	if path == "" {
		t.Log("NOTE: no compose file mounted (-ds-compose-path / $ZS_DS_COMPOSE_PATH), " +
			"so the deployed FILE was not tied to the measured text — only the " +
			"hash-to-preimage half was checked. Mount it to close the chain.")
		return
	}
	blob, err := os.ReadFile(path)
	if err != nil {
		t.Errorf("read compose %s: %v", path, err)
		return
	}
	switch {
	case appCompose.DockerCompose == "":
		t.Error("app_compose carries no docker_compose_file — the deployed compose " +
			"cannot be tied to the measurement")
	case string(blob) == appCompose.DockerCompose:
		t.Logf("mounted compose (%d bytes) is byte-identical to the measured "+
			"docker_compose_file", len(blob))
	default:
		t.Logf("NOTE: mounted compose (%d bytes) differs from the measured "+
			"docker_compose_file (%d bytes). Expected when the mounted file is not "+
			"the one this CVM was deployed from; a finding if it is.",
			len(blob), len(appCompose.DockerCompose))
	}
}

// ---------------------------------------------------------------------------
// Check 2b — is this a PRODUCTION OS image, or a dev one?
// ---------------------------------------------------------------------------

// knownDevOSImages are the os_image_hash values `phala os-images` reported with
// DEV=yes on 2026-08-25. A SNAPSHOT, deliberately: Phala publishes new images
// and this list goes stale in the safe direction — an unknown hash falls
// through to the ZS_DS_EXPECT_OS_IMAGE comparison rather than being trusted.
//
// This is the Phala counterpart of Confidential Space's `dbgstat` claim, and it
// is SHARPER here. On GCP an operator had to deliberately choose the
// `confidential-space-debug` family; here `phala deploy` auto-selects when
// --image is omitted, and MEASURED 2026-08-25 it selected `dstack-dev-0.5.9`.
// A dev image's hardening guarantees do not hold, yet every other claim in the
// bundle — quote signature, RTMR3 replay, compose-hash, report_data binding —
// verifies perfectly on one. So a verifier that does not pin os_image_hash
// accepts a node whose OS was never hardened, and nothing else in the evidence
// will tell it. Deploy a real node with an explicit `--image dstack-<ver>`.
var knownDevOSImages = map[string]string{
	"de9c74f0c85d0820ce075cb4a99f8e39f7b681be632907c5bf8bdc95ea72feb9": "dstack-dev-0.5.9",
	"0e09f2bcb510c682b461d16b97192c710886db582852991e05146291063f890b": "dstack-nvidia-dev-0.5.9",
	"7d47512fda31dc5a7318f72ae1869a3c76323981eea21fc30cafd0f79668642c": "dstack-dev-0.5.8",
	"e3e677dd53901c4b12ad202fedded37687944d00f9176a26605894400121bb3e": "dstack-nvidia-dev-0.5.8",
}

func TestDS_OSImageIsProduction(t *testing.T) {
	info, _ := dsFetchInfo(t)
	got := strings.TrimPrefix(strings.ToLower(info.OSImageHash), "0x")
	if got == "" {
		t.Fatal("os_image_hash is empty — cannot tell a production image from a dev one")
	}
	t.Logf("os_image_hash = %s", got)

	if name, dev := knownDevOSImages[got]; dev {
		t.Errorf("this CVM is running %s — a DEV OS image, whose hardening guarantees "+
			"do NOT hold. Nothing else in the evidence reveals this: the quote, the "+
			"RTMR3 replay, the compose-hash and the report_data binding all verify "+
			"exactly as they would on production. Redeploy with an explicit "+
			"`--image dstack-<version>` (see `phala os-images`, DEV column), and make "+
			"pinning os_image_hash a REQUIRED verifier check.", name)
	}

	// The durable half. The denylist above is a snapshot and will go stale; an
	// operator-supplied expected hash does not.
	want := strings.TrimPrefix(strings.ToLower(os.Getenv("ZS_DS_EXPECT_OS_IMAGE")), "0x")
	if want == "" {
		t.Log("NOTE: ZS_DS_EXPECT_OS_IMAGE unset, so the image was only checked against " +
			"a hardcoded dev-image snapshot. Pass the expected production hash to " +
			"check this properly — a NEW dev image would pass the check above.")
		return
	}
	if got != want {
		t.Errorf("os_image_hash mismatch\n got: %s\nwant: %s", got, want)
	} else {
		t.Logf("os_image_hash matches the expected production image")
	}
}

// ---------------------------------------------------------------------------
// Check 14 — does the deployment carry an operator backdoor?
// ---------------------------------------------------------------------------

// dsBackdoorEnvs are the names Phala's pre-launch script turns into a root
// login inside the guest: two write /home/root/.ssh/authorized_keys, one sets
// root's password. They are listed here rather than pattern-matched because
// the set is small, the consequence is total, and a regex over DSTACK_* would
// also flag the benign platform vars.
//
// `phala deploy` appends DSTACK_AUTHORIZED_KEYS BY DEFAULT: unless --no-dev-os
// is passed it searches ~/.ssh/{id_rsa,id_ed25519,id_ecdsa,id_dsa}.pub, takes
// the first that exists, and ships it. It prints nothing while doing so. The
// 2026-08 capture in testdata/ds_info.json carries the name from a run of
// dstackprobe.sh, which is how this was found at all.
var dsBackdoorEnvs = []string{
	"DSTACK_AUTHORIZED_KEYS",
	"DSTACK_ROOT_PUBLIC_KEY",
	"DSTACK_ROOT_PASSWORD",
}

// dsBackdoorEnvsIn returns the backdoor names present in an allowed_envs list.
// A function rather than an inline loop so the OFFLINE vector test can run it
// against the committed capture, which carries DSTACK_AUTHORIZED_KEYS and is
// therefore the only positive fixture this detector has. A detector whose sole
// test is "clean input finds nothing" agrees with a detector that finds nothing
// ever.
func dsBackdoorEnvsIn(allowed []string) []string {
	var found []string
	for _, name := range allowed {
		for _, bad := range dsBackdoorEnvs {
			if strings.EqualFold(strings.TrimSpace(name), bad) {
				found = append(found, bad)
			}
		}
	}
	return found
}

// TestDS_NoOperatorBackdoor is the in-CVM half of check 14, and it is the exact
// predicate a verifier will run: allowed_envs is INSIDE the measured
// app-compose.json, so a name appearing there is a fact the hardware signed,
// not a self-report. Adding a name therefore moves compose_hash — which is what
// makes this checkable at a distance rather than only here.
//
// What it CANNOT answer, and what check 14's out-of-container half is for: the
// probe runs in a container and cannot see the guest's sshd or /home/root. A
// clean allowed_envs proves no key was DELIVERED through that channel; it does
// not prove sshd is absent or unreachable. Do not read a pass as more than the
// first of those.
func TestDS_NoOperatorBackdoor(t *testing.T) {
	info, _ := dsFetchInfo(t)
	_, appCompose := dsFetchAppCompose(t, info)

	// Logged whole and unconditionally. The finding this check exists for was
	// spotted by reading this list on a run that had no such assertion, so the
	// dump earns its place independently of the pass/fail below.
	t.Logf("allowed_envs (%d): %s", len(appCompose.AllowedEnvs),
		strings.Join(appCompose.AllowedEnvs, " "))

	for _, bad := range dsBackdoorEnvsIn(appCompose.AllowedEnvs) {
		t.Errorf("allowed_envs names %s — Phala's pre-launch script turns that into "+
			"a root login inside this CVM, and its VALUE is unmeasured, so the "+
			"operator can set it on an in-place update without moving any "+
			"measurement. Redeploy with --no-dev-os (and no --ssh-pubkey). An "+
			"attested node whose operator holds a root shell is not making the "+
			"claim the attestation implies.", bad)
	}

	// A NODE_* name here would be the same shape of hole one layer up: the
	// node's config.Load applies NODE_* env overrides AFTER the config
	// document, so an injectable NODE_TEE_* / NODE_LLM_* would let the operator
	// change measured behaviour through an unmeasured channel. Nothing produces
	// one today; the check exists because nothing would fail if something did.
	for _, name := range appCompose.AllowedEnvs {
		if n := strings.TrimSpace(name); strings.HasPrefix(strings.ToUpper(n), "NODE_") &&
			!strings.HasSuffix(strings.ToUpper(n), "_API_KEY") &&
			strings.ToUpper(n) != "NODE_MNEMONIC" {
			t.Errorf("allowed_envs names %s — a NODE_* var other than a secret is an "+
				"UNMEASURED override of measured config (config.Load applies env "+
				"after the document). Only secrets belong in this list.", n)
		}
	}

	// The pre-launch script is measured but operator-authored: --pre-launch-script
	// replaces it wholesale. A verifier gates on its digest, so record it here
	// per Phala CLI version rather than making anyone extract it by hand.
	if s := appCompose.PreLaunchScript; s != "" {
		sum := sha256.Sum256([]byte(s))
		first := s
		if i := strings.IndexByte(first, '\n'); i >= 0 {
			first = first[:i]
		}
		t.Logf("pre_launch_script sha256=%s (%d bytes, starts %q)",
			hex.EncodeToString(sum[:]), len(s), first)
	} else {
		t.Log("pre_launch_script is empty")
	}
	// dstack 0.6's second root boot hook. Logged raw and hashed whole, so a
	// probe on 0.6 cannot report "pre_launch_script is empty" as if that
	// were the only hook.
	if raw := appCompose.InitScript; len(raw) > 0 {
		sum := sha256.Sum256(raw)
		t.Logf("init_script sha256(raw JSON)=%s (%d bytes)", hex.EncodeToString(sum[:]), len(raw))
	} else {
		t.Log("init_script is absent")
	}

	t.Logf("runner=%q manifest_version=%s storage_fs=%q",
		appCompose.Runner, appCompose.ManifestVersion, appCompose.StorageFS)
	t.Logf("kms_enabled=%t local_key_provider=%t gateway=%t no_instance_id=%t secure_time=%t",
		appCompose.KMSEnabled, appCompose.LocalKeyProv, appCompose.GatewayEnabled,
		appCompose.NoInstanceID, appCompose.SecureTime)
	t.Logf("key_provider=%q key_provider_id=%s", appCompose.KeyProvider, appCompose.KeyProviderID)
	t.Logf("public_logs=%t public_sysinfo=%t public_tcbinfo=%t",
		appCompose.PublicLogs, appCompose.PublicSysinfo, appCompose.PublicTCBInfo)
}

// ---------------------------------------------------------------------------
// Check 15 — what moves when only the ENV changes?
// ---------------------------------------------------------------------------

// TestDS_MeasurementSurface emits one fixed-order line so `dstackprobe.sh
// stability` can diff the whole measured surface across an update without
// parsing the log — the same trick as check 13's DS_IDENTITY, widened to the
// fields a content check will read.
//
// It asserts nothing on its own, deliberately: the answer is a DIFFERENCE
// between two runs, and a single run has nothing to compare against. What it is
// for is the question check 13 left open. Check 13 established that a COMPOSE
// change moves compose_hash while app_id and the hostname hold. The `-e`-only
// twin is what decides whether an already-allowlisted CVM can be altered after
// the fact:
//
//   - changing an env VALUE under an existing key should move nothing, which is
//     correct for a secret and is the residual to state in the spec;
//   - changing the env KEYS should move compose_hash, because allowed_envs is
//     inside the measured app-compose.json.
//
// That second one is what makes the backdoor rule in check 14 load-bearing
// rather than decorative. If it turns out a key can change without moving the
// hash, check 14 proves nothing at a distance and the platform cannot carry the
// claim — record that outcome rather than working around it.
func TestDS_MeasurementSurface(t *testing.T) {
	info, _ := dsFetchInfo(t)
	appComposeRaw, appCompose := dsFetchAppCompose(t, info)

	preLaunch := "none"
	if appCompose.PreLaunchScript != "" {
		sum := sha256.Sum256([]byte(appCompose.PreLaunchScript))
		preLaunch = hex.EncodeToString(sum[:])
	}

	// allowed_envs is SORTED before joining. The wire order follows the env
	// file, so an unsorted join reports a difference on a reordered file that
	// measures identically — a false positive on the one check whose entire
	// output is a diff.
	envs := append([]string(nil), appCompose.AllowedEnvs...)
	sort.Strings(envs)

	// run= is the BOOT this reading came from, and it is not part of the
	// surface. Without it "the surface did not move" is indistinguishable from
	// "I am re-reading the previous container's log", and step 1 of check 15 —
	// whose correct outcome is a surface that does NOT move — cannot tell those
	// apart from the content alone. It goes last so the fixed-order fields
	// above stay a stable prefix.
	t.Logf("DS_SURFACE compose_hash=%s app_id=%s os_image_hash=%s "+
		"app_compose_len=%d allowed_envs=%s pre_launch_sha256=%s mr_aggregated=%s run=%s",
		info.ComposeHash, info.AppID, info.OSImageHash,
		len(appComposeRaw), strings.Join(envs, ","), preLaunch, info.MRAggregated, dsRunID)
}

// dsRunID identifies one container boot. Evaluated at package init, so every
// line one process logs shares it and a later boot reads as different.
//
// A timestamp rather than a random nonce deliberately: the reader's next
// question after "is this a stale reading" is always "how stale", and this
// answers both. PID would not work — it is 1 in every container.
//
// Resolution is one SECOND, so two boots inside the same second are
// indistinguishable here. That is fine for what reads it: an in-place update
// takes ~4 minutes, so the shell can never poll across a same-second pair. It
// would NOT be fine for a restart loop, which is why this says so rather than
// claiming every process gets a distinct value.
var dsRunID = time.Now().UTC().Format("20060102T150405Z")

// ---------------------------------------------------------------------------
// Check 3 — env disclosure (the attested-passthrough blocker)
// ---------------------------------------------------------------------------

func TestDS_EnvDisclosure(t *testing.T) {
	name := *dsCanaryEnv
	canary := os.Getenv(name)
	if canary == "" {
		t.Skipf("NOTE: %s is unset, so nothing was searched for. This check is the one "+
			"that decides whether an operator's provider key can live in the "+
			"environment on this platform — set it at deploy time (see the runbook) "+
			"and re-run. Skipping is NOT a pass.", name)
	}
	if len(canary) < 16 {
		t.Fatalf("%s=%q is too short to be a meaningful canary — a short value risks a "+
			"coincidental substring hit and turns a clean result into a false alarm. "+
			"Use a long random value.", name, canary)
	}

	info, infoRaw := dsFetchInfo(t)
	_, quoteRaw := dsFetchQuote(t, dsBindingReportData())

	// Everything a relying party could pull. /Info and the quote response are
	// both reachable by anyone the node serves evidence to, and vm_config /
	// tcb_info are embedded JSON that could plausibly carry the resolved
	// container spec.
	artifacts := map[string]string{
		"/Info (whole body)":     string(infoRaw),
		"vm_config":              info.VMConfig,
		"tcb_info":               info.TCBInfo,
		"app_cert":               info.AppCert,
		"key_provider_info":      info.KeyProviderInfo,
		"/GetQuote (whole body)": string(quoteRaw),
	}

	// Every form the canary could survive in. "Not present verbatim" is a much
	// weaker statement than it looks when several of these artifacts are
	// themselves hex-encoded, so a plain substring search alone would report a
	// clean result it has not earned.
	forms := map[string]string{
		"verbatim":  canary,
		"hex":       hex.EncodeToString([]byte(canary)),
		"hex upper": strings.ToUpper(hex.EncodeToString([]byte(canary))),
		"base64":    base64.StdEncoding.EncodeToString([]byte(canary)),
	}

	// One pass per artifact, checking EVERY form before declaring it clean. The
	// obvious two-loop shape (verbatim sweep, then encoded sweep) logs "clean"
	// for an artifact the second sweep then flags — which is precisely the kind
	// of self-contradicting output that gets skimmed and misread as a pass.
	leaked := false
	for what, blob := range artifacts {
		hits := make([]string, 0, len(forms))
		for form, needle := range forms {
			if strings.Contains(blob, needle) {
				hits = append(hits, form)
			}
		}
		if len(hits) > 0 {
			leaked = true
			sort.Strings(hits)
			t.Errorf("CANARY LEAKED into %s as %s — an environment variable's VALUE is "+
				"readable from an attested artifact. Provider keys and mnemonics MUST "+
				"move to secret references before an attested passthrough node runs "+
				"here, exactly as required on "+
				"Confidential Space.", what, strings.Join(hits, "+"))
			continue
		}
		t.Logf("clean: %s (%d bytes searched, %d forms)", what, len(blob), len(forms))
	}

	if !leaked {
		t.Log("NOTE: no artifact reachable from inside the CVM carried the canary. " +
			"That is the good answer, but it is bounded by what this probe can fetch — " +
			"it does NOT cover Phala's control-plane API or dashboard, which a payer " +
			"cannot read but the platform operator can. Scope the claim to " +
			"payer-reachable evidence when writing it up.")
	}
}

// ---------------------------------------------------------------------------
// Checks 4, 5, 6 — the quote, its binding channel, and RTMR3
// ---------------------------------------------------------------------------

type dsQuoteResp struct {
	Quote      string `json:"quote"`
	EventLog   string `json:"event_log"`
	ReportData string `json:"report_data"`
	VMConfig   string `json:"vm_config"`
}

// dsBindingReportData is what a real dstack tee.Provider would send: the node's
// existing 32-byte key-binding hash, hex-encoded. Unlike Confidential Space,
// where `nonces` is a token claim carried verbatim, this lands in a hardware
// REPORT_DATA field that is 64 bytes wide — so the interesting question is
// whether the agent zero-pads on our behalf or demands the full width.
// TestDS_QuoteNonceLimits is what confirms it.
func dsBindingReportData() []byte {
	return ReportData("age1probeplaceholderrecipientvalue000000000000000000", 42)
}

// dsFullWidthReportData is the 64-byte value the aux-binding design would send:
// the existing key binding in the LOWER half and a distinguishable pattern in
// the upper one.
//
// BOTH HALVES MUST BE NON-ZERO AND DIFFERENT FROM EACH OTHER, which is the
// whole reason this helper exists. The earlier version of this case sent
// `make([]byte, 64)` — 64 zero bytes — and could not have answered the question
// it was written for: a guest agent that truncates to 32 and zero-pads back to
// 64 returns exactly the same bytes as one that signs all 64 verbatim, so the
// observation was vacuous whichever way it came back. Only a value whose upper
// half is distinguishable from zero AND from the lower half separates the two.
func dsFullWidthReportData() []byte {
	full := make([]byte, 64)
	copy(full, dsBindingReportData())
	aux := sha256.Sum256([]byte("zs-aux-probe-v1"))
	copy(full[32:], aux[:])
	return full
}

// dsPad64 right-zero-pads to the 64-byte width of the hardware REPORTDATA
// field, which is how a shorter value lands in it.
func dsPad64(b []byte) []byte {
	out := make([]byte, 64)
	copy(out, b)
	return out
}

// dsFindReportData looks for a candidate 64-byte REPORTDATA in the quote: the
// TDX v4 position first, then ANYWHERE.
//
// The search is not belt-and-braces, it is what keeps a layout surprise from
// being reported as a design verdict. Offset 568 is the v4 layout (48-byte
// header + a body whose REPORTDATA sits at body offset 520); a v5-framed quote
// inserts a 6-byte body descriptor and moves the field to 574. Reading 568
// unconditionally would then hand back 64 bytes of some other field, which
// matches no expected shape and would be reported as "the agent transformed our
// bytes" — fatal to the aux-binding design — when the truth is only that
// this function guessed the wrong offset. TestDS_Quote already searches for
// exactly this reason; keep the two in step.
func dsFindReportData(quote, want []byte) (int, bool) {
	const tdxV4ReportDataOffset = 568
	if len(quote) >= tdxV4ReportDataOffset+len(want) &&
		bytes.Equal(quote[tdxV4ReportDataOffset:tdxV4ReportDataOffset+len(want)], want) {
		return tdxV4ReportDataOffset, true
	}
	if i := bytes.Index(quote, want); i >= 0 {
		return i, true
	}
	return -1, false
}

// dsAssertFullWidthEcho is the one check in this file that GATES A DESIGN
// rather than recording an observation, which is why it asserts where its
// neighbours log. The aux-binding design cannot proceed
// unless the 64 bytes handed to /GetQuote come back RECOMPUTABLE by a third
// party — verbatim, or through a derivation that party can reproduce.
//
// It takes the quote hex rather than the whole dsQuoteResp so that the rule
// "read the value out of the QUOTE, never out of report_data" is structural
// instead of a promise: the agent's echo is the agent repeating itself, while
// the quote is what the hardware signed, and only the second is what a verifier
// walks.
//
// FIVE OUTCOMES, NOT THREE, and the fourth is the one an obvious implementation
// gets wrong. "Accepted but transformed" is not automatically unrecomputable: a
// hash IS a transform and is trivially reproducible. An agent hashing our
// preimage still lets a verifier recompute the binding — it just adds a
// derivation step — so folding that into the fatal arm would kill the design
// over a result the design survives. Only a transform we cannot name is fatal.
//
// dstack's source says all four non-verbatim arms should be unreachable here,
// which is WHY they stay: a verdict contradicting the code is the finding, and
// collapsing the arms would report it as a bare failure. /GetQuote runs
// guest-agent's pad64 (rejects > 64, zero-pads ≤ 64) and hands the bytes to
// Attestation::quote unhashed. The hash knob that does exist —
// to_report_data_with_hash, computing hash(<tag>:<content>) over sha256 /
// sha384 / sha512 / sha3-* / keccak*, with no raw value — belongs to the
// content-type surfaces such as the RA-TLS cert binding, and RawQuoteArgs has
// no field to reach it. So a hash_algorithm parameter turning up in this probe
// means it found the deprecated Tappd API, not this one.
func dsAssertFullWidthEcho(t *testing.T, quoteHex string, sent []byte) {
	t.Helper()
	// The probe's own precondition, checked rather than asserted in a comment.
	// A value whose upper half is zero, or equal to its lower half, cannot
	// separate verbatim from truncate-and-zero-pad — which is exactly how the
	// pre-2026-09-25 version of this row was vacuous. One edit shortening
	// dsBindingReportData's return re-opens it silently, because copy() pads
	// nothing.
	if len(sent) != 64 || allZero(sent[32:]) || bytes.Equal(sent[:32], sent[32:]) {
		t.Errorf("PROBE BUG: this %d-byte value cannot separate verbatim from "+
			"truncate-and-zero-pad, so any verdict below would be meaningless: %x",
			len(sent), sent)
		return
	}
	quote, err := hex.DecodeString(strings.TrimPrefix(quoteHex, "0x"))
	if err != nil {
		t.Errorf("VERDICT UNRESOLVED: the 64-byte case was accepted but its quote is not "+
			"hex: %v", err)
		return
	}

	note := func(off int) string {
		if off == 568 {
			return ""
		}
		return fmt.Sprintf(" (at offset %d, NOT the TDX v4 position 568 — record this; a "+
			"verifier must parse the real layout)", off)
	}

	if off, ok := dsFindReportData(quote, sent); ok {
		t.Logf("VERDICT: /GetQuote signs a full 64-byte report_data VERBATIM%s. "+
			"The aux-binding gate is answered YES and the aux binding fits.\n"+
			"  sent/got = %x", note(off), sent)
		return
	}
	if off, ok := dsFindReportData(quote, dsPad64(sent[:32])); ok {
		t.Errorf("VERDICT: TRUNCATED to 32 bytes and zero-padded back to 64%s. "+
			"This is FATAL to the aux-binding design — the aux "+
			"binding would have to leave report_data entirely.\n  sent: %x", note(off), sent)
		return
	}
	h256 := sha256.Sum256(sent)
	h384 := sha512.Sum384(sent)
	h512 := sha512.Sum512(sent)
	for _, cand := range []struct {
		alg  string
		want []byte
	}{
		{"sha256", dsPad64(h256[:])},
		{"sha384", dsPad64(h384[:])},
		{"sha512", h512[:]},
	} {
		if off, ok := dsFindReportData(quote, cand.want); ok {
			t.Errorf("VERDICT: TRANSFORMED BUT RECOMPUTABLE — the agent hashed our payload "+
				"with %s before signing it%s. §0.1 PROCEEDS with a derivation step: a "+
				"verifier recomputes %s(lower‖aux) instead of comparing directly. This "+
				"CONTRADICTS dstack's source (RawQuoteArgs has no hash argument and "+
				"/GetQuote's pad64 hands the bytes on unhashed), so record the agent "+
				"version alongside the algorithm — the finding is which agent does "+
				"this.\n  sent: %x", cand.alg, note(off), cand.alg, sent)
			return
		}
	}
	t.Errorf("VERDICT: TRANSFORMED, SHAPE UNRECOGNIZED — accepted, but what the hardware "+
		"signed is not our bytes, not a zero-padded 32-byte prefix of them, and not any "+
		"hash of them this probe knows. Nobody can recompute it, so §0.1 treats it as it "+
		"treats truncation. Dump the quote and find the field by hand before believing "+
		"this.\n  sent: %x\n  quote: %d bytes", sent, len(quote))
}

func dsFetchQuote(t *testing.T, reportData []byte) (dsQuoteResp, []byte) {
	t.Helper()
	code, raw, err := dsCall("/GetQuote", map[string]string{
		"report_data": hex.EncodeToString(reportData),
	})
	if err != nil {
		t.Fatalf("POST /GetQuote: %v", err)
	}
	if code != http.StatusOK {
		t.Fatalf("POST /GetQuote -> %d: %s", code, strings.TrimSpace(string(raw)))
	}
	var q dsQuoteResp
	if err := json.Unmarshal(raw, &q); err != nil {
		t.Fatalf("decode /GetQuote: %v", err)
	}
	return q, raw
}

func TestDS_Quote(t *testing.T) {
	want := dsBindingReportData()
	q, _ := dsFetchQuote(t, want)

	quote, err := hex.DecodeString(strings.TrimPrefix(q.Quote, "0x"))
	if err != nil {
		t.Fatalf("quote is not hex: %v", err)
	}
	t.Logf("quote: %d bytes raw, %d chars hex, %d chars base64-equivalent",
		len(quote), len(q.Quote), (len(quote)+2)/3*4)
	t.Logf("=== BEGIN DS_QUOTE_HEX ===\n%s\n=== END DS_QUOTE_HEX ===", q.Quote)

	// The echoed report_data. Documented as zero-padded to 64 bytes when
	// shorter, which is the behaviour a provider would rely on.
	echoed, err := hex.DecodeString(strings.TrimPrefix(q.ReportData, "0x"))
	if err != nil {
		t.Fatalf("echoed report_data is not hex: %v", err)
	}
	t.Logf("echoed report_data: %d bytes", len(echoed))
	if !bytes.HasPrefix(echoed, want) {
		t.Errorf("echoed report_data does not start with what we sent\n sent: %x\n got: %x\n"+
			"This is the key-binding channel — proto/TEE.md §4's whole guarantee is that "+
			"the hardware refuses to sign a report_data the in-enclave binary did not "+
			"request. If it is transformed in transit, a proxy cannot recompute it.",
			want, echoed)
	}
	if len(echoed) > len(want) && !allZero(echoed[len(want):]) {
		t.Errorf("padding after our 32 bytes is not zero: %x — a provider must know the "+
			"exact padding rule to let a verifier recompute the value", echoed[len(want):])
	}

	// Now the same value inside the quote itself, which is what a verifier
	// actually walks. Offset 568 is the TDX v4 layout (48-byte header + a
	// 584-byte TD report body whose REPORTDATA sits at body offset 520). We
	// check that position first, then FALL BACK TO SEARCHING — a layout
	// surprise should come back as a recorded offset, not as a failure whose
	// cause is ambiguous between "wrong offset" and "value absent".
	const tdxV4ReportDataOffset = 568
	found := -1
	if len(quote) >= tdxV4ReportDataOffset+len(want) &&
		bytes.Equal(quote[tdxV4ReportDataOffset:tdxV4ReportDataOffset+len(want)], want) {
		found = tdxV4ReportDataOffset
	} else {
		found = bytes.Index(quote, want)
	}
	switch {
	case found < 0:
		t.Errorf("our report_data is NOT present anywhere in the quote body — the agent " +
			"echoed it but the hardware did not sign it, which would make the binding " +
			"unverifiable by a third party")
	case found == tdxV4ReportDataOffset:
		t.Logf("report_data found at offset %d — the standard TDX v4 REPORTDATA position, "+
			"so an off-the-shelf quote parser reads it", found)
	default:
		t.Logf("NOTE: report_data found at offset %d, NOT the expected TDX v4 position %d. "+
			"Record this — a verifier must parse the real layout rather than the one "+
			"assumed here.", found, tdxV4ReportDataOffset)
	}

	// RTMR3 at the v4 layout position, for the replay check below.
	if rtmr3, ok := dsRTMR(quote, 3); ok {
		t.Logf("RTMR3 (from quote) = %x", rtmr3)
	}
	if mrtd, ok := dsMRTD(quote); ok {
		t.Logf("MRTD (from quote) = %x", mrtd)
	}
}

func TestDS_QuoteNonceLimits(t *testing.T) {
	fullWidth := dsFullWidthReportData()
	cases := []struct {
		name string
		hex  string
		// sent carries the row's bytes for a row that HAS bytes (several
		// deliberately do not — "abc", "zzzz", ""). A gated row is asserted
		// against its OWN sent, never against a value captured from the
		// enclosing scope, so adding a second gated row cannot silently have
		// its verdict computed from the first row's payload.
		sent []byte
		// gate marks a row whose outcome decides a design rather than
		// describing the platform.
		gate bool
	}{
		{"32-byte binding hash (what a provider sends)", hex.EncodeToString(dsBindingReportData()), dsBindingReportData(), false},
		{"64-byte full-width value", hex.EncodeToString(fullWidth), fullWidth, true},
		{"65-byte value (just over)", hex.EncodeToString(make([]byte, 65)), make([]byte, 65), false},
		{"empty string", "", nil, false},
		{"odd-length hex", "abc", nil, false},
		{"non-hex", "zzzz", nil, false},
		{"0x-prefixed", "0x" + hex.EncodeToString(dsBindingReportData()), dsBindingReportData(), false},
	}
	// Every failure below is Errorf, never Fatalf. A Fatalf anywhere in this
	// loop runs runtime.Goexit and takes the whole test with it, destroying the
	// nonce table the run exists to produce — and the table is what makes a
	// failing verdict interpretable. Nothing here depends on where the gated
	// row sits; that is the point of the field.
	for _, tc := range cases {
		code, raw, err := dsCall("/GetQuote", map[string]string{"report_data": tc.hex})
		if err != nil {
			t.Logf("ERROR %s: %v", tc.name, err)
			if tc.gate {
				t.Errorf("VERDICT UNRESOLVED: the 64-byte case did not complete (%v), so "+
					"the aux-binding gate is still open. Re-run.", err)
			}
			continue
		}
		if code != http.StatusOK {
			t.Logf("REJECTED %s -> %d: %s", tc.name, code, strings.TrimSpace(string(raw)))
			if tc.gate {
				t.Errorf("VERDICT: /GetQuote REFUSES a 64-byte report_data (%d: %s) — it "+
					"accepts <=32 only. This is FATAL to the aux-binding "+
					"design.", code, strings.TrimSpace(string(raw)))
			}
			continue
		}
		var q dsQuoteResp
		if err := json.Unmarshal(raw, &q); err != nil {
			t.Logf("ACCEPTED %s but response did not decode: %v", tc.name, err)
			if tc.gate {
				t.Errorf("VERDICT UNRESOLVED: the 64-byte case was accepted but its "+
					"response did not decode: %v", err)
			}
			continue
		}
		t.Logf("ACCEPTED %s -> echoed report_data %s", tc.name, q.ReportData)
		if tc.gate {
			dsAssertFullWidthEcho(t, q.Quote, tc.sent)
		}
	}
	t.Log("NOTE: every row but the 64-byte one reports rather than asserts — the accepted " +
		"shape is the finding. Record the whole table and the " +
		"accepted-shape summary. The 64-byte row ASSERTS, " +
		"because the aux-binding design is gated on it.")
}

// dsEvent is one entry of the guest agent's event log. dstack extends each
// event's digest into the RTMR named by imr.
type dsEvent struct {
	IMR          uint32 `json:"imr"`
	EventType    uint32 `json:"event_type"`
	Digest       string `json:"digest"`
	Event        string `json:"event"`
	EventPayload string `json:"event_payload"`
}

func TestDS_RTMR3Replay(t *testing.T) {
	info, _ := dsFetchInfo(t)
	q, _ := dsFetchQuote(t, dsBindingReportData())

	if q.EventLog == "" {
		t.Fatal("event_log is EMPTY — without it nobody can recompute RTMR3 from " +
			"published inputs, which is exactly the property the platform assessment " +
			"credits this platform with")
	}
	t.Logf("=== BEGIN DS_EVENT_LOG ===\n%s\n=== END DS_EVENT_LOG ===", q.EventLog)

	var events []dsEvent
	if err := json.Unmarshal([]byte(q.EventLog), &events); err != nil {
		t.Fatalf("event_log is not a JSON array of events: %v", err)
	}
	t.Logf("event log: %d entries", len(events))

	// Does the compose hash actually appear as an RTMR3 event? This is the
	// claim the platform assessment rests on, and it has never been checked.
	composeSeen := false
	for _, e := range events {
		if e.IMR != 3 {
			continue
		}
		t.Logf("RTMR3 event: type=%d event=%q digest=%s payload=%s",
			e.EventType, e.Event, e.Digest, truncate(e.EventPayload, 120))
		if strings.Contains(strings.ToLower(e.Event), "compose") {
			composeSeen = true
			want := strings.TrimPrefix(strings.ToLower(info.ComposeHash), "0x")
			if strings.EqualFold(e.EventPayload, want) || strings.Contains(strings.ToLower(e.EventPayload), want) {
				t.Logf("compose-hash event payload MATCHES /Info compose_hash — the " +
					"workload identity really is measured into RTMR3")
			} else {
				t.Logf("NOTE: compose event payload %q does not obviously contain "+
					"compose_hash %q. Record both; the binding may be indirect.",
					truncate(e.EventPayload, 120), want)
			}
		}
	}
	if !composeSeen {
		t.Error("no RTMR3 event mentioning 'compose' — the platform assessment says " +
			"RTMR3 carries the compose-hash, and this run did not observe that")
	}

	replayed, extends, skipped := dsReplayRTMR3(events)
	t.Logf("RTMR3 (replayed from event log) = %x  [%d runtime events, %d payloads skipped]",
		replayed, extends, skipped)
	if skipped > 0 {
		t.Errorf("%d runtime-event payloads did not decode as hex — the replay is "+
			"computed from a PARTIAL log and its value is meaningless even if it "+
			"happens to match", skipped)
	}
	if extends == 0 {
		t.Fatal("no RTMR3 events were replayed, so the replayed value is just 48 zero " +
			"bytes. A TD that never extended RTMR3 reports 48 zero bytes too, so " +
			"comparing them would report zero == zero as 'the measurement is " +
			"reproducible' — the strongest claim in this probe, from a run that " +
			"computed nothing. Refusing to compare.")
	}

	quote, err := hex.DecodeString(strings.TrimPrefix(q.Quote, "0x"))
	if err != nil {
		t.Fatalf("quote is not hex: %v", err)
	}
	fromQuote, ok := dsRTMR(quote, 3)
	if !ok {
		t.Log("NOTE: could not read RTMR3 out of the quote at the TDX v4 offset, so the " +
			"replay was not compared. The replayed value above is still the finding.")
		return
	}
	// Belt and braces on the zero-extend guard above: an all-zero RTMR3 in the
	// QUOTE means the TD never extended it, so an equality here would be two
	// empty registers agreeing rather than a reproduced measurement.
	if allZero(fromQuote) {
		t.Errorf("RTMR3 in the quote is all zeros — the TD never extended it, so there " +
			"is no measurement to reproduce and this run establishes nothing about " +
			"criterion 3, whatever the replay computed")
		return
	}
	if bytes.Equal(replayed, fromQuote) {
		t.Logf("RTMR3 REPLAY MATCHES the quote after %d extends — a payer's verifier can "+
			"recompute the measurement from the published event log. This is the "+
			"single strongest result this probe can return, and it is what makes "+
			"criterion 3 satisfiable by a third party rather than only by us.", extends)
		return
	}
	t.Errorf("RTMR3 replay MISMATCH\n  replayed: %x\n  in quote: %x\n"+
		"Either the extend construction differs from SHA384(rtmr||digest), or the log "+
		"is partial. Resolve against dstack's calc_rtmr3.py before claiming the "+
		"measurement is recomputable.", replayed, fromQuote)
}

// dstackRuntimeEventType is the event type dstack uses for the runtime events
// extended into RTMR3 (0x08000001). Matching on it — rather than on imr == 3 —
// is what dstack's own verifier does (sdk/go/ratls/ratls.go), and it is the
// correct filter: the boot events in imr 0-2 carry a different digest
// convention entirely.
const dstackRuntimeEventType uint32 = 0x08000001

// dsReplayRTMR3 recomputes RTMR3 from the event log, following dstack's rule
// exactly (sdk/go/ratls/ratls.go verifyRTMR3, matching Rust
// cc_eventlog::runtime_events::replay_events::<Sha384>):
//
//	digest = SHA384( le32(event_type) || ":" || event || ":" || event_payload )
//	rtmr   = SHA384( rtmr || digest )      starting from 48 zero bytes
//
// THE PER-EVENT DIGEST IS COMPUTED, NOT READ. dstack leaves the log's `digest`
// field EMPTY on every runtime event — measured on a live CVM 2026-08-25, where
// all ten imr:3 entries had "digest":"". An implementation that trusts that
// field extends with nothing and lands on a wrong-but-well-formed 48-byte
// value: on that CVM it produced 7e1f442b… where the truth was 1fa4f8ce…, so
// the check reports MISMATCH and the reader concludes the measurement is not
// reproducible. That is a FALSE NEGATIVE on the one claim this probe exists to
// settle, and it is the failure this comment is here to prevent recurring.
//
// event_type is little-endian because TDX CVMs are x86_64 and dstack packs it
// with to_ne_bytes(); the payload is hex in the JSON and hashed as raw bytes.
//
// The extend and skip counts are load-bearing, not diagnostics. An empty or
// wholly-undecodable log replays to 48 zero bytes — and a TD that never
// extended RTMR3 ALSO reports 48 zero bytes in its quote, so comparing them
// would report zero == zero as "the measurement is reproducible" from a run
// that computed nothing. The caller must refuse a zero-extend replay.
// TestDS_ReplayVector pins dsReplayRTMR3 against a REAL event log captured from
// a live Phala CVM (2026-08-25), so the replay is verified on a laptop rather
// than only inside a CVM that costs a deployment cycle to reach.
//
// It exists because the first implementation was wrong in a way no amount of
// local reasoning caught: it read the log's `digest` field, which dstack leaves
// EMPTY on every runtime event, so it extended with nothing and produced
// 7e1f442b… where the truth is 1fa4f8ce…. Nothing failed — the value was a
// well-formed 48-byte hash — and the probe would simply have reported MISMATCH
// and been believed. Only real captured data exposed it.
//
// Runs without a socket, so it is also the one check in this file that is
// meaningful on a workstation:
//
//	go test -tags dstackprobe -run TestDS_ReplayVector ./internal/tee/
func TestDS_ReplayVector(t *testing.T) {
	const (
		eventLogPath = "testdata/ds_event_log.json"
		quotePath    = "testdata/ds_quote_hex.txt"
		wantExtends  = 10
	)

	raw, err := os.ReadFile(eventLogPath)
	if err != nil {
		t.Skipf("NOTE: %s absent, so the replay is UNVERIFIED on this machine. "+
			"Capture one with `dstackprobe.sh save`. Skipping is not a pass.", eventLogPath)
	}
	var events []dsEvent
	if err := json.Unmarshal(raw, &events); err != nil {
		t.Fatalf("decode %s: %v", eventLogPath, err)
	}

	got, extends, skipped := dsReplayRTMR3(events)
	if skipped != 0 {
		t.Errorf("skipped = %d, want 0", skipped)
	}
	// Pins the FILTER as well as the arithmetic. The capture has 30 events and
	// only 10 runtime ones; an implementation that replayed all 30, or that
	// filtered on imr instead of event_type, lands here rather than silently
	// producing a different-but-plausible hash.
	if extends != wantExtends {
		t.Errorf("extends = %d, want %d — the event-type filter is wrong", extends, wantExtends)
	}

	// The real anchor: the quote from the SAME capture. Pinning against a
	// hard-coded expected hash would only prove this code still agrees with
	// itself — a self-referential constant, which is exactly how the first
	// (wrong) implementation would have looked "verified". Comparing against
	// hardware-signed RTMR3 is the assertion that can actually fail.
	qhex, err := os.ReadFile(quotePath)
	if err != nil {
		t.Fatalf("%s absent — the replay is only meaningful against the quote from "+
			"the same capture. Re-run `dstackprobe.sh save`.", quotePath)
	}
	quote, err := hex.DecodeString(strings.TrimSpace(string(qhex)))
	if err != nil {
		t.Fatalf("decode %s: %v", quotePath, err)
	}
	fromQuote, ok := dsRTMR(quote, 3)
	if !ok {
		t.Fatalf("quote is %d bytes — too short to hold RTMR3 at the TDX v4 offset", len(quote))
	}
	if !bytes.Equal(got, fromQuote) {
		t.Errorf("RTMR3 replay does not match the quote\n replayed: %x\n in quote: %x", got, fromQuote)
	}

	// The key-binding channel, from the same capture: our 32-byte ReportData
	// landed at the standard TDX v4 REPORTDATA offset, zero-padded to 64. That
	// is what lets a proxy recompute the binding, so pin it here rather than
	// only observing it inside a CVM.
	want := ReportData("age1probeplaceholderrecipientvalue000000000000000000", 42)
	const reportDataOffset = 568
	if len(quote) < reportDataOffset+64 {
		t.Fatalf("quote too short for REPORTDATA")
	}
	rd := quote[reportDataOffset : reportDataOffset+64]
	if !bytes.Equal(rd[:32], want) {
		t.Errorf("REPORTDATA[0:32]\n got: %x\nwant: %x", rd[:32], want)
	}
	if !allZero(rd[32:]) {
		t.Errorf("REPORTDATA[32:64] = %x, want zero padding", rd[32:])
	}
}

// TestDS_ComposeHashVector is the laptop-runnable half of checks 2 and 14: it
// pins the compose_hash CONSTRUCTION and the backdoor detector against the
// committed capture, so neither depends on someone having a live CVM.
//
// The construction matters beyond this file. A verifier that is handed the
// app-compose preimage and reads fields out of it is trusting a self-report
// unless it first confirms the preimage hashes to the measurement — so
// sha256(app_compose) == compose_hash is the single load-bearing equality
// underneath any content check, in any language.
//
// The detector half is the reason the capture is worth keeping unredacted: it
// carries DSTACK_AUTHORIZED_KEYS, so it is a POSITIVE fixture. Asserting the
// detector fires on it is what distinguishes a working detector from one that
// returns nothing on every input — which a clean-input test cannot do.
func TestDS_ComposeHashVector(t *testing.T) {
	const infoPath = "testdata/ds_info.json"

	raw, err := os.ReadFile(infoPath)
	if err != nil {
		t.Skipf("NOTE: %s absent, so the compose_hash construction is UNVERIFIED on "+
			"this machine. Capture one with `dstackprobe.sh save`. Skipping is not "+
			"a pass.", infoPath)
	}
	var info dsInfo
	if err := json.Unmarshal(raw, &info); err != nil {
		t.Fatalf("decode %s: %v", infoPath, err)
	}
	var tcb struct {
		AppCompose  string `json:"app_compose"`
		ComposeHash string `json:"compose_hash"`
	}
	if err := json.Unmarshal([]byte(info.TCBInfo), &tcb); err != nil {
		t.Fatalf("decode tcb_info: %v", err)
	}

	// Both guards are the anti-vacuity pair this whole family of checks needs:
	// an empty preimage still hashes to a well-formed digest, and an empty
	// expected value would compare equal to a missing one.
	if strings.TrimSpace(tcb.AppCompose) == "" {
		t.Fatal("capture carries no tcb_info.app_compose — nothing to verify against")
	}
	if strings.TrimSpace(info.ComposeHash) == "" {
		t.Fatal("capture carries no compose_hash — the comparison would be vacuous")
	}

	sum := sha256.Sum256([]byte(tcb.AppCompose))
	got := hex.EncodeToString(sum[:])
	want := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(info.ComposeHash)), "0x")
	if got != want {
		t.Errorf("sha256(app_compose)\n got: %s\nwant: %s", got, want)
	}
	// tcb_info repeats compose_hash alongside the preimage. Pinned because the
	// two disagreeing would mean the agent is reporting a measurement for
	// something other than the compose it published.
	if h := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(tcb.ComposeHash)), "0x"); h != "" && h != want {
		t.Errorf("tcb_info.compose_hash=%s disagrees with /Info compose_hash=%s", h, want)
	}

	var parsed dsAppCompose
	if err := json.Unmarshal([]byte(tcb.AppCompose), &parsed); err != nil {
		t.Fatalf("decode app_compose: %v", err)
	}
	if parsed.DockerCompose == "" {
		t.Error("app_compose carries no docker_compose_file — the field a content " +
			"check reads the image digest out of")
	}

	// The capture predates --no-dev-os, so the detector MUST fire on it. An
	// assertion in this direction cannot pass by doing nothing.
	found := dsBackdoorEnvsIn(parsed.AllowedEnvs)
	if len(found) == 0 {
		t.Errorf("dsBackdoorEnvsIn found nothing in allowed_envs=%v, but this capture "+
			"was taken before --no-dev-os and carries DSTACK_AUTHORIZED_KEYS. Either "+
			"the detector broke or the capture was replaced — if the latter, keep a "+
			"positive fixture, since a detector with only clean inputs is untested.",
			parsed.AllowedEnvs)
	} else {
		t.Logf("detector fired on the capture as expected: %v", found)
	}
	if len(dsBackdoorEnvsIn(nil)) != 0 {
		t.Error("dsBackdoorEnvsIn(nil) found something — the detector reports on an " +
			"empty list")
	}
}

func dsReplayRTMR3(events []dsEvent) (value []byte, extends, skipped int) {
	acc := make([]byte, 48)
	for _, e := range events {
		if e.EventType != dstackRuntimeEventType {
			continue
		}
		payload, err := hex.DecodeString(strings.TrimPrefix(e.EventPayload, "0x"))
		if err != nil {
			// Counted, never silently dropped: a partial replay produces a
			// wrong-but-plausible 48-byte value indistinguishable from a
			// correct one.
			skipped++
			continue
		}
		var et [4]byte
		binary.LittleEndian.PutUint32(et[:], e.EventType)

		dh := sha512.New384()
		dh.Write(et[:])
		dh.Write([]byte(":"))
		dh.Write([]byte(e.Event))
		dh.Write([]byte(":"))
		dh.Write(payload)

		h := sha512.New384()
		h.Write(acc)
		h.Write(dh.Sum(nil))
		acc = h.Sum(nil)
		extends++
	}
	return acc, extends, skipped
}

// dsRTMR extracts RTMR[n] using the TDX v4 quote layout: a 48-byte header
// followed by the TD report body, whose RTMR0 begins at body offset 328 and
// each RTMR is 48 bytes.
func dsRTMR(quote []byte, n int) ([]byte, bool) {
	const bodyStart, rtmr0 = 48, 328
	off := bodyStart + rtmr0 + n*48
	if n < 0 || n > 3 || len(quote) < off+48 {
		return nil, false
	}
	return quote[off : off+48], true
}

// dsMRTD extracts MRTD (the CVM's initial-measurement register) at body
// offset 136 in the same layout.
func dsMRTD(quote []byte) ([]byte, bool) {
	const off = 48 + 136
	if len(quote) < off+48 {
		return nil, false
	}
	return quote[off : off+48], true
}

// ---------------------------------------------------------------------------
// Check 7 — the GPU axis, which is a SEPARATE call here
// ---------------------------------------------------------------------------

func TestDS_GPU(t *testing.T) {
	expectGPU := *dsExpectGPU || os.Getenv("ZS_DS_EXPECT_GPU") != ""

	// nvidia-smi is REPORTED, never gating. This container reserves no GPU
	// device, so the call is expected to miss; on a GPU run the dsgpucc service
	// reserves the device and answers the CC-mode question instead.
	if out, err := exec.Command("nvidia-smi", "conf-compute", "-f").CombinedOutput(); err != nil {
		where := ""
		if expectGPU {
			where = " The CC-mode answer is in the dsgpucc log (dstackprobe.sh gpucclogs)."
		}
		t.Logf("NOTE: nvidia-smi unavailable here (%v) — expected: this container has no GPU "+
			"device.%s", err, where)
	} else {
		t.Logf("nvidia-smi conf-compute -f: %s", bytes.TrimSpace(out))
	}

	// A 32-byte nonce, hex-encoded, passed to the GPU verbatim. Note this is a
	// DIFFERENT width and a different call from the CPU quote's report_data —
	// which is the structural point: on this platform CPU and GPU evidence are
	// two artifacts, so the node's bundle needs a GPU block rather than a
	// second mode string.
	nonce := sha256.Sum256([]byte("zerosignal-dstack-probe-gpu-nonce"))
	code, raw, err := dsCall("/v1/AttestGpu", map[string]string{
		"nonce": hex.EncodeToString(nonce[:]),
	})
	if err != nil {
		t.Fatalf("POST /v1/AttestGpu: %v", err)
	}
	t.Logf("POST /v1/AttestGpu -> %d", code)

	// 501 is what the API documents for an image without GPU attestation, but a
	// 404 means the same thing on an agent that predates /v1/AttestGpu — and
	// measured 2026-08-25 on tdx.small, a CPU CVM answers with one of these
	// rather than 501 specifically. Treating only 501 as the CPU-only answer
	// turned a correct platform response into a test failure.
	//
	// Either way the POINT survives, and it is the structural one: a caller can
	// tell a CPU CVM from a GPU CVM from the status alone, without trusting a
	// self-reported mode string. Contrast Confidential Space, where GPU claims
	// ride the same JWT as everything else and their absence is ambiguous. That
	// is the measured basis for putting GPU in an evidence block rather than in
	// a second tee.mode string.
	if code == http.StatusNotImplemented || code == http.StatusNotFound {
		if expectGPU {
			// MEASURED 2026-09-01 on Phala h200.small / dstack-nvidia-dev-0.5.9:
			// a 404 here is NOT "this CVM has no GPU". The GPU was present and
			// serving — Kronk installed its cuda bundle and completed a real
			// completion in the sibling container on the same run. The endpoint
			// is simply absent from this agent, and structurally so:
			// /v1/AttestGpu belongs to the `dstack.guest.v1` surface, which
			// dstack's own CHANGELOG says shipped in NO 0.5.x release ("both
			// unversioned surfaces are closed at exactly v0.5.11 … AttestGpu
			// and Attest's GPU-evidence field … are v1 features now"). Phala's
			// GPU line is 0.5.9, so the whole /v1 namespace 404s here —
			// /v1/Version does too, which is the cheap corroboration.
			//
			// So this stays an ERROR (the run asked for GPU evidence and got
			// none) but must not blame the hardware, and it must NOT return:
			// the boot-time path below is the other half of the answer, and on
			// a platform where the on-demand call is missing it is the only
			// half left to ask for.
			t.Errorf("%d on a run that was told to expect GPU evidence. Distinguish TWO "+
				"causes before concluding anything: (a) this agent has no /v1 surface at "+
				"all — check the /v1/Version result from check 1, and if that 404s too "+
				"then AttestGpu is absent by VERSION, not by hardware; (b) a 501 with a "+
				"live /v1 surface, which is the real 'this image has no GPU attestation'. "+
				"body: %s", code, dsSnippet(raw))
		} else {
			t.Logf("%d, the expected CPU-only answer. RECORD WHICH: 501 is 'this image has "+
				"no GPU attestation', 404 is 'this agent has no such endpoint'. Both let a "+
				"verifier distinguish a CPU CVM from a GPU CVM at the API level, but only "+
				"the first is a stable contract to build a provider against.", code)
		}
		dsAttestBoottimeGPU(t)
		return
	}

	if code != http.StatusOK {
		t.Errorf("unexpected status %d (expected 200 with evidence, or 501/404 on a "+
			"CPU-only CVM): %s", code, strings.TrimSpace(string(raw)))
		return
	}
	t.Logf("=== BEGIN DS_GPU_EVIDENCE ===\n%s\n=== END DS_GPU_EVIDENCE ===", raw)
	if !expectGPU {
		t.Log("NOTE: GPU evidence returned on a run that did not expect it — record " +
			"this, the CPU/GPU split may be less clean than assumed.")
	}

	dsAttestBoottimeGPU(t)
}

// dsAttestBoottimeGPU asks for the OTHER GPU artifact: the evidence written at
// boot, which rides /v1/Attest and is NOT bound to report_data (it is
// digest-matched against the event log's `gpu-attestation` entry), so a
// provider wanting a nonce-bound GPU claim must use AttestGpu.
//
// It runs on BOTH branches of check 7, including the 404/501 one, because the
// two calls fail independently in principle — and separating them is what
// turned an ambiguous 404 into a platform verdict on 2026-09-01. Here both were
// absent, and the event log settled why: the RTMR3 replay carried 10 events and
// none of them was `gpu-attestation`, so on this image the boot-time record is
// not merely unserved, it is never written. That is a stronger and cheaper
// result than the RPC alone, since the event log is already published.
func dsAttestBoottimeGPU(t *testing.T) {
	t.Helper()
	code, raw, err := dsCall("/v1/Attest", map[string]any{
		"report_data":                   hex.EncodeToString(dsBindingReportData()),
		"include_boottime_gpu_evidence": true,
	})
	if err != nil {
		t.Logf("NOTE: POST /v1/Attest failed: %v", err)
		return
	}
	t.Logf("POST /v1/Attest (include_boottime_gpu_evidence) -> %d (%d bytes)", code, len(raw))
	switch {
	case code == http.StatusOK:
		t.Logf("=== BEGIN DS_ATTEST ===\n%s\n=== END DS_ATTEST ===", raw)
	case code == http.StatusNotFound:
		t.Log("DS_GPU boottime=ABSENT — /v1/Attest 404s as well, so BOTH GPU evidence " +
			"paths are missing together. Cross-check the RTMR3 event log from check 6: " +
			"if it carries no `gpu-attestation` event either, this image writes no " +
			"boot-time GPU record at all and the gap is the agent VERSION, not the run.")
	default:
		t.Logf("DS_GPU boottime=HTTP%d body=%s", code, dsSnippet(raw))
	}
}

// ---------------------------------------------------------------------------
// Check 8 — KMS abstinence
// ---------------------------------------------------------------------------

func TestDS_KMSAbstinence(t *testing.T) {
	// dstack's KMS releases keys against the
	// measurement, which would put Phala in the trust set for key release. We
	// deliberately do not need it — mandatory forward secrecy already mints the
	// ephemeral recipient in-CVM and never persists it. This check records what
	// declining costs, so nobody later "simplifies" toward the platform KMS
	// without knowing what they are trading away.
	code, raw, err := dsCall("/GetKey", map[string]string{
		"path":    "zerosignal/probe",
		"purpose": "probe",
	})
	if err != nil {
		t.Logf("NOTE: /GetKey unreachable (%v) — nothing to decline.", err)
		return
	}
	switch code {
	case http.StatusOK:
		// Deliberately does not log the key material.
		t.Logf("/GetKey is AVAILABLE (%d, %d-byte response) and we deliberately do not "+
			"use it. Keeping the node off this API is what keeps Phala out of the "+
			"trust set for key release; every other check in this run passed without "+
			"it.", code, len(raw))
	default:
		t.Logf("/GetKey -> %d: %s (we do not use it either way)",
			code, strings.TrimSpace(string(raw)))
	}
}

// ---------------------------------------------------------------------------
// Check 10 — runtime environment
// ---------------------------------------------------------------------------

func TestDS_Environment(t *testing.T) {
	t.Logf("uid=%d euid=%d gid=%d pid=%d", os.Getuid(), os.Geteuid(), os.Getgid(), os.Getpid())
	if os.Getuid() == 0 {
		t.Error("running as root. The probe image sets USER 1000:1000 precisely to " +
			"settle GCP open question 2, which two csprobe runs left untested — so " +
			"root here means either the image lost its USER directive or dstack " +
			"overrode it. A real node image must not run as root.")
	} else {
		t.Logf("running as a numeric non-root UID — a real node image can do the same " +
			"here, which is more than was ever established on Confidential Space")
	}

	// On Confidential Space every one of these was ABSENT and the workload's
	// only interface was the launcher socket. If any is present here the
	// workload can reach hardware directly, which is a materially different
	// (and stronger) evidence story.
	for _, dev := range []string{"/dev/tdx_guest", "/dev/tpm0", "/dev/tpmrm0"} {
		if _, err := os.Stat(dev); err == nil {
			t.Logf("%s EXISTS — the workload may be able to mint evidence without the "+
				"guest agent at all. Record it; that is a real divergence from "+
				"Confidential Space, where all of these were absent.", dev)
		} else {
			t.Logf("%s absent (%v)", dev, err)
		}
	}

	f, err := os.CreateTemp("", "ds-probe-*")
	if err != nil {
		t.Errorf("no writable temp dir: %v — the node needs one for settlement state", err)
	} else {
		name := f.Name()
		_ = f.Close()
		_ = os.Remove(name)
		t.Logf("writable temp dir OK (%s)", name)
	}
}

// ---------------------------------------------------------------------------
// Check 11 — volume persistence across a CVM restart
// ---------------------------------------------------------------------------

// dsStatePath is the mounted volume the compose declares. Whether a write here
// survives a stop/start decides if zs.settlement_db_path AND
// server.tls.acme.cache_dir can be durable — GCP open question 1, which
// csprobe's TestCS_Persistence now asks there too, expecting the opposite
// answer (tee-mount is tmpfs-only and a VM restart re-keys the disk).
const dsStatePath = "/data/ds-probe-persistence.txt"

func TestDS_VolumePersistence(t *testing.T) {
	prior, err := os.ReadFile(dsStatePath)
	switch {
	case err == nil:
		t.Logf("PERSISTENCE CONFIRMED — found a prior marker: %s", strings.TrimSpace(string(prior)))
		t.Log("A named volume survives a CVM restart here, so zs.settlement_db_path and " +
			"server.tls.acme.cache_dir can both be durable. That is GCP open question 1, " +
			"where the answer is no — which is why a node there runs stateless with TLS " +
			"terminated outside the CVM.")
	case os.IsNotExist(err):
		t.Log("NOTE: no prior marker. This is the FIRST boot — writing one now. " +
			"Restart the CVM and re-read the logs; only the second boot answers this " +
			"check. A single run cannot.")
	default:
		t.Errorf("read %s: %v — is the volume mounted? The compose must declare it.", dsStatePath, err)
		return
	}

	marker := fmt.Sprintf("written pid=%d\n", os.Getpid())
	if err := os.WriteFile(dsStatePath, []byte(marker), 0o600); err != nil {
		t.Errorf("write %s: %v — the node needs a writable persistent path for the "+
			"settlement DB and the evidence cache", dsStatePath, err)
	}
}

// ---------------------------------------------------------------------------
// Check 1 (process model) — fork/exec, for llm.provider=local
// ---------------------------------------------------------------------------

func TestDS_ForkExec(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, self)
	cmd.Env = append(os.Environ(), dsChildEnv+"=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("fork/exec of a child process FAILED: %v\noutput: %s\n"+
			"llm.provider=local spawns llama-server exactly this way "+
			"(exec.CommandContext, internal/llm/local_supervisor.go), so a sealed-local "+
			"node could not serve inference here.", err, out)
	}
	t.Logf("child ran and was reaped: %s", bytes.TrimSpace(out))

	long := exec.Command(self)
	long.Env = append(os.Environ(), dsChildEnv+"=1", dsChildEnv+"_SLEEP=1")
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
// Check 16 — a SECOND compose service sharing this container's network namespace
// ---------------------------------------------------------------------------

// This is the one platform fact the GPU rung's deployment shape turns on, and
// it cannot be answered from Phala's documentation.
//
// WHAT IS BEING DECIDED. On Confidential Space a workload gets exactly ONE
// container, so an in-image inference engine must be a supervised child or a
// linked library — and the library form takes the whole node down with any
// segfault in native llama.cpp. dstack's workload is plain docker compose and
// the document is hashed verbatim into RTMR3, so a second service pinned by
// digest is measured exactly as the node is: same "the reporter is inside the
// measurement" property, with the engine still in its own process. That makes
// the sidecar strictly better here — IF the two containers can talk over
// loopback.
//
// WHY LOOPBACK SPECIFICALLY, rather than the compose network. Two reasons, and
// the second is the load-bearing one. `tee.dataflow: sealed_local` currently
// demands `llm.provider=local` (config.validateTEE), and the predicate meant to
// replace it is "the engine binary is covered by the measurement and reachable
// only over loopback" — a service-name URL satisfies neither half by
// inspection. And every OTHER in-CVM engine the node already supports is
// reached at 127.0.0.1, so a shared namespace keeps ONE rule rather than
// forking it per platform.
//
// WHAT A FAILURE MEANS. Not that the sidecar shape is dead — it means the URL
// is a service name and the config gate has to be widened to something the node
// VERIFIES rather than declares (it holds the measured app_compose already, so
// "the engine URL names a service in the measured document" is checkable). It
// does mean that widening is on the critical path rather than optional.
//
// This check is deliberately NOT the whole answer. Two things it cannot see
// from inside the container, both in the runbook: that the engine's port is
// unpublished at the gateway, and that compose_hash still verifies with two
// services — the latter is free, because TestDS_RTMR3Replay runs against
// exactly this compose.
const (
	// Kronk's own default bind, so the experiment uses the port a
	// real deployment would. NOT 9090: that is the probe's own listener and the
	// only port the compose publishes, so an engine answering there would prove
	// nothing about a second container.
	dsSidecarProbeAddr = "127.0.0.1:11435"

	// The compose service name, used only for the DNS half below.
	dsSidecarService = "dsengine"
)

func TestDS_SidecarLoopback(t *testing.T) {
	// Engine mode replaces the stand-in with a REAL engine, which answers its own
	// thing on 11435 and not dsSidecarBody. Standing down here rather than
	// loosening the body match: the token is the entire discriminator between "a
	// second container answered" and "the probe answered itself", and a check
	// that accepts any response on that port would still pass with the sidecar
	// deleted. Check 17 proves the same namespace property more strongly, since
	// nothing but a second container can serve an inference API.
	if dsEngineModelSet() {
		t.Skip("engine run — TestDS_Engine covers the loopback property against the " +
			"real engine; the stand-in this check discriminates on is not deployed.")
	}
	if !*dsExpectSidecar && os.Getenv("ZS_DS_EXPECT_SIDECAR") == "" {
		t.Skip("not the two-service run — deploy the compose with its dsengine service " +
			"and set ZS_DS_EXPECT_SIDECAR=1. Without the flag this check would pass by " +
			"not looking, which is the one outcome worse than failing.")
	}

	client := &http.Client{Timeout: 5 * time.Second}
	url := "http://" + dsSidecarProbeAddr + "/"

	// Compose orders the NAMESPACE (the sidecar cannot start before the
	// container whose netns it joins) but not the LISTENER, so early attempts
	// legitimately refuse. 90s is far past a Go binary's start and well inside
	// the serve window; a shorter budget would report a scheduling delay as a
	// platform verdict.
	var body string
	var lastErr error
	deadline := time.Now().Add(90 * time.Second)
	for {
		resp, err := client.Get(url)
		if err == nil {
			b, rerr := io.ReadAll(io.LimitReader(resp.Body, dsMaxBody))
			_ = resp.Body.Close()
			if rerr == nil {
				body, lastErr = strings.TrimSpace(string(b)), nil
				break
			}
			err = rerr
		}
		lastErr = err
		if time.Now().After(deadline) {
			break
		}
		time.Sleep(2 * time.Second)
	}

	switch {
	case lastErr != nil:
		t.Errorf("DS_SIDECAR loopback=NO addr=%s err=%v", dsSidecarProbeAddr, lastErr)
		t.Error("A second compose service did NOT reach this container's loopback. " +
			"Either the platform rejected `network_mode: \"service:dstackprobe\"`, or it " +
			"accepted it and gave the service its own namespace anyway. Check the CVM's " +
			"own `docker compose ps` before concluding — a sidecar that failed to START " +
			"produces this exact symptom and means nothing about namespaces.")
	case !strings.Contains(body, dsSidecarBody):
		// Something answered, and it was not the stand-in. Worth failing loudly
		// rather than accepting: a proxy or the platform's own gateway
		// answering on that port would otherwise read as a pass.
		t.Errorf("DS_SIDECAR loopback=UNEXPECTED addr=%s body=%q want a response containing %q",
			dsSidecarProbeAddr, body, dsSidecarBody)
	default:
		t.Logf("DS_SIDECAR loopback=YES addr=%s body=%q", dsSidecarProbeAddr, body)
		t.Log("A second compose service shares this container's network namespace, so an " +
			"in-CVM engine can be its own process AND be reached at 127.0.0.1 — the node's " +
			"existing in-CVM engine rule holds unchanged, and the GPU rung does not need " +
			"in-process inference on this platform.")
	}

	// Evidence, not an assertion. Under `network_mode: service:` the second
	// container joins no network of its own, so its service name should have no
	// DNS record — which is precisely why the node's base_url has to be the
	// loopback address rather than the name. Recording which it is stops the
	// next reader from guessing.
	dnsURL := "http://" + dsSidecarService + ":11435/"
	if resp, err := client.Get(dnsURL); err != nil {
		t.Logf("DS_SIDECAR dns=NO url=%s err=%v (expected: a service in another "+
			"container's netns has no address of its own)", dnsURL, err)
	} else {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, dsMaxBody))
		_ = resp.Body.Close()
		t.Logf("DS_SIDECAR dns=YES url=%s body=%q — record this: it means compose DNS "+
			"still resolves the service, so a base_url could name it. The loopback "+
			"verdict above is still the one the config gate should key on.",
			dnsURL, strings.TrimSpace(string(b)))
	}
}

// ---------------------------------------------------------------------------
// Check 17 — a REAL engine on the GPU, and the weights digest it reports
// ---------------------------------------------------------------------------

// WHAT IS BEING DECIDED, and why it is not just "did inference work".
//
// The GPU rung's design argues that attestation
// UPGRADES a self-reported field from claim to evidence: proto/SPEC.md forbids
// promoting a candidate on `weights_digest_trust` / `weights_registry_match`
// because both are node-authored and rewarding them favours the boldest claim
// rather than the truest one — and that reasoning stops applying inside a TEE,
// where the code that produced the claim is itself measured. The whole GPU rung
// rests on that sentence, and it has never been tested end to end.
//
// This check is the test. It requires FOUR things to hold at once, and the
// fourth is the one nothing else in this suite can see:
//
//  1. the device reached the container (open question 7's second half — a
//     `deploy.resources.reservations.devices` block, no `runtime: nvidia`);
//  2. an engine in its OWN process, with its own image digest in the measured
//     document, is reachable at 127.0.0.1 and only there;
//  3. it loaded the model on that GPU and served a completion;
//  4. it reports a VERIFIED content digest for the weights it loaded.
//
// Miss (4) and the rung is just "inference in a TEE", which is rung 2 with
// better hardware. It is the digest, produced by a measured reporter, that
// makes the weights part of what a payer can check.
//
// WHY IT SKIPS RATHER THAN FAILS WITHOUT A MODEL. The GPU compose is worth
// deploying for the attestation half alone (checks 2b, 7, RTMR3 replay on the
// nvidia OS image), and those answers cost minutes while a first weights pull
// costs tens of them. Skipping keeps the cheap run available. The cost is the
// familiar one — an unset variable reads as a pass — so dstackprobe.sh writes
// ZS_DS_ENGINE_MODEL only on a GPU run and the runbook names it in the Stage B
// command line.
const (
	// Kronk's own HEALTHCHECK target (zarf/docker/kronk/Dockerfile), so waiting
	// on it waits on exactly what the image considers ready.
	dsEngineLivePath = "/liveness"
)

// dsEngineBaseURL is the API ROOT, not the host: Kronk hangs /kronk/* off the
// same root as /chat/completions, which is exactly why the node's KronkProvider
// uses BaseURL-relative gets. Dialing the host root would 404 the two endpoints
// this check exists for and read as "Kronk doesn't have them".
func dsEngineBaseURL() string {
	addr := strings.TrimSpace(*dsEngineAddr)
	if addr == "" || addr == dsSidecarProbeAddr {
		if env := strings.TrimSpace(os.Getenv("ZS_DS_ENGINE_ADDR")); env != "" {
			addr = env
		}
	}
	if addr == "" {
		addr = dsSidecarProbeAddr
	}
	return "http://" + addr + "/v1"
}

// dsEngineModelSet reports whether this is an engine run. Flag first, env
// second, matching every other knob in this file — the flag exists for a local
// rehearsal, the env for a deployed CVM that cannot take arguments.
func dsEngineModelSet() bool { return dsEngineModelID() != "" }

func dsEngineModelID() string {
	if v := strings.TrimSpace(*dsEngineModel); v != "" {
		return v
	}
	return strings.TrimSpace(os.Getenv("ZS_DS_ENGINE_MODEL"))
}

// dsEngineModelIDs splits the configured value on commas.
//
// A LIST rather than a single id because a GPU run has two distinct questions
// and one engine to ask them of: a single-file model answers the weights-digest
// claim, and a split one is the only way to see what Kronk reports for a
// multi-part set. Commas because this arrives through a compose environment
// variable, where a repeated key is not available and a JSON array would need
// quoting rules the env file does not have.
//
// An entry may be a Kronk catalog id (`<org>/<file stem>`) OR a full
// HuggingFace URL — Kronk's pull handler dispatches on `isURL`, and the catalog
// carries nothing above ~37GB, so a URL is the only way to reach a model that
// actually uses an H200.
func dsEngineModelIDs() []dsEngineModelRef {
	var out []dsEngineModelRef
	for _, part := range strings.Split(dsEngineModelID(), ",") {
		p := strings.TrimSpace(part)
		if p == "" {
			continue
		}
		out = append(out, dsEngineModelRef{Source: p, ID: dsServedIDFor(p)})
	}
	return out
}

// dsEngineModelRef pairs what we ask Kronk to PULL with what we expect it to
// SERVE. The two differ whenever the source is a URL: /v1/models lists a
// catalog-shaped id, never the URL that produced it, so a check that looked
// the URL up in that list would report every URL-pulled model as absent.
type dsEngineModelRef struct {
	Source string // catalog id or full HuggingFace URL — what /pull receives
	ID     string // what /v1/models is expected to list
}

// dsServedIDFor derives the id Kronk is expected to serve a URL-pulled model
// under: `<org>/<file stem>`, mirroring Kronk's own catalog key.
//
// It is a DERIVATION, not a lookup, so it can be wrong — the part-suffix strip
// in particular is inferred from the catalog's shape rather than observed. That
// is survivable by design: a miss surfaces as `models=ABSENT` with the engine's
// actual id list printed beside it, which names the correct value outright. A
// non-URL source is returned unchanged, since it is already an id.
func dsServedIDFor(source string) string {
	if !strings.HasPrefix(source, "http://") && !strings.HasPrefix(source, "https://") {
		return source
	}
	u, err := url.Parse(source)
	if err != nil {
		return source
	}
	segs := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(segs) < 2 {
		return source
	}
	org := segs[0]
	stem := strings.TrimSuffix(segs[len(segs)-1], ".gguf")
	// `…-00001-of-00003` is one file of a set, not a model of its own.
	if m := dsSplitPartSuffix.FindStringIndex(stem); m != nil {
		stem = stem[:m[0]]
	}
	return org + "/" + stem
}

var dsSplitPartSuffix = regexp.MustCompile(`-\d{5}-of-\d{5}$`)

// Pins the derivation above, which is otherwise exercised only on a $4.80/hr
// CVM and whose failure there costs a pull. Pure string work, no socket, so it
// runs anywhere the build tag is set.
func TestDsServedIDFor(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		// Already an id — returned untouched, including the legacy bare stem.
		{"unsloth/Qwen3-0.6B-Q8_0", "unsloth/Qwen3-0.6B-Q8_0"},
		{"Qwen3-0.6B-Q8_0", "Qwen3-0.6B-Q8_0"},
		// Single-file URL: org from the first path segment, stem from the file.
		{
			"https://huggingface.co/unsloth/Laguna-S-2.1-GGUF/resolve/main/Laguna-S-2.1-UD-IQ3_S.gguf",
			"unsloth/Laguna-S-2.1-UD-IQ3_S",
		},
		// One part of a split set collapses to the SET's id — a part is a file,
		// not a model, and Kronk serves the set under one name.
		{
			"https://huggingface.co/unsloth/Laguna-S-2.1-GGUF/resolve/main/UD-Q4_K_XL/Laguna-S-2.1-UD-Q4_K_XL-00001-of-00003.gguf",
			"unsloth/Laguna-S-2.1-UD-Q4_K_XL",
		},
		// A stem that merely CONTAINS digits must not be trimmed — the suffix is
		// anchored, so `Qwen3-0.6B` and `2.1` survive intact above and here.
		{
			"https://huggingface.co/unsloth/X-GGUF/resolve/main/model-00001-of-3.gguf",
			"unsloth/model-00001-of-3",
		},
	} {
		if got := dsServedIDFor(tc.in); got != tc.want {
			t.Errorf("dsServedIDFor(%q)\n got %q\nwant %q", tc.in, got, tc.want)
		}
	}
}

// dsEngineCall issues one request to the engine. Separate from dsCall because
// that one dials the guest-agent UNIX socket; this is ordinary TCP over the
// shared network namespace, which is itself the property under test.
func dsEngineCall(method, path string, body any, timeout time.Duration) (int, []byte, error) {
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, dsEngineBaseURL()+path, rdr)
	if err != nil {
		return 0, nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := (&http.Client{Timeout: timeout}).Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	// READ ONE BYTE PAST THE CAP so truncation is DETECTABLE. io.LimitReader
	// reports the cap as a clean io.EOF, so io.ReadAll returns no error and a
	// truncated body is indistinguishable from a complete one. That is fatal on
	// exactly one caller: the pull is a progress STREAM whose verdict lives in
	// its terminal line, so silently losing the tail turns a successful
	// multi-GB pull into `pull=REFUSED` plus a confident, wrong diagnosis of
	// the operator's model id. Reading cap+1 makes the overflow a fact the
	// caller can name instead of one it misattributes.
	b, err := io.ReadAll(io.LimitReader(resp.Body, dsMaxBody+1))
	if err == nil && int64(len(b)) > dsMaxBody {
		return resp.StatusCode, b[:dsMaxBody], errDSBodyTruncated
	}
	return resp.StatusCode, b, err
}

// errDSBodyTruncated marks a response that outgrew dsMaxBody. It is a sentinel
// rather than a formatted error because the pull path must distinguish "the
// engine refused" from "we stopped reading" — those recommend opposite actions.
var errDSBodyTruncated = errors.New("engine response exceeded the probe's read cap")

// dsEngineHasModel reports whether the id is in the engine's OpenAI model list.
//
// /v1/models and not /kronk/models: the node's own liveness signal is the
// OpenAI list (KronkProvider.fetchCatalogs treats a native-list failure as soft
// and the OpenAI one as fatal), so matching that here keeps the probe's verdict
// and the node's in step. Kronk canonicalized ids to `<org>/<stem>` in v1.31.4
// and the node still serves both eras, so compare against the configured id AND
// its suffix — an operator naming a legacy bare stem must not read as absent on
// a modern index.
func dsEngineHasModel(id string) (bool, []string, error) {
	code, body, err := dsEngineCall(http.MethodGet, "/models", nil, 30*time.Second)
	if err != nil {
		return false, nil, err
	}
	if code != http.StatusOK {
		return false, nil, fmt.Errorf("GET /models: http %d: %s", code, dsSnippet(body))
	}
	var resp struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return false, nil, fmt.Errorf("GET /models: %w", err)
	}
	ids := make([]string, 0, len(resp.Data))
	found := false
	for _, m := range resp.Data {
		ids = append(ids, m.ID)
		if m.ID == id || strings.HasSuffix(m.ID, "/"+id) || strings.HasSuffix(id, "/"+m.ID) {
			found = true
		}
	}
	sort.Strings(ids)
	return found, ids, nil
}

// dsEnginePullVerdict reads the terminal status out of Kronk's pull stream.
//
// THE STATUS CODE IS NOT THE VERDICT, and that is not a quirk worth papering
// over — it is the same shape as the in-band streaming errors the node's own
// passthrough has to handle (internal/llm/upstream_error.go). Kronk's pull
// handler streams `data: {"status":…}` progress lines and, on failure, writes
// the error into that same channel and returns web.NewNoResponse() — so the
// response is HTTP 200 with the failure in the body.
//
// Measured 2026-09-01 in the CPU rehearsal: a bad model id produced
// `{"status":"download: resolve \"…\": model not found at provider \"unsloth\""}`
// under a 200, which read as pull=DONE in 0s. The check then failed one step
// later on "model absent after a successful pull" and told the reader it was
// "most likely the v1.31.4 id rename" — a confident diagnosis of the wrong
// subsystem, with the real answer sitting unread in the body. That is the
// expensive failure on a GPU run, where the next thing the reader does is go
// looking at Kronk's index code instead of at their own model id.
func dsEnginePullVerdict(body []byte) (status string, ok bool) {
	for _, line := range strings.Split(string(body), "\n") {
		payload, found := strings.CutPrefix(strings.TrimSpace(line), "data:")
		if !found {
			continue
		}
		var frame struct {
			Status string `json:"status"`
		}
		if json.Unmarshal([]byte(strings.TrimSpace(payload)), &frame) == nil && frame.Status != "" {
			status = frame.Status
		}
	}
	// "downloaded" is the one terminal Kronk writes on success, including the
	// short-circuit where the index already had the file. Anything else — an
	// error, or a stream that ended mid-progress — is not a completed pull.
	return status, status == "downloaded"
}

func dsSnippet(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > 300 {
		return s[:300] + "…"
	}
	return s
}

// dsWaitEngineLive blocks until the engine answers on this container's loopback,
// and fails the test if it never does.
//
// Compose orders the network namespace but not the listener, and Kronk loads its
// native library bundles at startup, so this budget covers a real cold start
// rather than a Go binary's. Shared by checks 17 and 18 because BOTH need the
// engine reachable before their own measurement means anything — and for check
// 18 it is load-bearing rather than convenient: llm.UsageProbeGate only reports
// a stall when the request was ACCEPTED and produced no frame, so probing a
// listener that is not up yet would return a connection error and measure
// nothing.
func dsWaitEngineLive(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Minute)
	// BOTH halves of the last attempt are carried out of the loop. Reporting
	// only `err` printed `err=<nil>` whenever the engine was answering but with
	// a non-200 — the single most informative case, since it means the listener
	// is up and something inside it is refusing, and it reads on the log as
	// though nothing was reachable at all.
	var lastCode int
	var lastErr error
	for {
		code, _, err := dsEngineCall(http.MethodGet, dsEngineLivePath, nil, 10*time.Second)
		lastCode, lastErr = code, err
		if err == nil && code == http.StatusOK {
			t.Logf("DS_ENGINE live=YES addr=%s", dsEngineBaseURL())
			return
		}
		if time.Now().After(deadline) {
			break
		}
		time.Sleep(3 * time.Second)
	}
	t.Errorf("DS_ENGINE live=NO addr=%s last_http=%d err=%v", dsEngineBaseURL(), lastCode, lastErr)
	t.Fatal("The engine never answered on this container's loopback. Check the " +
		"engine container's own log before concluding anything about namespaces: " +
		"an image that failed to pull, or a device reservation the host could not " +
		"satisfy, produces this exact symptom and means nothing about networking.")
}

// ---------------------------------------------------------------------------
// Check 18 — the node's OWN boot gate, run against the in-CVM engine
// ---------------------------------------------------------------------------

// dsRetryWatcher is a slog.Handler that records whether UsageProbeGate's retry
// warning fired. The gate's return value says whether the node boots; it does
// NOT say which path got there, and those are different results — a pass on the
// first attempt and a pass on the load retry look identical to the caller.
type dsRetryWatcher struct{ retried bool }

func (h *dsRetryWatcher) Enabled(context.Context, slog.Level) bool { return true }
func (h *dsRetryWatcher) Handle(_ context.Context, r slog.Record) error {
	if strings.Contains(r.Message, "retrying once") {
		h.retried = true
	}
	return nil
}
func (h *dsRetryWatcher) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *dsRetryWatcher) WithGroup(string) slog.Handler      { return h }

// TestDS_UsageProbeGate runs the node's real startup billing gate — the exact
// llm.UsageProbeGate the daemon runs — against the engine in this CVM.
//
// WHY THIS EXISTS AND WHY IT RUNS HERE. The gate grew a load retry because a
// 48GB model measured 4m2.7s to reach VRAM on this hardware (§3d) against a 60s
// budget, and every test of that retry drives a FAKE provider. A fake cannot
// answer the only question that matters: with real weights on a real encrypted
// volume, does the retry fire, and is the second attempt inside the strict
// budget once they are resident? llm's own AGENTS.md makes the same point from
// the other side — a warm server cannot reproduce the cold-start case at all.
//
// IT MUST RUN BEFORE CHECK 17. Go runs tests in source order, and whichever
// check touches the model first pays the load. If TestDS_Engine ran first this
// would measure a warm engine and pass without exercising the retry at all —
// the silent-vacuum shape the whole harness is written against. Keep this
// function ABOVE TestDS_Engine in this file.
//
// It builds a REAL KronkProvider rather than reproducing the request, so provider
// dispatch, the /kronk id shapes and the stream framing are all the daemon's.
func TestDS_UsageProbeGate(t *testing.T) {
	models := dsEngineModelIDs()
	if len(models) == 0 {
		t.Skip("not an engine run — check 18 needs a model the engine already has")
	}
	dsWaitEngineLive(t)

	// LIBS BEFORE THE GATE, because this check now runs first and would
	// otherwise mis-attribute the degraded-engine state. A Kronk that failed to
	// install its llama.cpp bundle answers liveness, lists its models, serves a
	// verified integrity digest, and 500s on every inference — so the gate gets
	// a pre-stream non-2xx, no stall, no retry, and reports "a real node would
	// REFUSE TO BOOT": a claim about the daemon's billing gate for what is a
	// missing native bundle. dsCheckEngineLibs never Fatals and is one 30s GET,
	// so it costs nothing and puts the real cause on the log first.
	dsCheckEngineLibs(t)

	// On a fresh volume the weights are not there yet, and check 17 — which
	// normally does the pull — runs AFTER this one. Asking the gate about a
	// model the engine has never heard of produces a flat rejection reported as
	// "a real node would refuse to boot", which would be a lie about the gate.
	// The download is not the measurement; the disk→VRAM load the gate's own
	// first inference triggers is.
	dsEnsureModelPresent(t, models[0])

	model := models[0].ID
	watcher := &dsRetryWatcher{}
	log := slog.New(watcher)
	provider := llm.NewKronkProvider(
		llm.NewOpenAIPassthrough(dsEngineBaseURL(), "", 0, log), log)

	t.Logf("DS_GATE start model=%s budget=%s load_budget=%s",
		model, llm.UsageProbeTimeout, llm.UsageProbeLoadTimeout)
	start := time.Now()
	// loadsWeights=true is what the daemon passes for `provider: kronk`, and it
	// is the whole subject here: pass false and the retry branch this check
	// exists to observe is unreachable.
	err := llm.UsageProbeGate(t.Context(), provider, model, true, log)
	elapsed := time.Since(start).Round(time.Millisecond)

	if err != nil {
		t.Errorf("DS_GATE result=FAIL wall=%s retried=%v err=%v", elapsed, watcher.retried, err)
		t.Fatal("A real node with this model and this backend would REFUSE TO BOOT. That is the " +
			"whole point of running the gate here rather than trusting a unit test: the fake " +
			"provider cannot fail this way.")
	}

	switch {
	case watcher.retried:
		t.Logf("DS_GATE result=PASS wall=%s retried=YES — the first attempt stalled before any "+
			"frame and the LOAD RETRY carried the boot. This is the case the retry was added "+
			"for, observed on real weights rather than a fake.", elapsed)
	case elapsed > llm.UsageProbeTimeout:
		t.Errorf("DS_GATE result=PASS wall=%s retried=NO but the run exceeded the strict budget "+
			"(%s). Those cannot both be true — the gate derives its attempt deadline from that "+
			"budget, so either the watcher missed the retry warning or the budget is not being "+
			"applied.", elapsed, llm.UsageProbeTimeout)
	default:
		t.Logf("DS_GATE result=PASS wall=%s retried=NO — one attempt, inside the %s budget. The "+
			"engine was already WARM, so this run says nothing about the cold-load path; "+
			"restart the CVM and re-read to exercise it.", elapsed, llm.UsageProbeTimeout)
	}
}

func TestDS_Engine(t *testing.T) {
	models := dsEngineModelIDs()
	if len(models) == 0 {
		t.Skip("not an engine run — set ZS_DS_ENGINE_MODEL to the model the in-CVM " +
			"engine should pull and serve. Deliberately a skip: the GPU compose is " +
			"worth deploying for the attestation half alone, which costs minutes " +
			"where a first weights pull costs tens of them.")
	}

	// (2) The namespace property, proved by something only a second container
	// can serve. dsWaitEngineLive logs the addr.
	dsWaitEngineLive(t)

	// LIVENESS IS NOT READINESS ON THIS ENGINE, and finding that out at
	// inference time costs the GPU window.
	//
	// Measured 2026-09-01 in the CPU rehearsal: Kronk could not install the
	// llama.cpp bundle for its selected runtime, logged
	// `WARNING: unable to install llama.cpp, running in degraded mode` at INFO
	// level, and started anyway. In that state /v1/liveness answers 200,
	// /v1/models lists the model, and /kronk/models/integrity returns a
	// VERIFIED digest — every cheap signal says healthy — while the first
	// /v1/chat/completions nil-derefs inside the FFI call and comes back as an
	// opaque `500 Internal Server Error` with no cause in the body.
	//
	// So check the bundle list, which is the one place the degraded state is
	// legible. Doing it here rather than inferring it from the 500 is the whole
	// point: on the GPU run the same symptom would otherwise be blamed on the
	// device reservation, CC mode, or the model.
	dsCheckEngineLibs(t)

	// (1) Report the device rather than assert on it. The engine container owns
	// the GPU, not this one, so nvidia-smi here says nothing either way —
	// TestDS_GPU answers the attestation half, and the engine's own log says
	// whether it found a device. Recorded so a reader is not left guessing which
	// of the two containers was asked.
	t.Log("DS_ENGINE note=device-visibility-is-in-the-engine-container-log")

	// ONE SUBTEST PER MODEL, because the GPU run needs to ask two different
	// questions of the same engine and neither answer should cost the other.
	// The primary model is single-file, which is the only shape that produces a
	// weights digest today; a second, SPLIT model is what turns "the node
	// discards split digests" from a code reading into an observed payload. A
	// failure on either is worth having on its own, and t.Run is what stops the
	// first Fatalf from taking the rest of the run with it.
	//
	// Liveness and the library bundle stay OUTSIDE the loop: they are
	// properties of the engine, not of a model, and re-asserting them per model
	// would report one defect N times.
	for _, ref := range models {
		t.Run(ref.ID, func(t *testing.T) { dsCheckEngineModel(t, ref) })
	}
}

// dsEnsureModelPresent downloads the model onto the encrypted volume if this is
// a fresh boot, and fails the test if it is still absent afterwards.
//
// SHARED BY CHECKS 17 AND 18, and check 18 is the reason it is a function
// rather than a preamble: it runs first (see TestDS_UsageProbeGate), so on a
// fresh volume it would otherwise ask the boot gate about a model the engine
// has never heard of, and Kronk's flat rejection would be reported as "a real
// node would refuse to boot" — a failure attributable to run order and nothing
// else, on the one check written to catch a silent vacuum.
//
// Pulling here does NOT cost check 18 the cold-load measurement it exists for.
// A pull writes the file to disk; the load into VRAM happens on the first
// inference, which is still the gate's own request. That distinction is the
// whole subject — the 4m2.7s figure that motivated the load retry was measured
// from disk to VRAM, on a model already downloaded.
func dsEnsureModelPresent(t *testing.T, ref dsEngineModelRef) {
	t.Helper()

	model := ref.ID
	if ref.Source != ref.ID {
		t.Logf("DS_ENGINE source=%s expect_id=%s", ref.Source, ref.ID)
	}

	has, ids, err := dsEngineHasModel(model)
	if err != nil {
		t.Fatalf("DS_ENGINE models=ERR err=%v", err)
	}
	if !has {
		t.Logf("DS_ENGINE pull=START model=%s (present: %v)", model, ids)
		start := time.Now()
		// Kronk streams progress and returns 200 with a text body; the terminal
		// line carries the verdict. A long client timeout rather than a poll,
		// because the endpoint holds the connection for the whole download.
		//
		// ref.Source, NOT the served id: /pull dispatches on `isURL`, and the
		// catalog carries nothing above ~37GB, so a large model is reachable
		// only by URL. Pulling the derived id instead asks the catalog for an
		// entry that does not exist and the pull is refused — with an id-shape
		// message that sends the reader after the wrong defect.
		code, body, perr := dsEngineCall(http.MethodPost, "/kronk/models/pull",
			map[string]string{"model_url": ref.Source}, *dsEnginePull)
		status, pulled := dsEnginePullVerdict(body)
		switch {
		case errors.Is(perr, errDSBodyTruncated):
			// NOT a refusal, and saying so matters: the pull very likely
			// SUCCEEDED and we merely stopped reading its progress stream, so
			// the model-id advice below would send the reader after a
			// non-existent defect. The re-check against /models immediately
			// after is the honest way to settle it.
			t.Logf("DS_ENGINE pull=TRUNCATED model=%s after=%s — the progress stream outgrew "+
				"the %d-byte read cap. This says nothing about whether the pull worked; "+
				"the /models re-check below is the verdict.",
				model, time.Since(start).Round(time.Second), dsMaxBody)
		case perr != nil:
			t.Fatalf("DS_ENGINE pull=ERR model=%s after=%s err=%v", model, time.Since(start).Round(time.Second), perr)
		case code != http.StatusOK:
			t.Fatalf("DS_ENGINE pull=HTTP%d model=%s body=%s", code, model, dsSnippet(body))
		case !pulled:
			// Report Kronk's own words. The id shape is the likeliest cause —
			// the catalog is keyed by `<org>/<file stem>` (e.g.
			// unsloth/Qwen3-0.6B-Q8_0), NOT by the HuggingFace repo name
			// (unsloth/Qwen3-0.6B-GGUF), and the two look equally plausible.
			t.Fatalf("DS_ENGINE pull=REFUSED model=%s status=%q\n"+
				"  Kronk answers HTTP 200 and puts the failure in the stream, so the status "+
				"line above is the verdict.\n"+
				"  Check the id against `GET /v1/kronk/catalog`: it is keyed by "+
				"<org>/<file stem>, not by the HuggingFace repo name.", model, status)
		}
		// THE WALL CLOCK IS THE POINT, not a detail. §6.2's whole
		// weights-envelope argument was written against Confidential Space,
		// where no cache survives a boot so the transfer repeats every time.
		// Here it should happen once — this number plus check 11's restart is
		// what turns that from an inference off Phala's FAQ into a measurement.
		if pulled {
			t.Logf("DS_ENGINE pull=DONE model=%s wall=%s status=%q",
				model, time.Since(start).Round(time.Second), status)
		}

		if has, ids, err = dsEngineHasModel(model); err != nil {
			t.Fatalf("DS_ENGINE models=ERR after pull: %v", err)
		} else if !has && pulled {
			t.Fatalf("DS_ENGINE models=ABSENT model=%s after a successful pull (present: %v). "+
				"Kronk rebuilds its index as part of Download, so this means the pull "+
				"resolved a different id than the one configured — most likely the "+
				"v1.31.4 id rename.", model, ids)
		} else if !has {
			// Reached only from the truncated branch, where the stream's verdict
			// was never read. Absence here IS the verdict, and the id shape is
			// back on the table as the likeliest cause.
			t.Fatalf("DS_ENGINE models=ABSENT model=%s after a pull whose progress stream was "+
				"truncated (present: %v). Kronk rebuilds its index as part of Download, so "+
				"the pull did not complete. Check the id against `GET /v1/kronk/catalog`: it "+
				"is keyed by <org>/<file stem>, not by the HuggingFace repo name.", model, ids)
		}
	}
	t.Logf("DS_ENGINE models=OK model=%s count=%d", model, len(ids))
}

// dsCheckEngineModel serves one completion from the model and reads its weights
// digest.
func dsCheckEngineModel(t *testing.T, ref dsEngineModelRef) {
	model := ref.ID

	// (3) The model, pulled if this is a fresh volume.
	dsEnsureModelPresent(t, ref)

	// (3, cont.) One completion. max_tokens is set DELIBERATELY: the node's own
	// boot usage probe sends none, and a cold reasoning model measured 73s on
	// its first request against a 60s budget — that is a real failure mode, but
	// it belongs to TestLive_Kronk_UsageProbe, not here. This check is asking
	// whether the GPU serves at all.
	start := time.Now()
	code, body, err := dsEngineCall(http.MethodPost, "/chat/completions", map[string]any{
		"model":      model,
		"messages":   []map[string]string{{"role": "user", "content": "Reply with the single word: ok"}},
		"max_tokens": 16,
		"stream":     false,
	}, 10*time.Minute)
	switch {
	case err != nil:
		t.Errorf("DS_ENGINE infer=ERR err=%v", err)
	case code != http.StatusOK:
		t.Errorf("DS_ENGINE infer=HTTP%d body=%s", code, dsSnippet(body))
	default:
		var cc struct {
			Choices []struct {
				Message struct {
					Content string `json:"content"`
				} `json:"message"`
			} `json:"choices"`
			Usage struct {
				CompletionTokens int `json:"completion_tokens"`
			} `json:"usage"`
		}
		// ASSERT ON THE TWO FIELDS THAT CARRY THE ANSWER, not merely on the
		// envelope. A 200 with a well-formed body and a present `choices` array
		// is not evidence the GPU generated anything: an empty `content` with
		// `completion_tokens: 0` has exactly that shape, and it is the shape a
		// backend produces when it accepts the request and then declines to
		// decode. Decoding `Content` and never reading it, and logging the token
		// count rather than testing it, is how this check came to report
		// `infer=OK` for any 200 at all — which on the one run it exists for
		// would have certified a GPU that served nothing.
		switch {
		case json.Unmarshal(body, &cc) != nil:
			t.Errorf("DS_ENGINE infer=BADJSON body=%s", dsSnippet(body))
		case len(cc.Choices) == 0:
			t.Errorf("DS_ENGINE infer=NOCHOICES body=%s", dsSnippet(body))
		case strings.TrimSpace(cc.Choices[0].Message.Content) == "":
			t.Errorf("DS_ENGINE infer=EMPTY completion_tokens=%d — a 200 with no content. "+
				"The engine accepted the request and generated nothing; check its own log "+
				"for a runtime that loaded but cannot decode.", cc.Usage.CompletionTokens)
		case cc.Usage.CompletionTokens <= 0:
			t.Errorf("DS_ENGINE infer=NOUSAGE content=%q — content came back but the usage "+
				"block reports zero completion tokens. The node bills streaming work off "+
				"exactly this field, so a backend that omits it is a billing problem even "+
				"though the answer looks right.", dsSnippet([]byte(cc.Choices[0].Message.Content)))
		default:
			t.Logf("DS_ENGINE infer=OK wall=%s completion_tokens=%d content=%q",
				time.Since(start).Round(time.Millisecond), cc.Usage.CompletionTokens,
				dsSnippet([]byte(cc.Choices[0].Message.Content)))
		}
	}

	// (4) The claim the whole rung rests on.
	dsCheckEngineIntegrity(t, model)
}

// dsCheckEngineLibs asserts the engine actually loaded a native inference
// library, which is the difference between "running" and "able to infer".
//
// GET /kronk/libs/installs answers `{"bundles":[…]}`; an EMPTY list is the
// degraded state described at the call site. It is reported as an error rather
// than a fatal so the run still collects the integrity and attestation answers
// — those are independent of whether inference works, and on a paid GPU window
// the other checks are worth having even when this one fails.
func dsCheckEngineLibs(t *testing.T) {
	t.Helper()

	code, body, err := dsEngineCall(http.MethodGet, "/kronk/libs/installs", nil, 30*time.Second)
	if err != nil || code != http.StatusOK {
		// Not a verdict on the engine: this endpoint shares the same management
		// grant as the integrity one, and dsCheckEngineIntegrity already reports
		// precisely on that. Say so rather than manufacturing a second opinion.
		t.Logf("DS_ENGINE libs=UNREADABLE http=%d err=%v", code, err)
		return
	}
	// `version`, not `tag` — measured against a real response:
	// {"bundles":[{"version":"b10639","arch":"arm64","os":"linux","processor":"cpu"}]}
	// The version is the load-bearing half of this line, not decoration: the
	// whole degraded-mode failure was Kronk asking for a llama.cpp build that
	// does not exist upstream, so a run that reports which build it actually
	// installed is what makes the next failure diagnosable.
	var resp struct {
		Bundles []struct {
			Version   string `json:"version"`
			Processor string `json:"processor"`
		} `json:"bundles"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Logf("DS_ENGINE libs=BADJSON err=%v body=%s", err, dsSnippet(body))
		return
	}
	if len(resp.Bundles) == 0 {
		t.Errorf("DS_ENGINE libs=NONE — the engine installed no native library bundle " +
			"and is running in DEGRADED mode. It will answer liveness, list models and " +
			"report a verified weights digest, then fail every inference with an opaque " +
			"500. Read the engine container's startup log for the install error: the " +
			"usual causes are a runtime pinned to hardware that is not there, and a " +
			"llama.cpp build that does not exist for this os/arch/processor triple.")
		return
	}
	procs := make([]string, 0, len(resp.Bundles))
	for _, b := range resp.Bundles {
		procs = append(procs, b.Processor+"@"+b.Version)
	}
	sort.Strings(procs)
	t.Logf("DS_ENGINE libs=OK bundles=%v", procs)
}

// dsIntegrityArtifact is one row of Kronk's /kronk/models/integrity artifact
// list. Package scope because the split reporter takes a slice of them.
type dsIntegrityArtifact struct {
	Role     string `json:"role"`
	Filename string `json:"filename"`
	Digest   string `json:"digest"`
	Status   string `json:"status"`
	Verified bool   `json:"verified"`
}

// dsCheckEngineIntegrity reads Kronk's integrity surface and asserts a VERIFIED
// weights digest for the served model.
//
// The gates here mirror node/internal/llm.parseKronkIntegrity on purpose, and
// each one is load-bearing rather than defensive:
//
//   - role == "weights". Kronk also reports "projection" (mmproj) and "mtp"
//     companions, which are real files but not the model's identity — two
//     operators serving the same weights with and without an mmproj must still
//     agree on one digest.
//   - the PER-ARTIFACT verified flag, never the model-level rollup, which
//     aggregates every artifact so a stale mmproj would suppress a perfectly
//     good weights digest.
//   - a non-empty, well-formed digest. An unverified digest is Kronk echoing
//     the pointer it downloaded, which would agree with any registry by
//     construction and is therefore not evidence of anything.
//
// ON A SPLIT (MULTI-PART) SET it hands off to dsCheckSplitIntegrity, which
// drives the node's OWN parser and composite rather than a copy of them. That
// branch used to only report, because the node discarded every part digest and
// the fix had to be designed against real bytes; those bytes were captured
// and the fix has landed, so the check
// verifies it instead of proposing it.
func dsCheckEngineIntegrity(t *testing.T, model string) {
	t.Helper()

	code, body, err := dsEngineCall(http.MethodGet, "/kronk/models/integrity", nil, 60*time.Second)
	switch {
	case err != nil:
		t.Errorf("DS_ENGINE integrity=ERR err=%v", err)
		return
	case code == http.StatusUnauthorized || code == http.StatusForbidden:
		t.Errorf("DS_ENGINE integrity=HTTP%d — the compose must set "+
			"KRONK_AUTHORIZATION_MODE=open. This endpoint shares the admin grant that "+
			"gates /kronk/models, and without it the runtime_attested tier cannot fire "+
			"at all: the node degrades silently to the pre-feature state, advertising "+
			"no weights digest while every other check passes.", code)
		return
	case code != http.StatusOK:
		t.Errorf("DS_ENGINE integrity=HTTP%d body=%s", code, dsSnippet(body))
		return
	}

	var resp struct {
		Data []struct {
			ID        string                `json:"id"`
			OwnedBy   string                `json:"owned_by"`
			Artifacts []dsIntegrityArtifact `json:"artifacts"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Errorf("DS_ENGINE integrity=BADJSON err=%v body=%s", err, dsSnippet(body))
		return
	}
	// Decoded a SECOND time as raw records, so the split branch can print the
	// matched model verbatim. A re-marshal of the typed struct would print the
	// fields this file already knows about, which is exactly the evidence that
	// cannot settle whether the parser is missing something.
	var rawResp struct {
		Data []json.RawMessage `json:"data"`
	}
	_ = json.Unmarshal(body, &rawResp)

	// This endpoint serves the raw models-index key, which is a THIRD id shape:
	// neither /v1/models' canonical form nor necessarily what the operator
	// configured. Match the way the node's alias pass does rather than requiring
	// an exact hit, or a legacy index reads as "no such model" — the exact miss
	// that made runtime_attested silently never fire in production.
	var (
		matched  string
		digest   string
		filename string
		status   string
		verified bool
		parts    []dsIntegrityArtifact
		raw      json.RawMessage
		seen     []string
	)
	for i, m := range resp.Data {
		seen = append(seen, m.ID)
		canonical := m.ID
		if m.OwnedBy != "" && !strings.Contains(m.ID, "/") {
			canonical = m.OwnedBy + "/" + m.ID
		}
		if m.ID != model && canonical != model &&
			!strings.HasSuffix(model, "/"+m.ID) && !strings.HasSuffix(m.ID, "/"+model) {
			continue
		}
		matched = m.ID
		if i < len(rawResp.Data) {
			raw = rawResp.Data[i]
		}
		for _, a := range m.Artifacts {
			if a.Role != "weights" {
				continue
			}
			parts = append(parts, a)
			if a.Verified && a.Digest != "" {
				digest, filename, status, verified = a.Digest, a.Filename, a.Status, true
			} else if digest == "" {
				filename, status = a.Filename, a.Status
			}
		}
		break
	}
	sort.Strings(seen)
	split := len(parts) > 1

	switch {
	case matched == "":
		t.Errorf("DS_ENGINE integrity=NOMODEL model=%s listed=%v", model, seen)
	case split:
		dsCheckSplitIntegrity(t, model, matched, parts, raw)
	case !verified:
		t.Errorf("DS_ENGINE integrity=UNVERIFIED model=%s status=%q file=%q — Kronk has "+
			"a digest it does not currently vouch for, which is the pointer it "+
			"downloaded rather than evidence about the bytes on disk.", matched, status, filename)
	default:
		t.Logf("DS_ENGINE integrity=VERIFIED model=%s digest=%s file=%q status=%q",
			matched, digest, filename, status)
		t.Log("A digest produced INSIDE the measurement, by a binary whose image digest " +
			"is in the same attested document as the node's. That is the rung-3 claim: " +
			"proto/SPEC.md refuses to promote on this field because it is node-authored " +
			"and unverifiable, and attestation is what removes that objection. Carry " +
			"this value to the SPEC carve-out.")
	}
}

// dsCheckSplitIntegrity verifies that the node's own parser and digest scheme
// handle a real multi-part weight set — the shape of every model above
// HuggingFace's 50GB per-file cap, and therefore of every frontier-scale model.
//
// It drives llm.KronkProvider.WeightsIntegrity and
// config.ComputeSplitWeightsDigest, NOT a copy of them. That is the same rule
// check 18 follows with llm.UsageProbeGate, and here it is what the check is
// for: every unit test of this path feeds the parser a hand-authored payload,
// which asserts the shape its author believed in. The id shapes alone have
// moved under us twice.
//
// Two things are still printed rather than asserted, and both earn their place:
//
//   - EVERY part, with its own digest / filename / verified flag. The filenames
//     are the evidence for why the composite is content-keyed — Kronk renames on
//     download, so an ordering keyed on names diverges between honest peers
//     serving identical bytes.
//   - The RAW record, verbatim. The typed struct can only show fields this file
//     already anticipated; a field Kronk sends that we do not decode is
//     invisible in every other view, and that is exactly the class of thing that
//     makes a parser silently wrong.
//
// `model` is the id the OPERATOR configured (what the node looks up); `indexKey`
// is the raw index key this endpoint served, which is a third id shape.
func dsCheckSplitIntegrity(t *testing.T, model, indexKey string, parts []dsIntegrityArtifact, raw json.RawMessage) {
	t.Helper()

	t.Logf("DS_ENGINE integrity=SPLIT model=%s index_key=%s parts=%d", model, indexKey, len(parts))

	wellFormed := 0
	for i, p := range parts {
		d := strings.ToLower(strings.TrimSpace(p.Digest))
		t.Logf("DS_ENGINE integrity_part[%d] digest=%s file=%q status=%q verified=%v",
			i, dsOrNone(d), p.Filename, p.Status, p.Verified)
		// config.IsWellFormedDigest is the node's OWN predicate, not a copy of
		// it — the distinction that matters, since the whole point below is that
		// a re-implementation here can drift from the code under test.
		if config.IsWellFormedDigest(d) {
			wellFormed++
		}
	}

	if len(raw) > 0 {
		t.Logf("=== BEGIN DS_ENGINE_INTEGRITY_RAW ===\n%s\n=== END DS_ENGINE_INTEGRITY_RAW ===", raw)
	}

	// NO PRE-GATE ON USABILITY. There was one, and it was a hand-mirrored copy
	// of the node's own per-artifact rule that had ALREADY drifted: it tested
	// only `verified`, while the node also requires `status ∈ {"", "verified"}`.
	// A part with `verified: true, status: "stale"` therefore passed the copy,
	// reached the node's parser, came back unusable, and was reported as
	// PARTSLOST — an error blaming the node for correctly refusing a stale part.
	// The node's verdict is the only one worth having here, so it stands alone.
	//
	// A hand-mirrored id match (the loop above) is likewise the thing that
	// cannot catch an id-shape change; this is the one that can.
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	report, err := llm.NewKronkProvider(
		llm.NewOpenAIPassthrough(dsEngineBaseURL(), "", 0, log), log).WeightsIntegrity(t.Context())
	if err != nil {
		t.Errorf("DS_ENGINE integrity_node=ERR err=%v — the harness read this endpoint fine, "+
			"so the node's own client disagreeing with it is the defect", err)
		return
	}
	got, ok := report[model]
	switch {
	case !ok && wellFormed < len(parts):
		// The node omits a model whose parts it cannot parse, on the same
		// grounds the single-file branch does: a malformed digest is not a
		// weaker digest, it is no digest. That is the ENGINE's defect, not
		// ours, so it is reported rather than failed.
		t.Logf("DS_ENGINE integrity_node=OMITTED model=%s — %d of %d part digests are "+
			"malformed on the wire, so the node says nothing and the model falls back to "+
			"config. Nothing here is a verdict on the split path.", model, len(parts)-wellFormed, len(parts))
		return
	case !ok:
		t.Errorf("DS_ENGINE integrity_node=NOMODEL model=%s — every part digest is "+
			"well-formed, the endpoint lists this model under index key %q, and the node's "+
			"alias pass did not resolve the operator's configured id onto it. That is the "+
			"exact miss that made runtime_attested silently never fire in production.", model, indexKey)
		return
	case !got.Split:
		t.Errorf("DS_ENGINE integrity_node=NOTSPLIT model=%s — %d weights artifacts on the "+
			"wire, one record in the node", model, len(parts))
	case !got.Verified:
		// The engine has not vouched for every part. The node correctly refuses
		// to composite a partial set and advertises runtime_unverified, so this
		// is the engine's state, not a defect — but the run must not be read as
		// a pass on the split path either.
		t.Logf("DS_ENGINE integrity_composite=NONE model=%s — the engine does not currently "+
			"vouch for every part, so the node advertises runtime_unverified. Re-run once it "+
			"has finished verifying; this says nothing about the composite path.", model)
	case len(got.Parts) != len(parts):
		t.Errorf("DS_ENGINE integrity_node=PARTSLOST model=%s parts=%d want=%d — the parts "+
			"are the whole evidence for a split set; dropping them puts runtime_attested "+
			"back out of reach for every model over 50GB.", model, len(got.Parts), len(parts))
	default:
		// The advertised value, minted by the node's own scheme rather than by
		// an arithmetic copy in this file — a copy would agree with itself and
		// prove nothing.
		composite, cerr := config.ComputeSplitWeightsDigest(got.Parts)
		if cerr != nil {
			t.Errorf("DS_ENGINE integrity_composite=ERR err=%v — every part is verified and "+
				"well-formed on the wire, so the node refusing to composite them is a defect", cerr)
			return
		}
		t.Logf("DS_ENGINE integrity_composite=%s parts=%d — reproducible by any peer serving "+
			"these bytes regardless of local filenames, and corroborated against the source "+
			"repo PER PART (no registry publishes a composite).", composite, len(got.Parts))
		t.Log("A digest produced INSIDE the measurement, over a model too large to exist as " +
			"a single file. That is the rung-3 claim at frontier scale: before the parts " +
			"were carried, runtime_attested could not cover a model of this size at all.")
	}
}

// dsOrNone renders an empty string as a token that cannot be mistaken for a
// short digest in a log line.
func dsOrNone(s string) string {
	if s == "" {
		return "(none)"
	}
	return s
}

// ---------------------------------------------------------------------------
// Checks 9, 12 — inbound reachability, then the SIGTERM→SIGKILL window
// ---------------------------------------------------------------------------

func TestDS_ServeAndSignalWindow(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "ds-probe alive uid=%d pid=%d host=%s build=%s\n",
			os.Getuid(), os.Getpid(), r.Host, dsBuildID())
	})
	srv := &http.Server{Addr: *dsListen, Handler: mux}

	ln, err := net.Listen("tcp", *dsListen)
	if err != nil {
		t.Fatalf("bind %s FAILED: %v — the node binds its public listener the same "+
			"way, so inbound serving is impossible here", *dsListen, err)
	}
	t.Logf("listening on %s — hit the CVM's public URL now. Record the URL SHAPE and "+
		"whether Phala's gateway terminates TLS: if it does, the operator story is "+
		"tls.mode: off with no ACME and no ip_sync, and that URL is what goes in "+
		"baseUrl at createNode time.", ln.Addr())
	go func() { _ = srv.Serve(ln) }()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	defer signal.Stop(sigCh)

	serveFor := *dsServeFor
	if v := os.Getenv("ZS_DS_SERVE_FOR"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			t.Fatalf("ZS_DS_SERVE_FOR=%q is not a Go duration: %v", v, err)
		}
		serveFor = d
	}
	t.Logf("serving for %s — curl the public URL, THEN stop the CVM to measure the "+
		"SIGTERM window. Both checks need the process alive.", serveFor)

	select {
	case s := <-sigCh:
		dsMeasureKillWindow(t, s)
	case <-time.After(serveFor):
		t.Logf("NOTE: served %s without receiving SIGTERM, so the SIGKILL window was "+
			"NOT measured and neither was inbound reachability if nothing hit it. "+
			"Stop the CVM while the probe is up. That number decides whether the "+
			"node's 350s drain default can work here — and on this platform it is "+
			"expected to be the compose's own stop_grace_period rather than a fixed "+
			"platform limit, which is the difference from Confidential Space. Raise "+
			"ZS_DS_SERVE_FOR if this keeps expiring first.", serveFor)
	}
	_ = srv.Close()
}

// dsMeasureKillWindow deliberately refuses to exit after SIGTERM. The last line
// this emits before the process dies IS the measurement. Compare it against
// DrainGrace+DrainTimeout+ShutdownTimeout (350s by default) AND against the
// stop_grace_period the compose declared — if they agree, the window is
// operator-controlled here and the ~85s response ceiling Confidential Space
// imposes does not apply.
func dsMeasureKillWindow(t *testing.T, s os.Signal) {
	start := time.Now()
	t.Logf("received %v at %s — NOT exiting; will log each second until SIGKILL. "+
		"The final line before the container dies is the observed window.",
		s, start.Format(time.RFC3339))

	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	// 600s is past both the compose's declared 400s and GCP's 120s; reaching it
	// means nothing is killing us, which is itself the answer.
	for range tick.C {
		elapsed := time.Since(start).Round(time.Second)
		fmt.Printf("ds-probe: SIGTERM+%s still alive\n", elapsed)
		if elapsed > 600*time.Second {
			t.Logf("NOTE: still alive %s after SIGTERM — no enforced kill window "+
				"observed up to this bound.", elapsed)
			return
		}
	}
}

// ---------------------------------------------------------------------------

func allZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
