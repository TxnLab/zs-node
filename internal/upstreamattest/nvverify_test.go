/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package upstreamattest

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ocsp"
)

// NVIDIA's answers for the replica fixtures' GPUs: the RIMs their driver and
// VBIOS name, and OCSP responses for every certificate behind them, captured
// by TestCaptureNVIDIACollateral. The OCSP responses are valid for a day from
// their capture, so the replay runs at nvidiaCapturedAt rather than at the
// fixtures' own time; the GPU chains are valid at both.
const nvidiaTestdata = "testdata/nvidia"

var nvidiaCapturedAt = sync.OnceValue(func() time.Time {
	b, err := os.ReadFile(filepath.Join(nvidiaTestdata, "captured_at"))
	if err != nil {
		panic(err)
	}
	at, err := time.Parse(time.RFC3339, strings.TrimSpace(string(b)))
	if err != nil {
		panic(err)
	}
	return at
})

func ocspFile(req []byte) string {
	h := sha256.Sum256(req)
	return filepath.Join(nvidiaTestdata, "ocsp_"+hex.EncodeToString(h[:8])+".der")
}

// replayNVIDIA is the production verifier serving the captured answers.
func replayNVIDIA() *nvVerifier {
	return &nvVerifier{
		rims: &nvRIMStore{serve: func(id string) ([]byte, error) {
			b, err := os.ReadFile(filepath.Join(nvidiaTestdata, id+".xml"))
			if errors.Is(err, os.ErrNotExist) {
				return nil, errNVRIMNotFound
			}
			return b, err
		}},
		ocsp: &nvOCSP{serve: func(req []byte) ([]byte, error) { return os.ReadFile(ocspFile(req)) }},
	}
}

// replayGPUs is a TinfoilPolicy.VerifyGPUs over the captured answers, at the
// time they were captured.
func replayGPUs() func(context.Context, []*NVIDIAGPU, time.Time) error {
	v := replayNVIDIA()
	return func(ctx context.Context, gpus []*NVIDIAGPU, _ time.Time) error {
		return v.verify(ctx, gpus, nvidiaCapturedAt())
	}
}

var replicaFixtures = []string{replicaTDXGLM, replicaTDXGPTOSS, replicaSNPTurin, replicaSNPTurin7, replicaHeadedGLM, replicaHeadedGPTOSS, replicaHeadedTurin7}

// TestCaptureNVIDIACollateral refreshes testdata/nvidia from NVIDIA's live
// services. Run it by hand, with NVIDIA_CAPTURE=1, when the replay's OCSP
// responses need replacing.
func TestCaptureNVIDIACollateral(t *testing.T) {
	if os.Getenv("NVIDIA_CAPTURE") == "" {
		t.Skip("set NVIDIA_CAPTURE=1 to reach NVIDIA and rewrite testdata/nvidia")
	}
	now := time.Now().UTC().Truncate(time.Second)
	live := &nvVerifier{rims: &nvRIMStore{client: chainHTTPClient}, ocsp: &nvOCSP{client: chainHTTPClient}}
	fetchRIM := live.rims
	live.rims = &nvRIMStore{serve: func(id string) ([]byte, error) {
		raw, err := fetchRIM.fetch(t.Context(), id)
		if err == nil {
			err = os.WriteFile(filepath.Join(nvidiaTestdata, id+".xml"), raw, 0o644)
		}
		return raw, err
	}}
	live.ocsp.serve = func(req []byte) ([]byte, error) {
		resp, err := (&nvOCSP{client: chainHTTPClient}).post(t.Context(), req)
		if err == nil {
			err = os.WriteFile(ocspFile(req), resp, 0o644)
		}
		return resp, err
	}
	if err := os.MkdirAll(nvidiaTestdata, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, path := range replicaFixtures {
		de, nonce := deviceEvidence(t, path)
		gpus, err := checkNVIDIAGPUsAnyDriver(de, nonce, now)
		if err != nil {
			t.Fatal(err)
		}
		if err := live.verify(t.Context(), gpus, now); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
	}
	if err := os.WriteFile(filepath.Join(nvidiaTestdata, "captured_at"), []byte(now.Format(time.RFC3339)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestNVIDIAVerifier_ARefusalOutranksAnOutage: an NVIDIA outage at one step
// must not hide a refusal another step reaches, or a GPU that fails its
// reference values would be ridden out as an outage.
func TestNVIDIAVerifier_ARefusalOutranksAnOutage(t *testing.T) {
	de, nonce := deviceEvidence(t, replicaTDXGLM)
	gpus, err := checkNVIDIAGPUsAnyDriver(de, nonce, registryFixtureNow)
	if err != nil {
		t.Fatal(err)
	}
	tampered := *gpus[3]
	tampered.measurements = maps.Clone(tampered.measurements)
	tampered.measurements[0] = slices.Repeat([]byte{0xFF}, 48)
	down := func([]byte) ([]byte, error) { return nil, errors.New("connection refused") }
	at := nvidiaCapturedAt()

	for _, tc := range []struct {
		name        string
		gpus        []*NVIDIAGPU
		edit        func(v *nvVerifier)
		unavailable bool
		want        string
	}{
		{"OCSP down, a GPU fails its RIM", []*NVIDIAGPU{gpus[0], &tampered}, func(v *nvVerifier) { v.ocsp.serve = down }, false, "does not list"},
		{"OCSP down", gpus, func(v *nvVerifier) { v.ocsp.serve = down }, true, "connection refused"},
		{"RIM service down", gpus, func(v *nvVerifier) {
			v.rims.serve = func(id string) ([]byte, error) {
				return nil, fmt.Errorf("%w: NVIDIA RIM %s: status 503", ErrGPUCollateralUnavailable, id)
			}
		}, true, "status 503"},
		{"a RIM NVIDIA does not publish", gpus, func(v *nvVerifier) {
			v.rims.serve = func(string) ([]byte, error) { return nil, errNVRIMNotFound }
		}, false, "publishes no reference values"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := replayNVIDIA()
			tc.edit(v)
			err := v.verify(t.Context(), tc.gpus, at)
			if err == nil || !strings.Contains(err.Error(), tc.want) || unreachable(err) != tc.unavailable {
				t.Fatalf("err = %v (unavailable %v), want %q and unavailable %v", err, unreachable(err), tc.want, tc.unavailable)
			}
		})
	}
}

// TestNVIDIAVerifier_AsksAboutEveryCertificate: OCSP is asked about every
// certificate behind a GPU but its per-boot leaf, and every certificate behind
// both of its RIMs but the root. A replay that answered every query would
// pass with any of them dropped.
func TestNVIDIAVerifier_AsksAboutEveryCertificate(t *testing.T) {
	for _, path := range replicaFixtures {
		t.Run(filepath.Base(path), func(t *testing.T) {
			de, nonce := deviceEvidence(t, path)
			gpus, err := checkNVIDIAGPUsAnyDriver(de, nonce, replicaCapturedAt(path))
			if err != nil {
				t.Fatal(err)
			}
			v := replayNVIDIA()
			var mu sync.Mutex
			asked := map[string]bool{}
			replay := v.ocsp.serve
			v.ocsp.serve = func(req []byte) ([]byte, error) {
				r, err := ocsp.ParseRequest(req)
				if err != nil {
					t.Error(err)
				} else {
					mu.Lock()
					asked[r.SerialNumber.String()] = true
					mu.Unlock()
				}
				return replay(req)
			}
			if err := v.verify(t.Context(), gpus, nvidiaCapturedAt()); err != nil {
				t.Fatal(err)
			}

			want := map[string]bool{}
			for _, g := range gpus {
				for _, c := range g.chain[1 : nvChainLen-1] {
					want[c.SerialNumber.String()] = true
				}
				for _, id := range []string{g.driverRIMID(), g.vbiosRIMID()} {
					r, err := v.rims.get(t.Context(), id, nvidiaCapturedAt())
					if err != nil {
						t.Fatal(err)
					}
					for _, c := range r.chain[:nvRIMChainLen-1] {
						want[c.SerialNumber.String()] = true
					}
				}
				if asked[g.chain[0].SerialNumber.String()] {
					t.Errorf("asked about GPU %s's per-boot leaf, which NVIDIA's responder does not track", g.id)
				}
			}
			if !maps.Equal(asked, want) {
				t.Fatalf("asked about %v, want %v", slices.Sorted(maps.Keys(asked)), slices.Sorted(maps.Keys(want)))
			}
		})
	}
}

// TestAppraiseTinfoilReplica_VendorOrdering: the CPU and GPU vendor checks
// both run, and a refusal from either outranks an outage at the other.
func TestAppraiseTinfoilReplica_VendorOrdering(t *testing.T) {
	doc := loadTinfoilDoc(t, replicaTDXGLM)
	refuse := errors.New("upstreamattest: refused")
	for _, tc := range []struct {
		name        string
		tdx, gpu    error
		nilGPU      bool
		unavailable bool
		want        string
	}{
		{"Intel down, GPU refused", ErrChainUnavailable, refuse, false, false, "refused"},
		{"TDX refused, NVIDIA down", refuse, ErrGPUCollateralUnavailable, false, false, "refused"},
		{"both down", ErrChainUnavailable, ErrGPUCollateralUnavailable, false, true, "unreachable"},
		{"no GPU verifier", nil, nil, true, false, "no NVIDIA GPU verifier"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pol := replicaPolicy(glmProject)
			pol.VerifyTDX = func(context.Context, []byte) error { return tc.tdx }
			pol.VerifyGPUs = func(context.Context, []*NVIDIAGPU, time.Time) error { return tc.gpu }
			if tc.nilGPU {
				pol.VerifyGPUs = nil
			}
			_, err := AppraiseTinfoilReplica(t.Context(), doc, doc.Challenge.Nonce, glmProject, pol, registryFixtureNow)
			if err == nil || !strings.Contains(err.Error(), tc.want) || unreachable(err) != tc.unavailable {
				t.Fatalf("err = %v (unavailable %v), want %q and unavailable %v", err, unreachable(err), tc.want, tc.unavailable)
			}
		})
	}

	t.Run("the verdict names the GPUs", func(t *testing.T) {
		var seen int
		pol := replicaPolicy(glmProject)
		verify := pol.VerifyGPUs
		pol.VerifyGPUs = func(ctx context.Context, gpus []*NVIDIAGPU, now time.Time) error {
			seen = len(gpus)
			return verify(ctx, gpus, now)
		}
		v, err := AppraiseTinfoilReplica(t.Context(), doc, doc.Challenge.Nonce, glmProject, pol, registryFixtureNow)
		if err != nil {
			t.Fatal(err)
		}
		m := v.Measurements
		if seen != 4 || m["gpus"] != "4" || m["gpu_arch"] != "GB110" || m["gpu_driver"] != "595.71.05" || m["gpu_vbios"] != "97.10.64.00.0C" {
			t.Fatalf("verifier saw %d GPUs; measurements %v", seen, m)
		}
	})
}

// TestNVIDIAVerifier_Capture runs the GPU check, NVIDIA's live services
// included, over every document in NVIDIA_REPLAY_DIR (a gateway capture, as
// tinfoildiff's TINFOILDIFF_DIR takes), and fails on any GPU it refuses.
// Nothing here binds the evidence to a CPU report; the appraisal does that.
func TestNVIDIAVerifier_Capture(t *testing.T) {
	dir := os.Getenv("NVIDIA_REPLAY_DIR")
	if dir == "" {
		t.Skip("set NVIDIA_REPLAY_DIR to a directory of captured replica documents")
	}
	paths, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil {
		t.Fatal(err)
	}
	verify, now := NewNVIDIAVerifier(""), time.Now()
	tally := map[string]int{}
	for _, p := range paths {
		doc := loadTinfoilDoc(t, p)
		if doc.DeviceEvidence == "" {
			continue
		}
		de, err := base64.StdEncoding.DecodeString(doc.DeviceEvidence)
		if err != nil {
			t.Fatal(err)
		}
		gpus, err := checkNVIDIAGPUs(de, doc.Challenge.Nonce, now)
		if err == nil {
			err = verify(t.Context(), gpus, now)
		}
		if err != nil {
			t.Errorf("%s: %v", filepath.Base(p), err)
			continue
		}
		m := map[string]string{}
		gpuSummary(gpus, m)
		tally[fmt.Sprintf("%s ×%s driver %s VBIOS %s", m["gpu_arch"], m["gpus"], m["gpu_driver"], m["gpu_vbios"])]++
	}
	for _, k := range slices.Sorted(maps.Keys(tally)) {
		t.Logf("%4d  %s", tally[k], k)
	}
}

func TestNVIDIAVerifier_Fixtures(t *testing.T) {
	verify := replayGPUs()
	for _, path := range replicaFixtures {
		t.Run(path, func(t *testing.T) {
			de, nonce := deviceEvidence(t, path)
			gpus, err := checkNVIDIAGPUsAnyDriver(de, nonce, replicaCapturedAt(path))
			if err != nil {
				t.Fatal(err)
			}
			if err := verify(t.Context(), gpus, time.Time{}); err != nil {
				t.Fatal(err)
			}
		})
	}
}
