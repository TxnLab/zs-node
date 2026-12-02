/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package tee

import (
	"os"
	"sort"
	"strings"
	"testing"
)

// The probe is deployed from two measured compose documents — a CPU one and a
// GPU one — because the GPU engine's nvidia device reservation cannot live in
// the CPU artifact: on a host with no nvidia runtime docker refuses to start
// the service at all, which would break every ordinary run and the whole local
// rehearsal. The header of dstackprobe.gpu.compose.yaml has the full reasoning.
//
// The cost of that split is drift, and drift here is expensive in a specific
// way: the two documents describe ONE deployment shape, so a fix applied to one
// and forgotten in the other does not fail — it produces a GPU run that
// silently measured something else. The three most likely such edits are the
// guest-agent socket mount (whose absence makes the probe answer nothing at
// all), the published port (check 12), and the SIGTERM grace period (check 9,
// where a different number means the GPU run measures a different window than
// the CPU baseline it is being compared against).
//
// Deliberately UNTAGGED, unlike everything else about the probe: this is the
// half that can be checked on a laptop, and the whole point is to fail there
// rather than on a $4.80/hr CVM.
//
// It is a TEXT comparison rather than a YAML parse, matching the reasoning on
// attest.ExtractComposeSkeleton: two parsers deciding a question about the same
// bytes can disagree, and pulling in a YAML dependency to compare four lines
// would be the more fragile answer, not the safer one.
const (
	dsProbeComposeCPU = "dstackprobe.compose.yaml"
	dsProbeComposeGPU = "dstackprobe.gpu.compose.yaml"
)

// dsComposeService returns the non-comment, non-blank lines of one top-level
// compose service, with the leading four-space indent trimmed.
//
// The walk follows the same rule the skeleton extractor's block walk does:
// consume while the line is blank or indented deeper than the key. Consuming
// too FEW lines is safe (the comparison simply sees less); consuming too many
// would silently fold a sibling service in, so the depth test is strict.
func dsComposeService(t *testing.T, file, service string) []string {
	t.Helper()

	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatalf("read %s: %v", file, err)
	}
	lines := strings.Split(string(raw), "\n")

	const keyIndent = 2
	want := strings.Repeat(" ", keyIndent) + service + ":"

	var out []string
	inService := false
	for _, line := range lines {
		if !inService {
			if strings.TrimRight(line, " ") == want {
				inService = true
			}
			continue
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " "))
		if indent <= keyIndent {
			break // a sibling service, or a top-level key
		}
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		out = append(out, strings.TrimLeft(line, " "))
	}
	if !inService {
		t.Fatalf("%s declares no service %q", file, service)
	}
	if len(out) == 0 {
		t.Fatalf("%s: service %q is empty", file, service)
	}
	return out
}

// dsComposeEnvKeys returns the env variable NAMES a service declares, which is
// the half that matters for the measurement: dstack carries allowed_envs inside
// app_compose, so a KEY is part of the hashed document while its VALUE is not
// (measured 2026-08-28 — adding one key moved compose_hash and grew app_compose
// by exactly that key's bytes).
func dsComposeEnvKeys(lines []string) []string {
	var keys []string
	inEnv := false
	for _, l := range lines {
		switch {
		case l == "environment:":
			inEnv = true
		case strings.HasSuffix(l, ":") && !strings.HasPrefix(l, "- "):
			inEnv = false
		default:
			kv, ok := strings.CutPrefix(l, "- ")
			if !inEnv || !ok {
				continue
			}
			if i := strings.Index(kv, "="); i > 0 {
				keys = append(keys, kv[:i])
			}
		}
	}
	sort.Strings(keys)
	return keys
}

// dsComposeDirective returns the single line a service declares for a scalar
// key, or "" when it declares none.
func dsComposeDirective(lines []string, key string) string {
	for _, l := range lines {
		if v, ok := strings.CutPrefix(l, key+":"); ok {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func TestDstackProbeComposeFilesAgree(t *testing.T) {
	cpu := dsComposeService(t, dsProbeComposeCPU, "dstackprobe")
	gpu := dsComposeService(t, dsProbeComposeGPU, "dstackprobe")

	t.Run("stop_grace_period", func(t *testing.T) {
		// Check 9's whole assertion is a comparison against the CPU baseline
		// (~180s, platform-imposed, NOT operator-controlled). A GPU run asking
		// for a different grace measures a different question while looking
		// like the same one.
		c, g := dsComposeDirective(cpu, "stop_grace_period"), dsComposeDirective(gpu, "stop_grace_period")
		if c == "" {
			t.Fatal("the CPU compose declares no stop_grace_period; check 9 has nothing to measure against")
		}
		if c != g {
			t.Errorf("stop_grace_period differs: %s=%q %s=%q", dsProbeComposeCPU, c, dsProbeComposeGPU, g)
		}
	})

	t.Run("published_port", func(t *testing.T) {
		// The one port the compose publishes, and the one check 12 dials from
		// outside. It is also what makes the engine's own port provably
		// unpublished, so a change here moves two checks at once.
		c, g := dsComposeBlock(cpu, "ports"), dsComposeBlock(gpu, "ports")
		if len(c) == 0 {
			t.Fatal("the CPU compose publishes no port; check 12 cannot run")
		}
		if strings.Join(c, "\n") != strings.Join(g, "\n") {
			t.Errorf("ports differ:\n%s: %v\n%s: %v", dsProbeComposeCPU, c, dsProbeComposeGPU, g)
		}
	})

	t.Run("guest_agent_socket_and_state", func(t *testing.T) {
		// WITHOUT THE SOCKET THE PROBE ANSWERS NOTHING — every attestation call
		// goes through it, and its absence is the single most likely first-run
		// failure. The state volume is check 11's subject.
		c, g := dsComposeBlock(cpu, "volumes"), dsComposeBlock(gpu, "volumes")
		if strings.Join(c, "\n") != strings.Join(g, "\n") {
			t.Errorf("probe volumes differ:\n%s: %v\n%s: %v", dsProbeComposeCPU, c, dsProbeComposeGPU, g)
		}
		if !strings.Contains(strings.Join(c, "\n"), "/var/run/dstack.sock") {
			t.Error("the CPU compose does not mount /var/run/dstack.sock — the probe would answer nothing")
		}
	})

	t.Run("gpu_env_is_a_superset", func(t *testing.T) {
		// A SUPERSET, not an equality: the GPU file legitimately adds
		// ZS_DS_ENGINE_MODEL, and adding it to the CPU file would move the CPU
		// artifact's compose_hash for a variable nothing there reads. What must
		// not happen is the GPU file LOSING a key, which would disable a check
		// silently — the failure mode every knob in this probe is written
		// against.
		have := make(map[string]bool)
		for _, k := range dsComposeEnvKeys(gpu) {
			have[k] = true
		}
		cpuKeys := dsComposeEnvKeys(cpu)
		if len(cpuKeys) == 0 {
			t.Fatal("parsed no env keys from the CPU compose; the parser is wrong, not the file")
		}
		for _, k := range cpuKeys {
			if !have[k] {
				t.Errorf("%s drops env key %q that %s declares — the check it gates would "+
					"skip silently on the GPU run", dsProbeComposeGPU, k, dsProbeComposeCPU)
			}
		}
	})

	t.Run("engine_is_unpublished_and_shares_the_namespace", func(t *testing.T) {
		// The property the sidecar shape rests on, asserted on the document
		// rather than at runtime: a service in another's network namespace may
		// not declare `ports:`, so the engine is unreachable from the gateway by
		// construction. Both halves are checked because either alone is
		// satisfiable while the shape is wrong.
		for _, f := range []string{dsProbeComposeCPU, dsProbeComposeGPU} {
			eng := dsComposeService(t, f, "dsengine")
			joined := strings.Join(eng, "\n")
			if !strings.Contains(joined, `network_mode: "service:dstackprobe"`) {
				t.Errorf("%s: dsengine does not share the probe's network namespace", f)
			}
			if len(dsComposeBlock(eng, "ports")) != 0 {
				t.Errorf("%s: dsengine declares ports — the engine must be reachable only "+
					"on loopback, and compose rejects ports alongside network_mode anyway", f)
			}
		}
	})
}

// TestDstackProbeCheckOrder pins that check 18 is declared BEFORE check 17.
//
// Go runs a file's tests in source order, and whichever of the two touches the
// model first pays the weight load. Check 18 exists to observe the daemon's
// boot gate against a COLD engine — the 4-minute load that the gate's retry was
// added for — so if check 17 ran first it would leave a warm pool behind and 18
// would pass in seconds having exercised nothing. That is a vacuous pass with
// no symptom: the log still says PASS, and the one number the whole check is
// for silently never gets measured.
//
// It lives in this untagged file, alongside the compose drift test, for the
// same reason that one does: this is the half that can fail on a laptop rather
// than on a $4.80/hr CVM. It reads the source as TEXT because the tagged file's
// symbols are not visible from here — and because ordering is a property of the
// file, which is exactly what text can see.
//
// A comment saying "keep this above" was the alternative, and a load-bearing
// invariant in prose rots quietly.
func TestDstackProbeCheckOrder(t *testing.T) {
	const src = "dstack_probe_test.go"
	raw, err := os.ReadFile(src)
	if err != nil {
		t.Fatalf("read %s: %v", src, err)
	}
	gate := strings.Index(string(raw), "\nfunc TestDS_UsageProbeGate(")
	engine := strings.Index(string(raw), "\nfunc TestDS_Engine(")
	switch {
	case gate < 0:
		t.Fatalf("%s declares no TestDS_UsageProbeGate — if it was renamed, update this guard", src)
	case engine < 0:
		t.Fatalf("%s declares no TestDS_Engine — if it was renamed, update this guard", src)
	case gate > engine:
		t.Errorf("TestDS_UsageProbeGate is declared AFTER TestDS_Engine in %s. Go runs tests in "+
			"source order, so check 17 would load the model first and check 18 would then "+
			"measure a warm engine — passing without exercising the cold-load retry it exists "+
			"to observe. Move it back above.", src)
	}
}

// dsComposeBlock returns the list items under a sequence key ("volumes:",
// "ports:"), or nil when the key is absent.
func dsComposeBlock(lines []string, key string) []string {
	var out []string
	in := false
	for _, l := range lines {
		switch {
		case l == key+":":
			in = true
		case in:
			item, ok := strings.CutPrefix(l, "- ")
			if !ok {
				return out
			}
			out = append(out, item)
		}
	}
	return out
}
