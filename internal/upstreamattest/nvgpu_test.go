/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package upstreamattest

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestNVIDIAPinnedRoots(t *testing.T) {
	device, rim := pinnedNVIDIARoots()
	for _, tc := range []struct {
		name, got, want string
	}{
		{"device root", fingerprint(device.Raw), "102bf659d5419614c9d8e6aecebc80454eb26b1df6a769ac720b9a690b167b48"},
		{"RIM root", fingerprint(rim.Raw), "12977b5115acb0381179279fffeb5a8c4d264971ebb32298023a465fa41df5d1"},
	} {
		if tc.got != tc.want {
			t.Errorf("%s fingerprint = %s, want %s", tc.name, tc.got, tc.want)
		}
	}
}

func fingerprint(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// deviceEvidence returns a fixture's device evidence and the nonce it answers.
func deviceEvidence(t *testing.T, path string) ([]byte, string) {
	t.Helper()
	doc := loadTinfoilDoc(t, path)
	de, err := base64.StdEncoding.DecodeString(doc.DeviceEvidence)
	if err != nil {
		t.Fatal(err)
	}
	return de, doc.Challenge.Nonce
}

// Expected values read off the documents by a separate Python reading of
// NVIDIA's format, not by this code.
func TestCheckNVIDIAGPUs_Fixtures(t *testing.T) {
	for _, tc := range []struct {
		path, arch, chip string
		gpus             int
		driverRIM        string
		vbiosRIM         string
		belowFloor       bool // driver 595.71.05, under the 595 branch's floor
	}{
		{replicaTDXGLM, nvArchBlackwell, "GB110", 4, "NV_GPU_CC_DRIVER_GB110_595.71.05", "NV_GPU_VBIOS_G540_0216_887_971064000C", true},
		{replicaSNPTurin, nvArchBlackwell, "GB110", 4, "NV_GPU_CC_DRIVER_GB110_595.71.05", "NV_GPU_VBIOS_G540_0216_887_971064000C", true},
		{replicaSNPTurin7, nvArchBlackwell, "GB110", 1, "NV_GPU_CC_DRIVER_GB110_595.71.05", "NV_GPU_VBIOS_G540_0216_887_971064000C", true},
		{replicaTDXGPTOSS, nvArchHopper, "GH100", 1, "NV_GPU_DRIVER_GH100_595.71.05", "NV_GPU_VBIOS_G520_0280_895_9600D90002", true},
		{replicaHeadedGLM, nvArchBlackwell, "GB110", 4, "NV_GPU_CC_DRIVER_GB110_595.112.13", "NV_GPU_VBIOS_G540_0216_887_971064000C", false},
		{replicaHeadedGPTOSS, nvArchHopper, "GH100", 1, "NV_GPU_DRIVER_GH100_595.112.13", "NV_GPU_VBIOS_G520_0280_895_9600D90002", false},
	} {
		t.Run(tc.path, func(t *testing.T) {
			de, nonce := deviceEvidence(t, tc.path)
			_, err := checkNVIDIAGPUs(de, nonce, replicaCapturedAt(tc.path))
			if tc.belowFloor {
				if err == nil || !strings.Contains(err.Error(), "below the branch's floor 595.112.13") {
					t.Fatalf("err = %v, want the driver floor", err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			gpus, err := checkNVIDIAGPUsAnyDriver(de, nonce, replicaCapturedAt(tc.path))
			if err != nil {
				t.Fatal(err)
			}
			if len(gpus) != tc.gpus {
				t.Fatalf("%d GPUs, want %d", len(gpus), tc.gpus)
			}
			for _, g := range gpus {
				if g.arch != tc.arch || g.chip != tc.chip || g.driverRIMID() != tc.driverRIM || g.vbiosRIMID() != tc.vbiosRIM {
					t.Errorf("%s: %s %s %s %s", g.id, g.arch, g.chip, g.driverRIMID(), g.vbiosRIMID())
				}
				if len(g.measurements) != 64 || g.measurements[0] == nil || g.measurements[63] == nil {
					t.Errorf("%s: measurements indexed %v", g.id, slices.Sorted(maps.Keys(g.measurements)))
				}
			}
		})
	}
}

// TestNVDriverFloor pins the floor as literals; the boundary cases below
// read it, so only this says what the node enforces.
func TestNVDriverFloor(t *testing.T) {
	// NVIDIA bulletin 5950's Linux data-center rows.
	want := map[string]string{"580": "580.196.11", "595": "595.112.13", "620": "620.70.10"}
	if !maps.Equal(nvDriverFloors, want) {
		t.Fatalf("floors = %v, want %v", nvDriverFloors, want)
	}
	for driver, want := range map[string]string{
		"595.112.13":                   "",
		"595.112.14":                   "",
		"595.113.0":                    "",
		"595.112.13.1":                 "",
		"595.112.12":                   "below the branch's floor",
		"595.112.9":                    "below the branch's floor", // "9" > "13" as strings
		"595.99.99":                    "below the branch's floor", // "99" > "112" as strings
		"595.71.05":                    "below the branch's floor",
		"595.112":                      "below the branch's floor",
		"580.196.11":                   "",
		"580.196.07":                   "below the branch's floor", // vGPU 19.7, the last affected
		"620.70.10":                    "",
		"620.70.06":                    "below the branch's floor",
		"596.1.1":                      "no floor for",
		"590.48.01":                    "no floor for",
		"5950.1.1":                     "no floor for",
		"0595.112.13":                  "no floor for",
		"595.112.99999999999999999999": "below the branch's floor", // does not parse
		// Parts are decimal: NVIDIA zero-pads patch numbers, and 08 and 09
		// are not octal.
		"595.200.08":  "",
		"620.80.09":   "",
		"595.112.013": "",
		"595.0x71.0":  "below the branch's floor",
		// A part past the floor's length must parse too.
		"595.112.13.x": "below the branch's floor",
		"595.112.13.":  "below the branch's floor",
	} {
		err := nvCheckDriverFloor(driver)
		if want == "" {
			if err != nil {
				t.Errorf("%s: %v", driver, err)
			}
		} else if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: err = %v, want %q", driver, err, want)
		}
	}
}

// No fixture mixes drivers (items from two captures answer two nonces), so
// the per-GPU loop is checked on bare GPUs, the old driver last.
func TestNVCheckDriverFloors_EveryGPU(t *testing.T) {
	gpus := []*NVIDIAGPU{{id: "gpu0", driver: "595.112.13"}, {id: "gpu1", driver: "595.112.13"}, {id: "gpu2", driver: "595.71.05"}}
	if err := nvCheckDriverFloors(gpus); err == nil || !strings.Contains(err.Error(), `"gpu2": driver 595.71.05`) {
		t.Fatalf("err = %v, want gpu2's driver refused", err)
	}
	if err := nvCheckDriverFloors(gpus[:2]); err != nil {
		t.Fatal(err)
	}
	// And at the front and in the middle.
	for i := range 3 {
		set := []*NVIDIAGPU{{id: "gpu0", driver: "595.112.13"}, {id: "gpu1", driver: "595.112.13"}, {id: "gpu2", driver: "595.112.13"}}
		set[i].driver = "595.71.05"
		if err := nvCheckDriverFloors(set); err == nil || !strings.Contains(err.Error(), fmt.Sprintf(`"gpu%d": driver 595.71.05`, i)) {
			t.Fatalf("old driver on gpu%d: err = %v", i, err)
		}
	}
}

// TestAppraiseTinfoilReplica_DriverFloor: the appraisal enforces the floor
// when the policy is what production builds, refusing a 2026-12-10 replica
// (driver 595.71.05) and admitting the 2026-12-14 ones (595.112.13).
func TestAppraiseTinfoilReplica_DriverFloor(t *testing.T) {
	for _, tc := range []struct {
		path, project string
		turin         bool
		want          string
	}{
		{replicaTDXGLM, glmProject, false, "driver 595.71.05 is below the branch's floor 595.112.13"},
		{replicaSNPTurin7, gemmaProject, true, "driver 595.71.05 is below the branch's floor 595.112.13"},
		{replicaHeadedGLM, glmProject, false, ""},
		{replicaHeadedGPTOSS, "tinfoil-inference/gpt-oss-120b", false, ""},
		{replicaHeadedTurin7, gemmaProject, true, ""},
	} {
		t.Run(tc.path, func(t *testing.T) {
			doc := loadTinfoilDoc(t, tc.path)
			pol := replicaPolicy(tc.project)
			if tc.turin {
				pol = turinPolicy(t, doc, tc.project)
			}
			pol.noDriverFloor = false
			_, err := AppraiseTinfoilReplica(t.Context(), doc, doc.Challenge.Nonce, tc.project, pol, replicaCapturedAt(tc.path))
			if tc.want == "" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestNVVBIOSString(t *testing.T) {
	for in, want := range map[string]string{
		"00a5009601000000": "96.00.A5.00.01", // NVIDIA's own example
		"00d9009602000000": "96.00.D9.00.02",
	} {
		b, _ := hex.DecodeString(in)
		if got := nvVBIOSString(b); got != want {
			t.Errorf("%s = %s, want %s", in, got, want)
		}
	}
}

// mutateDevice edits a fixture's decoded device evidence and returns it
// re-encoded. The CPU binding is not recomputed: checkNVIDIAGPUs reads
// evidence the binding has already covered.
func mutateDevice(t *testing.T, de []byte, edit func(doc map[string]any)) []byte {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(de, &doc); err != nil {
		t.Fatal(err)
	}
	edit(doc)
	out, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func items(doc map[string]any) []any { return doc["items"].([]any) }

func gpuEvidence(doc map[string]any, i int) map[string]any {
	return items(doc)[i].(map[string]any)["evidence"].(map[string]any)
}

// editSPDM rewrites GPU i's SPDM report bytes.
func editSPDM(doc map[string]any, i int, edit func([]byte) []byte) {
	ev := gpuEvidence(doc, i)
	raw, _ := base64.StdEncoding.DecodeString(ev["evidence"].(string))
	ev["evidence"] = base64.StdEncoding.EncodeToString(edit(raw))
}

// editChain rewrites GPU i's certificate chain, as DER blocks.
func editChain(doc map[string]any, i int, edit func([][]byte) [][]byte) {
	ev := gpuEvidence(doc, i)
	raw, _ := base64.StdEncoding.DecodeString(ev["certificate"].(string))
	var ders [][]byte
	for {
		var b *pem.Block
		if b, raw = pem.Decode(raw); b == nil {
			break
		}
		ders = append(ders, b.Bytes)
	}
	var out []byte
	for _, d := range edit(ders) {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: d})...)
	}
	ev["certificate"] = base64.StdEncoding.EncodeToString(out)
}

func TestCheckNVIDIAGPUs_Refusals(t *testing.T) {
	glm, glmNonce := deviceEvidence(t, replicaTDXGLM)
	oss, ossNonce := deviceEvidence(t, replicaTDXGPTOSS)
	_, otherRoot := pinnedNVIDIARoots()

	for _, tc := range []struct {
		name  string
		de    []byte
		nonce string
		want  string
	}{
		{"document nonce differs", glm, ossNonce, "answers another nonce"},
		{"item nonce differs", mutateDevice(t, glm, func(d map[string]any) {
			gpuEvidence(d, 2)["nonce"] = ossNonce
		}), glmNonce, "answers another nonce"},
		{"request nonce differs", mutateDevice(t, glm, func(d map[string]any) {
			editSPDM(d, 1, func(b []byte) []byte { b[10] ^= 1; return b })
		}), glmNonce, "request carries another nonce"},
		{"a measurement byte differs", mutateDevice(t, glm, func(d map[string]any) {
			editSPDM(d, 0, func(b []byte) []byte { b[spdmRequestLen+spdmResponseFixedLen+20] ^= 1; return b })
		}), glmNonce, "does not verify to its leaf"},
		{"signature differs", mutateDevice(t, oss, func(d map[string]any) {
			editSPDM(d, 0, func(b []byte) []byte { b[len(b)-1] ^= 1; return b })
		}), ossNonce, "does not verify to its leaf"},
		{"bytes after the signature", mutateDevice(t, oss, func(d map[string]any) {
			editSPDM(d, 0, func(b []byte) []byte { return append(b, 0) })
		}), ossNonce, "SPDM signature is 97 bytes"},
		{"SPDM 1.2", mutateDevice(t, oss, func(d map[string]any) {
			editSPDM(d, 0, func(b []byte) []byte { b[0] = 0x12; return b })
		}), ossNonce, "not 1.1 GET_MEASUREMENTS"},
		{"unsigned request", mutateDevice(t, oss, func(d map[string]any) {
			editSPDM(d, 0, func(b []byte) []byte { b[2] = 0; return b })
		}), ossNonce, "not every one signed"},
		{"four certificates", mutateDevice(t, oss, func(d map[string]any) {
			editChain(d, 0, func(c [][]byte) [][]byte { return slices.Delete(c, 2, 3) })
		}), ossNonce, "4 certificates"},
		{"six certificates", mutateDevice(t, oss, func(d map[string]any) {
			editChain(d, 0, func(c [][]byte) [][]byte { return slices.Insert(c, 2, c[2]) })
		}), ossNonce, "6 certificates"},
		{"intermediates reordered", mutateDevice(t, oss, func(d map[string]any) {
			editChain(d, 0, func(c [][]byte) [][]byte { c[1], c[2] = c[2], c[1]; return c })
		}), ossNonce, "not the path it verifies along"},
		{"a PEM header on a certificate", mutateDevice(t, oss, func(d map[string]any) {
			ev := gpuEvidence(d, 0)
			raw, _ := base64.StdEncoding.DecodeString(ev["certificate"].(string))
			b, rest := pem.Decode(raw)
			b.Headers = map[string]string{"Comment": "x"}
			ev["certificate"] = base64.StdEncoding.EncodeToString(append(pem.EncodeToMemory(b), rest...))
		}), ossNonce, "carries a"},
		{"another root", mutateDevice(t, oss, func(d map[string]any) {
			editChain(d, 0, func(c [][]byte) [][]byte { c[4] = otherRoot.Raw; return c })
		}), ossNonce, "does not end at NVIDIA's device root"},
		{"another GPU's leaf", mutateDevice(t, glm, func(d map[string]any) {
			var leaf []byte
			editChain(d, 1, func(c [][]byte) [][]byte { leaf = c[0]; return c })
			editChain(d, 0, func(c [][]byte) [][]byte { c[0] = leaf; return c })
		}), glmNonce, "certificate chain"},
		{"arch lies", mutateDevice(t, glm, func(d map[string]any) {
			gpuEvidence(d, 3)["arch"] = nvArchHopper
		}), glmNonce, `evidence says "HOPPER"`},
		{"one GPU twice", mutateDevice(t, glm, func(d map[string]any) {
			dup := maps.Clone(items(d)[0].(map[string]any))
			dup["id"] = "gpu9"
			d["items"] = append(items(d), dup)
		}), glmNonce, "are the same device"},
		{"one id twice", mutateDevice(t, glm, func(d map[string]any) {
			items(d)[1].(map[string]any)["id"] = "gpu0"
		}), glmNonce, "lists \"gpu0\" twice"},
		{"no GPU", mutateDevice(t, glm, func(d map[string]any) { d["items"] = []any{} }), glmNonce, "attests no GPU"},
		{"another kind of device", mutateDevice(t, glm, func(d map[string]any) {
			items(d)[0].(map[string]any)["kind"] = "switch"
		}), glmNonce, "does not appraise"},
		{"a field this build does not read", mutateDevice(t, glm, func(d map[string]any) {
			gpuEvidence(d, 0)["topology"] = "x"
		}), glmNonce, "unknown field"},
		{"another device-evidence format", mutateDevice(t, glm, func(d map[string]any) {
			d["format"] = "https://tinfoil.sh/device-evidence/v2"
		}), glmNonce, "device evidence format"},
		{"more devices than a board holds", mutateDevice(t, glm, func(d map[string]any) {
			for i := len(items(d)); i <= nvMaxGPUs; i++ {
				dup := maps.Clone(items(d)[0].(map[string]any))
				dup["id"] = fmt.Sprintf("gpu%d", i)
				d["items"] = append(items(d), dup)
			}
		}), glmNonce, "more than 8"},
		{"a closing brace after the document", append(slices.Clone(glm), '}'), glmNonce, "trailing data"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := checkNVIDIAGPUsAnyDriver(tc.de, tc.nonce, registryFixtureNow)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want it to mention %q", err, tc.want)
			}
		})
	}
}

// TestCheckNVIDIAGPUs_TheSetRules runs the mode rule through checkNVIDIAGPUs
// itself, over GPUs no signed fixture combines: two Hopper GPUs, and Hopper
// beside Blackwell.
func TestCheckNVIDIAGPUs_TheSetRules(t *testing.T) {
	glm, glmNonce := deviceEvidence(t, replicaTDXGLM)
	blackwell, err := checkNVIDIAGPUsAnyDriver(glm, glmNonce, registryFixtureNow)
	if err != nil {
		t.Fatal(err)
	}
	_, hopper := fixtureGPU(t, replicaTDXGPTOSS)
	// Another chip: the BROM certificate is what tells two GPUs apart.
	otherHopper := *hopper
	otherHopper.chain = slices.Clone(hopper.chain)
	otherHopper.chain[1] = blackwell[0].chain[1]

	for _, tc := range []struct {
		name string
		set  []*NVIDIAGPU
		want string
	}{
		{"four Blackwell", blackwell, ""},
		{"two Hopper", []*NVIDIAGPU{hopper, &otherHopper}, "2 Hopper GPUs"},
		{"Hopper beside Blackwell", []*NVIDIAGPU{blackwell[0], hopper}, "mixes"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			de := mutateDevice(t, glm, func(d map[string]any) { d["items"] = items(d)[:len(tc.set)] })
			n := 0
			_, err := checkNVIDIAGPUsWith(de, glmNonce, registryFixtureNow, func(string, tinfoilNVIDIAEvidence, []byte, time.Time) (*NVIDIAGPU, error) {
				n++
				return tc.set[n-1], nil
			})
			if tc.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want it to mention %q", err, tc.want)
			}
		})
	}
}

// TestNVChainIdentity runs over names a signed chain cannot be edited to
// carry: the chain's signatures are checked first, so only the name rules are
// left to test.
func TestNVChainIdentity(t *testing.T) {
	chain := func(leaf, brom, identity string) []*x509.Certificate {
		var c []*x509.Certificate
		for _, cn := range []string{leaf, brom, "ICA", identity, "root"} {
			c = append(c, &x509.Certificate{Subject: pkix.Name{CommonName: cn}})
		}
		return c
	}
	for _, tc := range []struct {
		name, leaf, brom, identity string
		arch, chip, want           string
	}{
		{"Hopper", "GH100 A01 GSP FMC LF", "GH100 A01 GSP BROM", "NVIDIA GH100 Identity", nvArchHopper, "GH100", ""},
		{"Blackwell GB110", "GB110 A01 GSP FMC LF", "GB110 A01 GSP BROM", "NVIDIA GB100 Identity", nvArchBlackwell, "GB110", ""},
		{"a leaf naming another chip", "GB100 A01 GSP FMC LF", "GB110 A01 GSP BROM", "NVIDIA GB100 Identity", "", "", "do not name one"},
		{"a Blackwell chip under Hopper's identity", "GB110 A01 GSP FMC LF", "GB110 A01 GSP BROM", "NVIDIA GH100 Identity", "", "", "do not name one"},
		{"another identity CA", "GH100 A01 GSP FMC LF", "GH100 A01 GSP BROM", "NVIDIA GR100 Identity", "", "", "not an architecture"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			arch, chip, err := nvChainIdentity(chain(tc.leaf, tc.brom, tc.identity))
			if tc.want == "" {
				if err != nil || arch != tc.arch || chip != tc.chip {
					t.Fatalf("got %q %q %v, want %q %q", arch, chip, err, tc.arch, tc.chip)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

// TestNVLeafFWID reads extensions built here, since a signed leaf cannot be
// edited: both layouts, the digest algorithm, and DiceTcbInfo's one fwids.
func TestNVLeafFWID(t *testing.T) {
	digest := make([]byte, 48)
	digest[0] = 7
	marshal := func(v any) []byte {
		b, err := asn1.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	hopper := func(alg asn1.ObjectIdentifier) []byte {
		return marshal(struct {
			Version int
			SPKI    asn1.RawValue
			FWID    nvFWID
		}{1, asn1.RawValue{FullBytes: []byte{0x30, 0}}, nvFWID{alg, digest}})
	}
	dice := func(alg asn1.ObjectIdentifier, fwidsFields int) []byte {
		var body []byte
		for range fwidsFields {
			body = append(body, marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 6, IsCompound: true, Bytes: marshal(nvFWID{alg, digest})})...)
		}
		return marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: body})
	}
	sha256OID := asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	for _, tc := range []struct {
		name, arch string
		oid        asn1.ObjectIdentifier
		val        []byte
		want       string
	}{
		{"Hopper", nvArchHopper, oidNVHopperFWID, hopper(oidSHA384), ""},
		{"Hopper, another algorithm", nvArchHopper, oidNVHopperFWID, hopper(sha256OID), "not SHA-384"},
		{"Blackwell", nvArchBlackwell, oidNVBlackwellFWID, dice(oidSHA384, 1), ""},
		{"Blackwell, another algorithm", nvArchBlackwell, oidNVBlackwellFWID, dice(sha256OID, 1), "not SHA-384"},
		{"Blackwell, fwids twice", nvArchBlackwell, oidNVBlackwellFWID, dice(oidSHA384, 2), "does not parse"},
		{"Blackwell, no fwids", nvArchBlackwell, oidNVBlackwellFWID, dice(oidSHA384, 0), "lists no FWID"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			leaf := &x509.Certificate{Extensions: []pkix.Extension{{Id: tc.oid, Value: tc.val}}}
			got, err := nvLeafFWID(leaf, tc.arch)
			if tc.want == "" {
				if err != nil || !bytes.Equal(got, digest) {
					t.Fatalf("got %x, %v", got, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

// TestParseSPDMReport_RecordRefusals: the measurement record's own rules,
// which sit before the signature, so a synthetic report reaches them.
func TestParseSPDMReport_RecordRefusals(t *testing.T) {
	block := func(idx byte) []byte {
		b := []byte{idx, spdmDMTFMeasureSpec, 51, 0, 0x01, 48, 0}
		return append(b, make([]byte, 48)...)
	}
	report := func(blocks int, rec []byte) []byte {
		b := append([]byte{spdmVersion11, spdmGetMeasurements, spdmSignatureReqBit, spdmAllMeasurements}, make([]byte, spdmNonceLen+1)...)
		b = append(b, spdmVersion11, spdmMeasurements, 0, 0, byte(blocks), byte(len(rec)), byte(len(rec)>>8), byte(len(rec)>>16))
		b = append(b, rec...)
		b = append(b, make([]byte, spdmNonceLen)...)
		b = append(b, 0, 0) // no opaque data
		return append(b, make([]byte, spdmSignatureLen)...)
	}
	for _, tc := range []struct {
		name   string
		blocks int
		rec    []byte
		want   string
	}{
		{"the reference", 2, append(block(1), block(2)...), ""},
		{"index 0", 1, block(0), "index 0 is reserved"},
		{"index 255", 1, block(0xFF), "index 255 is reserved"},
		{"an index twice", 2, append(block(1), block(1)...), "twice"},
		{"bytes after the last block", 1, append(block(1), 0), "bytes after its last block"},
		{"fewer blocks than declared", 2, block(1), "ends inside a block header"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, err := parseSPDMReport(report(tc.blocks, tc.rec))
			if tc.want == "" {
				if err != nil || len(r.measurements) != 2 || r.measurements[0] == nil {
					t.Fatalf("err = %v, measurements %v", err, r)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

// The parsers read the gateway's bytes before any signature is checked, so
// no input may panic them.
func FuzzParseSPDMReport(f *testing.F) {
	for _, p := range replicaFixtures {
		raw, err := os.ReadFile(p)
		if err != nil {
			f.Fatal(err)
		}
		var doc TinfoilDocument
		if err := json.Unmarshal(raw, &doc); err != nil {
			f.Fatal(err)
		}
		de, _ := base64.StdEncoding.DecodeString(doc.DeviceEvidence)
		var dev tinfoilDeviceEvidence
		if err := json.Unmarshal(de, &dev); err != nil {
			f.Fatal(err)
		}
		var ev tinfoilNVIDIAEvidence
		if err := json.Unmarshal(dev.Items[0].Evidence, &ev); err != nil {
			f.Fatal(err)
		}
		spdm, _ := base64.StdEncoding.DecodeString(ev.Evidence)
		f.Add(spdm)
	}
	f.Fuzz(func(_ *testing.T, b []byte) { _, _ = parseSPDMReport(b) })
}

func FuzzParseNVOpaque(f *testing.F) {
	f.Add([]byte{3, 0, 2, 0, 'a', 'b', 20, 0, 1, 0, 0})
	f.Add([]byte("NVDAOD"))
	f.Add([]byte{0, 0, 0xFF, 0xFF})
	f.Add(append(headed(0, 2, 0, 0), headedField(3, 0x86, 2)...))
	f.Add([]byte("NVDAOD\x00\x00\x02\x00"))
	f.Add([]byte("NVDAOD\x00\x00\x02\x00\x00"))
	f.Fuzz(func(_ *testing.T, b []byte) { _, _, _ = parseNVOpaque(b) })
}

// fixtureGPU returns a fixture GPU's parsed report and chain, for the checks
// that run after the signature, whose inputs a test cannot re-sign.
func fixtureGPU(t *testing.T, path string) (*spdmReport, *NVIDIAGPU) {
	t.Helper()
	de, nonce := deviceEvidence(t, path)
	gpus, err := checkNVIDIAGPUsAnyDriver(de, nonce, replicaCapturedAt(path))
	if err != nil {
		t.Fatal(err)
	}
	var doc tinfoilDeviceEvidence
	if err := json.Unmarshal(de, &doc); err != nil {
		t.Fatal(err)
	}
	var ev tinfoilNVIDIAEvidence
	if err := json.Unmarshal(doc.Items[0].Evidence, &ev); err != nil {
		t.Fatal(err)
	}
	raw, _ := base64.StdEncoding.DecodeString(ev.Evidence)
	r, err := parseSPDMReport(raw)
	if err != nil {
		t.Fatal(err)
	}
	return r, gpus[0]
}

func TestNVReadFields_Refusals(t *testing.T) {
	u16 := func(v uint16) []byte { return binary.LittleEndian.AppendUint16(nil, v) }
	for _, tc := range []struct {
		name, path string
		edit       func(f map[uint16][]byte)
		want       string
	}{
		{"FWID absent", replicaTDXGPTOSS, func(f map[uint16][]byte) { delete(f, nvOpaqueFWID) }, "carries no FWID"},
		{"FWID differs", replicaTDXGLM, func(f map[uint16][]byte) { f[nvOpaqueFWID] = make([]byte, 48) }, "not its leaf certificate's"},
		{"opaque version 2", replicaTDXGLM, func(f map[uint16][]byte) { f[nvOpaqueDataVersion] = u16(2) }, "opaque data version"},
		{"opaque version with a trailing byte", replicaTDXGLM, func(f map[uint16][]byte) { f[nvOpaqueDataVersion] = []byte{1, 0, 0} }, "opaque data version"},
		{"NVDEC0 unknown", replicaTDXGPTOSS, func(f map[uint16][]byte) { f[nvOpaqueNVDEC0Status] = []byte{0} }, "NVDEC0 status"},
		{"Hopper in multi-GPU mode", replicaTDXGPTOSS, func(f map[uint16][]byte) { f[nvOpaqueFeatureFlag] = u16(1) }, "Hopper GPU in mode 1"},
		{"Hopper in protected PCIe", replicaTDXGPTOSS, func(f map[uint16][]byte) { f[nvOpaqueProtectedPCIe] = []byte{0xAA} }, "protected PCIe aa"},
		{"Hopper without PCIe status", replicaTDXGPTOSS, func(f map[uint16][]byte) { delete(f, nvOpaqueProtectedPCIe) }, "Hopper GPU in mode 0"},
		{"Blackwell in mode 0", replicaTDXGLM, func(f map[uint16][]byte) { f[nvOpaqueFeatureFlag] = u16(0) }, "Blackwell GPU in mode 0"},
		{"Blackwell with PCIe status", replicaTDXGLM, func(f map[uint16][]byte) { f[nvOpaqueProtectedPCIe] = []byte{0x55} }, "Blackwell GPU in mode 1"},
		{"chip info differs", replicaTDXGLM, func(f map[uint16][]byte) { f[nvOpaqueChipInfo] = []byte("GB100\x00") }, `names chip "GB100"`},
		{"driver steers the RIM path", replicaTDXGLM, func(f map[uint16][]byte) { f[nvOpaqueDriverVersion] = []byte("595.71/../x\x00") }, "driver version"},
		{"VBIOS short", replicaTDXGLM, func(f map[uint16][]byte) { f[nvOpaqueVBIOSVersion] = make([]byte, 7) }, "VBIOS version is 7 bytes"},
		{"project absent", replicaTDXGLM, func(f map[uint16][]byte) { delete(f, nvOpaqueProject) }, "project: absent"},
		{"headed: Hopper in multi-GPU mode", replicaHeadedGPTOSS, func(f map[uint16][]byte) { f[nvOpaqueFeatureFlag] = u16(1) }, "Hopper GPU in mode 1"},
		{"headed: FWID differs", replicaHeadedGLM, func(f map[uint16][]byte) { f[nvOpaqueFWID] = make([]byte, 48) }, "not its leaf certificate's"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, g := fixtureGPU(t, tc.path)
			r.opaque = maps.Clone(r.opaque)
			tc.edit(r.opaque)
			_, err := nvReadFields(g.id, r, g.chain, g.arch, g.chip)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want it to mention %q", err, tc.want)
			}
		})
	}
}

// TestNVReadFields_HeadedValueTypes: in the headed layout a field the check
// reads must carry the value type every GPU sent, and field 34 is not read,
// as NVIDIA's verifier does not read it once a header gives the version.
func TestNVReadFields_HeadedValueTypes(t *testing.T) {
	// Every field nvReadFields reads, with the value type all 174 GPUs of the
	// 2026-12-14 capture sent it under, read off by a separate decoder.
	want := map[uint16]uint16{3: 0x86, 6: 0x86, 11: 0x82, 15: 0x82, 17: 0x82, 18: 0x82, 20: 0x01, 21: 0x85, 35: 0x82, 36: 0x85}
	if !maps.Equal(nvOpaqueValueTypes, want) {
		t.Fatalf("nvOpaqueValueTypes = %v, want %v", nvOpaqueValueTypes, want)
	}
	for _, path := range []string{replicaHeadedGLM, replicaHeadedGPTOSS} {
		r, g := fixtureGPU(t, path)
		if r.valueTypes == nil {
			t.Fatalf("%s parsed as the legacy layout", path)
		}
		for typ, vt := range want {
			if _, sent := r.valueTypes[typ]; !sent {
				if typ == nvOpaqueProtectedPCIe && g.arch == nvArchBlackwell || typ == nvOpaqueChipInfo && g.arch == nvArchHopper {
					continue
				}
				t.Fatalf("%s: field %d absent", path, typ)
			}
			r2 := *r
			r2.valueTypes = maps.Clone(r.valueTypes)
			r2.valueTypes[typ] = vt ^ 0x80
			_, err := nvReadFields(g.id, &r2, g.chain, g.arch, g.chip)
			if want := fmt.Sprintf("opaque field %d has value type", typ); err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("%s field %d: err = %v, want %q", path, typ, err, want)
			}
		}
	}

	r, g := fixtureGPU(t, replicaHeadedGLM)

	r2 := *r
	r2.opaque = maps.Clone(r.opaque)
	r2.opaque[nvOpaqueDataVersion] = []byte{9, 9}
	if _, err := nvReadFields(g.id, &r2, g.chain, g.arch, g.chip); err != nil {
		t.Fatalf("headed report with field 34 changed: %v", err)
	}
	// The same report read as legacy must apply the legacy version rule.
	r2.valueTypes = nil
	if _, err := nvReadFields(g.id, &r2, g.chain, g.arch, g.chip); err == nil || !strings.Contains(err.Error(), "opaque data version") {
		t.Fatalf("legacy read: err = %v", err)
	}
}

func TestNVCheckMode(t *testing.T) {
	h, b := &NVIDIAGPU{arch: nvArchHopper}, &NVIDIAGPU{arch: nvArchBlackwell}
	for _, tc := range []struct {
		name string
		gpus []*NVIDIAGPU
		ok   bool
	}{
		{"one Hopper", []*NVIDIAGPU{h}, true},
		{"two Hopper", []*NVIDIAGPU{h, h}, false},
		{"eight Blackwell", slices.Repeat([]*NVIDIAGPU{b}, 8), true},
		{"mixed", []*NVIDIAGPU{b, h}, false},
	} {
		if err := nvCheckMode(tc.gpus); (err == nil) != tc.ok {
			t.Errorf("%s: err = %v", tc.name, err)
		}
	}
}

func TestParseNVOpaque(t *testing.T) {
	field := func(typ, n uint16) []byte {
		b := binary.LittleEndian.AppendUint16(nil, typ)
		return append(binary.LittleEndian.AppendUint16(b, n), make([]byte, n)...)
	}
	for _, tc := range []struct {
		name string
		in   []byte
		want string
	}{
		{"a type twice", append(field(3, 2), field(3, 2)...), "field 3 twice"},
		{"overrun", field(3, 2)[:5], "overruns"},
		{"short header", []byte{1, 0, 2}, "inside a field header"},
		{"headed version 1", headed(0, 1, 0, 0), "version 1.0"},
		{"headed version 3", headed(0, 3, 0, 0), "version 3.0"},
		{"another profile", headed(1, 2, 0, 0), "profile 1"},
		{"a profile in the high byte", headed(0x0100, 2, 0, 0), "profile 256"},
		{"a header cut short", []byte("NVDAOD\x00\x00\x02"), "inside its NVDAOD header"},
		// Everything the header gate reads, without the bytes after it.
		{"a header of 10 bytes", []byte("NVDAOD\x00\x00\x02\x00"), "inside its NVDAOD header"},
		{"a header of 11 bytes", []byte("NVDAOD\x00\x00\x02\x00\x00"), "inside its NVDAOD header"},
		{"MSRSCNT a partial entry", field(12, 6), "MSRSCNT"},
		{"switch PDI a partial entry", field(22, 12), "switch PDI"},
		{"headed MSRSCNT a partial entry", append(headed(0, 2, 0, 0), headedField(12, 0x84, 255)...), "MSRSCNT"},
		{"a headed field cut short", append(headed(0, 2, 0, 0), 3, 0, 0x86, 0, 2), "inside a field header"},
		{"a headed type twice", append(headed(0, 2, 0, 0), append(headedField(3, 0x86, 2), headedField(3, 0x86, 2)...)...), "field 3 twice"},
		{"a headed overrun", append(headed(0, 2, 0, 0), headedField(3, 0x86, 2)[:7]...), "overruns"},
	} {
		if _, _, err := parseNVOpaque(tc.in); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want %q", tc.name, err, tc.want)
		}
	}

	f, vt, err := parseNVOpaque(append(headed(0, 2, 0, 0), append(headedField(3, 0x86, 2), headedField(37, 0x87, 2)...)...))
	if err != nil || len(f[3]) != 2 || vt[3] != 0x86 || vt[37] != 0x87 {
		t.Fatalf("headed: %v %v %v", f, vt, err)
	}
	if f, vt, err := parseNVOpaque(field(3, 2)); err != nil || vt != nil || len(f[3]) != 2 {
		t.Fatalf("legacy: %v %v %v", f, vt, err)
	}
	// A minor version or the reserved word is not gated, as NVIDIA's is not.
	for _, h := range [][]byte{headed(0, 2, 1, 0), headed(0, 2, 0, 1)} {
		if _, _, err := parseNVOpaque(append(h, headedField(3, 0x86, 2)...)); err != nil {
			t.Errorf("header %x: %v", h, err)
		}
	}
	// 3 MSRSCNT counts and 3 switch PDIs: whole entries, but not a multiple of
	// any larger size.
	if _, _, err := parseNVOpaque(append(field(12, 12), field(22, 24)...)); err != nil {
		t.Errorf("whole MSRSCNT and switch PDI entries: %v", err)
	}
}

// headed is an NVDAOD header: profile, major, minor, reserved.
func headed(profile uint16, major, minor byte, reserved uint16) []byte {
	b := append([]byte("NVDAOD"), binary.LittleEndian.AppendUint16(nil, profile)...)
	b = append(b, major, minor)
	return binary.LittleEndian.AppendUint16(b, reserved)
}

func headedField(typ, valueType, n uint16) []byte {
	b := binary.LittleEndian.AppendUint16(nil, typ)
	b = binary.LittleEndian.AppendUint16(b, valueType)
	return append(binary.LittleEndian.AppendUint16(b, n), make([]byte, n)...)
}
