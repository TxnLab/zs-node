/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package upstreamattest

import (
	"encoding/base64"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
)

const (
	rimGB110Driver = "NV_GPU_CC_DRIVER_GB110_595.71.05"
	rimGB110VBIOS  = "NV_GPU_VBIOS_G540_0216_887_971064000C"
)

func rimXML(t *testing.T, id string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(nvidiaTestdata, id+".xml"))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestParseNVRIM_Fixtures(t *testing.T) {
	for id, want := range map[string]struct {
		version string
		active  int
	}{
		rimGB110Driver:                          {"595.71.05", 19},
		rimGB110VBIOS:                           {"97.10.64.00.0C", 19},
		"NV_GPU_DRIVER_GH100_595.71.05":         {"595.71.05", 22},
		"NV_GPU_VBIOS_G520_0280_895_9600D90002": {"96.00.D9.00.02", 11},
	} {
		r, err := parseNVRIM(id, []byte(rimXML(t, id)), nvidiaCapturedAt())
		if err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		if r.version != want.version || len(r.golden) != want.active || len(r.chain) != nvRIMChainLen {
			t.Errorf("%s: version %s, %d active, %d certificates", id, r.version, len(r.golden), len(r.chain))
		}
	}
}

// x509CertElem matches one KeyInfo certificate in a RIM as served.
var x509CertElem = regexp.MustCompile(`<ds:X509Certificate>[^<]+</ds:X509Certificate>`)

func TestParseNVRIM_Refusals(t *testing.T) {
	doc := rimXML(t, rimGB110Driver)
	certs := x509CertElem.FindAllString(doc, -1)
	device, _ := pinnedNVIDIARoots()
	deviceRoot := "<ds:X509Certificate>" + base64.StdEncoding.EncodeToString(device.Raw) + "</ds:X509Certificate>"
	firstActive := regexp.MustCompile(`(active="True"[^>]*Hash0=")([0-9a-f])`)
	signer, _ := nvRIMChain(mustSig(t, doc), nvidiaCapturedAt())

	for _, tc := range []struct {
		name string
		xml  string
		now  time.Time
		want string
	}{
		{"a reference value differs", firstActive.ReplaceAllStringFunc(doc, func(s string) string {
			if strings.HasSuffix(s, "0") {
				return s[:len(s)-1] + "1"
			}
			return s[:len(s)-1] + "0"
		}), time.Time{}, "signature"},
		{"a resource is added", strings.Replace(doc, "</ns0:Payload>",
			`<ns0:Resource type="Measurement" index="200" active="True" alternatives="1" ns2:Hash0="`+strings.Repeat("00", 48)+`" name="x" size="48"/></ns0:Payload>`, 1),
			time.Time{}, "signature"},
		{"three certificates", strings.Replace(doc, certs[2], "", 1), time.Time{}, "3 certificates"},
		{"five certificates", strings.Replace(doc, certs[2], certs[2]+certs[2], 1), time.Time{}, "5 certificates"},
		{"another root", strings.Replace(doc, certs[3], deviceRoot, 1), time.Time{}, "does not end at NVIDIA's RIM root"},
		{"intermediates reordered", strings.NewReplacer(certs[1], certs[2], certs[2], certs[1]).Replace(doc), time.Time{}, "not the path"},
		{"signer swapped for its CA", strings.NewReplacer(certs[0], certs[1]).Replace(doc), time.Time{}, "signer chain"},
		{"signature truncated", regexp.MustCompile(`<ds:SignatureValue>[^<]{8}`).ReplaceAllString(doc, "<ds:SignatureValue>"), time.Time{}, "not 96 bytes"},
		{"two signatures", strings.Replace(doc, "</SoftwareIdentity>", `<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"/></SoftwareIdentity>`, 1), time.Time{}, "2 signatures"},
		{"signer expired", doc, signer[0].NotAfter.Add(time.Hour), "signer chain"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := tc.now
			if now.IsZero() {
				now = nvidiaCapturedAt()
			}
			_, err := parseNVRIM(rimGB110Driver, []byte(tc.xml), now)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want it to mention %q", err, tc.want)
			}
		})
	}
}

func mustSig(t *testing.T, xml string) *etree.Element {
	t.Helper()
	doc := etree.NewDocument()
	if err := doc.ReadFromString(xml); err != nil {
		t.Fatal(err)
	}
	return doc.Root().FindElement("./Signature")
}

func TestReadNVRIM_Refusals(t *testing.T) {
	const h = `h:Hash0="` + "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000" + `"`
	res := func(attrs string) string { return `<Resource type="Measurement" ` + attrs + `/>` }
	ok := res(`index="1" active="True" alternatives="1" ` + h)
	doc := func(body string) string {
		return `<SoftwareIdentity xmlns="` + nvSWIDNamespace + `" xmlns:h="` + nvSHA384Namespace + `" xmlns:o="urn:other">` + body + `</SoftwareIdentity>`
	}
	const meta = `<Meta colloquialVersion="1.0" edition="GPU" product="GB110"/>`
	payload := func(rs ...string) string { return meta + `<Payload>` + strings.Join(rs, "") + `</Payload>` }
	for _, tc := range []struct{ name, xml, want string }{
		{"the reference", doc(payload(ok)), ""},
		{"an opaque minSvn record", doc(payload(ok, res(`index="4097" active="True" alternatives="1" `+h))), "not one an SPDM report carries"},
		{"the highest SPDM index", doc(payload(ok, res(`index="253" active="True" alternatives="1" `+h))), ""},
		{"one past it", doc(payload(ok, res(`index="254" active="True" alternatives="1" `+h))), "not one an SPDM report carries"},
		{"an index twice", doc(payload(ok, ok)), "index 1 twice"},
		{"fewer digests than declared", doc(payload(res(`index="1" active="True" alternatives="2" ` + h))), "declares \"2\" alternatives"},
		{"a digest of another algorithm", doc(payload(res(`index="1" active="True" alternatives="1" ` + strings.Replace(h, "h:", "o:", 1)))), "not SHA-384"},
		{"another payload child", doc(payload(ok, `<Link/>`)), "payload carries a Link"},
		{"active neither", doc(payload(res(`index="1" active="yes" alternatives="1" ` + h))), `active is "yes"`},
		{"another resource type", doc(payload(strings.Replace(ok, `"Measurement"`, `"Opaque"`, 1))), `of type "Opaque"`},
		{"no Meta", doc(`<Payload>` + ok + `</Payload>`), "no Meta"},
		{"another product line", doc(strings.Replace(payload(ok), `edition="GPU"`, `edition="NIC"`, 1)), "not a GPU"},
		{"no product", doc(strings.Replace(payload(ok), ` product="GB110"`, "", 1)), "not a GPU"},
		{"two payloads", doc(payload(ok) + `<Payload/>`), "two Payload"},
		{"no active measurement", doc(payload(res(`index="1" active="False" alternatives="1" ` + h))), "no active measurement"},
		{"another root", `<Other xmlns="` + nvSWIDNamespace + `"/>`, "not a SWID SoftwareIdentity"},
		{"the root in another namespace", `<SoftwareIdentity xmlns="urn:other"/>`, "not a SWID SoftwareIdentity"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := etree.NewDocument()
			if err := d.ReadFromString(tc.xml); err != nil {
				t.Fatal(err)
			}
			_, err := readNVRIM(d.Root())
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

// fixtureRIMs returns the GB110 fixture's first GPU and its two RIMs.
func fixtureRIMs(t *testing.T) (*NVIDIAGPU, *nvRIM, *nvRIM) {
	t.Helper()
	_, g := fixtureGPU(t, replicaTDXGLM)
	var rims []*nvRIM
	for _, id := range []string{rimGB110Driver, rimGB110VBIOS} {
		r, err := parseNVRIM(id, []byte(rimXML(t, id)), nvidiaCapturedAt())
		if err != nil {
			t.Fatal(err)
		}
		rims = append(rims, r)
	}
	return g, rims[0], rims[1]
}

func TestNVCompare(t *testing.T) {
	g, driver, vbios := fixtureRIMs(t)
	if err := nvCompare(g, driver, vbios); err != nil {
		t.Fatal(err)
	}
	someIdx := slices.Sorted(maps.Keys(driver.golden))[0]
	clone := func(r *nvRIM) *nvRIM { c := *r; c.golden = maps.Clone(r.golden); return &c }
	cloneGPU := func() *NVIDIAGPU { c := *g; c.measurements = maps.Clone(g.measurements); return &c }

	for _, tc := range []struct {
		name string
		edit func(g *NVIDIAGPU, d, v *nvRIM)
		want string
	}{
		{"driver RIM of another version", func(_ *NVIDIAGPU, d, _ *nvRIM) { d.version = "595.71.06" }, "driver RIM"},
		{"driver RIM signed for another chip", func(_ *NVIDIAGPU, d, _ *nvRIM) { d.product = "GB100" }, `signed for "GB100"`},
		{"VBIOS RIM signed for another chip", func(_ *NVIDIAGPU, _, v *nvRIM) { v.product = "GH100" }, `signed for "GH100"`},
		{"VBIOS RIM of another version", func(_ *NVIDIAGPU, _, v *nvRIM) { v.version = "97.10.64.00.0D" }, "VBIOS RIM"},
		{"both claim an index", func(_ *NVIDIAGPU, d, v *nvRIM) { v.golden[someIdx] = d.golden[someIdx] }, "both claim index"},
		{"a measurement differs by a byte", func(g *NVIDIAGPU, _, _ *nvRIM) {
			m := slices.Clone(g.measurements[someIdx])
			m[0] ^= 1
			g.measurements[someIdx] = m
		}, "does not list"},
		{"a measurement is missing", func(g *NVIDIAGPU, _, _ *nvRIM) { delete(g.measurements, someIdx) }, "does not measure"},
		{"NVDEC0 enabled checks index 35", func(g *NVIDIAGPU, d, _ *nvRIM) {
			g.nvdec0 = nvNVDEC0Enabled
			d.golden[35] = [][]byte{slices.Repeat([]byte{0xFF}, 48)}
		}, "index 35"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gg, d, v := cloneGPU(), clone(driver), clone(vbios)
			tc.edit(gg, d, v)
			if err := nvCompare(gg, d, v); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want it to mention %q", err, tc.want)
			}
		})
	}

	t.Run("NVDEC0 disabled skips index 35", func(t *testing.T) {
		gg, d := cloneGPU(), clone(driver)
		gg.nvdec0 = nvNVDEC0Disabled
		d.golden[35] = [][]byte{slices.Repeat([]byte{0xFF}, 48)}
		if err := nvCompare(gg, d, vbios); err != nil {
			t.Fatal(err)
		}
	})
}

func TestNVRIMStore_Fetch(t *testing.T) {
	doc := rimXML(t, rimGB110Driver)
	body := func(id, format string) []byte {
		b, _ := json.Marshal(map[string]string{"id": id, "rim": base64.StdEncoding.EncodeToString([]byte(doc)), "rim_format": format})
		return b
	}
	var gotAuth string
	for _, tc := range []struct {
		name        string
		status      int
		body        []byte
		unavailable bool
		want        string
	}{
		{"served", 200, body(rimGB110Driver, "TCG"), false, ""},
		{"not published", 404, nil, false, "publishes no reference values"},
		{"service error", 503, nil, true, "status 503"},
		{"an error page as 200", 200, []byte("<html>"), true, "something else"},
		{"another RIM", 200, body("NV_GPU_CC_DRIVER_GB110_595.71.06", "TCG"), true, "something else"},
		{"CoRIM", 200, body(rimGB110Driver, "CORIM"), false, "does not read"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotAuth = r.Header.Get("Authorization")
				if r.URL.Path != "/v1/rim/"+rimGB110Driver {
					w.WriteHeader(400)
					return
				}
				w.WriteHeader(tc.status)
				_, _ = w.Write(tc.body)
			}))
			defer srv.Close()
			s := &nvRIMStore{client: srv.Client(), url: srv.URL + "/v1/rim/", apiKey: "k"}
			r, err := s.get(t.Context(), rimGB110Driver, nvidiaCapturedAt())
			if tc.want == "" {
				if err != nil || r.version != "595.71.05" {
					t.Fatalf("err = %v", err)
				}
				if gotAuth != "Bearer k" {
					t.Errorf("Authorization = %q", gotAuth)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) || unreachable(err) != tc.unavailable {
				t.Fatalf("err = %v (unavailable %v), want %q and unavailable %v", err, unreachable(err), tc.want, tc.unavailable)
			}
		})
	}
}

func TestNVRIMStore_CachesWhatVerifies(t *testing.T) {
	doc := rimXML(t, rimGB110Driver)
	fetches := 0
	serveDoc := doc
	s := &nvRIMStore{serve: func(string) ([]byte, error) { fetches++; return []byte(serveDoc), nil }}
	now := nvidiaCapturedAt()
	for range 2 {
		if _, err := s.get(t.Context(), rimGB110Driver, now); err != nil {
			t.Fatal(err)
		}
	}
	if fetches != 1 {
		t.Fatalf("%d fetches, want the RIM kept after the first", fetches)
	}
	serveDoc = strings.Replace(doc, "<ds:SignatureValue>", "<ds:SignatureValue>AAAA", 1)
	for range 2 {
		if _, err := s.get(t.Context(), rimGB110VBIOS, now); err == nil {
			t.Fatal("a RIM that does not verify was accepted")
		}
	}
	if fetches != 3 {
		t.Fatalf("%d fetches, want a refused RIM asked for again", fetches)
	}

	// A kept RIM is only as good as its signer's certificate: past it, the
	// RIM is fetched and verified again, and refused if it has not been
	// re-signed.
	serveDoc = doc
	kept, err := s.get(t.Context(), rimGB110Driver, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.get(t.Context(), rimGB110Driver, kept.chain[0].NotAfter.Add(time.Hour)); err == nil || fetches != 4 {
		t.Fatalf("err = %v after %d fetches; want the RIM fetched again and refused once its signer expires", err, fetches)
	}
}
