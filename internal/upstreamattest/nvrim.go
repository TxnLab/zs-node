/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package upstreamattest

import (
	"bytes"
	"cmp"
	"context"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/big"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"
	"golang.org/x/sync/singleflight"
)

// nvRIMServiceURL is NVIDIA's reference-value service. It answers without a
// key today; NODE_NVIDIA_ATTESTATION_KEY is sent as a bearer token if set,
// against the day it does not.
const nvRIMServiceURL = "https://rim.attestation.nvidia.com/v1/rim/"

// The XML a TCG RIM is signed in: ISO SWID, with SHA-384 digests named by
// their attributes' namespace.
const (
	nvSWIDNamespace   = "http://standards.iso.org/iso/19770/-2/2015/schema.xsd"
	nvSHA384Namespace = "http://www.w3.org/2001/04/xmlenc#sha384"
	nvRIMChainLen     = 4 // signer, L3, the product CA, the CoRIM root
)

// nvMaxRIMIndex bounds a measurement index to what an SPDM block can carry
// (indices 1–254, less one). NVIDIA's newer RIMs add opaque-field records from
// index 0x1000 with a minimum SVN; none of ours carry one, and one is refused
// until this code enforces it.
const nvMaxRIMIndex = 253

var nvHashAttr = regexp.MustCompile(`^Hash([0-9]{1,2})$`)

// nvRIM is a reference manifest whose signature chains to NVIDIA's RIM root,
// read only from the element the signature covers.
type nvRIM struct {
	id      string
	version string // colloquialVersion: the driver or VBIOS it describes
	// product is the chip the signed Meta says the RIM is for. The RIM root
	// signs other products' RIMs too, so the ID it was fetched under, which
	// the signature does not cover, is not what binds it to the GPU.
	product string
	// golden is each active index's acceptable values.
	golden map[int][][]byte
	// chain is the signer's chain as presented and verified, signer first.
	chain []*x509.Certificate
}

// nvRIMStore fetches and verifies RIMs and keeps the ones that verify. A RIM
// is immutable per ID, so it is fetched once per process; its certificates'
// revocation is checked on every appraisal, separately.
type nvRIMStore struct {
	client *http.Client
	apiKey string
	// url overrides nvRIMServiceURL (tests).
	url string
	// serve, when set, answers instead of the network (tests).
	serve func(id string) ([]byte, error)

	group singleflight.Group
	mu    sync.Mutex
	rims  map[string]*nvRIM
}

// nvMaxCachedRIMs bounds the cache. IDs come from signed evidence, so they
// are as many as the driver and VBIOS builds Tinfoil runs, a handful.
const nvMaxCachedRIMs = 256

// get returns the RIM with id, verified at now. A fetch that fails, or a
// response that is not a RIM document, is ErrGPUCollateralUnavailable: NVIDIA
// not answering is no evidence against a GPU. A RIM NVIDIA does not have, or
// one whose signature, chain or content fails, is a refusal.
func (s *nvRIMStore) get(ctx context.Context, id string, now time.Time) (*nvRIM, error) {
	s.mu.Lock()
	r, ok := s.rims[id]
	s.mu.Unlock()
	if ok && nvChainValidAt(r.chain, now) {
		return r, nil
	}
	v, err, _ := s.group.Do(id, func() (any, error) {
		raw, err := s.fetch(ctx, id)
		if err != nil {
			return nil, err
		}
		r, err := parseNVRIM(id, raw, now)
		if err != nil {
			return nil, err
		}
		s.mu.Lock()
		if s.rims == nil {
			s.rims = map[string]*nvRIM{}
		}
		if _, held := s.rims[id]; held || len(s.rims) < nvMaxCachedRIMs {
			s.rims[id] = r
		}
		s.mu.Unlock()
		return r, nil
	})
	if err != nil {
		return nil, err
	}
	return v.(*nvRIM), nil
}

func nvChainValidAt(chain []*x509.Certificate, now time.Time) bool {
	for _, c := range chain {
		if now.Before(c.NotBefore) || now.After(c.NotAfter) {
			return false
		}
	}
	return true
}

// errNVRIMNotFound is NVIDIA saying it has no RIM by that name: it vouches for
// no driver or VBIOS of that version.
var errNVRIMNotFound = errors.New("NVIDIA publishes no reference values for it")

// fetch returns the RIM XML for id from NVIDIA's service.
func (s *nvRIMStore) fetch(ctx context.Context, id string) ([]byte, error) {
	if s.serve != nil {
		return s.serve(id)
	}
	ctx, cancel := context.WithTimeout(ctx, chainFetchTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, cmp.Or(s.url, nvRIMServiceURL)+id, nil)
	if err != nil {
		return nil, err
	}
	if s.apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+s.apiKey)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: NVIDIA RIM %s: %v", ErrGPUCollateralUnavailable, id, err)
	}
	defer resp.Body.Close() //nolint:errcheck // body read below
	if resp.StatusCode == http.StatusNotFound {
		return nil, fmt.Errorf("upstreamattest: NVIDIA RIM %s: %w", id, errNVRIMNotFound)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: NVIDIA RIM %s: status %d", ErrGPUCollateralUnavailable, id, resp.StatusCode)
	}
	var body struct {
		ID        string `json:"id"`
		RIM       string `json:"rim"`
		RIMFormat string `json:"rim_format"`
	}
	if err := json.NewDecoder(limitBody(resp)).Decode(&body); err != nil || body.ID != id {
		return nil, fmt.Errorf("%w: NVIDIA RIM %s: the service answered with something else", ErrGPUCollateralUnavailable, id)
	}
	if body.RIMFormat != "TCG" {
		return nil, fmt.Errorf("upstreamattest: NVIDIA RIM %s is in format %q, which this build does not read", id, body.RIMFormat)
	}
	raw, err := base64.StdEncoding.DecodeString(body.RIM)
	if err != nil {
		return nil, fmt.Errorf("%w: NVIDIA RIM %s: %v", ErrGPUCollateralUnavailable, id, err)
	}
	return raw, nil
}

// parseNVRIM verifies a RIM's enveloped signature and reads its measurements
// from the element the signature covers, never from the document as served:
// NVIDIA's own verifier reads them with a whole-document query, which also
// matches a Resource added outside the signed element.
func parseNVRIM(id string, raw []byte, now time.Time) (*nvRIM, error) {
	fail := func(format string, a ...any) error {
		return fmt.Errorf("upstreamattest: NVIDIA RIM %s: "+format, append([]any{id}, a...)...)
	}
	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(raw); err != nil {
		return nil, fail("%v", err)
	}
	root := doc.Root()
	if root == nil {
		return nil, fail("no root element")
	}
	sigs := root.FindElements("//Signature")
	if len(sigs) != 1 || sigs[0].Parent() != root {
		return nil, fail("carries %d signatures, not one enveloped in its root", len(sigs))
	}
	sig := sigs[0]

	chain, err := nvRIMChain(sig, now)
	if err != nil {
		return nil, fail("%v", err)
	}

	// goxmldsig verifies ECDSA through x509, which reads an ASN.1 signature;
	// XML-DSig carries r ‖ s.
	sv := sig.FindElement("./SignatureValue")
	if sv == nil {
		return nil, fail("no SignatureValue")
	}
	rs, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(sv.Text()), ""))
	if err != nil || len(rs) != 96 {
		return nil, fail("signature value is not 96 bytes")
	}
	der, err := asn1.Marshal(struct{ R, S *big.Int }{new(big.Int).SetBytes(rs[:48]), new(big.Int).SetBytes(rs[48:])})
	if err != nil {
		return nil, fail("%v", err)
	}
	sv.SetText(base64.StdEncoding.EncodeToString(der))

	// The only certificate goxmldsig trusts is the signer whose chain was
	// just verified, so the key that signed is that chain's leaf. NVIDIA's
	// verifier checks the chain and the signature separately and never ties
	// the two together.
	ctx := dsig.NewDefaultValidationContext(&dsig.MemoryX509CertificateStore{Roots: []*x509.Certificate{chain[0]}})
	ctx.Clock = dsig.NewFakeClockAt(now)
	signed, err := ctx.Validate(root)
	if err != nil {
		return nil, fail("signature: %v", err)
	}
	r, err := readNVRIM(signed)
	if err != nil {
		return nil, fail("%v", err)
	}
	r.id, r.chain = id, chain
	return r, nil
}

// nvRIMChain verifies the KeyInfo chain: exactly the four certificates NVIDIA
// signs RIMs under, signer first, ending at the pinned RIM root, along the
// path presented.
func nvRIMChain(sig *etree.Element, now time.Time) ([]*x509.Certificate, error) {
	var chain []*x509.Certificate
	for _, el := range sig.FindElements("./KeyInfo/X509Data/X509Certificate") {
		der, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(el.Text()), ""))
		if err != nil {
			return nil, fmt.Errorf("certificate: %w", err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf("certificate: %w", err)
		}
		chain = append(chain, c)
	}
	if len(chain) != nvRIMChainLen {
		return nil, fmt.Errorf("signer chain has %d certificates, not %d", len(chain), nvRIMChainLen)
	}
	_, root := pinnedNVIDIARoots()
	if !bytes.Equal(chain[nvRIMChainLen-1].Raw, root.Raw) {
		return nil, errors.New("signer chain does not end at NVIDIA's RIM root")
	}
	roots, inter := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(root)
	for _, c := range chain[1 : nvRIMChainLen-1] {
		inter.AddCert(c)
	}
	paths, err := chain[0].Verify(x509.VerifyOptions{
		Roots: roots, Intermediates: inter, CurrentTime: now,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	if err != nil {
		return nil, fmt.Errorf("signer chain: %w", err)
	}
	if !slices.ContainsFunc(paths, func(p []*x509.Certificate) bool {
		return slices.EqualFunc(p, chain, func(a, b *x509.Certificate) bool { return a.Equal(b) })
	}) {
		return nil, errors.New("signer chain is not the path it verifies along")
	}
	return chain, nil
}

// readNVRIM reads the signed SoftwareIdentity: one Meta naming the version,
// one Payload of Measurement resources. Anything else in the Payload, or a
// resource this build cannot read, is refused rather than skipped.
func readNVRIM(el *etree.Element) (*nvRIM, error) {
	if el.Tag != "SoftwareIdentity" || el.NamespaceURI() != nvSWIDNamespace {
		return nil, fmt.Errorf("signed element is %s, not a SWID SoftwareIdentity", el.FullTag())
	}
	child := func(tag string) (*etree.Element, error) {
		var found *etree.Element
		for _, c := range el.ChildElements() {
			if c.Tag == tag && c.NamespaceURI() == nvSWIDNamespace {
				if found != nil {
					return nil, fmt.Errorf("signed element has two %s", tag)
				}
				found = c
			}
		}
		if found == nil {
			return nil, fmt.Errorf("signed element has no %s", tag)
		}
		return found, nil
	}
	meta, err := child("Meta")
	if err != nil {
		return nil, err
	}
	payload, err := child("Payload")
	if err != nil {
		return nil, err
	}
	r := &nvRIM{version: meta.SelectAttrValue("colloquialVersion", ""), product: meta.SelectAttrValue("product", ""), golden: map[int][][]byte{}}
	if r.version == "" {
		return nil, errors.New("RIM names no version")
	}
	if e := meta.SelectAttrValue("edition", ""); e != "GPU" || r.product == "" {
		return nil, fmt.Errorf("RIM is for %q edition %q, not a GPU", r.product, e)
	}
	seen := map[int]bool{}
	for _, res := range payload.ChildElements() {
		if res.Tag != "Resource" || res.NamespaceURI() != nvSWIDNamespace {
			return nil, fmt.Errorf("payload carries a %s", res.FullTag())
		}
		idx, active, hashes, err := readNVResource(res)
		if err != nil {
			return nil, err
		}
		if seen[idx] {
			return nil, fmt.Errorf("RIM lists index %d twice", idx)
		}
		seen[idx] = true
		if active {
			r.golden[idx] = hashes
		}
	}
	if len(r.golden) == 0 {
		return nil, errors.New("RIM has no active measurement")
	}
	return r, nil
}

// readNVResource reads one Measurement resource. Every attribute is read
// once: a repeated one could be read one way here and another by C14N.
func readNVResource(res *etree.Element) (idx int, active bool, hashes [][]byte, err error) {
	attrs := map[string]string{}
	hashAt := map[int][]byte{}
	for _, a := range res.Attr {
		key := a.Key
		if m := nvHashAttr.FindStringSubmatch(key); m != nil {
			if a.NamespaceURI() != nvSHA384Namespace {
				return 0, false, nil, fmt.Errorf("resource digest %s is not SHA-384", a.FullKey())
			}
			n, _ := strconv.Atoi(m[1])
			h, err := hex.DecodeString(a.Value)
			if err != nil || len(h) != 48 {
				return 0, false, nil, fmt.Errorf("resource digest %s is not 48 bytes of hex", a.FullKey())
			}
			if _, dup := hashAt[n]; dup {
				return 0, false, nil, fmt.Errorf("resource repeats %s", key)
			}
			hashAt[n] = h
			continue
		}
		if a.Space != "" {
			key = a.Space + ":" + key
		}
		if _, dup := attrs[key]; dup {
			return 0, false, nil, fmt.Errorf("resource repeats %s", key)
		}
		attrs[key] = a.Value
	}
	if attrs["type"] != "Measurement" {
		return 0, false, nil, fmt.Errorf("resource of type %q", attrs["type"])
	}
	idx, err = strconv.Atoi(attrs["index"])
	if err != nil || idx < 0 || idx > nvMaxRIMIndex {
		return 0, false, nil, fmt.Errorf("resource index %q is not one an SPDM report carries", attrs["index"])
	}
	switch attrs["active"] {
	case "True":
		active = true
	case "False":
	default:
		return 0, false, nil, fmt.Errorf("index %d: active is %q", idx, attrs["active"])
	}
	n, err := strconv.Atoi(attrs["alternatives"])
	if err != nil || n < 1 || n != len(hashAt) {
		return 0, false, nil, fmt.Errorf("index %d declares %q alternatives and carries %d", idx, attrs["alternatives"], len(hashAt))
	}
	for i := range n {
		h, ok := hashAt[i]
		if !ok {
			return 0, false, nil, fmt.Errorf("index %d has no Hash%d", idx, i)
		}
		hashes = append(hashes, h)
	}
	return idx, active, hashes, nil
}

// nvCompare holds one GPU's measurements to its driver and VBIOS RIMs. The
// two RIMs must not both claim an index, and every active index must be
// measured and match one of its alternatives exactly. A debug or development
// firmware build measures differently from the production one NVIDIA signs
// for, so it fails here.
func nvCompare(g *NVIDIAGPU, driver, vbios *nvRIM) error {
	fail := func(format string, a ...any) error {
		return fmt.Errorf("upstreamattest: tinfoil GPU %q: "+format, append([]any{g.id}, a...)...)
	}
	for _, r := range []*nvRIM{driver, vbios} {
		if r.product != g.chip {
			return fail("RIM %s is signed for %q, and the GPU is %s", r.id, r.product, g.chip)
		}
	}
	if driver.version != g.driver {
		return fail("driver RIM %s describes %q, and the GPU runs %q", driver.id, driver.version, g.driver)
	}
	if vbios.version != g.vbios {
		return fail("VBIOS RIM %s describes %q, and the GPU runs %q", vbios.id, vbios.version, g.vbios)
	}
	for idx := range driver.golden {
		if _, both := vbios.golden[idx]; both {
			return fail("driver and VBIOS RIMs both claim index %d", idx)
		}
	}
	for _, rim := range []*nvRIM{driver, vbios} {
		for _, idx := range slices.Sorted(maps.Keys(rim.golden)) {
			// With NVDEC0 fused off its measurement does not describe
			// firmware that runs, and NVIDIA's verifier skips it.
			if idx == 35 && g.nvdec0 == nvNVDEC0Disabled {
				continue
			}
			got, ok := g.measurements[idx]
			if !ok {
				return fail("RIM %s expects index %d, which the GPU does not measure", rim.id, idx)
			}
			if !slices.ContainsFunc(rim.golden[idx], func(want []byte) bool { return bytes.Equal(got, want) }) {
				return fail("index %d measures %x, which RIM %s does not list", idx, got, rim.id)
			}
		}
	}
	return nil
}

func limitBody(resp *http.Response) io.Reader { return io.LimitReader(resp.Body, chainMaxBody) }
