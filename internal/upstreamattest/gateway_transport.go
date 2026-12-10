/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package upstreamattest

import (
	"bytes"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/TxnLab/zs-node/internal/upstreamattest/ehbp"
)

// The gateway's routing headers (tinfoil-go internal/gateway).
const (
	headerTinfoilModel       = "X-Tinfoil-Model"
	headerTinfoilSeal        = "X-Tinfoil-Seal"
	headerTinfoilEnclaveURL  = "X-Tinfoil-Enclave-Url"
	headerTinfoilCachePrefix = "X-Tinfoil-Cache-Prefix"
)

// The HKDF infos tinfoil-go derives the replica's cache salt and the
// gateway's routing key under. The enclave reads cache_salt, so its
// derivation must be Tinfoil's for the salt to mean the same thing there.
const (
	tinfoilCacheSaltInfo  = "tinfoil/client-cache-salt/v2"
	tinfoilCacheRouteInfo = "tinfoil/client-cache-route/v2"
	tinfoilCacheSaltKey   = "cache_salt"
)

// gatewayMaxReroutes bounds how often one request follows the gateway's 412
// to another replica, as tinfoil-go does.
const gatewayMaxReroutes = 3

// gatewayMaxJSONResponse bounds a non-streaming response read whole to check
// that it is complete.
const gatewayMaxJSONResponse = 64 << 20

// ErrUpstreamTruncated is a sealed response whose plaintext ended before its
// format's end. EHBP cannot tell a body cut at a frame boundary from a whole
// one, so the transport checks the plaintext's own terminator: a stream that
// stopped early must read as a failure, not as an answer that ended.
var ErrUpstreamTruncated = errors.New("upstreamattest: the enclave's response ended before its terminator")

// GatewayTransport is the provider's transport under tinfoil-gateway/v1. Each
// prompt is sealed to a model enclave the lease admitted and sent through the
// gateway, which relays ciphertext.
type GatewayTransport struct {
	lease *Lease
	base  http.RoundTripper
	now   func() time.Time
}

// NewGatewayTransport sends through base (http.DefaultTransport when nil):
// plain TLS to the gateway, which has no key to pin.
func NewGatewayTransport(l *Lease, base http.RoundTripper) *GatewayTransport {
	if base == nil {
		base = http.DefaultTransport
	}
	return &GatewayTransport{lease: l, base: base, now: time.Now}
}

func (t *GatewayTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.roundTrip(req)
	if err != nil {
		if _, network := errors.AsType[networkError](err); network {
			return nil, err
		}
		return nil, gatewayRefusal{err}
	}
	return resp, nil
}

// networkError is a send that never reached an enclave's answer: the one
// failure the provider's retry is for.
type networkError struct{ error }

func (e networkError) Unwrap() error { return e.error }

// gatewayRefusal is every other failure: no live enclave, a reroute outside
// the admitted set, a response that failed EHBP or ended early. Retrying
// re-runs the inference at the operator's cost and buries a tamper signal
// behind a capacity message, so the provider must not.
type gatewayRefusal struct{ error }

func (e gatewayRefusal) Unwrap() error { return e.error }

// TerminalTransport tells internal/llm not to retry.
func (gatewayRefusal) TerminalTransport() bool { return true }

func (t *GatewayTransport) roundTrip(req *http.Request) (*http.Response, error) {
	if req.Method == http.MethodGet && strings.HasSuffix(req.URL.Path, "/models") {
		return t.models(req)
	}
	body, err := readRequestBody(req)
	if err != nil {
		return nil, err
	}
	if req.Method != http.MethodPost {
		return nil, fmt.Errorf("upstreamattest: the gateway transport sends prompts only, not %s %s", req.Method, req.URL.Path)
	}
	v, err := t.lease.Verdict()
	if err != nil {
		return nil, err
	}
	model, sealed, prefix, err := prepareGatewayBody(body, bearer(req.Header))
	if err != nil {
		return nil, err
	}
	enclaves := v.enclavesFor(model, t.now())
	if len(enclaves) == 0 {
		return nil, fmt.Errorf("%w: no attested enclave serves %q", ErrNoLease, model)
	}
	order := rendezvous(enclaves, prefix)

	next, rerouted, keyRetried := order[0], 0, false
	for {
		resp, err := t.send(req, sealed, model, prefix, next)
		if err != nil {
			// The replica no longer holds the key it attested: a redeploy
			// since the last refresh. Another admitted replica still does.
			if ehbp.CodeOf(err) == ehbp.KeyConfigMismatch && !keyRetried {
				if alt, ok := firstOther(order, next.Host); ok {
					next, keyRetried = alt, true
					continue
				}
			}
			if ehbp.CodeOf(err) == "" {
				return nil, networkError{err}
			}
			return nil, err
		}
		if ehbp.Authenticated(resp) {
			return checkTerminator(resp, wantsStream(body))
		}
		if resp.StatusCode == http.StatusPreconditionFailed {
			to := resp.Header.Get(headerTinfoilSeal)
			drain(resp)
			// tinfoil-go re-verifies whatever host the gateway names. The
			// node seals only to replicas it appraised, so a host outside
			// the set is refused rather than appraised on the gateway's say.
			alt, ok := hostIn(enclaves, to)
			if !ok || to == next.Host || rerouted == gatewayMaxReroutes {
				if !gatewayHostForm.MatchString(to) || len(to) > 253 {
					to = "a malformed host" // gateway-written; not logged verbatim
				}
				return nil, fmt.Errorf("upstreamattest: the gateway asked to reseal for %q, which is not a replica this node admitted for %q", to, model)
			}
			next, rerouted = alt, rerouted+1
			continue
		}
		return neutralGatewayError(resp), nil
	}
}

func (t *GatewayTransport) send(req *http.Request, body []byte, model, prefix string, e GatewayEnclave) (*http.Response, error) {
	out := req.Clone(req.Context())
	out.Body = io.NopCloser(bytes.NewReader(body))
	out.ContentLength = int64(len(body))
	out.GetBody = nil
	out.Header.Set(headerTinfoilModel, model)
	out.Header.Set(headerTinfoilSeal, e.Host)
	out.Header.Set(headerTinfoilEnclaveURL, "https://"+e.Host)
	if prefix != "" {
		out.Header.Set(headerTinfoilCachePrefix, prefix)
	}
	return (&ehbp.Transport{Key: e.Key, Base: t.base, PassThroughErrors: true}).RoundTrip(out)
}

// models answers the provider's discovery from the verdict: the models with a
// live enclave are the ones the node can send a prompt to.
func (t *GatewayTransport) models(req *http.Request) (*http.Response, error) {
	if req.Body != nil {
		_ = req.Body.Close()
	}
	v, err := t.lease.Verdict()
	if err != nil {
		return nil, err
	}
	type entry struct {
		ID      string `json:"id"`
		Object  string `json:"object"`
		Created int64  `json:"created"`
		OwnedBy string `json:"owned_by"`
	}
	list := struct {
		Object string  `json:"object"`
		Data   []entry `json:"data"`
	}{Object: "list", Data: []entry{}}
	now := t.now()
	for _, e := range v.Enclaves {
		if now.Before(e.NotAfter) && !slices.ContainsFunc(list.Data, func(x entry) bool { return x.ID == e.Model }) {
			list.Data = append(list.Data, entry{ID: e.Model, Object: "model", OwnedBy: "tinfoil"})
		}
	}
	raw, err := json.Marshal(list)
	if err != nil {
		return nil, err
	}
	return syntheticResponse(req, http.StatusOK, raw, nil), nil
}

func readRequestBody(req *http.Request) ([]byte, error) {
	if req.Body == nil || req.Body == http.NoBody {
		return nil, nil
	}
	defer req.Body.Close() //nolint:errcheck // request body, read fully
	return io.ReadAll(req.Body)
}

func bearer(h http.Header) string {
	v, _ := strings.CutPrefix(h.Get("Authorization"), "Bearer ")
	return v
}

// prepareGatewayBody turns the node's request body into the one the enclave
// gets. user_cache_secret, which PinRequest set per payer, becomes the
// cache_salt the enclave salts its prefix cache with and the routing prefix
// the gateway keeps one payer's turns on one replica by; neither lets the
// gateway or the enclave recover the secret.
func prepareGatewayBody(body []byte, apiKey string) (model string, out []byte, prefix string, err error) {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(body, &obj); err != nil || obj == nil {
		return "", nil, "", errors.New("upstreamattest: request body is not a JSON object")
	}
	if err := json.Unmarshal(obj["model"], &model); err != nil || model == "" {
		return "", nil, "", errors.New("upstreamattest: request body names no model")
	}
	var secret string
	if raw, ok := obj[tinfoilCacheSecretKey]; ok {
		_ = json.Unmarshal(raw, &secret) // a non-string reads as none
	}
	if secret == "" {
		// PinRequest always sets one; a body without it (a boot probe)
		// gets a namespace of its own.
		r := make([]byte, 32)
		_, _ = rand.Read(r) // never fails: crypto/rand aborts the process instead
		secret = hex.EncodeToString(r)
	}
	salt, err := hkdf.Key(sha256.New, []byte(secret), []byte(apiKey), tinfoilCacheSaltInfo, 32)
	if err != nil {
		return "", nil, "", err
	}
	route, err := hkdf.Key(sha256.New, []byte(secret), []byte(apiKey), tinfoilCacheRouteInfo, 32)
	if err != nil {
		return "", nil, "", err
	}
	if head := promptHead(obj); head != nil {
		m := hmac.New(sha256.New, route)
		m.Write(head)
		prefix = hex.EncodeToString(m.Sum(nil))
	}
	delete(obj, tinfoilCacheSecretKey)
	obj[tinfoilCacheSaltKey], _ = json.Marshal(base64.RawURLEncoding.EncodeToString(salt))
	out, err = json.Marshal(obj)
	return model, out, prefix, err
}

// promptHead is what two turns of one conversation share: the instructions,
// else the first message or input. tinfoil-go keys its routing on the same.
func promptHead(obj map[string]json.RawMessage) []byte {
	var instr string
	if raw, ok := obj["instructions"]; ok && json.Unmarshal(raw, &instr) == nil && instr != "" {
		return raw
	}
	for _, k := range []string{"messages", "input", "prompt"} {
		raw, ok := obj[k]
		if !ok {
			continue
		}
		var arr []json.RawMessage
		if json.Unmarshal(raw, &arr) == nil {
			if len(arr) == 0 {
				return nil
			}
			return arr[0]
		}
		return raw
	}
	return nil
}

// rendezvous orders enclaves by highest-random-weight on prefix, so a payer's
// conversation keeps landing on the replica holding its cache while the set
// is unchanged. With no prefix the order is random.
func rendezvous(enclaves []GatewayEnclave, prefix string) []GatewayEnclave {
	out := slices.Clone(enclaves)
	score := make(map[string]uint64, len(out))
	for _, e := range out {
		if prefix == "" {
			var b [8]byte
			_, _ = rand.Read(b[:])
			score[e.Host] = binary.BigEndian.Uint64(b[:])
			continue
		}
		sum := sha256.Sum256([]byte(prefix + "\x00" + e.Host))
		score[e.Host] = binary.BigEndian.Uint64(sum[:8])
	}
	slices.SortStableFunc(out, func(a, b GatewayEnclave) int {
		switch sa, sb := score[a.Host], score[b.Host]; {
		case sa > sb:
			return -1
		case sa < sb:
			return 1
		}
		return strings.Compare(a.Host, b.Host)
	})
	return out
}

func hostIn(enclaves []GatewayEnclave, host string) (GatewayEnclave, bool) {
	for _, e := range enclaves {
		if e.Host == host {
			return e, true
		}
	}
	return GatewayEnclave{}, false
}

func firstOther(order []GatewayEnclave, host string) (GatewayEnclave, bool) {
	for _, e := range order {
		if e.Host != host {
			return e, true
		}
	}
	return GatewayEnclave{}, false
}

func drain(resp *http.Response) {
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxProblemLen))
	_ = resp.Body.Close()
}

const maxProblemLen = 64 << 10

// neutralGatewayError keeps the status and Retry-After of the gateway's own
// refusal, which the provider's retry and error mapping read, and replaces its
// body: the body is unauthenticated and would otherwise reach the payer as
// the upstream's words.
//
// A route-shaped refusal (404, 405, 501) keeps its status too. Tinfoil's
// per-enclave path allowlist can answer one before any enclave decrypts, and
// the boot's Responses check must read that as the missing route it is; a 502
// would read as an outage, boot the node, and retry every request for it.
func neutralGatewayError(resp *http.Response) *http.Response {
	drain(resp)
	status := resp.StatusCode
	raw, _ := json.Marshal(map[string]any{"error": map[string]any{
		"message": "the Tinfoil gateway answered " + strconv.Itoa(resp.StatusCode) + " without relaying an enclave's response",
		"type":    "upstream_error",
		"code":    "gateway_error",
	}})
	extra := http.Header{}
	if ra := resp.Header.Get("Retry-After"); ra != "" {
		extra.Set("Retry-After", ra)
	}
	return syntheticResponse(resp.Request, status, raw, extra)
}

func syntheticResponse(req *http.Request, status int, body []byte, extra http.Header) *http.Response {
	h := http.Header{"Content-Type": []string{"application/json"}}
	for k, v := range extra {
		h[k] = v
	}
	return &http.Response{
		Status:        strconv.Itoa(status) + " " + http.StatusText(status),
		StatusCode:    status,
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        h,
		Body:          io.NopCloser(bytes.NewReader(body)),
		ContentLength: int64(len(body)),
		Request:       req,
	}
}

// wantsStream reports whether the request asked for an SSE stream.
func wantsStream(body []byte) bool {
	var r struct {
		Stream bool `json:"stream"`
	}
	_ = json.Unmarshal(body, &r) // prepareGatewayBody already refused a non-object
	return r.Stream
}

// checkTerminator holds an authenticated response to its format's end: a
// stream must reach `data: [DONE]`, and anything else must be whole JSON.
//
// The format is the request's, never the response's Content-Type, which EHBP
// does not authenticate: a gateway relabelling a cut stream as text/plain
// would otherwise switch the check off. A streamed request may still be
// answered with a JSON error before the stream starts, so only a stream that
// says it is one is read as one; relabelled either way, the plaintext fails
// the other format's check.
func checkTerminator(resp *http.Response, stream bool) (*http.Response, error) {
	mt, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if stream && mt == "text/event-stream" {
		resp.Body = &doneReader{body: resp.Body}
		return resp, nil
	}
	resp.Header.Set("Content-Type", "application/json")
	raw, err := io.ReadAll(io.LimitReader(resp.Body, gatewayMaxJSONResponse+1))
	_ = resp.Body.Close()
	if err != nil {
		return nil, err
	}
	if len(raw) > gatewayMaxJSONResponse {
		return nil, fmt.Errorf("upstreamattest: the enclave's response exceeds %d bytes", gatewayMaxJSONResponse)
	}
	if !json.Valid(raw) {
		return nil, ErrUpstreamTruncated
	}
	resp.Body = io.NopCloser(bytes.NewReader(raw))
	resp.ContentLength = int64(len(raw))
	return resp, nil
}

// doneReader passes an SSE stream through and turns an end before a
// `data: [DONE]` line into ErrUpstreamTruncated.
type doneReader struct {
	body io.ReadCloser
	line []byte // the current line, kept only while it could still be [DONE]
	long bool   // the current line is already too long to be one
	done bool
	err  error
}

const sseDoneLine = "data: [DONE]"

// sseDoneMaxLine bounds the bytes kept of a line that may yet be [DONE]. It
// only bounds memory, so it leaves room for the whitespace SSE allows around
// the value and a CR.
const sseDoneMaxLine = 64

func (r *doneReader) Read(p []byte) (int, error) {
	if r.err != nil {
		return 0, r.err
	}
	n, err := r.body.Read(p)
	for _, c := range p[:n] {
		if c == '\n' {
			r.endLine()
			continue
		}
		if r.long {
			continue
		}
		if len(r.line) == sseDoneMaxLine {
			r.long = true
			continue
		}
		r.line = append(r.line, c)
	}
	if errors.Is(err, io.EOF) {
		r.endLine()
		if !r.done {
			r.err = ErrUpstreamTruncated
			return n, r.err
		}
	}
	if err != nil {
		r.err = err
	}
	return n, err
}

func (r *doneReader) endLine() {
	if !r.long {
		if v, ok := strings.CutPrefix(strings.TrimRight(string(r.line), "\r"), "data:"); ok && strings.TrimSpace(v) == "[DONE]" {
			r.done = true
		}
	}
	r.line, r.long = r.line[:0], false
}

func (r *doneReader) Close() error { return r.body.Close() }
