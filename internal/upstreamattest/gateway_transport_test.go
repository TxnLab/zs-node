/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package upstreamattest

import (
	"bytes"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/TxnLab/zs-node/internal/upstreamattest/ehbp"
	"github.com/TxnLab/zs-node/internal/upstreamattest/ehbp/ehbptest"
)

const gatewayAPIKey = "tk-test"

// gatewayRig is a booted gateway lease over two glm-5-3 replicas and one
// gpt-oss-120b replica, and the transport the provider would get.
type gatewayRig struct {
	f     *fakeGateway
	url   string
	lease *Lease
	tr    *GatewayTransport
}

func newGatewayRig(t *testing.T) *gatewayRig {
	t.Helper()
	f, srv, c := newFakeGateway(t)
	f.add(t, "glm-5-3", "tinfoil-inference/glm-5-3", "inf1.tinfoil.example", "inf2.tinfoil.example")
	f.add(t, "gpt-oss-120b", "tinfoil-inference/gpt-oss-120b", "inf9.tinfoil.example")
	g, _ := newGatewayGate(c, f, []string{"tinfoil-inference/glm-5-3", "tinfoil-inference/gpt-oss-120b"}, "glm-5-3", "gpt-oss-120b")
	v, err := g.Run(t.Context(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	l := NewLease(g, v, time.Hour, nil)
	f.mu.Lock()
	f.docFetches = nil
	f.mu.Unlock()
	return &gatewayRig{f: f, url: srv.URL + "/v1", lease: l, tr: NewGatewayTransport(l, srv.Client().Transport)}
}

func (r *gatewayRig) post(t *testing.T, path string, body any) (*http.Response, error) {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, r.url+path, bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+gatewayAPIKey)
	return r.tr.RoundTrip(req)
}

func chat(model, secret, first string) map[string]any {
	b := map[string]any{
		"model":    model,
		"stream":   true,
		"messages": []map[string]string{{"role": "user", "content": first}, {"role": "user", "content": "later"}},
	}
	if secret != "" {
		b["user_cache_secret"] = secret
	}
	return b
}

func TestGatewayTransport_SealsToAnAdmittedReplica(t *testing.T) {
	r := newGatewayRig(t)
	resp, err := r.post(t, "/chat/completions", chat("glm-5-3", "payer-secret", "the prompt text"))
	if err != nil {
		t.Fatal(err)
	}
	out, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), "data: [DONE]") {
		t.Fatalf("body = %q", out)
	}

	got := r.f.relayed[0]
	if bytes.Contains(got.wire, []byte("the prompt text")) {
		t.Fatal("the prompt crossed the gateway in the clear")
	}
	if got.host != "inf1.tinfoil.example" && got.host != "inf2.tinfoil.example" {
		t.Fatalf("sealed for %q, not a glm-5-3 replica", got.host)
	}
	for k, want := range map[string]string{
		"X-Tinfoil-Model":       "glm-5-3",
		"X-Tinfoil-Enclave-Url": "https://" + got.host,
		"Authorization":         "Bearer " + gatewayAPIKey,
	} {
		if v := got.header.Get(k); v != want {
			t.Errorf("%s = %q, want %q", k, v, want)
		}
	}

	var plain map[string]json.RawMessage
	if err := json.Unmarshal(got.plain, &plain); err != nil {
		t.Fatal(err)
	}
	if _, ok := plain["user_cache_secret"]; ok {
		t.Fatal("the cache secret reached the enclave")
	}
	salt, _ := hkdf.Key(sha256.New, []byte("payer-secret"), []byte(gatewayAPIKey), "tinfoil/client-cache-salt/v2", 32)
	if want, _ := json.Marshal(base64.RawURLEncoding.EncodeToString(salt)); string(plain["cache_salt"]) != string(want) {
		t.Fatalf("cache_salt = %s, want %s", plain["cache_salt"], want)
	}
	route, _ := hkdf.Key(sha256.New, []byte("payer-secret"), []byte(gatewayAPIKey), "tinfoil/client-cache-route/v2", 32)
	m := hmac.New(sha256.New, route)
	m.Write([]byte(`{"content":"the prompt text","role":"user"}`))
	prefix := hex.EncodeToString(m.Sum(nil))
	if v := got.header.Get("X-Tinfoil-Cache-Prefix"); v != prefix {
		t.Fatalf("cache prefix = %q, want %q", v, prefix)
	}
	// Highest random weight on that prefix picks the replica.
	score := func(h string) uint64 {
		s := sha256.Sum256([]byte(prefix + "\x00" + h))
		return binary.BigEndian.Uint64(s[:8])
	}
	want := "inf1.tinfoil.example"
	if score("inf2.tinfoil.example") > score(want) {
		want = "inf2.tinfoil.example"
	}
	if got.host != want {
		t.Fatalf("sealed for %s, want the rendezvous choice %s", got.host, want)
	}
}

func TestGatewayTransport_KeepsAConversationOnOneReplica(t *testing.T) {
	r := newGatewayRig(t)
	seen := map[string]map[string]bool{}
	for _, secret := range []string{"a", "b", "c", "d", "e", "f"} {
		for range 3 {
			resp, err := r.post(t, "/chat/completions", chat("glm-5-3", secret, "same opening"))
			if err != nil {
				t.Fatal(err)
			}
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
		}
	}
	for _, rl := range r.f.relayed {
		p := rl.header.Get("X-Tinfoil-Cache-Prefix")
		if seen[p] == nil {
			seen[p] = map[string]bool{}
		}
		seen[p][rl.host] = true
	}
	if len(seen) != 6 {
		t.Fatalf("%d distinct prefixes for 6 payers: the prefix does not depend on the payer's secret", len(seen))
	}
	for p, hosts := range seen {
		if len(hosts) != 1 {
			t.Fatalf("prefix %s went to %d replicas", p, len(hosts))
		}
	}
}

func TestGatewayTransport_RefusesAModelWithNoEnclave(t *testing.T) {
	r := newGatewayRig(t)
	_, err := r.post(t, "/chat/completions", chat("kimi-k3", "s", "x"))
	if !errors.Is(err, ErrNoLease) {
		t.Fatalf("err = %v", err)
	}
	r.lease.Revoke(errors.New("refused"))
	if _, err := r.post(t, "/chat/completions", chat("glm-5-3", "s", "x")); !errors.Is(err, ErrNoLease) {
		t.Fatalf("a revoked lease still sent: %v", err)
	}
	if len(r.f.relayed) != 0 {
		t.Fatal("a request left without an enclave to seal to")
	}
}

func TestGatewayTransport_AStreamCutBeforeDoneIsAnError(t *testing.T) {
	for _, tc := range []struct {
		name   string
		chunks [][]byte
		ok     bool
	}{
		{"complete", [][]byte{[]byte("data: {}\n\n"), []byte("data: [DONE]\n\n")}, true},
		{"done split across frames", [][]byte{[]byte("data: {}\n\ndata: [DO"), []byte("NE]\n\n")}, true},
		{"done without a trailing newline", [][]byte{[]byte("data: {}\n\ndata: [DONE]")}, true},
		{"CRLF line endings", [][]byte{[]byte("data: {}\r\n\r\ndata: [DONE]\r\n\r\n")}, true},
		{"done with a space before and after", [][]byte{[]byte("data:  [DONE] \r\n")}, true},
		{"done padded past the cap", [][]byte{[]byte("data: [DONE]" + strings.Repeat(" ", sseDoneMaxLine) + "\n")}, false},
		{"usage after done", [][]byte{[]byte("data: [DONE]\n\n"), []byte("data: {\"usage\":{}}\n\n")}, true},
		{"cut at a frame boundary", [][]byte{[]byte("data: {}\n\n")}, false},
		{"done quoted inside a frame", [][]byte{[]byte("data: {\"text\":\"data: [DONE]\"}\n\n")}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newGatewayRig(t)
			r.f.infer = func(w http.ResponseWriter, _ *http.Request, _ string, x *ehbptest.Exchange) {
				x.Reply(w, http.StatusOK, "text/event-stream", tc.chunks...)
			}
			resp, err := r.post(t, "/chat/completions", chat("glm-5-3", "s", "x"))
			if err != nil {
				t.Fatal(err)
			}
			_, err = io.ReadAll(resp.Body)
			if tc.ok != (err == nil) || (!tc.ok && !errors.Is(err, ErrUpstreamTruncated)) {
				t.Fatalf("read err = %v, want ok=%v", err, tc.ok)
			}
		})
	}
}

// vLLM ends a Responses stream at its terminal event and sends no [DONE].
func TestGatewayTransport_AResponsesStreamEndsAtItsTerminalEvent(t *testing.T) {
	created := "event: response.created\ndata: {\"type\":\"response.created\"}\n\n"
	big := strings.Repeat("x", 4*sseDoneMaxLine)
	for _, tc := range []struct {
		name   string
		path   string
		chunks []string
		ok     bool
	}{
		{"completed", "/responses", []string{created, "event: response.completed\ndata: {\"r\":\"" + big + "\"}\n\n"}, true},
		{"incomplete", "/responses", []string{created, "event: response.incomplete\ndata: {}\n\n"}, true},
		{"failed", "/responses", []string{created, "event: response.failed\ndata: {}\n\n"}, true},
		{"error", "/responses", []string{"event: error\ndata: {}\n\n"}, true},
		{"[DONE] still ends one", "/responses", []string{created, "data: [DONE]\n\n"}, true},
		{"split across frames, CRLF", "/responses", []string{created, "event: response.comp", "leted\r\ndata: {}\r\n\r\n"}, true},
		{"cut before the blank line", "/responses", []string{created, "event: response.completed\ndata: {}\n"}, false},
		{"cut between data lines", "/responses", []string{created, "event: response.completed\ndata: {\"a\":\ndata: 1}"}, false},
		{"data over two lines", "/responses", []string{created, "event: response.completed\ndata: {\"a\":\ndata: 1}\n\n"}, true},
		{"cut inside the terminal data", "/responses", []string{created, "event: response.completed\ndata: {\"r\":\"" + big}, false},
		{"cut before the terminal data", "/responses", []string{created, "event: response.completed\n"}, false},
		{"a terminal event with no data", "/responses", []string{created, "event: response.completed\n\n"}, false},
		{"cut after a delta", "/responses", []string{created, "event: response.output_text.delta\ndata: {}\n\n"}, false},
		{"terminal name in a data line", "/responses", []string{created, "data: event: response.completed\n\n"}, false},
		{"terminal name padded past the cap", "/responses", []string{"event: response.completed" + strings.Repeat(" ", sseDoneMaxLine) + "\ndata: {}\n\n"}, false},
		{"a later event replaces the terminal one", "/responses", []string{"event: response.completed\nevent: response.output_text.delta\ndata: {}\n\n"}, false},
		{"chat takes no terminal event", "/chat/completions", []string{"event: response.completed\ndata: {}\n\n"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newGatewayRig(t)
			var chunks [][]byte
			for _, c := range tc.chunks {
				chunks = append(chunks, []byte(c))
			}
			r.f.infer = func(w http.ResponseWriter, _ *http.Request, _ string, x *ehbptest.Exchange) {
				x.Reply(w, http.StatusOK, "text/event-stream", chunks...)
			}
			resp, err := r.post(t, tc.path, map[string]any{"model": "glm-5-3", "stream": true, "input": "x"})
			if err != nil {
				t.Fatal(err)
			}
			out, err := io.ReadAll(resp.Body)
			if tc.ok != (err == nil) || (!tc.ok && !errors.Is(err, ErrUpstreamTruncated)) {
				t.Fatalf("read err = %v, want ok=%v", err, tc.ok)
			}
			if want := strings.Join(tc.chunks, ""); tc.ok && string(out) != want {
				t.Fatalf("body = %q, want %q", out, want)
			}
		})
	}
}

// The format is the request's: Content-Type rides outside the seal, so a
// relabelled response must fail the check rather than skip it.
func TestGatewayTransport_AJSONBodyMustBeWhole(t *testing.T) {
	for _, tc := range []struct {
		name   string
		chunks [][]byte
		ok     bool
		ct     string
		stream bool
	}{
		{"whole", [][]byte{[]byte(`{"choices":`), []byte(`[]}`)}, true, "application/json", false},
		{"cut at a frame boundary", [][]byte{[]byte(`{"choices":`)}, false, "application/json; charset=utf-8", false},
		{"cut and relabelled as text", [][]byte{[]byte(`{"choices":`)}, false, "text/plain", false},
		{"cut and unlabelled", [][]byte{[]byte(`{"choices":`)}, false, "", false},
		{"cut and relabelled as a stream", [][]byte{[]byte(`{"choices":`)}, false, "text/event-stream", false},
		{"a streamed request's error, whole", [][]byte{[]byte(`{"error":{}}`)}, true, "application/json", true},
		{"a streamed request's error, cut", [][]byte{[]byte(`{"error":`)}, false, "application/json", true},
		{"a cut stream relabelled as text", [][]byte{[]byte("data: {\"a\":1}\n\n")}, false, "text/plain", true},
		{"a whole stream relabelled as text", [][]byte{[]byte("data: {\"a\":1}\n\ndata: [DONE]\n\n")}, false, "text/plain", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newGatewayRig(t)
			r.f.infer = func(w http.ResponseWriter, _ *http.Request, _ string, x *ehbptest.Exchange) {
				x.Reply(w, http.StatusOK, tc.ct, tc.chunks...)
			}
			body := chat("glm-5-3", "s", "x")
			body["stream"] = tc.stream
			resp, err := r.post(t, "/chat/completions", body)
			if tc.ok != (err == nil) || (!tc.ok && !errors.Is(err, ErrUpstreamTruncated)) {
				t.Fatalf("err = %v, want ok=%v", err, tc.ok)
			}
			if tc.ok {
				out, _ := io.ReadAll(resp.Body)
				if want := string(bytes.Join(tc.chunks, nil)); string(out) != want {
					t.Fatalf("body = %q, want %q", out, want)
				}
			}
		})
	}
}

func TestGatewayTransport_FollowsARerouteOnlyToAnAdmittedReplica(t *testing.T) {
	r := newGatewayRig(t)
	first := ""
	r.f.plain = func(req *http.Request, host string) (int, http.Header, string) {
		if first == "" {
			first = host
			other := "inf1.tinfoil.example"
			if host == other {
				other = "inf2.tinfoil.example"
			}
			return http.StatusPreconditionFailed, http.Header{"X-Tinfoil-Seal": {other}}, ""
		}
		return 0, nil, ""
	}
	resp, err := r.post(t, "/chat/completions", chat("glm-5-3", "s", "x"))
	if err != nil {
		t.Fatal(err)
	}
	io.ReadAll(resp.Body)
	if len(r.f.relayed) != 2 || r.f.relayed[1].host == first {
		t.Fatalf("relayed = %+v, want one reroute to the other replica", r.f.relayed)
	}

	// Naming the replica just tried, one outside the set, or one admitted
	// for another model is refused at once, named, and nothing is sealed for
	// it.
	for _, target := range []string{"", "evil.tinfoil.example", "inf9.tinfoil.example"} {
		r := newGatewayRig(t)
		named := ""
		r.f.plain = func(_ *http.Request, host string) (int, http.Header, string) {
			named = target
			if named == "" {
				named = host
			}
			return http.StatusPreconditionFailed, http.Header{"X-Tinfoil-Seal": {named}}, ""
		}
		_, err := r.post(t, "/chat/completions", chat("glm-5-3", "s", "x"))
		if err == nil || !strings.Contains(err.Error(), named) {
			t.Fatalf("a reroute to %q: %v", named, err)
		}
		if len(r.f.relayed) != 1 {
			t.Fatalf("a reroute to %q: sent %d times, want 1", named, len(r.f.relayed))
		}
	}

	// A gateway bouncing between two admitted replicas is refused at the
	// first revisit, not resealed for until the reroute budget runs out.
	r = newGatewayRig(t)
	r.f.plain = func(_ *http.Request, host string) (int, http.Header, string) {
		other := "inf1.tinfoil.example"
		if host == other {
			other = "inf2.tinfoil.example"
		}
		return http.StatusPreconditionFailed, http.Header{"X-Tinfoil-Seal": {other}}, ""
	}
	if _, err := r.post(t, "/chat/completions", chat("glm-5-3", "s", "x")); err == nil || len(r.f.relayed) != 2 {
		t.Fatalf("err = %v after %d sends, want a refusal after 2", err, len(r.f.relayed))
	}

	// A gateway that keeps rerouting to admitted replicas gets a bounded
	// number of tries, however many replicas are left.
	f, srv, c := newFakeGateway(t)
	var hosts []string
	for i := range gatewayMaxReroutes + 3 {
		hosts = append(hosts, fmt.Sprintf("inf%d.tinfoil.example", 10+i))
	}
	f.add(t, "glm-5-3", "tinfoil-inference/glm-5-3", hosts...)
	g, _ := newGatewayGate(c, f, []string{"tinfoil-inference/glm-5-3"}, "glm-5-3")
	v, err := g.Run(t.Context(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	r = &gatewayRig{f: f, url: srv.URL + "/v1", tr: NewGatewayTransport(NewLease(g, v, time.Hour, nil), srv.Client().Transport)}
	seen := map[string]bool{}
	r.f.plain = func(_ *http.Request, host string) (int, http.Header, string) {
		seen[host] = true
		for _, h := range hosts {
			if !seen[h] {
				return http.StatusPreconditionFailed, http.Header{"X-Tinfoil-Seal": {h}}, ""
			}
		}
		t.Fatal("ran out of hosts")
		return 0, nil, ""
	}
	if _, err := r.post(t, "/chat/completions", chat("glm-5-3", "s", "x")); err == nil {
		t.Fatal("an endless reroute succeeded")
	}
	if len(r.f.relayed) != gatewayMaxReroutes+1 {
		t.Fatalf("sent %d times, want %d", len(r.f.relayed), gatewayMaxReroutes+1)
	}
}

func TestGatewayTransport_TheGatewaysOwnRefusalsCarryNoBody(t *testing.T) {
	// Every status survives, the route-shaped ones included: the boot's
	// Responses check must see the gateway's allowlist refuse a route.
	for _, tc := range []struct{ status, want int }{
		{http.StatusTooManyRequests, http.StatusTooManyRequests},
		{http.StatusUnauthorized, http.StatusUnauthorized},
		{http.StatusBadGateway, http.StatusBadGateway},
		{http.StatusNotFound, http.StatusNotFound},
		{http.StatusMethodNotAllowed, http.StatusMethodNotAllowed},
		{http.StatusNotImplemented, http.StatusNotImplemented},
	} {
		r := newGatewayRig(t)
		r.f.plain = func(*http.Request, string) (int, http.Header, string) {
			return tc.status, http.Header{"Retry-After": {"7"}}, `{"error":{"message":"gateway words"}}`
		}
		resp, err := r.post(t, "/chat/completions", chat("glm-5-3", "s", "x"))
		if err != nil {
			t.Fatal(err)
		}
		out, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != tc.want || resp.Header.Get("Retry-After") != "7" || strings.Contains(string(out), "gateway words") {
			t.Fatalf("%d: got %d, Retry-After %q, body %s", tc.status, resp.StatusCode, resp.Header.Get("Retry-After"), out)
		}
		if !json.Valid(out) {
			t.Fatalf("body is not JSON: %s", out)
		}
	}
}

func TestGatewayTransport_AnUnsealedSuccessIsRefused(t *testing.T) {
	r := newGatewayRig(t)
	r.f.plain = func(*http.Request, string) (int, http.Header, string) {
		return http.StatusOK, http.Header{"Content-Type": {"text/event-stream"}}, "data: [DONE]\n\n"
	}
	if _, err := r.post(t, "/chat/completions", chat("glm-5-3", "s", "x")); ehbp.CodeOf(err) != ehbp.MissingResponseNonce {
		t.Fatalf("err = %v", err)
	}
}

func TestGatewayTransport_AKeyConfigRefusalTriesAnotherReplicaOnce(t *testing.T) {
	keyConfig := func(*http.Request, string) (int, http.Header, string) {
		return http.StatusUnprocessableEntity, http.Header{"Content-Type": {"application/problem+json"}},
			`{"type":"urn:ietf:params:ehbp:error:key-config"}`
	}
	r := newGatewayRig(t)
	first := ""
	r.f.plain = func(req *http.Request, host string) (int, http.Header, string) {
		if first == "" {
			first = host
			return keyConfig(req, host)
		}
		return 0, nil, ""
	}
	resp, err := r.post(t, "/chat/completions", chat("glm-5-3", "s", "x"))
	if err != nil {
		t.Fatal(err)
	}
	io.ReadAll(resp.Body)
	if len(r.f.relayed) != 2 || r.f.relayed[1].host == first {
		t.Fatalf("relayed = %d, want the second to another replica", len(r.f.relayed))
	}

	r = newGatewayRig(t)
	r.f.plain = keyConfig
	if _, err := r.post(t, "/chat/completions", chat("glm-5-3", "s", "x")); ehbp.CodeOf(err) != ehbp.KeyConfigMismatch {
		t.Fatalf("err = %v", err)
	}
	if len(r.f.relayed) != 2 {
		t.Fatalf("sent %d times, want 2", len(r.f.relayed))
	}
	// After a reroute, the key retry goes to a replica not yet tried, never
	// back to the one that just rerouted.
	f, srv, c := newFakeGateway(t)
	f.add(t, "glm-5-3", "tinfoil-inference/glm-5-3", "inf1.tinfoil.example", "inf2.tinfoil.example", "inf3.tinfoil.example")
	g, _ := newGatewayGate(c, f, []string{"tinfoil-inference/glm-5-3"}, "glm-5-3")
	v, err := g.Run(t.Context(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	r = &gatewayRig{f: f, url: srv.URL + "/v1", tr: NewGatewayTransport(NewLease(g, v, time.Hour, nil), srv.Client().Transport)}
	var sent []string
	r.f.plain = func(req *http.Request, host string) (int, http.Header, string) {
		sent = append(sent, host)
		switch len(sent) {
		case 1:
			other := "inf1.tinfoil.example"
			if host == other {
				other = "inf2.tinfoil.example"
			}
			return http.StatusPreconditionFailed, http.Header{"X-Tinfoil-Seal": {other}}, ""
		case 2:
			return keyConfig(req, host)
		}
		return 0, nil, ""
	}
	resp, err = r.post(t, "/chat/completions", chat("glm-5-3", "s", "x"))
	if err != nil {
		t.Fatal(err)
	}
	io.ReadAll(resp.Body)
	if len(sent) != 3 || sent[2] == sent[0] || sent[2] == sent[1] {
		t.Fatalf("sent to %v, want three distinct replicas", sent)
	}

	// The replica the key retry went to counts as tried: a 412 naming the
	// first replica, or itself, is not followed back.
	for _, back := range []string{"first", "self"} {
		r = newGatewayRig(t)
		var hosts []string
		r.f.plain = func(req *http.Request, host string) (int, http.Header, string) {
			hosts = append(hosts, host)
			if len(hosts) == 1 {
				return keyConfig(req, host)
			}
			to := hosts[0]
			if back == "self" {
				to = host
			}
			return http.StatusPreconditionFailed, http.Header{"X-Tinfoil-Seal": {to}}, ""
		}
		if _, err := r.post(t, "/chat/completions", chat("glm-5-3", "s", "x")); err == nil || len(hosts) != 2 {
			t.Fatalf("412 back to %s after a key retry: err = %v after %d sends, want a refusal after 2", back, err, len(hosts))
		}
	}

	// A model with one replica has nowhere else to go.
	r = newGatewayRig(t)
	r.f.plain = keyConfig
	r.post(t, "/chat/completions", chat("gpt-oss-120b", "s", "x"))
	if len(r.f.relayed) != 1 {
		t.Fatalf("sent %d times, want 1", len(r.f.relayed))
	}
}

func TestGatewayTransport_ModelsComeFromTheVerdict(t *testing.T) {
	r := newGatewayRig(t)
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, r.url+"/models", nil)
	resp, err := r.tr.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	var list struct {
		Data []struct{ ID string } `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&list); err != nil {
		t.Fatal(err)
	}
	if len(list.Data) != 2 || list.Data[0].ID != "glm-5-3" || list.Data[1].ID != "gpt-oss-120b" {
		t.Fatalf("models = %+v", list.Data)
	}
	if len(r.f.relayed) != 0 {
		t.Fatal("discovery reached the gateway")
	}

	r.tr.now = func() time.Time { return time.Now().Add(48 * time.Hour) }
	resp, err = r.tr.RoundTrip(req)
	if err == nil {
		json.NewDecoder(resp.Body).Decode(&list)
	}
	if err == nil && len(list.Data) != 0 {
		t.Fatalf("expired enclaves still advertised: %+v", list.Data)
	}
}

func TestGatewayTransport_SendsOnlyPrompts(t *testing.T) {
	r := newGatewayRig(t)
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, r.url+"/files", nil)
	if _, err := r.tr.RoundTrip(req); err == nil {
		t.Fatal("a GET other than discovery was sent")
	}
}

func TestPrepareGatewayBody_NoSecretGetsAFreshNamespace(t *testing.T) {
	body := []byte(`{"model":"m","messages":[{"role":"user","content":"x"}]}`)
	_, a, pa, err := prepareGatewayBody(body, "k")
	if err != nil {
		t.Fatal(err)
	}
	_, b, pb, err := prepareGatewayBody(body, "k")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(a, b) || pa == pb {
		t.Fatal("two requests with no secret shared a cache namespace")
	}
	for _, bad := range []string{`[]`, `{"messages":[]}`, `{"model":""}`, `{"model":5}`, `not json`} {
		if _, _, _, err := prepareGatewayBody([]byte(bad), "k"); err == nil {
			t.Errorf("%s was accepted", bad)
		}
	}
}

func TestPromptHead(t *testing.T) {
	for body, want := range map[string]string{
		`{"instructions":"sys","input":[{"a":1}]}`: `"sys"`,
		`{"instructions":"","input":[{"a":1}]}`:    `{"a":1}`,
		`{"messages":[{"a":1},{"b":2}]}`:           `{"a":1}`,
		`{"input":"just text"}`:                    `"just text"`,
		`{"prompt":["p1","p2"]}`:                   `"p1"`,
		`{"messages":[]}`:                          ``,
		`{"model":"m"}`:                            ``,
	} {
		var obj map[string]json.RawMessage
		json.Unmarshal([]byte(body), &obj)
		if got := string(promptHead(obj)); got != want {
			t.Errorf("%s: head = %q, want %q", body, got, want)
		}
	}
}

func TestTinfoilGatewayAttestor_RefusesAModelNoEnclaveServes(t *testing.T) {
	r := newGatewayRig(t)
	a := NewTinfoilGatewayAttestor(r.lease)
	if _, err := a.PinRequest("payer", []byte(`{"model":"kimi-k3"}`)); !errors.Is(err, ErrNoLease) {
		t.Fatalf("err = %v", err)
	}
	out, err := a.PinRequest("payer", []byte(`{"model":"glm-5-3"}`))
	if err != nil {
		t.Fatal(err)
	}
	var obj map[string]any
	json.Unmarshal(out, &obj)
	if s, _ := obj["user_cache_secret"].(string); len(s) != 64 {
		t.Fatalf("no per-payer cache secret: %s", out)
	}
}
