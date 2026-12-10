package ehbp

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// server is the other half of EHBP, written here only to drive the client
// through every status the specification names. Its derivation is the
// client's own; the vectors and ../tinfoildiff are what tie both to Tinfoil's.
type server struct {
	priv hpke.PrivateKey
	pub  []byte
	kem  uint16

	// What the last request looked like on the wire.
	frames         []int
	contentLength  int64
	chunked        bool
	acceptEncoding string

	release chan struct{} // the /stream handler's second frame waits on it
}

func newServer(t *testing.T, kem uint16) (*server, *httptest.Server) {
	t.Helper()
	var k hpke.KEM = hpke.DHKEM(ecdh.X25519())
	if kem == KEMMLKEM768X25519 {
		k = hpke.MLKEM768X25519()
	}
	priv, err := k.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	pub := priv.PublicKey().Bytes()
	s := &server{priv: priv, pub: pub, kem: kem, release: make(chan struct{})}
	hs := httptest.NewServer(s)
	t.Cleanup(hs.Close)
	return s, hs
}

func (s *server) transport(t *testing.T) *Transport {
	t.Helper()
	pk, err := NewPublicKey(s.kem, s.pub)
	if err != nil {
		t.Fatal(err)
	}
	return &Transport{Key: pk}
}

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	// /status/N answers N in plaintext, with a well-formed nonce header when
	// the query asks for one.
	if code, ok := strings.CutPrefix(path, "/status/"); ok {
		n, _ := strconv.Atoi(code)
		if r.URL.Query().Has("nonce") {
			w.Header().Set(HeaderResponseNonce, strings.Repeat("ab", 32))
		}
		w.WriteHeader(n)
		io.WriteString(w, "plain "+code)
		return
	}
	switch path {
	case "/plain502":
		w.WriteHeader(http.StatusBadGateway)
		io.WriteString(w, "upstream unavailable")
		return
	case "/plain200":
		io.WriteString(w, "forged")
		return
	case "/plain799":
		w.WriteHeader(799)
		io.WriteString(w, "forged")
		return
	case "/keyconfig", "/other422":
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusUnprocessableEntity)
		typ := "urn:ietf:params:ehbp:error:key-config"
		if path == "/other422" {
			typ = "about:blank"
		}
		io.WriteString(w, `{"type":"`+typ+`","title":"x"}`)
		return
	case "/redirect":
		w.Header().Set("Location", "/echo")
		w.Header().Set(HeaderResponseNonce, strings.Repeat("ab", 32))
		w.WriteHeader(http.StatusSeeOther)
		return
	}

	enc, err := hex.DecodeString(r.Header.Get(HeaderEncapsulatedKey))
	if err != nil {
		http.Error(w, "enc", http.StatusBadRequest)
		return
	}
	rc, err := hpke.NewRecipient(enc, s.priv, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(requestInfo))
	if err != nil {
		http.Error(w, "setup", http.StatusUnprocessableEntity)
		return
	}
	s.contentLength = r.ContentLength
	s.acceptEncoding = r.Header.Get("Accept-Encoding")
	s.chunked = len(r.TransferEncoding) > 0 && r.TransferEncoding[0] == "chunked"
	s.frames = nil
	var plain []byte
	for {
		var hdr [4]byte
		if _, err := io.ReadFull(r.Body, hdr[:]); err != nil {
			break
		}
		ct := make([]byte, binary.BigEndian.Uint32(hdr[:]))
		if _, err := io.ReadFull(r.Body, ct); err != nil {
			http.Error(w, "frame", http.StatusBadRequest)
			return
		}
		pt, err := rc.Open(nil, ct)
		if err != nil {
			http.Error(w, "open", http.StatusBadRequest)
			return
		}
		s.frames = append(s.frames, len(ct))
		plain = append(plain, pt...)
	}
	secret, err := rc.Export(exportLabel, secretLen)
	if err != nil {
		panic(err)
	}
	nonce := make([]byte, nonceLen)
	rand.Read(nonce)
	key, base, err := deriveResponseKeys(secret, enc, nonce)
	if err != nil {
		panic(err)
	}
	block, _ := aes.NewCipher(key)
	aead, _ := cipher.NewGCM(block)
	var seq uint64
	frame := func(pt []byte) []byte {
		var n [aeadNonceLen]byte
		ct := aead.Seal(nil, chunkNonce(&n, base, seq), pt, nil)
		seq++
		return append(binary.BigEndian.AppendUint32(nil, uint32(len(ct))), ct...)
	}
	setNonce := func() { w.Header().Set(HeaderResponseNonce, hex.EncodeToString(nonce)) }

	switch path {
	case "/echo", "/error500":
		setNonce()
		if path == "/error500" {
			w.WriteHeader(http.StatusInternalServerError)
		}
		for chunk := range slicesChunk(plain, 7) {
			w.Write(frame(chunk))
		}
	case "/empty":
		setNonce()
		w.Write(frame(nil))
	case "/noframes":
		setNonce()
	case "/zeroframes":
		setNonce()
		w.Write(make([]byte, 4*64))
	case "/nocontent":
		setNonce()
		w.WriteHeader(http.StatusNoContent)
	case "/dupnonce":
		setNonce()
		w.Header().Add(HeaderResponseNonce, hex.EncodeToString(nonce))
		w.Write(frame(plain))
	case "/badnonce":
		w.Header().Set(HeaderResponseNonce, hex.EncodeToString(nonce[:31]))
		w.Write(frame(plain))
	case "/longnonce":
		w.Header().Set(HeaderResponseNonce, hex.EncodeToString(append(nonce, 0)))
		w.Write(frame(plain))
	case "/stream":
		setNonce()
		w.Write(frame([]byte("first")))
		w.(http.Flusher).Flush()
		select {
		case <-s.release:
		case <-r.Context().Done():
			return
		}
		w.Write(frame([]byte("second")))
	case "/tamper":
		setNonce()
		w.Write(frame([]byte("good")))
		bad := frame([]byte("bad"))
		bad[len(bad)-1] ^= 1
		w.Write(bad)
	case "/cut":
		setNonce()
		w.Write(frame([]byte("good")))
		w.Write(frame([]byte("cut short"))[:10])
	default:
		http.NotFound(w, r)
	}
}

func slicesChunk(b []byte, n int) func(func([]byte) bool) {
	return func(yield func([]byte) bool) {
		for len(b) > 0 {
			k := min(n, len(b))
			if !yield(b[:k]) {
				return
			}
			b = b[k:]
		}
	}
}

func post(t *testing.T, tr *Transport, url string, body io.Reader) (*http.Response, error) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, url, body)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	return (&http.Client{Transport: tr}).Do(req)
}

func TestTransport_RoundTrip(t *testing.T) {
	for _, kem := range []uint16{KEMX25519, KEMMLKEM768X25519} {
		srv, hs := newServer(t, kem)
		tr := srv.transport(t)
		body := bytes.Repeat([]byte("0123456789"), 4000) // three frames
		resp, err := post(t, tr, hs.URL+"/echo", bytes.NewReader(body))
		if err != nil {
			t.Fatalf("KEM %x: %v", kem, err)
		}
		got, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || !bytes.Equal(got, body) {
			t.Fatalf("KEM %x: echo of %d bytes, err %v", kem, len(got), err)
		}
		if !Authenticated(resp) || resp.ContentLength != -1 {
			t.Fatalf("KEM %x: authenticated %v, length %d", kem, Authenticated(resp), resp.ContentLength)
		}
		// Frames bound memory; a body sealed whole would be one frame.
		if want := []int{plainFrameLen + 16, plainFrameLen + 16, 40000 - 2*plainFrameLen + 16}; !slices.Equal(srv.frames, want) {
			t.Fatalf("KEM %x: frames %v, want %v", kem, srv.frames, want)
		}
		if srv.contentLength != sealedLen(int64(len(body))) || srv.chunked {
			t.Fatalf("KEM %x: content length %d, chunked %v", kem, srv.contentLength, srv.chunked)
		}
		if srv.acceptEncoding != "identity" {
			t.Fatalf("KEM %x: Accept-Encoding %q", kem, srv.acceptEncoding)
		}
	}
}

func TestTransport_UnknownLengthIsChunked(t *testing.T) {
	srv, hs := newServer(t, KEMX25519)
	resp, err := post(t, srv.transport(t), hs.URL+"/echo", io.MultiReader(strings.NewReader(`{"a":1}`)))
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(got) != `{"a":1}` || !srv.chunked || srv.contentLength != -1 {
		t.Fatalf("got %q, chunked %v, length %d", got, srv.chunked, srv.contentLength)
	}
}

// Each frame reaches the caller as it authenticates: the server holds its
// second frame until the client has read the first.
func TestTransport_StreamsFrameByFrame(t *testing.T) {
	srv, hs := newServer(t, KEMX25519)
	resp, err := post(t, srv.transport(t), hs.URL+"/stream", strings.NewReader("x"))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	first := make([]byte, 5)
	done := make(chan error, 1)
	go func() { _, err := io.ReadFull(resp.Body, first); done <- err }()
	select {
	case err := <-done:
		if err != nil || string(first) != "first" {
			t.Fatalf("first frame %q, %v", first, err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the first frame waited for the second")
	}
	close(srv.release)
	rest, err := io.ReadAll(resp.Body)
	if err != nil || string(rest) != "second" {
		t.Fatalf("rest %q, %v", rest, err)
	}
}

func TestTransport_Refusals(t *testing.T) {
	srv, hs := newServer(t, KEMX25519)
	tr := srv.transport(t)
	for path, want := range map[string]Code{
		"/plain200":           MissingResponseNonce,
		"/plain799":           MissingResponseNonce,
		"/status/600":         MissingResponseNonce,
		"/keyconfig":          KeyConfigMismatch,
		"/redirect":           UnexpectedRedirect,
		"/status/300?nonce=1": UnexpectedRedirect,
		"/status/399?nonce=1": UnexpectedRedirect,
		"/dupnonce":           DuplicateResponseNonce,
		"/badnonce":           InvalidResponseNonce,
		"/longnonce":          InvalidResponseNonce,
		"/nocontent":          FramingTruncated,
		"/status/205?nonce=1": FramingTruncated,
		"/noframes":           FramingTruncated,
		"/zeroframes":         FramingTruncated,
	} {
		resp, err := post(t, tr, hs.URL+path, strings.NewReader("x"))
		if resp != nil {
			resp.Body.Close()
		}
		if CodeOf(err) != want {
			t.Errorf("%s: err = %v, want %s", path, err, want)
		}
	}
}

func TestTransport_PlaintextErrorsAreRefusedByDefault(t *testing.T) {
	srv, hs := newServer(t, KEMX25519)
	for path, status := range map[string]int{"/plain502": 502, "/other422": 422, "/status/400": 400, "/status/599": 599} {
		resp, err := post(t, srv.transport(t), hs.URL+path, strings.NewReader("x"))
		if resp != nil {
			resp.Body.Close()
		}
		u, ok := errors.AsType[*UnauthenticatedError](err)
		if !ok || u.Status != status {
			t.Errorf("%s: err = %v", path, err)
		}
	}
}

func TestTransport_PassesPlaintextErrorsThroughWhenAsked(t *testing.T) {
	srv, hs := newServer(t, KEMX25519)
	tr := srv.transport(t)
	tr.PassThroughErrors = true
	for path, want := range map[string]string{
		"/plain502":   "upstream unavailable",
		"/other422":   `{"type":"about:blank","title":"x"}`,
		"/status/400": "plain 400",
		"/status/599": "plain 599",
	} {
		resp, err := post(t, tr, hs.URL+path, strings.NewReader("x"))
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		got, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if string(got) != want || Authenticated(resp) {
			t.Errorf("%s: %q, authenticated %v", path, got, Authenticated(resp))
		}
	}
}

func TestTransport_OpensEncryptedErrorsAndEmptyBodies(t *testing.T) {
	srv, hs := newServer(t, KEMX25519)
	tr := srv.transport(t)
	resp, err := post(t, tr, hs.URL+"/error500", strings.NewReader("boom"))
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 500 || string(got) != "boom" || !Authenticated(resp) {
		t.Fatalf("status %d, %q", resp.StatusCode, got)
	}
	// The server sent a short response whole, so it carried the ciphertext's
	// length, which is not the plaintext's.
	if resp.ContentLength != -1 || resp.Header.Get("Content-Length") != "" {
		t.Fatalf("length %d, header %q", resp.ContentLength, resp.Header.Get("Content-Length"))
	}
	resp, err = post(t, tr, hs.URL+"/empty", strings.NewReader("x"))
	if err != nil {
		t.Fatal(err)
	}
	got, err = io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil || len(got) != 0 {
		t.Fatalf("%q, %v", got, err)
	}
}

// A body that stops authenticating releases its good prefix and then fails,
// never with io.EOF, and keeps failing.
func TestTransport_MidBodyFailureIsSticky(t *testing.T) {
	srv, hs := newServer(t, KEMX25519)
	tr := srv.transport(t)
	for path, want := range map[string]Code{"/tamper": AEADDecryptFailed, "/cut": FramingTruncated} {
		resp, err := post(t, tr, hs.URL+path, strings.NewReader("x"))
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		got, err := io.ReadAll(resp.Body)
		if string(got) != "good" || CodeOf(err) != want {
			t.Errorf("%s: %q, %v", path, got, err)
		}
		if _, again := resp.Body.Read(make([]byte, 8)); CodeOf(again) != want {
			t.Errorf("%s: a second read gave %v", path, again)
		}
		resp.Body.Close()
	}
}

func TestTransport_RefusesWhatItCannotSeal(t *testing.T) {
	srv, hs := newServer(t, KEMX25519)
	tr := srv.transport(t)

	if _, err := post(t, tr, hs.URL+"/echo", nil); CodeOf(err) != InvalidInput {
		t.Errorf("no body: %v", err)
	}
	if _, err := post(t, tr, hs.URL+"/echo", strings.NewReader("")); CodeOf(err) != InvalidInput {
		t.Errorf("an empty body of known length: %v", err)
	}
	// Unknown length, and empty: only reading it finds out.
	if _, err := post(t, tr, hs.URL+"/echo", io.MultiReader()); CodeOf(err) != InvalidInput {
		t.Errorf("an empty body of unknown length: %v", err)
	}
	for _, h := range []string{HeaderEncapsulatedKey, "ehbp-response-nonce"} {
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, hs.URL+"/echo", strings.NewReader("x"))
		req.Header[h] = []string{"00"}
		if _, err := tr.RoundTrip(req); CodeOf(err) != InvalidInput {
			t.Errorf("caller set %s: %v", h, err)
		}
	}
	if _, err := (&Transport{}).RoundTrip(httptest.NewRequest(http.MethodPost, "/", strings.NewReader("x"))); CodeOf(err) != InvalidInput {
		t.Errorf("no key: %v", err)
	}
}

// Authenticated reads the body, not the nonce header anyone on the path can
// send.
func TestAuthenticated_IgnoresTheHeader(t *testing.T) {
	resp := &http.Response{Header: http.Header{HeaderResponseNonce: {strings.Repeat("ab", 32)}}, Body: io.NopCloser(strings.NewReader("x"))}
	if Authenticated(resp) {
		t.Fatal("a response this package never opened reads as authenticated")
	}
}

// A length prefix costs the path four bytes; the buffer must grow only with
// the ciphertext that actually arrives.
func TestOpenBody_FrameBufferGrowsWithTheBytesReceived(t *testing.T) {
	body := append(binary.BigEndian.AppendUint32(nil, maxFrameLen), make([]byte, 100)...)
	src := &capRecorder{r: bytes.NewReader(body)}
	b, err := newOpenBody(io.NopCloser(src), make([]byte, secretLen), make([]byte, 32), make([]byte, nonceLen))
	if err != nil {
		t.Fatal(err)
	}
	if err := b.next(); CodeOf(err) != FramingTruncated {
		t.Fatalf("err = %v", err)
	}
	// Read on the failed frame's buffer, which readFrame does not keep. A
	// literal, not frameReadStep: the bound is the claim under test.
	if src.maxCap > 64<<10 {
		t.Fatalf("a %d-byte buffer for 100 bytes received", src.maxCap)
	}
}

// capRecorder records the largest buffer it is asked to read into.
type capRecorder struct {
	r      io.Reader
	maxCap int
}

func (c *capRecorder) Read(p []byte) (int, error) {
	c.maxCap = max(c.maxCap, cap(p))
	return c.r.Read(p)
}

type closeTracker struct {
	io.Reader
	closed bool
}

func (c *closeTracker) Close() error { c.closed = true; return nil }

// http.RoundTripper must close the request body, even on error.
func TestTransport_RefusalsCloseTheRequestBody(t *testing.T) {
	srv, _ := newServer(t, KEMX25519)
	key := srv.transport(t).Key
	for name, tc := range map[string]struct {
		tr  *Transport
		hdr string
	}{
		"no key":            {&Transport{}, ""},
		"a reserved header": {&Transport{Key: key}, HeaderEncapsulatedKey},
	} {
		body := &closeTracker{Reader: strings.NewReader("x")}
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://example.invalid/", body)
		if tc.hdr != "" {
			req.Header.Set(tc.hdr, "00")
		}
		if _, err := tc.tr.RoundTrip(req); err == nil || !body.closed {
			t.Errorf("%s: err %v, closed %v", name, err, body.closed)
		}
	}
}

// The last sequence number opens; the one after it would reuse a nonce.
func TestOpenBody_SequenceStopsBeforeItWraps(t *testing.T) {
	secret, enc, nonce := make([]byte, secretLen), make([]byte, 32), make([]byte, nonceLen)
	key, base, err := deriveResponseKeys(secret, enc, nonce)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := aes.NewCipher(key)
	aead, _ := cipher.NewGCM(block)
	frame := func(seq uint64, pt string) []byte {
		var n [aeadNonceLen]byte
		ct := aead.Seal(nil, chunkNonce(&n, base, seq), []byte(pt), nil)
		return append(binary.BigEndian.AppendUint32(nil, uint32(len(ct))), ct...)
	}
	body := append(frame(math.MaxUint64-1, "last"), frame(math.MaxUint64, "wrapped")...)
	b, err := newOpenBody(io.NopCloser(bytes.NewReader(body)), secret, enc, nonce)
	if err != nil {
		t.Fatal(err)
	}
	b.seq = math.MaxUint64 - 1
	if err := b.next(); err != nil || string(b.pending) != "last" {
		t.Fatalf("the last sequence number: %q, %v", b.pending, err)
	}
	if err := b.next(); CodeOf(err) != SequenceOverflow {
		t.Fatalf("past the last sequence number: %v", err)
	}
}

// Content-Length must be what the body sends, at frame boundaries too.
func TestSealedLen_MatchesTheSealedBody(t *testing.T) {
	srv, _ := newServer(t, KEMX25519)
	_, s, _, err := srv.transport(t).Key.newSender()
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{1, plainFrameLen - 1, plainFrameLen, plainFrameLen + 1, 2 * plainFrameLen} {
		got, err := io.ReadAll(newSealBody(io.NopCloser(bytes.NewReader(make([]byte, n))), s))
		if err != nil || int64(len(got)) != sealedLen(int64(n)) {
			t.Errorf("%d bytes: sealed %d, sealedLen %d, %v", n, len(got), sealedLen(int64(n)), err)
		}
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// net/http replays a request through GetBody (an HTTP/2 retry, a 307), and the
// caller's GetBody returns the plaintext.
func TestTransport_SealedRequestCannotBeReplayed(t *testing.T) {
	srv, _ := newServer(t, KEMX25519)
	var sent *http.Request
	tr := &Transport{Key: srv.transport(t).Key, Base: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		sent = r
		return nil, errors.New("stop")
	})}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://example.invalid/", bytes.NewReader([]byte("prompt")))
	if err != nil || req.GetBody == nil {
		t.Fatalf("the caller's request has no GetBody: %v", err)
	}
	tr.RoundTrip(req)
	if sent == nil || sent.GetBody != nil {
		t.Fatalf("sent %v, GetBody kept", sent != nil)
	}
}

// A body of unknown length reaches Base as one: net/http reads a zero
// ContentLength as unknown, a Base of our own need not.
func TestTransport_UnknownLengthReachesBaseAsUnknown(t *testing.T) {
	srv, _ := newServer(t, KEMX25519)
	var sent *http.Request
	tr := &Transport{Key: srv.transport(t).Key, Base: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		sent = r
		return nil, errors.New("stop")
	})}
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://example.invalid/", io.MultiReader(strings.NewReader("prompt")))
	req.Header.Set("Content-Length", "6")
	tr.RoundTrip(req)
	if sent == nil || sent.ContentLength != -1 || sent.Header.Get("Content-Length") != "" {
		t.Fatalf("sent %+v", sent)
	}
}

// A source that fails mid-body is not a complete, shorter prompt.
func TestSealBody_TruncatedSourceIsNotSealedAsComplete(t *testing.T) {
	srv, _ := newServer(t, KEMX25519)
	_, s, _, err := srv.transport(t).Key.newSender()
	if err != nil {
		t.Fatal(err)
	}
	src := io.MultiReader(strings.NewReader("partial"), iotestErr{io.ErrUnexpectedEOF})
	_, err = io.ReadAll(newSealBody(io.NopCloser(src), s))
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("err = %v", err)
	}
}

type iotestErr struct{ err error }

func (e iotestErr) Read([]byte) (int, error) { return 0, e.err }

func TestNewPublicKey(t *testing.T) {
	for name, tc := range map[string]struct {
		kem  uint16
		raw  []byte
		want Code
	}{
		"an unknown KEM":           {0x0010, make([]byte, 65), UnsupportedSuite},
		"a short X25519 key":       {KEMX25519, make([]byte, 31), InvalidKeyConfig},
		"a long X25519 key":        {KEMX25519, make([]byte, 33), InvalidKeyConfig},
		"a short hybrid key":       {KEMMLKEM768X25519, make([]byte, 1215), InvalidKeyConfig},
		"hybrid coefficients >= q": {KEMMLKEM768X25519, bytes.Repeat([]byte{0xff}, 1216), InvalidKeyConfig},
	} {
		if _, err := NewPublicKey(tc.kem, tc.raw); CodeOf(err) != tc.want {
			t.Errorf("%s: %v, want %s", name, err, tc.want)
		}
	}
}

func TestCodeOf_IgnoresOtherErrors(t *testing.T) {
	if CodeOf(errors.New("x")) != "" || CodeOf(nil) != "" {
		t.Fatal("a non-protocol error has a code")
	}
}
