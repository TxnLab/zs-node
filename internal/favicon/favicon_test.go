/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: FSL-1.1-ALv2
 */

package favicon

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	prototools "github.com/TxnLab/zerosignal/go/tools"
)

func png(n int) []byte {
	b := []byte{0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A}
	for len(b) < n {
		b = append(b, 0x00)
	}
	return b
}

// stubTransport answers every request identically, so fan-out and deadline
// behaviour can be exercised across many distinct hosts. Loopback aliases are
// not an option: macOS binds only 127.0.0.1, so 127.0.0.2 would silently test
// connection failures instead.
type stubTransport struct {
	delay time.Duration
	body  []byte
	hits  atomic.Int32
}

func (s *stubTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	s.hits.Add(1)
	if s.delay > 0 {
		select {
		case <-time.After(s.delay):
		case <-r.Context().Done():
			return nil, r.Context().Err()
		}
	}
	return &http.Response{
		StatusCode:    http.StatusOK,
		Body:          io.NopCloser(bytes.NewReader(s.body)),
		ContentLength: int64(len(s.body)),
		Header:        make(http.Header),
		Request:       r,
	}, nil
}

func hostURLs(n int) []string {
	out := make([]string, 0, n)
	for i := 0; i < n; i++ {
		out = append(out, fmt.Sprintf("https://h%d.example/page", i))
	}
	return out
}

// testFetcher points at srv and allows private targets, since httptest binds
// loopback and the SSRF guard would otherwise (correctly) refuse it.
func testFetcher(t *testing.T, cfg Config) *Fetcher {
	t.Helper()
	cfg.Enabled = true
	cfg.AllowPrivateTargets = true
	if cfg.Timeout == 0 {
		cfg.Timeout = 2 * time.Second
	}
	f := New(cfg)
	if f == nil {
		t.Fatal("New returned nil for an enabled config")
	}
	return f
}

func serve(t *testing.T, h http.HandlerFunc) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv
}

func icoHandler(body []byte, ct string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/favicon.ico" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if ct != "" {
			w.Header().Set("Content-Type", ct)
		}
		_, _ = w.Write(body)
	}
}

func TestFetcher_HappyPath(t *testing.T) {
	raw := png(64)
	srv := serve(t, icoHandler(raw, "image/png"))
	f := testFetcher(t, Config{})

	hosts, icons := f.IconsFor(context.Background(), []string{srv.URL + "/some/page"})
	if len(hosts) != 1 {
		t.Fatalf("hosts = %v, want one", hosts)
	}
	ic := icons[hosts[0]]
	if ic == nil {
		t.Fatal("no icon resolved")
	}
	if ic.Mime != prototools.IconMimePNG {
		t.Fatalf("mime = %q, want %q", ic.Mime, prototools.IconMimePNG)
	}
	if ic.DataB64 != base64.StdEncoding.EncodeToString(raw) {
		t.Fatal("payload does not round-trip the served bytes")
	}
}

// The mime must come from the bytes, not the header — the header is set by a
// host the node does not control, and these bytes get inlined in the caller's
// page. An SVG labelled image/png is the attack this closes.
func TestFetcher_SniffsMimeIgnoringContentType(t *testing.T) {
	t.Run("svg lying about being png is dropped", func(t *testing.T) {
		svg := []byte(`<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>`)
		srv := serve(t, icoHandler(svg, "image/png"))
		f := testFetcher(t, Config{})
		_, icons := f.IconsFor(context.Background(), []string{srv.URL + "/"})
		if len(icons) != 0 {
			t.Fatalf("an SVG was accepted as %v", icons)
		}
	})
	t.Run("png lying about being svg is kept", func(t *testing.T) {
		srv := serve(t, icoHandler(png(64), "image/svg+xml"))
		f := testFetcher(t, Config{})
		_, icons := f.IconsFor(context.Background(), []string{srv.URL + "/"})
		if len(icons) != 1 {
			t.Fatal("a real PNG was dropped because of its Content-Type — the header is being consulted")
		}
	})
}

func TestFetcher_Non200IsAMiss(t *testing.T) {
	for _, code := range []int{404, 403, 500, 301} {
		t.Run(fmt.Sprint(code), func(t *testing.T) {
			srv := serve(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code) })
			f := testFetcher(t, Config{})
			_, icons := f.IconsFor(context.Background(), []string{srv.URL + "/"})
			if len(icons) != 0 {
				t.Fatalf("a %d produced an icon", code)
			}
		})
	}
}

func TestFetcher_OversizeDroppedNotTruncated(t *testing.T) {
	const cap = 1024
	srv := serve(t, icoHandler(png(cap*4), "image/png"))
	f := testFetcher(t, Config{MaxBytes: cap})

	_, icons := f.IconsFor(context.Background(), []string{srv.URL + "/"})
	if len(icons) != 0 {
		t.Fatalf("an over-cap icon was accepted (%d entries) — truncation would be worse than dropping", len(icons))
	}

	// Discriminator: the same server under a cap that fits must succeed, or
	// "always drops" would pass the assertion above.
	f2 := testFetcher(t, Config{MaxBytes: cap * 8})
	_, icons2 := f2.IconsFor(context.Background(), []string{srv.URL + "/"})
	if len(icons2) != 1 {
		t.Fatal("an in-cap icon was dropped too — the cap is not what rejected it")
	}
}

// endlessReader serves zeros and counts how many bytes were actually pulled
// out of it.
type endlessReader struct {
	remaining int
	read      atomic.Int64
}

func (e *endlessReader) Read(p []byte) (int, error) {
	if e.remaining <= 0 {
		return 0, io.EOF
	}
	n := len(p)
	if n > e.remaining {
		n = e.remaining
	}
	for i := 0; i < n; i++ {
		p[i] = 0
	}
	e.remaining -= n
	e.read.Add(int64(n))
	return n, nil
}

// Without a Content-Length the header pre-check cannot fire, so io.LimitReader
// is the only thing bounding the read.
//
// This asserts the BYTES READ, not just that the icon was dropped: the
// post-read length check drops an over-cap body either way, so an
// outcome-only assertion passes with the LimitReader removed and the fetcher
// happily buffering a hostile multi-megabyte response into memory.
func TestFetcher_UnknownLengthBodyBoundedByLimitReader(t *testing.T) {
	const cap = 1024
	body := &endlessReader{remaining: 8 << 20}

	f := testFetcher(t, Config{MaxBytes: cap})
	f.client.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode:    http.StatusOK,
			Body:          io.NopCloser(body),
			ContentLength: -1, // unknown: the pre-check cannot help
			Header:        make(http.Header),
			Request:       r,
		}, nil
	})

	_, icons := f.IconsFor(context.Background(), []string{"https://big.example/"})
	if len(icons) != 0 {
		t.Fatal("an over-cap body produced an icon")
	}
	if got := body.read.Load(); got > int64(cap)*4 {
		t.Fatalf("read %d bytes for a %d-byte cap — the read is unbounded, so a hostile "+
			"response is buffered into memory before being discarded", got, cap)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// The Content-Length pre-check must bail before reading the body. Proven by
// timing: this handler declares an oversized body and then never writes one,
// so reading would block until the deadline.
func TestFetcher_ContentLengthBailsBeforeReadingBody(t *testing.T) {
	const cap = 1024
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })

	srv := serve(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", fmt.Sprint(cap*100))
		w.WriteHeader(http.StatusOK)
		if fl, ok := w.(http.Flusher); ok {
			fl.Flush()
		}
		select {
		case <-release:
		case <-r.Context().Done():
		}
	})

	f := testFetcher(t, Config{MaxBytes: cap, Timeout: 3 * time.Second})
	start := time.Now()
	_, icons := f.IconsFor(context.Background(), []string{srv.URL + "/"})
	elapsed := time.Since(start)

	if len(icons) != 0 {
		t.Fatal("an icon was produced from a body that was never written")
	}
	if elapsed > time.Second {
		t.Fatalf("took %v — the declared Content-Length was not checked before reading the body", elapsed)
	}
}

func TestFetcher_TimeoutIsAMissNotAnError(t *testing.T) {
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	srv := serve(t, func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	})

	f := testFetcher(t, Config{Timeout: 150 * time.Millisecond})
	start := time.Now()
	hosts, icons := f.IconsFor(context.Background(), []string{srv.URL + "/"})
	elapsed := time.Since(start)

	if len(icons) != 0 {
		t.Fatal("a timed-out fetch produced an icon")
	}
	// Hosts still come back: the caller needs the order even with no icons.
	if len(hosts) != 1 {
		t.Fatalf("hosts = %v, want the host list regardless of the miss", hosts)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("took %v — the round deadline did not bound the wait", elapsed)
	}
}

// The whole round shares one deadline and hosts are fetched concurrently, so
// N slow hosts cost roughly what one does.
func TestFetcher_HostsFetchedConcurrentlyUnderOneDeadline(t *testing.T) {
	const perHost = 200 * time.Millisecond
	const hosts = 6

	f := testFetcher(t, Config{Timeout: 2 * time.Second})
	st := &stubTransport{delay: perHost, body: png(64)}
	f.client.Transport = st

	start := time.Now()
	_, icons := f.IconsFor(context.Background(), hostURLs(hosts))
	elapsed := time.Since(start)

	if len(icons) != hosts {
		t.Fatalf("resolved %d icons, want %d", len(icons), hosts)
	}
	if elapsed > perHost*3 {
		t.Fatalf("%d hosts at %v each took %v — they are being fetched serially", hosts, perHost, elapsed)
	}
}

// A round whose hosts all hang must still return within the round deadline,
// not the sum of its hosts.
func TestFetcher_RoundDeadlineBoundsAllHosts(t *testing.T) {
	f := testFetcher(t, Config{Timeout: 250 * time.Millisecond})
	f.client.Transport = &stubTransport{delay: 10 * time.Second, body: png(64)}

	start := time.Now()
	hosts, icons := f.IconsFor(context.Background(), hostURLs(8))
	elapsed := time.Since(start)

	if len(icons) != 0 {
		t.Fatal("a hung round produced icons")
	}
	if len(hosts) != 8 {
		t.Fatalf("hosts = %d, want the ordered list back regardless of misses", len(hosts))
	}
	if elapsed > 2*time.Second {
		t.Fatalf("took %v — the deadline is per host, not per round", elapsed)
	}
}

func TestFetcher_PrivateTargetRefused(t *testing.T) {
	srv := serve(t, icoHandler(png(64), "image/png"))

	// The guard on: loopback must be refused.
	guarded := New(Config{Enabled: true, Timeout: 2 * time.Second})
	_, icons := guarded.IconsFor(context.Background(), []string{srv.URL + "/"})
	if len(icons) != 0 {
		t.Fatal("a loopback target was fetched with BlockPrivateTargets on")
	}

	// The guard off: the same target succeeds, so the refusal above is the
	// guard and not a broken test server.
	open := testFetcher(t, Config{})
	_, icons2 := open.IconsFor(context.Background(), []string{srv.URL + "/"})
	if len(icons2) != 1 {
		t.Fatal("the same target failed with the guard off — the test server is what's broken")
	}
}

func TestFetcher_CachesHitsAndMisses(t *testing.T) {
	t.Run("hit", func(t *testing.T) {
		var calls atomic.Int32
		srv := serve(t, func(w http.ResponseWriter, _ *http.Request) {
			calls.Add(1)
			_, _ = w.Write(png(64))
		})
		f := testFetcher(t, Config{})
		for i := 0; i < 4; i++ {
			_, icons := f.IconsFor(context.Background(), []string{srv.URL + "/"})
			if len(icons) != 1 {
				t.Fatalf("call %d resolved nothing", i)
			}
		}
		if got := calls.Load(); got != 1 {
			t.Fatalf("%d upstream fetches for 4 rounds, want 1", got)
		}
	})

	t.Run("miss", func(t *testing.T) {
		var calls atomic.Int32
		srv := serve(t, func(w http.ResponseWriter, _ *http.Request) {
			calls.Add(1)
			w.WriteHeader(http.StatusNotFound)
		})
		f := testFetcher(t, Config{})
		for i := 0; i < 4; i++ {
			f.IconsFor(context.Background(), []string{srv.URL + "/"})
		}
		if got := calls.Load(); got != 1 {
			t.Fatalf("%d upstream fetches for 4 rounds against a 404, want 1 — misses are not cached", got)
		}
	})
}

func TestFetcher_ExpiredEntryRefetches(t *testing.T) {
	var calls atomic.Int32
	srv := serve(t, func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		_, _ = w.Write(png(64))
	})
	f := testFetcher(t, Config{CacheTTL: time.Hour})

	clock := time.Now()
	var mu sync.Mutex
	f.now = func() time.Time { mu.Lock(); defer mu.Unlock(); return clock }

	f.IconsFor(context.Background(), []string{srv.URL + "/"})
	if calls.Load() != 1 {
		t.Fatalf("first round made %d fetches", calls.Load())
	}
	f.IconsFor(context.Background(), []string{srv.URL + "/"})
	if calls.Load() != 1 {
		t.Fatal("second round refetched inside the TTL")
	}

	mu.Lock()
	clock = clock.Add(2 * time.Hour)
	mu.Unlock()

	_, icons := f.IconsFor(context.Background(), []string{srv.URL + "/"})
	if calls.Load() != 2 {
		t.Fatalf("%d fetches after the TTL elapsed, want a refetch", calls.Load())
	}
	if len(icons) != 1 {
		t.Fatal("the refetched icon did not come back")
	}
	// An expiry-then-restore must not leave a duplicate position in the
	// eviction queue, which would later evict the fresh entry.
	if n, _ := f.Stats(); n != 1 {
		t.Fatalf("cache holds %d entries for one host", n)
	}
	f.mu.Lock()
	orderLen := len(f.order)
	f.mu.Unlock()
	if orderLen != 1 {
		t.Fatalf("eviction queue holds %d positions for one host — a stale position survived expiry", orderLen)
	}
}

// Eviction is exercised through store() directly rather than over HTTP:
// distinct hosts are the whole point, and loopback aliases (127.0.0.2…) are
// not bound on macOS, so an HTTP version would silently be testing connection
// failures — which cache as zero-byte negatives and never trip a byte budget.
func icon(n int) *prototools.SourceIcon {
	return &prototools.SourceIcon{
		Mime:    prototools.IconMimePNG,
		DataB64: base64.StdEncoding.EncodeToString(png(n)),
	}
}

func TestFetcher_ByteBudgetEviction(t *testing.T) {
	one := icon(512)
	size := len(one.DataB64)

	// Budget for two icons; the third must evict the first.
	f := testFetcher(t, Config{CacheMaxBytes: size * 2})
	f.store("a.com", icon(512))
	f.store("b.com", icon(512))
	f.store("c.com", icon(512))

	n, total := f.Stats()
	if total > size*2 {
		t.Fatalf("cache holds %d bytes, over the %d budget", total, size*2)
	}
	if n != 2 {
		t.Fatalf("cache holds %d entries, want 2 within the budget", n)
	}
	f.mu.Lock()
	_, oldest := f.entries["a.com"]
	_, newest := f.entries["c.com"]
	f.mu.Unlock()
	if oldest {
		t.Fatal("the oldest entry survived eviction")
	}
	if !newest {
		t.Fatal("the newest entry was evicted instead of the oldest")
	}
}

// Refreshing an existing host must correct the byte total rather than
// double-count it.
func TestFetcher_RestoreCorrectsByteTotal(t *testing.T) {
	f := testFetcher(t, Config{CacheMaxBytes: 1 << 20})
	f.store("a.com", icon(2048))
	_, first := f.Stats()
	f.store("a.com", icon(2048))
	n, second := f.Stats()
	if n != 1 {
		t.Fatalf("cache holds %d entries for one host", n)
	}
	if second != first {
		t.Fatalf("byte total went %d -> %d on a refresh — the old size was not subtracted", first, second)
	}
}

// A budget smaller than a single icon must still terminate and must not empty
// the cache on every store.
func TestFetcher_BudgetSmallerThanOneIcon(t *testing.T) {
	f := testFetcher(t, Config{CacheMaxBytes: 8})
	done := make(chan struct{})
	go func() {
		defer close(done)
		f.store("a.com", icon(512))
		f.store("b.com", icon(512))
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("store did not terminate with a budget below one icon")
	}
	if n, _ := f.Stats(); n > 1 {
		t.Fatalf("cache holds %d entries under an 8-byte budget", n)
	}
}

// Negative entries are zero bytes, so the byte budget cannot bound them. The
// key cap is what does.
func TestFetcher_KeyCapBoundsNegativeEntries(t *testing.T) {
	f := testFetcher(t, Config{CacheMaxBytes: 1 << 20})
	f.maxKeys = 3
	for i := 0; i < 20; i++ {
		f.store(fmt.Sprintf("h%d.example", i), nil)
	}
	n, total := f.Stats()
	if total != 0 {
		t.Fatalf("negative entries account for %d bytes, want 0", total)
	}
	if n > 3 {
		t.Fatalf("cache holds %d negative entries with a key cap of 3 — the byte budget cannot bound them", n)
	}
}

func TestFetcher_SingleflightCollapsesConcurrentHosts(t *testing.T) {
	var calls atomic.Int32
	srv := serve(t, func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		time.Sleep(80 * time.Millisecond)
		_, _ = w.Write(png(64))
	})
	f := testFetcher(t, Config{})

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, icons := f.IconsFor(context.Background(), []string{srv.URL + "/"})
			if len(icons) != 1 {
				t.Error("a collapsed caller got no icon")
			}
		}()
	}
	wg.Wait()

	if got := calls.Load(); got != 1 {
		t.Fatalf("%d upstream fetches for 8 concurrent callers on one host, want 1", got)
	}
}

func TestTargets(t *testing.T) {
	t.Run("dedupes by host in first-seen order", func(t *testing.T) {
		hosts, origins := targets([]string{
			"https://b.com/1", "https://a.com/1", "https://b.com/2", "https://A.com/3",
		})
		want := []string{"b.com", "a.com"}
		if fmt.Sprint(hosts) != fmt.Sprint(want) {
			t.Fatalf("hosts = %v, want %v", hosts, want)
		}
		if origins["a.com"] != "https://a.com" {
			t.Fatalf("origin = %q", origins["a.com"])
		}
	})

	t.Run("origin keeps the port the key drops", func(t *testing.T) {
		hosts, origins := targets([]string{"https://example.com:8443/x"})
		if hosts[0] != "example.com" {
			t.Fatalf("key = %q, want the portless host", hosts[0])
		}
		if origins["example.com"] != "https://example.com:8443" {
			t.Fatalf("origin = %q, want the port preserved for the fetch", origins["example.com"])
		}
	})

	t.Run("skips unlinkable schemes", func(t *testing.T) {
		hosts, _ := targets([]string{"javascript:alert(1)", "data:text/html,x", "https://ok.com/"})
		if fmt.Sprint(hosts) != "[ok.com]" {
			t.Fatalf("hosts = %v, want only ok.com", hosts)
		}
	})

	t.Run("caps fan-out at the wire cap", func(t *testing.T) {
		urls := []string{}
		for i := 0; i < prototools.MaxIconHosts+10; i++ {
			urls = append(urls, fmt.Sprintf("https://h%d.com/", i))
		}
		hosts, _ := targets(urls)
		if len(hosts) != prototools.MaxIconHosts {
			t.Fatalf("fanned out to %d hosts, want the wire cap of %d", len(hosts), prototools.MaxIconHosts)
		}
	})
}

func TestSourceURLsFromAction(t *testing.T) {
	search := &prototools.ToolAction{Type: prototools.ActionTypeSearch, Sources: []prototools.ActionSource{
		{Type: "url", URL: "https://a.com/1"}, {Type: "url", URL: "https://b.com/2"},
	}}
	if got := SourceURLsFromAction(search); fmt.Sprint(got) != "[https://a.com/1 https://b.com/2]" {
		t.Fatalf("search = %v", got)
	}

	// An open_page round yields nothing: no consumer renders an icon for it,
	// so fetching one spends the deadline and the frame bytes for nothing.
	read := &prototools.ToolAction{Type: prototools.ActionTypeOpenPage, URL: "https://c.com/p"}
	if got := SourceURLsFromAction(read); len(got) != 0 {
		t.Fatalf("open_page = %v, want nothing fetched", got)
	}

	if got := SourceURLsFromAction(nil); got != nil {
		t.Fatalf("nil action = %v", got)
	}
}

func TestNew_DisabledIsNilAndNilIsSafe(t *testing.T) {
	f := New(Config{Enabled: false})
	if f != nil {
		t.Fatal("New returned non-nil while disabled")
	}
	hosts, icons := f.IconsFor(context.Background(), []string{"https://a.com/"})
	if hosts != nil || icons != nil {
		t.Fatal("a nil Fetcher resolved something")
	}
	if n, b := f.Stats(); n != 0 || b != 0 {
		t.Fatal("a nil Fetcher reported stats")
	}
}

func TestNew_ClampsMaxBytesToWireCap(t *testing.T) {
	f := New(Config{Enabled: true, MaxBytes: prototools.MaxIconRawBytes * 4})
	if f.cfg.MaxBytes != prototools.MaxIconRawBytes {
		t.Fatalf("MaxBytes = %d, want it clamped to the wire cap %d — fetching bytes the wire discards is pure waste",
			f.cfg.MaxBytes, prototools.MaxIconRawBytes)
	}
}

// A round that mixes a CACHE HIT with a MISS is the shape that races: the
// main goroutine seats the hit while a spawned goroutine seats the miss.
// Every other concurrency test here uses an all-cold or single-host set, so
// none of them exercise it — and the failure is `fatal error: concurrent map
// writes`, which no recover() catches, so it takes the whole node down.
func TestFetcher_MixedHitAndMissIsRaceFree(t *testing.T) {
	f := testFetcher(t, Config{Timeout: 2 * time.Second})
	f.client.Transport = &stubTransport{body: png(64)}

	// Warm exactly half the hosts so each round has hits and misses.
	all := hostURLs(8)
	f.IconsFor(context.Background(), all[:4])

	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, icons := f.IconsFor(context.Background(), all)
			if len(icons) != len(all) {
				t.Errorf("resolved %d icons, want %d", len(icons), len(all))
			}
		}()
	}
	wg.Wait()
}

// A fetch that timed out or was cancelled must NOT be remembered as "this
// site has no favicon". The cache is process-wide, so caching a give-up
// blanks that host for every payer on the node until the entry ages out —
// and the dominant trigger is a user pressing Stop, which cancels every
// in-flight fetch of the round at once.
func TestFetcher_GiveUpIsNotCachedAsAbsent(t *testing.T) {
	// The first fetch never answers, so it can only end by its own deadline
	// cancelling it — the give-up is a certainty rather than a race. Every
	// later fetch answers at once, which is the site recovering. Parking the
	// first handler on a channel and releasing it once the round has given up
	// would be the same test in appearance only: the flight is detached, so it
	// outlives the round that started it by however long the flight goroutine
	// took to set its own deadline, and a release landing inside that window
	// hands the icon to the very fetch that was supposed to give up. One
	// upstream call, a cache warmed by the wrong fetch, no re-probe to assert.
	teardown := make(chan struct{})
	var calls atomic.Int32
	srv := serve(t, func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			select {
			case <-r.Context().Done():
			case <-teardown:
			}
			return
		}
		_, _ = w.Write(png(64))
	})
	// Registered after serve so it runs BEFORE srv.Close — cleanups are LIFO,
	// and a first handler still parked would otherwise hang the shutdown.
	t.Cleanup(func() { close(teardown) })

	// Short enough that the round — and the flight behind it — both give up.
	f := testFetcher(t, Config{Timeout: 80 * time.Millisecond, CacheTTL: time.Hour})
	url := srv.URL + "/"

	_, icons := f.IconsFor(context.Background(), []string{url})
	if len(icons) != 0 {
		t.Fatal("the hung fetch somehow produced an icon")
	}
	if n, _ := f.Stats(); n != 0 {
		t.Fatalf("a give-up left %d cache entries — a slow or abandoned round must not "+
			"blank the host for every other payer on this node", n)
	}

	// The host must be re-probed. Polled rather than asserted once: the
	// abandoned flight is detached and outlives its caller by design, so a
	// round starting immediately can still join the dying one and inherit its
	// nil. If the give-up HAD been cached this loop never succeeds.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, icons = f.IconsFor(context.Background(), []string{url}); len(icons) == 1 {
			break
		}
	}
	if len(icons) != 1 {
		t.Fatal("the host was never re-probed after a give-up — it was cached as having no favicon")
	}
	if got := calls.Load(); got < 2 {
		t.Fatalf("%d upstream fetches; the host was never contacted again", got)
	}
}

// One caller abandoning a request must not take down a fetch other callers
// are waiting on. Before the flight was detached, the follower inherited the
// leader's context and got nothing — with its own deadline and a healthy site.
func TestFetcher_AbandonedLeaderDoesNotStarveFollower(t *testing.T) {
	release := make(chan struct{})
	var calls atomic.Int32
	srv := serve(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		select {
		case <-release:
		case <-r.Context().Done():
			return
		}
		_, _ = w.Write(png(64))
	})

	f := testFetcher(t, Config{Timeout: 3 * time.Second})
	url := srv.URL + "/"

	leaderCtx, cancelLeader := context.WithCancel(context.Background())
	leaderDone := make(chan struct{})
	go func() { defer close(leaderDone); f.IconsFor(leaderCtx, []string{url}) }()

	// Let the leader own the flight, then join as a second caller.
	for calls.Load() == 0 {
		time.Sleep(2 * time.Millisecond)
	}
	followerDone := make(chan map[string]*prototools.SourceIcon, 1)
	go func() {
		_, icons := f.IconsFor(context.Background(), []string{url})
		followerDone <- icons
	}()
	time.Sleep(30 * time.Millisecond)

	// The leader walks away mid-flight.
	cancelLeader()
	<-leaderDone
	close(release)

	select {
	case icons := <-followerDone:
		if len(icons) != 1 {
			t.Fatal("the follower got nothing because the leader abandoned the flight — " +
				"one payer's disconnect must not blank another's icons")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the follower never completed")
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("%d upstream fetches, want 1 — the flight did not collapse", got)
	}
}

// Rounds are unbounded even though each one's fan-out is capped, so without a
// process-wide limit a node serving many concurrent searches opens
// hosts x streams sockets at once.
func TestFetcher_ConcurrentFetchesAreBoundedProcessWide(t *testing.T) {
	var live, peak atomic.Int32
	gate := make(chan struct{})
	f := testFetcher(t, Config{Timeout: 10 * time.Second})
	f.client.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		n := live.Add(1)
		for {
			p := peak.Load()
			if n <= p || peak.CompareAndSwap(p, n) {
				break
			}
		}
		<-gate
		live.Add(-1)
		return &http.Response{
			StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(png(64))),
			ContentLength: int64(len(png(64))), Header: make(http.Header), Request: r,
		}, nil
	})

	// 20 concurrent rounds x 10 distinct hosts = 200 would-be sockets.
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(round int) {
			defer wg.Done()
			urls := make([]string, 0, 10)
			for h := 0; h < 10; h++ {
				urls = append(urls, fmt.Sprintf("https://r%dh%d.example/", round, h))
			}
			f.IconsFor(context.Background(), urls)
		}(i)
	}

	// Let them pile up against the semaphore before releasing.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && live.Load() < int32(maxInFlight) {
		time.Sleep(time.Millisecond)
	}
	close(gate)
	wg.Wait()

	if peak.Load() > int32(maxInFlight) {
		t.Fatalf("peaked at %d concurrent fetches, over the %d process-wide bound",
			peak.Load(), maxInFlight)
	}
	if peak.Load() < 2 {
		t.Fatalf("peaked at %d — nothing ran concurrently, so this proves nothing", peak.Load())
	}
}
