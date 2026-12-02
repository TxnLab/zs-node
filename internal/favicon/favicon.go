/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: FSL-1.1-ALv2
 */

// Package favicon fetches the favicons of sites a built-in tool round
// consulted, so the node can inline them on the round's completed status
// frame (SPEC § 5.3.1 `action.icons`) and the caller renders a real site mark
// without ever contacting the site itself.
//
// # Why the node fetches
//
// A caller rendering <img src="https://thatsite.com/favicon.ico"> would
// disclose its IP address and a render timestamp to every host in a search
// result — hosts chosen by a third-party search backend steered by a
// model-chosen query, so an attacker-influenceable set. That is a beacon
// channel, not a decoration. Fetching here and sealing the bytes to the
// caller means a relay learns nothing and the caller contacts nobody.
//
// # On caching, and why this is not the cache we declined for web_read
//
// zs_web_read deliberately has no cache: a URL→page-content map is keyed by a
// payer-specific path and holds the page a payer actually read, which is
// exactly the artifact non-retention exists to eliminate. This cache is a
// different object. It is keyed by bare host and holds a site's public brand
// asset — the same bytes every visitor to that site receives. No path, no
// payer, no timestamp, no disk: it lives in memory for the process lifetime.
//
// What the cache's CONTENTS cannot do, its membership can, faintly: because a
// hit is fast and a miss is not, a payer who can time a round learns whether
// some other payer on this node consulted that host recently. That is a
// property of any shared cache, it is a bare hostname with no attribution, and
// removing it means partitioning per payer, which is the same as having no
// cache. Worth knowing, not worth the trade.
//
// Nothing in this package logs. A host is prompt-derived (a search steered by
// the caller's words led to it), so there is no logger to accidentally hand it
// to — counts are emitted by the caller instead.
package favicon

import (
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"

	"github.com/TxnLab/zerosignal/go/httpx"
	prototools "github.com/TxnLab/zerosignal/go/tools"
)

// Defaults. Every one of these is an operator-tunable resource budget, not a
// protocol constant — except MaxBytes, which mirrors the wire cap in
// prototools so an icon this package accepts is one that package will carry.a
const (
	DefaultTimeout       = 1200 * time.Millisecond
	DefaultMaxBytes      = prototools.MaxIconRawBytes
	DefaultCacheMaxBytes = 4 << 20
	DefaultCacheTTL      = 24 * time.Hour

	// negativeTTLDivisor derives the miss TTL from the hit TTL. Misses are
	// cheap to re-learn and a site that gains a favicon should be picked up
	// the same day, but re-probing a host with no favicon on every round is
	// pure waste — most misses are permanent (the site has no favicon.ico at
	// all).
	negativeTTLDivisor = 24

	// maxRedirects — favicons routinely redirect (apex→www, http→https, a
	// CDN), but a chain longer than this is a site doing something else.
	maxRedirects = 3

	// cacheMaxKeys bounds entry COUNT independently of the byte budget.
	// Negative entries occupy zero bytes, so a churn of hosts with no
	// favicon would grow the map without ever tripping the byte budget.
	cacheMaxKeys = 8192

	// maxInFlight bounds concurrent favicon fetches PROCESS-WIDE, not per
	// round. Each round fans out to at most MaxIconHosts, but rounds
	// themselves are unbounded — a node serving many concurrent streams that
	// all run a search would otherwise open hosts x streams sockets at once.
	// zs_web_read bounds itself the same way (its max_concurrent); this is
	// deliberately not an operator knob, since unlike web_read's it trades
	// only decoration for stability. Over the limit a fetch waits, and if the
	// round deadline expires first the chip keeps its generic glyph.
	maxInFlight = 32
)

// Config is the operator-facing knob set.
type Config struct {
	Enabled       bool
	Timeout       time.Duration
	MaxBytes      int
	CacheMaxBytes int
	CacheTTL      time.Duration

	// AllowPrivateTargets disables the SSRF guard. Test lever only, mirroring
	// webread's knob of the same name — a production node must never set it.
	AllowPrivateTargets bool
}

type entry struct {
	// icon is nil for a negative entry: "this host has no usable favicon",
	// cached so a dead host isn't re-probed on every round.
	icon *prototools.SourceIcon
	size int // len(DataB64); 0 for a negative entry
	exp  time.Time
}

// Fetcher resolves host → favicon, with a byte-budgeted in-memory cache and
// request collapsing. Safe for concurrent use.
type Fetcher struct {
	cfg    Config
	client *http.Client
	sf     singleflight.Group

	// sem bounds concurrent outbound fetches process-wide.
	sem chan struct{}

	// now is overridable so cache expiry is testable without sleeping;
	// maxKeys so the count cap is testable without 8192 entries.
	now     func() time.Time
	maxKeys int

	mu      sync.Mutex
	entries map[string]*entry
	order   []string // insertion order, oldest first
	bytes   int
}

// New builds a Fetcher, applying defaults for unset fields. It returns nil
// when disabled, and every method is nil-safe, so a caller can hold a
// possibly-nil *Fetcher without branching.
func New(cfg Config) *Fetcher {
	if !cfg.Enabled {
		return nil
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultTimeout
	}
	if cfg.MaxBytes <= 0 {
		cfg.MaxBytes = DefaultMaxBytes
	}
	if cfg.MaxBytes > prototools.MaxIconRawBytes {
		// Anything larger is fetched and then discarded on the wire, which
		// is worse than not fetching it.
		cfg.MaxBytes = prototools.MaxIconRawBytes
	}
	if cfg.CacheMaxBytes <= 0 {
		cfg.CacheMaxBytes = DefaultCacheMaxBytes
	}
	if cfg.CacheTTL <= 0 {
		cfg.CacheTTL = DefaultCacheTTL
	}

	client := httpx.Client(cfg.Timeout, httpx.Options{
		BlockPrivateTargets: !cfg.AllowPrivateTargets,
	})
	if !cfg.AllowPrivateTargets {
		// An HTTP_PROXY in the environment routes the dial through the proxy
		// host, so the guard's Control hook only ever sees the proxy's
		// address and the real target is never inspected. Same reason
		// webread clears it.
		if tr, ok := client.Transport.(*http.Transport); ok {
			tr.Proxy = nil
		}
	}
	client.CheckRedirect = func(_ *http.Request, via []*http.Request) error {
		if len(via) >= maxRedirects {
			return fmt.Errorf("too many redirects")
		}
		return nil
	}

	return &Fetcher{
		cfg:     cfg,
		client:  client,
		sem:     make(chan struct{}, maxInFlight),
		now:     time.Now,
		maxKeys: cacheMaxKeys,
		entries: make(map[string]*entry),
	}
}

// IconsFor resolves the favicons for the sites behind srcURLs.
//
// It returns the distinct hosts in first-seen order alongside the icons it
// could resolve, so a caller can hand both to ToolAction.AttachIcons — the
// order is what makes budget-driven dropping deterministic and head-biased
// rather than arbitrary.
//
// Every failure mode — a refused host, a timeout, a 404, an unrecognized
// format — is a silent absence, never an error. An absent icon renders as the
// caller's generic fallback, which is also what a pre-9.4 node produces, so
// there is nothing for a caller to handle.
func (f *Fetcher) IconsFor(ctx context.Context, srcURLs []string) ([]string, map[string]*prototools.SourceIcon) {
	if f == nil || len(srcURLs) == 0 {
		return nil, nil
	}

	hosts, origins := targets(srcURLs)
	if len(hosts) == 0 {
		return nil, nil
	}

	// One deadline for the whole round, not per host: the completed status
	// frame waits on this, so the caller's exposure is bounded by the config
	// value no matter how many hosts a search returned.
	ctx, cancel := context.WithTimeout(ctx, f.cfg.Timeout)
	defer cancel()

	// Results land in a slice indexed by position, not a shared map. Distinct
	// indices need no synchronization at all, which removes the failure mode
	// a mutex invites here: the cache-hit path runs on THIS goroutine while
	// spawned ones are already writing, so a lock the fan-out takes and the
	// main loop forgets is an unguarded concurrent map write — a fatal,
	// unrecoverable crash rather than a wrong answer. There is no lock to
	// forget this way.
	found := make([]*prototools.SourceIcon, len(hosts))
	var wg sync.WaitGroup
	for i, h := range hosts {
		if ic, ok := f.cached(h); ok {
			found[i] = ic
			continue
		}
		wg.Add(1)
		go func(i int, host, origin string) {
			defer wg.Done()
			found[i] = f.resolve(ctx, host, origin)
		}(i, h, origins[h])
	}
	wg.Wait()

	out := make(map[string]*prototools.SourceIcon, len(hosts))
	for i, h := range hosts {
		if found[i] != nil {
			out[h] = found[i]
		}
	}
	return hosts, out
}

// targets maps source URLs to the distinct hosts to fetch, in first-seen
// order, capped at the number the wire will actually carry.
//
// The fetch origin keeps the URL's scheme and port while the cache/wire key
// drops the port (prototools.IconHostKey), because the key has to be
// re-derivable by a consumer holding only the URL, and Go and JavaScript
// disagree about whether a default port survives in a host string.
func targets(srcURLs []string) ([]string, map[string]string) {
	hosts := make([]string, 0, len(srcURLs))
	origins := make(map[string]string, len(srcURLs))
	for _, raw := range srcURLs {
		key, ok := prototools.IconHostKey(raw)
		if !ok {
			continue
		}
		if _, dup := origins[key]; dup {
			continue
		}
		u, err := url.Parse(raw)
		if err != nil {
			continue
		}
		origins[key] = u.Scheme + "://" + u.Host
		hosts = append(hosts, key)
		if len(hosts) == prototools.MaxIconHosts {
			break
		}
	}
	return hosts, origins
}

// resolve returns host's icon, collapsing concurrent requests for the same
// host into one fetch.
//
// The flight runs on its OWN context, detached from whichever caller happened
// to start it, and each caller waits on its own. Sharing the leader's context
// — the shape `singleflight.Do` invites — makes one payer's disconnect cancel
// a fetch every other payer waiting on that host is depending on, and their
// own deadlines and the site's health become irrelevant. Detached, a caller
// that goes away costs nothing: the flight finishes and warms the cache for
// whoever comes next.
func (f *Fetcher) resolve(ctx context.Context, host, origin string) *prototools.SourceIcon {
	ch := f.sf.DoChan(host, func() (any, error) {
		// A racing caller may have populated the cache between our miss and
		// winning the flight.
		if ic, ok := f.cached(host); ok {
			return ic, nil
		}
		fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), f.cfg.Timeout)
		defer cancel()

		ic := f.fetch(fctx, origin)
		// "We gave up" is NOT "this site has no favicon", and only the
		// second is worth remembering. Caching a timeout or a cancellation
		// as a negative would let one slow round — or one user pressing
		// Stop, which cancels every in-flight fetch at once — blank a
		// popular host for every payer on this node until the entry aged
		// out. Leave it uncached and re-probe next time.
		if ic == nil && fctx.Err() != nil {
			return nil, nil
		}
		f.store(host, ic)
		return ic, nil
	})
	select {
	case r := <-ch:
		ic, _ := r.Val.(*prototools.SourceIcon)
		return ic
	case <-ctx.Done():
		// This caller is done waiting; the flight continues for the others.
		return nil
	}
}

// fetch performs the single capped GET. It returns nil for every failure.
//
// There is deliberately no HEAD probe first. A GET's response headers arrive
// before its body, so status, Content-Type and Content-Length are all in hand
// without reading a byte — HEAD would buy the same information for a second
// round trip on a path that is explicitly deadline-bounded, and enough servers
// answer 405 or omit Content-Length that the capped-GET fallback has to exist
// regardless. io.LimitReader bounds the read whatever the server claims.
func (f *Fetcher) fetch(ctx context.Context, origin string) *prototools.SourceIcon {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+"/favicon.ico", nil)
	if err != nil {
		return nil
	}
	// Wait for an outbound slot, but never past the deadline — a queued
	// favicon that misses its round is a generic glyph, not an error.
	select {
	case f.sem <- struct{}{}:
		defer func() { <-f.sem }()
	case <-ctx.Done():
		return nil
	}

	req.Header.Set("User-Agent", "zs-node/favicon")
	req.Header.Set("Accept", "image/x-icon,image/vnd.microsoft.icon,image/png,image/*;q=0.8")

	resp, err := f.client.Do(req)
	if err != nil {
		// Deliberately not wrapped or surfaced: an httpx SSRF refusal carries
		// the resolved IP, and the caller has nothing to do with any of these.
		return nil
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil
	}
	// Cheap pre-read bail on a server that honestly declares an oversized
	// body. A lying or absent Content-Length costs nothing — the LimitReader
	// below is the actual bound.
	if resp.ContentLength > int64(f.cfg.MaxBytes) {
		return nil
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, int64(f.cfg.MaxBytes)+1))
	if err != nil || len(body) == 0 || len(body) > f.cfg.MaxBytes {
		return nil
	}

	// Sniffed, never taken from Content-Type: that header is set by a host
	// this node does not control, and these bytes end up inlined in the
	// caller's page. An unrecognized format (including SVG) is a miss.
	mime := prototools.IconMimeFromBytes(body)
	if mime == "" {
		return nil
	}
	return &prototools.SourceIcon{
		Mime:    mime,
		DataB64: base64.StdEncoding.EncodeToString(body),
	}
}

// cached reports host's entry. The second return distinguishes "cached as
// having no icon" (true, nil) from "not cached" (false, nil).
func (f *Fetcher) cached(host string) (*prototools.SourceIcon, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	e, ok := f.entries[host]
	if !ok {
		return nil, false
	}
	if f.now().After(e.exp) {
		// Reported as a miss but deliberately NOT deleted here. Deleting
		// would leave this host's stale position in f.order while a
		// subsequent store appended a second one, so the eviction sweep
		// would later drop the fresh entry on the stale position's turn.
		// Leaving it lets store() overwrite in place, correcting f.bytes,
		// and the byte budget still bounds an entry nobody re-requests.
		return nil, false
	}
	return e.icon, true
}

func (f *Fetcher) store(host string, ic *prototools.SourceIcon) {
	size := 0
	ttl := f.cfg.CacheTTL / negativeTTLDivisor
	if ic != nil {
		size = len(ic.DataB64)
		ttl = f.cfg.CacheTTL
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	if old, ok := f.entries[host]; ok {
		f.bytes -= old.size
	} else {
		f.order = append(f.order, host)
	}
	f.entries[host] = &entry{icon: ic, size: size, exp: f.now().Add(ttl)}
	f.bytes += size

	// Evict oldest-inserted until both budgets are satisfied. Two budgets,
	// not one: the byte budget cannot bound negative entries, which are free.
	for len(f.order) > 0 && (f.bytes > f.cfg.CacheMaxBytes || len(f.entries) > f.maxKeys) {
		oldest := f.order[0]
		f.order = f.order[1:]
		if oldest == host {
			// Never evict the entry we just stored — with a budget smaller
			// than one icon this would loop forever emptying the map.
			f.order = append(f.order, oldest)
			if len(f.order) == 1 {
				break
			}
			continue
		}
		if e, ok := f.entries[oldest]; ok {
			f.bytes -= e.size
			delete(f.entries, oldest)
		}
	}
}

// Stats reports cache occupancy for tests and operator metrics. It carries
// counts and bytes only — never hosts.
func (f *Fetcher) Stats() (entries, bytes int) {
	if f == nil {
		return 0, 0
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.entries), f.bytes
}

// SourceURLsFromAction lists the URLs whose sites an action refers to.
//
// Search rounds only. An open_page round (zs_web_read) carries a URL and no
// sources, and the reference client renders icons exclusively on source chips
// — its read rounds show a text label with no chip to decorate. Fetching for
// them would spend the round's whole favicon deadline and up to 21 KB of
// sealed frame on something nothing displays. It is not even a cache warm-up:
// a read almost always follows a search of the same host, which already sent
// the icon and recorded it in the request's sent-host set.
//
// If a consumer grows a read-round chip, re-enable this and say so in
// SPEC § 5.3.1, which currently scopes `icons` to a search round's sources.
func SourceURLsFromAction(a *prototools.ToolAction) []string {
	if a == nil {
		return nil
	}
	out := make([]string, 0, len(a.Sources))
	for _, s := range a.Sources {
		if s.URL != "" {
			out = append(out, s.URL)
		}
	}
	return out
}
