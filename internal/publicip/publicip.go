/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

// Package publicip queries an echo service for the node's
// outward-facing IP address. Used by `nfd-dns set-apex auto` (a
// one-shot operator command) and by the periodic ip-sync loop in
// internal/tls/ipsync (a daemon-side background task that keeps
// the operator's NFD apex DNS records in step with the node's
// current public IP). One source of truth so both paths behave
// identically.
//
// Two detection variants are offered. DetectV4 forces an IPv4 dial
// and asserts an A-record-shaped result; DetectV6 forces an IPv6
// dial and asserts an AAAA-record-shaped result. Operators on
// dual-stack hosts publish both records by calling each in turn.
// V4-only or v6-only hosts will see one of the two return a dial
// error from net.Dialer; callers in the ip-sync loop treat that as
// a per-family deduped warning and continue with whichever other
// family is configured.
package publicip

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// endpoint is the echo service queried by DetectV4/DetectV6. A single
// endpoint is sufficient: this is a convenience layer, not a critical
// path. A package-level var (rather than const) so tests can swap it
// for an httptest server URL without resorting to transport surgery.
var endpoint = "https://api64.ipify.org"

// clientV4 / clientV6 carry a transport whose DialContext is pinned to
// "tcp4" or "tcp6" respectively. ipify echoes back whichever family
// the dialed TCP connection arrived on, so the pinning is what
// determines which RR type we end up publishing — without it, a
// dual-stack host might dial v6 and overwrite an A record with a v6
// literal (or vice versa). Package-level vars (rather than constructed
// per call) so tests can swap them with http.DefaultClient when
// running against a loopback test server that may not have a v6
// listener bound.
var (
	clientV4 = newClient("tcp4")
	clientV6 = newClient("tcp6")
)

func newClient(network string) *http.Client {
	d := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	return &http.Client{
		Transport: &http.Transport{
			Proxy: http.ProxyFromEnvironment,
			DialContext: func(ctx context.Context, _ string, addr string) (net.Conn, error) {
				return d.DialContext(ctx, network, addr)
			},
			ForceAttemptHTTP2: true,
			MaxIdleConns:      2,
			IdleConnTimeout:   90 * time.Second,
		},
	}
}

// DetectV4 queries the echo endpoint over an IPv4-pinned transport
// and returns the IPv4 address it sees. Errors when the endpoint is
// unreachable, returns a non-IP body, or returns a body that parses
// as an IPv6 address (defends against an upstream that answered the
// wrong family despite the pinned dial).
func DetectV4(ctx context.Context) (string, error) {
	return detect(ctx, clientV4, true)
}

// DetectV6 mirrors DetectV4 but forces an IPv6 dial and asserts an
// IPv6 result.
func DetectV6(ctx context.Context) (string, error) {
	return detect(ctx, clientV6, false)
}

func detect(ctx context.Context, client *http.Client, wantV4 bool) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Accept", "text/plain")
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("%s returned status %d", endpoint, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64))
	if err != nil {
		return "", err
	}
	ip := strings.TrimSpace(string(body))
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return "", fmt.Errorf("%s returned non-IP body %q", endpoint, ip)
	}
	isV4 := parsed.To4() != nil
	switch {
	case wantV4 && !isV4:
		return "", fmt.Errorf("%s returned non-IPv4 address %q", endpoint, ip)
	case !wantV4 && isV4:
		return "", fmt.Errorf("%s returned non-IPv6 address %q", endpoint, ip)
	}
	return ip, nil
}
