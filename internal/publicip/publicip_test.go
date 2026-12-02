/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package publicip

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// swapEndpoint redirects the package-level endpoint var at the
// httptest server URL for the duration of one test. Tests in this
// package run sequentially (no t.Parallel), so a plain swap with
// t.Cleanup restoration is enough — no transport surgery on the
// default HTTP client.
func swapEndpoint(t *testing.T, url string) {
	t.Helper()
	orig := endpoint
	endpoint = url
	t.Cleanup(func() { endpoint = orig })
}

// swapClients replaces clientV4 and clientV6 with the default client
// for the duration of one test. The production clients pin tcp4/tcp6
// at the dialer, but httptest.NewServer binds 127.0.0.1 and a tcp6
// dial there fails — the family-pinning is a deployment concern, not
// a body-parsing one, so unit tests bypass it.
func swapClients(t *testing.T) {
	t.Helper()
	origV4, origV6 := clientV4, clientV6
	clientV4, clientV6 = http.DefaultClient, http.DefaultClient
	t.Cleanup(func() {
		clientV4 = origV4
		clientV6 = origV6
	})
}

func TestDetectV4_OK(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("203.0.113.42\n"))
	}))
	defer srv.Close()
	swapEndpoint(t, srv.URL)
	swapClients(t)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	got, err := DetectV4(ctx)
	if err != nil {
		t.Fatalf("DetectV4: %v", err)
	}
	if got != "203.0.113.42" {
		t.Fatalf("got %q, want 203.0.113.42", got)
	}
}

func TestDetectV6_OK(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("2001:db8::1"))
	}))
	defer srv.Close()
	swapEndpoint(t, srv.URL)
	swapClients(t)

	got, err := DetectV6(context.Background())
	if err != nil {
		t.Fatalf("DetectV6: %v", err)
	}
	if got != "2001:db8::1" {
		t.Fatalf("got %q, want 2001:db8::1", got)
	}
}

func TestDetectV4_RejectsIPv6Body(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("2001:db8::1"))
	}))
	defer srv.Close()
	swapEndpoint(t, srv.URL)
	swapClients(t)

	_, err := DetectV4(context.Background())
	if err == nil {
		t.Fatalf("expected error when v4 detect receives v6 body, got nil")
	}
	if !strings.Contains(err.Error(), "non-IPv4") {
		t.Fatalf("error %v should mention non-IPv4", err)
	}
}

func TestDetectV6_RejectsIPv4Body(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("203.0.113.42"))
	}))
	defer srv.Close()
	swapEndpoint(t, srv.URL)
	swapClients(t)

	_, err := DetectV6(context.Background())
	if err == nil {
		t.Fatalf("expected error when v6 detect receives v4 body, got nil")
	}
	if !strings.Contains(err.Error(), "non-IPv6") {
		t.Fatalf("error %v should mention non-IPv6", err)
	}
}

func TestDetectV4_Non2xx(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	swapEndpoint(t, srv.URL)
	swapClients(t)

	_, err := DetectV4(context.Background())
	if err == nil {
		t.Fatalf("expected error on 503, got nil")
	}
	if !strings.Contains(err.Error(), "503") {
		t.Fatalf("error %v should mention status 503", err)
	}
}

func TestDetectV4_NonIPBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("not-an-ip"))
	}))
	defer srv.Close()
	swapEndpoint(t, srv.URL)
	swapClients(t)

	_, err := DetectV4(context.Background())
	if err == nil {
		t.Fatalf("expected error on non-IP body, got nil")
	}
	if !strings.Contains(err.Error(), "non-IP body") {
		t.Fatalf("error %v should mention non-IP body", err)
	}
}

func TestDetectV4_BodyTrimmed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("   203.0.113.42  \r\n"))
	}))
	defer srv.Close()
	swapEndpoint(t, srv.URL)
	swapClients(t)

	got, err := DetectV4(context.Background())
	if err != nil {
		t.Fatalf("DetectV4: %v", err)
	}
	if got != "203.0.113.42" {
		t.Fatalf("got %q, want trimmed 203.0.113.42", got)
	}
}

func TestDetectV4_ContextCanceled(t *testing.T) {
	// Server that hangs forever; cancel the context to bail out.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	defer srv.Close()
	swapEndpoint(t, srv.URL)
	swapClients(t)

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(50 * time.Millisecond)
		cancel()
	}()
	_, err := DetectV4(ctx)
	if err == nil {
		t.Fatalf("expected error on canceled context, got nil")
	}
}
