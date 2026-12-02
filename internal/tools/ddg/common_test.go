/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package ddg

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/andybalholm/brotli"
)

func TestThrottle_EnforcesFloor(t *testing.T) {
	tr := &Throttle{}
	ctx := context.Background()

	if err := tr.Await(ctx); err != nil {
		t.Fatalf("first Await: %v", err)
	}
	// Manually rewind MinRequestInterval into the past by a known delta so
	// the second Await sleeps for a predictable ~50ms, not a full 2s.
	short := MinRequestInterval - 50*time.Millisecond
	tr.lastAt = time.Now().Add(-short)
	start := time.Now()
	if err := tr.Await(ctx); err != nil {
		t.Fatalf("second Await: %v", err)
	}
	elapsed := time.Since(start)
	if elapsed < 30*time.Millisecond {
		t.Fatalf("expected ≥30ms throttle wait, got %s", elapsed)
	}
	if elapsed > 300*time.Millisecond {
		t.Fatalf("expected ≤300ms throttle wait, got %s", elapsed)
	}
}

func TestThrottle_CancelRespectsCtx(t *testing.T) {
	tr := &Throttle{}
	_ = tr.Await(context.Background())

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- tr.Await(ctx) }()
	time.Sleep(10 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("Await did not return after cancel")
	}
}

func TestDo_DecompressesGzip(t *testing.T) {
	body := []byte("hello world")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Set("Content-Type", "text/plain")
		gw := gzip.NewWriter(w)
		_, _ = gw.Write(body)
		_ = gw.Close()
	}))
	defer srv.Close()

	req, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
	_, got, err := Do(srv.Client(), req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	if !bytes.Equal(got, body) {
		t.Fatalf("decoded body = %q, want %q", got, body)
	}
}

func TestDo_DecompressesBrotli(t *testing.T) {
	body := []byte("brotli payload — utf-8 ok")
	var buf bytes.Buffer
	bw := brotli.NewWriter(&buf)
	_, _ = bw.Write(body)
	_ = bw.Close()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", "br")
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write(buf.Bytes())
	}))
	defer srv.Close()

	req, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
	_, got, err := Do(srv.Client(), req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	if !bytes.Equal(got, body) {
		t.Fatalf("decoded body = %q, want %q", got, body)
	}
}

func TestDo_NoEncodingPassesThrough(t *testing.T) {
	body := []byte("plain body")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write(body)
	}))
	defer srv.Close()

	req, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
	_, got, err := Do(srv.Client(), req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	if !bytes.Equal(got, body) {
		t.Fatalf("body = %q, want %q", got, body)
	}
}

func TestDo_UnknownEncodingReturnedRaw(t *testing.T) {
	raw := []byte("mysterybytes")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", "xchacha-poodle")
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(raw)
	}))
	defer srv.Close()

	req, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
	_, got, err := Do(srv.Client(), req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	if !bytes.Equal(got, raw) {
		t.Fatalf("body = %q, want %q", got, raw)
	}
}

func TestBuildHeaders_CoreFields(t *testing.T) {
	h := BuildHeaders()
	if h.Get("User-Agent") == "" {
		t.Fatalf("missing User-Agent")
	}
	if h.Get("Accept-Encoding") != "gzip, br" {
		t.Fatalf("Accept-Encoding = %q", h.Get("Accept-Encoding"))
	}
}

func TestPickUserAgent_ReturnsPooled(t *testing.T) {
	for i := 0; i < 20; i++ {
		ua := PickUserAgent()
		if ua == "" {
			t.Fatalf("empty user agent")
		}
	}
}

// Ensure that Do returns a new body reader the caller can drain.
func TestDo_BodyReader(t *testing.T) {
	body := []byte("the body")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(body)
	}))
	defer srv.Close()
	req, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
	resp, _, err := Do(srv.Client(), req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	read, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if !bytes.Equal(read, body) {
		t.Fatalf("body reader = %q, want %q", read, body)
	}
}
