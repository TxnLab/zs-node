/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

// llamastub is a tiny stand-in for llama.cpp's `llama-server` used by
// the supervisor unit tests. It implements just enough of the surface
// (GET /health, POST /v1/chat/completions) to let the supervisor's
// readiness handshake and request forwarding paths run end-to-end
// against a real subprocess without depending on a real llama-server
// binary in CI.
//
// Build at test time (e.g. via go build -o $TMPDIR/llamastub ./...)
// and pass the resulting path as the supervisor's binary_path.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"sync/atomic"
	"time"
)

func main() {
	var (
		host             string
		port             int
		readyAfter       time.Duration
		exitAfterReqs    int
		exitCode         int
		slowStreamDelay  time.Duration
		ignoreUnknownArg bool
	)
	flag.StringVar(&host, "host", "127.0.0.1", "bind host")
	flag.IntVar(&port, "port", 0, "bind port")
	flag.DurationVar(&readyAfter, "ready-after", 0, "delay before /health starts returning 200")
	flag.IntVar(&exitAfterReqs, "exit-after-requests", 0, "exit after this many /v1/chat/completions requests (0 = never)")
	flag.IntVar(&exitCode, "exit-code", 0, "process exit code (also used when --exit-after-requests fires)")
	flag.DurationVar(&slowStreamDelay, "slow-stream", 0, "between-frame delay on streaming responses")
	flag.BoolVar(&ignoreUnknownArg, "ignore-unknown", true, "tolerate llama-server CLI flags this stub doesn't understand")
	// Consume but ignore real llama-server flags the supervisor passes
	// through (so the supervisor's argv shape is exercised verbatim).
	var modelPath string
	flag.StringVar(&modelPath, "model", "", "ignored")
	var ctxSize int
	flag.IntVar(&ctxSize, "c", 0, "ignored")
	var ngl int
	flag.IntVar(&ngl, "ngl", 0, "ignored")
	var threads int
	flag.IntVar(&threads, "t", 0, "ignored")
	flag.Parse()

	if exitCode != 0 && exitAfterReqs == 0 {
		// Crash-immediately mode for the restart-storm test.
		os.Exit(exitCode)
	}

	startedAt := time.Now()
	var requestCount atomic.Int64

	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, _ *http.Request) {
		if time.Since(startedAt) < readyAfter {
			http.Error(w, `{"status":"loading"}`, http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})

	mux.HandleFunc("/v1/chat/completions", func(w http.ResponseWriter, r *http.Request) {
		count := requestCount.Add(1)
		body, _ := io.ReadAll(r.Body)
		defer r.Body.Close()

		stream := isStream(body)
		if stream {
			writeCannedStream(w, slowStreamDelay)
		} else {
			writeCannedJSON(w)
		}

		if exitAfterReqs > 0 && count >= int64(exitAfterReqs) {
			// Detach the exit so the response completes flushing first.
			go func() {
				time.Sleep(50 * time.Millisecond)
				os.Exit(exitCode)
			}()
		}
	})

	addr := net.JoinHostPort(host, strconv.Itoa(port))
	srv := &http.Server{Addr: addr, Handler: mux}
	if err := srv.ListenAndServe(); err != nil {
		fmt.Fprintln(os.Stderr, "llamastub:", err)
		os.Exit(2)
	}
}

func isStream(body []byte) bool {
	var probe struct {
		Stream bool `json:"stream"`
	}
	_ = json.Unmarshal(body, &probe)
	return probe.Stream
}

func writeCannedJSON(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"id":"chatcmpl-stub","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":"hello"},"finish_reason":"stop"}],"usage":{"prompt_tokens":3,"completion_tokens":1,"total_tokens":4}}`))
}

func writeCannedStream(w http.ResponseWriter, delay time.Duration) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.WriteHeader(http.StatusOK)
	flusher, _ := w.(http.Flusher)

	frames := []string{
		`{"id":"chatcmpl-stub","choices":[{"index":0,"delta":{"role":"assistant","content":"hi"}}]}`,
		`{"id":"chatcmpl-stub","choices":[{"index":0,"delta":{"content":"!"}}]}`,
		`{"id":"chatcmpl-stub","choices":[],"usage":{"prompt_tokens":3,"completion_tokens":2,"total_tokens":5}}`,
		`[DONE]`,
	}
	for _, f := range frames {
		_, _ = fmt.Fprintf(w, "data: %s\n\n", f)
		if flusher != nil {
			flusher.Flush()
		}
		if delay > 0 {
			time.Sleep(delay)
		}
	}
}
