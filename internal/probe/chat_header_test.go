/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package probe

import (
	"net/http"
	"testing"
)

// Doctor reaches the daemon's xAI header verdicts from these headers, so they
// must be the plain completion's, and absent when it failed: a failed probe
// carries no evidence about the upstream's settings.
func TestProbeModel_KeepsThePlainCompletionsHeaders(t *testing.T) {
	t.Run("kept on success", func(t *testing.T) {
		f := vLLMBackend(t, "m", 4096)
		f.chatHeader = map[string]http.Header{"m": {"X-Watermark": []string{"true"}}}
		rep := interrogateT(t, f.URL(), Options{Mode: ModeFull, Offline: true, Models: []string{"m"}})
		m := rep.Model("m")
		if m == nil {
			t.Fatalf("model m not probed; got %+v", rep.Models)
		}
		if got := m.ChatResponseHeader.Get("X-Watermark"); got != "true" {
			t.Errorf("x-watermark = %q, want the upstream's \"true\"", got)
		}
	})
	t.Run("nil when the completion failed", func(t *testing.T) {
		f := vLLMBackend(t, "m", 4096)
		f.chatHeader = map[string]http.Header{"m": {"X-Watermark": []string{"true"}}}
		f.wedgeAfterChats = 2 // the matrix gets its answers; the model's own completion fails
		rep := interrogateT(t, f.URL(), Options{Mode: ModeFull, Offline: true, Models: []string{"m"}})
		m := rep.Model("m")
		if m == nil {
			t.Fatalf("model m not in the report; got %+v", rep.Models)
		}
		if m.ChatResponseHeader != nil {
			t.Errorf("header = %v, want nil after a failed completion", m.ChatResponseHeader)
		}
	})
	t.Run("nil in a passive run", func(t *testing.T) {
		f := vLLMBackend(t, "m", 4096)
		f.chatHeader = map[string]http.Header{"m": {"X-Watermark": []string{"true"}}}
		rep := interrogateT(t, f.URL(), Options{Mode: ModePassive, Offline: true, Models: []string{"m"}})
		if m := rep.Model("m"); m != nil && m.ChatResponseHeader != nil {
			t.Errorf("header = %v, want nil when no completion was sent", m.ChatResponseHeader)
		}
	})
}
