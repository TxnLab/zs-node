/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package probe

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"testing"
)

// captureRT answers every request from memory and keeps the last body sent, so
// a leg can be driven against a base_url whose HOST decides its behaviour —
// which an httptest server, whose URL is always loopback, cannot express.
type captureRT struct{ body []byte }

func (c *captureRT) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Body != nil {
		c.body, _ = io.ReadAll(req.Body)
	}
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(bytes.NewReader([]byte(`{"output":[]}`))),
		Request:    req,
	}, nil
}

// The A/B native leg must apply the same /responses shaping the daemon does, or
// its verdict describes a request the node never sends. Driven directly rather
// than through abRequest: the shaping is a no-op on any body that carries no
// `reasoning` object, so a test that went through the real probe body could not
// tell the call from its absence.
func TestNativeLeg_ReproducesResponsesShaping(t *testing.T) {
	const body = `{"model":"m","input":"hi","reasoning":{"summary":"auto"}}`

	for _, tc := range []struct {
		name, base string
		wantKey    bool
	}{
		{"openrouter strips", "https://openrouter.ai/api/v1", false},
		{"other upstreams keep", "https://api.openai.com/v1", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rt := &captureRT{}
			target := Target{BaseURL: tc.base, HTTP: &http.Client{Transport: rt}}
			if _, _, err := (nativeLeg{}).send(context.Background(), target, tc.base, []byte(body), 1); err != nil {
				t.Fatalf("send: %v", err)
			}

			var sent map[string]json.RawMessage
			if err := json.Unmarshal(rt.body, &sent); err != nil {
				t.Fatalf("parse sent body: %v\n%s", err, rt.body)
			}
			if _, ok := sent["reasoning"]; ok != tc.wantKey {
				t.Errorf("reasoning present = %v, want %v:\n%s", ok, tc.wantKey, rt.body)
			}
			// The leg must still send the request it was given.
			if string(sent["model"]) != `"m"` {
				t.Errorf("model = %s, want \"m\":\n%s", sent["model"], rt.body)
			}
		})
	}
}
