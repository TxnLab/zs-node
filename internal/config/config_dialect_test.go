/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package config

import "testing"

// TestRequiresReasoningItemNormalization pins the gate to xAI. Applying the
// repair to every upstream would rewrite bodies nobody asked us to touch.
func TestRequiresReasoningItemNormalization(t *testing.T) {
	for _, tc := range []struct {
		baseURL string
		want    bool
	}{
		{"https://api.x.ai/v1", true},
		{"https://api.openai.com/v1", false},
		{"https://open.bigmodel.cn/api/paas/v4", false},
		{"http://127.0.0.1:8000/v1", false},
		{"", false},
	} {
		got := OpenAIConfig{BaseURL: tc.baseURL}.RequiresReasoningItemNormalization()
		if got != tc.want {
			t.Errorf("baseURL %q => %v, want %v", tc.baseURL, got, tc.want)
		}
	}
}
