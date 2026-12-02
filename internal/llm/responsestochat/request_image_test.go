/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package responsestochat

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestRequestToChat_InputImageForwarded confirms the image-input shim extension:
// a Responses input message carrying an input_image part is converted to a
// chat-vision content-part array (text + image_url) instead of being
// dropped, so a vision-capable chat-only upstream actually sees the image
// a zs_image_generation tool round fed back.
func TestRequestToChat_InputImageForwarded(t *testing.T) {
	body := []byte(`{
		"model":"qwen-vl",
		"input":[
			{"type":"message","role":"user","content":[
				{"type":"input_text","text":"put a hat on it"},
				{"type":"input_image","image_url":"data:image/png;base64,QUJD"}
			]}
		]
	}`)
	out, err := RequestToChat(body)
	if err != nil {
		t.Fatalf("RequestToChat: %v", err)
	}
	var parsed struct {
		Messages []struct {
			Role    string          `json:"role"`
			Content json.RawMessage `json:"content"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(out, &parsed); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(parsed.Messages) != 1 {
		t.Fatalf("messages = %d, want 1: %s", len(parsed.Messages), out)
	}
	// Content must be an ARRAY (vision shape), not a flat string.
	if parsed.Messages[0].Content[0] != '[' {
		t.Fatalf("content is not an array: %s", parsed.Messages[0].Content)
	}
	var parts []struct {
		Type     string `json:"type"`
		Text     string `json:"text"`
		ImageURL struct {
			URL string `json:"url"`
		} `json:"image_url"`
	}
	if err := json.Unmarshal(parsed.Messages[0].Content, &parts); err != nil {
		t.Fatalf("content parts unmarshal: %v", err)
	}
	var sawText, sawImage bool
	for _, p := range parts {
		switch p.Type {
		case "text":
			if p.Text == "put a hat on it" {
				sawText = true
			}
		case "image_url":
			if p.ImageURL.URL == "data:image/png;base64,QUJD" {
				sawImage = true
			}
		}
	}
	if !sawText || !sawImage {
		t.Errorf("expected text + image_url parts; got %s", parsed.Messages[0].Content)
	}
}

// TestRequestToChat_TextOnlyStaysString confirms the back-compat path:
// content with no image parts still collapses to a plain JSON string so
// chat-only upstreams that reject content arrays for simple turns are
// unaffected.
func TestRequestToChat_TextOnlyStaysString(t *testing.T) {
	body := []byte(`{"model":"m","input":[{"type":"message","role":"user","content":[{"type":"input_text","text":"hello"}]}]}`)
	out, err := RequestToChat(body)
	if err != nil {
		t.Fatalf("RequestToChat: %v", err)
	}
	if !strings.Contains(string(out), `"content":"hello"`) {
		t.Errorf("text-only content should be a flat string; got %s", out)
	}
}
