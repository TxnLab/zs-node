/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package imagecommon

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestDecodeImages_OutputFormat(t *testing.T) {
	// Per-datum output_format (provider-sniffed MIME) is honored; a datum
	// without it falls back to DefaultMIME (png).
	resp := []byte(`{"created":1,"data":[` +
		`{"b64_json":"AAAA","output_format":"image/webp"},` +
		`{"b64_json":"BBBB"}` +
		`]}`)
	imgs, errMsg := DecodeImages(resp)
	if errMsg != "" {
		t.Fatalf("DecodeImages error: %s", errMsg)
	}
	if len(imgs) != 2 {
		t.Fatalf("got %d images, want 2", len(imgs))
	}
	if imgs[0].MIME != "image/webp" {
		t.Errorf("imgs[0].MIME = %q, want image/webp", imgs[0].MIME)
	}
	if imgs[1].MIME != DefaultMIME {
		t.Errorf("imgs[1].MIME = %q, want %q (default)", imgs[1].MIME, DefaultMIME)
	}
}

func TestDecodeImages_MimeTypeKey(t *testing.T) {
	// xAI reports the MIME as `mime_type`, not `output_format`. It is read as a
	// fallback so a webp/jpeg result isn't mislabeled png; output_format still
	// wins when both are present, and neither present falls back to DefaultMIME.
	resp := []byte(`{"created":1,"data":[` +
		`{"b64_json":"AAAA","mime_type":"image/webp"},` +
		`{"b64_json":"BBBB","output_format":"image/jpeg","mime_type":"image/webp"},` +
		`{"b64_json":"CCCC"}` +
		`]}`)
	imgs, errMsg := DecodeImages(resp)
	if errMsg != "" {
		t.Fatalf("DecodeImages error: %s", errMsg)
	}
	if len(imgs) != 3 {
		t.Fatalf("got %d images, want 3", len(imgs))
	}
	if imgs[0].MIME != "image/webp" {
		t.Errorf("imgs[0].MIME = %q, want image/webp (from mime_type)", imgs[0].MIME)
	}
	if imgs[1].MIME != "image/jpeg" {
		t.Errorf("imgs[1].MIME = %q, want image/jpeg (output_format wins)", imgs[1].MIME)
	}
	if imgs[2].MIME != DefaultMIME {
		t.Errorf("imgs[2].MIME = %q, want %q (default)", imgs[2].MIME, DefaultMIME)
	}
}

func TestEffectiveSizeQuality(t *testing.T) {
	cases := []struct {
		name                                     string
		reqSize, reqQuality                      string
		defSize, maxSize, defQuality, maxQuality string
		wantSize, wantQuality                    string
	}{
		{"no caps → unchanged", "1024x1024", "high", "", "", "", "", "1024x1024", "high"},
		{"omitted → default filled", "", "", "2048x2048", "2048x2048", "medium", "medium", "2048x2048", "medium"},
		{"over-max size clamped down", "4096x4096", "", "", "2048x2048", "", "", "2048x2048", ""},
		// default_size is a FLOOR, not just a fill-in: a model asking for less
		// than the operator's default gets the default. On a tiered backend the
		// smaller image isn't renderable anyway, and billing the model's ask
		// while delivering the operator's tier is the mispricing this closes.
		{"below-default size floored up", "512x512", "", "2048x2048", "2048x2048", "", "", "2048x2048", ""},
		{"between default and cap kept", "1536x1536", "", "1024x1024", "2048x2048", "", "", "1536x1536", ""},
		{"no default → no floor", "512x512", "", "", "2048x2048", "", "", "512x512", ""},
		// A ratio has no area, so it used to price at the 1024² reference while
		// the backend rendered its own tier. Resolve it against the default's
		// area (64-aligned, matching the ComfyUI template convention).
		{"ratio resolved against default area", "16:9", "", "1024x1024", "2048x2048", "", "", "1344x768", ""},
		{"ratio with no default left alone", "16:9", "", "", "2048x2048", "", "", "16:9", ""},
		{"over-max quality clamped down", "1024x1024", "high", "", "2048x2048", "", "medium", "1024x1024", "medium"},
		{"within-cap quality kept", "1024x1024", "low", "", "2048x2048", "", "medium", "1024x1024", "low"},
		{"empty everything", "", "", "", "", "", "", "", ""},
		// Loose model-supplied forms still normalize (or drop) with no cap set.
		{"loose slash form normalized", "1024/1024", "", "", "", "", "", "1024x1024", ""},
		{"k shorthand normalized", "2K", "", "", "", "", "", "2048x2048", ""},
		{"unrecognized dropped", "ginormous", "", "", "", "", "", "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotS, gotQ := EffectiveSizeQuality(tc.reqSize, tc.reqQuality, tc.defSize, tc.maxSize, tc.defQuality, tc.maxQuality)
			if gotS != tc.wantSize || gotQ != tc.wantQuality {
				t.Errorf("EffectiveSizeQuality = (%q,%q), want (%q,%q)", gotS, gotQ, tc.wantSize, tc.wantQuality)
			}
		})
	}
}

func TestRewriteImageSizeQuality(t *testing.T) {
	// Sets size/quality, preserves other fields.
	out := RewriteImageSizeQuality([]byte(`{"model":"m","prompt":"p","size":"9999x9999","quality":"high","stream":true}`), "2048x2048", "medium")
	var m map[string]any
	if err := json.Unmarshal(out, &m); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if m["size"] != "2048x2048" || m["quality"] != "medium" {
		t.Errorf("size/quality = %v/%v, want 2048x2048/medium", m["size"], m["quality"])
	}
	if m["model"] != "m" || m["prompt"] != "p" || m["stream"] != true {
		t.Errorf("other fields not preserved: %v", m)
	}

	// Empty values remove the keys.
	out = RewriteImageSizeQuality([]byte(`{"model":"m","size":"1024x1024","quality":"high"}`), "", "")
	m = nil
	_ = json.Unmarshal(out, &m)
	if _, has := m["size"]; has {
		t.Errorf("size not removed: %v", m)
	}
	if _, has := m["quality"]; has {
		t.Errorf("quality not removed: %v", m)
	}

	// Non-object body is returned unchanged (fail-open).
	in := []byte(`[1,2,3]`)
	if got := RewriteImageSizeQuality(in, "2048x2048", "medium"); string(got) != string(in) {
		t.Errorf("non-object body mutated: %s", got)
	}
}

func TestClampNote(t *testing.T) {
	cases := []struct {
		name                               string
		reqSize, gotSize, reqQual, gotQual string
		wantEmpty                          bool
		contains                           string
	}{
		{"nothing requested", "", "", "", "", true, ""},
		{"size within cap", "512x512", "512x512", "", "", true, ""},
		{"ratio forwarded", "16:9", "16:9", "", "", true, ""},
		{"unparseable size", "foo", "", "", "", true, ""},
		{"size clamped", "2048x2048", "1024x1024", "", "", false, "1024x1024"},
		{"size clamped to default", "2048x2048", "", "", "", false, "default"},
		{"quality clamped", "1024x1024", "1024x1024", "high", "medium", false, "medium"},
		{"both clamped", "2048x2048", "1024x1024", "high", "medium", false, "quality"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := ClampNote(c.reqSize, c.gotSize, c.reqQual, c.gotQual)
			if c.wantEmpty {
				if got != "" {
					t.Errorf("ClampNote = %q; want empty", got)
				}
				return
			}
			if got == "" {
				t.Fatalf("ClampNote = empty; want a note containing %q", c.contains)
			}
			if !strings.Contains(got, c.contains) {
				t.Errorf("ClampNote = %q; want substring %q", got, c.contains)
			}
		})
	}
}

func TestClampSize(t *testing.T) {
	cases := []struct {
		chosen, max, want string
	}{
		// Within the cap → forwarded (canonical).
		{"512x512", "1024x1024", "512x512"},
		{"1024x1024", "1024x1024", "1024x1024"},
		// Over the cap → shrunk to the cap's AREA, keeping the requested aspect.
		// A square stays square; a widescreen request must NOT come back square
		// (the cap bounds how many pixels you buy, not the shape).
		{"2048x2048", "1024x1024", "1024x1024"},
		{"1920x1080", "1024x1024", "1344x768"},
		{"4096x1024", "1024x1024", "2048x512"},
		// The CALLER's aspect is preserved, not the cap's: a square request
		// against a non-square cap stays square, shrunk to the cap's area.
		{"4096x4096", "1536x1024", "1216x1216"},
		// Aspect ratio prices at the reference (≤ cap) → forwarded as-is.
		{"16:9", "1024x1024", "16:9"},
		// Empty / unparseable → operator default.
		{"", "1024x1024", ""},
		{"ginormous", "1024x1024", ""},
		// Empty cap = the 1024²-standard reference: an over-reference size
		// clamps to the default; a within-reference size is kept.
		{"2048x2048", "", ""},
		{"512x512", "", "512x512"},
	}
	for _, c := range cases {
		if got := ClampSize(c.chosen, c.max); got != c.want {
			t.Errorf("ClampSize(%q, %q) = %q; want %q", c.chosen, c.max, got, c.want)
		}
	}
}

func TestClampQuality(t *testing.T) {
	cases := []struct {
		chosen, max, want string
	}{
		{"high", "medium", "medium"},   // over cap → clamped
		{"low", "high", "low"},         // under cap → kept
		{"medium", "medium", "medium"}, // equal → kept
		{"hd", "medium", "medium"},     // hd == high tier > medium → clamped
		{"", "low", "low"},             // "" == standard (1.0) > low (0.25) → clamped
		{"low", "medium", "low"},       // under cap → kept
	}
	for _, c := range cases {
		if got := ClampQuality(c.chosen, c.max); got != c.want {
			t.Errorf("ClampQuality(%q, %q) = %q; want %q", c.chosen, c.max, got, c.want)
		}
	}
}

func TestNormalizeSize(t *testing.T) {
	cases := []struct {
		in   string
		want string
		ok   bool
	}{
		{"1024x1024", "1024x1024", true},
		{"768X512", "768x512", true},     // case-insensitive separator
		{"1024/1024", "1024x1024", true}, // W/H
		{"512*768", "512x768", true},     // W*H
		{"1024×768", "1024x768", true},   // unicode ×
		{" 800 x 600 ", "800x600", true}, // whitespace around + value
		{"800 600", "800x600", true},     // space separator
		{"1024", "1024x1024", true},      // bare number → square
		{"2k", "2048x2048", true},        // K shorthand → (N×1024) square
		{"2K", "2048x2048", true},        // case-insensitive
		{"4k", "4096x4096", true},
		{"1k", "1024x1024", true},
		{"16:9", "16:9", true},     // aspect ratio → forwarded as a ratio token
		{"9:16", "9:16", true},     // portrait ratio
		{" 16 : 9 ", "16:9", true}, // whitespace tolerated around ratio sides
		{"5:4", "5:4", true},       // forwarded even though non-curated — the backend decides
		{"", "", false},
		{"large", "", false}, // junk
		{"k", "", false},     // bare "k" has no number
		{"1024x", "", false}, // missing height
		{"x1024", "", false}, // missing width
		{"0x0", "", false},   // non-positive
		{"-5x5", "", false},  // negative
		{"16:", "", false},   // ratio missing height
		{":9", "", false},    // ratio missing width
		{"a:b", "", false},   // non-numeric ratio
	}
	for _, tc := range cases {
		got, ok := NormalizeSize(tc.in)
		if ok != tc.ok || got != tc.want {
			t.Errorf("NormalizeSize(%q) = (%q,%v), want (%q,%v)", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}
