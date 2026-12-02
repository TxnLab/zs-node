/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package llm

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/TxnLab/zerosignal/go/inject"
)

func imageSpecs() map[string]ImageModelSpec {
	return map[string]ImageModelSpec{
		"grok-2-image": {ServesGen: true, ServesEdit: true, MaxN: 4},
	}
}

// TestOpenAIImageProvider_Generation_ForcesB64AndReturns verifies the provider
// forces response_format=b64_json on the outbound body and returns the upstream
// b64 response unchanged.
func TestOpenAIImageProvider_Generation_ForcesB64AndReturns(t *testing.T) {
	var gotFormat string
	var gotBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/images/generations" {
			t.Errorf("path = %q, want /images/generations", r.URL.Path)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer sk" {
			t.Errorf("auth = %q, want Bearer sk", got)
		}
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		gotFormat, _ = gotBody["response_format"].(string)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"created":1,"data":[{"b64_json":"AAAA"}]}`)
	}))
	defer srv.Close()

	p := NewOpenAIImageProvider(srv.URL, "sk", imageSpecs(), nil, nil)
	// Caller asked for url + stream; the provider must force b64_json and strip
	// stream (the node's image path is buffered, not upstream-streamed).
	out, err := p.ImageGeneration(context.Background(), []byte(`{"model":"grok-2-image","prompt":"a cat","response_format":"url","stream":true}`))
	if err != nil {
		t.Fatalf("ImageGeneration: %v", err)
	}
	if gotFormat != "b64_json" {
		t.Errorf("upstream response_format = %q, want b64_json (forced)", gotFormat)
	}
	if _, ok := gotBody["stream"]; ok {
		t.Errorf("upstream body still carries stream; want it stripped: %v", gotBody)
	}
	if !strings.Contains(string(out), `"b64_json":"AAAA"`) {
		t.Errorf("out = %q, want the b64 payload forwarded", out)
	}
}

// TestOpenAIImageProvider_Generation_URLResponseErrors verifies a url-only
// upstream response (the node can't host URLs, and won't fetch an
// upstream-controlled URL) is rejected rather than silently fetched.
func TestOpenAIImageProvider_Generation_URLResponseErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"created":1,"data":[{"url":"https://cdn.example/img.png"}]}`)
	}))
	defer srv.Close()

	p := NewOpenAIImageProvider(srv.URL, "sk", imageSpecs(), nil, nil)
	_, err := p.ImageGeneration(context.Background(), []byte(`{"model":"grok-2-image","prompt":"x"}`))
	if err == nil {
		t.Fatal("want an error for a url-only response, got nil")
	}
	if !strings.Contains(err.Error(), "b64_json") {
		t.Errorf("err = %v, want a b64_json contract message", err)
	}
}

// TestOpenAIImageProvider_RetriesTransient verifies a 429 is retried and then
// succeeds (WithRetry), and that an exhausted retry surfaces the upstream error.
func TestOpenAIImageProvider_RetriesTransient(t *testing.T) {
	var calls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls == 1 {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = io.WriteString(w, `{"error":{"message":"slow down"}}`)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"created":1,"data":[{"b64_json":"AAAA"}]}`)
	}))
	defer srv.Close()

	p := NewOpenAIImageProvider(srv.URL, "sk", imageSpecs(), nil, nil).
		WithRetry(2, time.Millisecond, 5*time.Millisecond, time.Second)
	out, err := p.ImageGeneration(context.Background(), []byte(`{"model":"grok-2-image","prompt":"x"}`))
	if err != nil {
		t.Fatalf("ImageGeneration after retry: %v", err)
	}
	if calls != 2 {
		t.Errorf("upstream calls = %d, want 2 (one retry)", calls)
	}
	if !strings.Contains(string(out), `"b64_json":"AAAA"`) {
		t.Errorf("out = %q", out)
	}
}

// TestOpenAIImageProvider_ZDRGuard covers the per-request ZDR guard on the
// image path: a 2xx without x-zero-data-retention:true is refused with a
// *ProviderRefusalError when requireZDR is on.
func TestOpenAIImageProvider_ZDRGuard(t *testing.T) {
	cases := []struct {
		name       string
		header     string
		require    bool
		wantRefuse bool
	}{
		{"confirmed passes", "true", true, false},
		{"absent refused", "", true, true},
		{"false refused", "false", true, true},
		{"guard off ignores absent", "", false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tc.header != "" {
					w.Header().Set("x-zero-data-retention", tc.header)
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"created":1,"data":[{"b64_json":"AAAA"}]}`)
			}))
			defer srv.Close()

			p := NewOpenAIImageProvider(srv.URL, "sk", imageSpecs(), nil, nil).WithRequireZDR(tc.require)
			out, err := p.ImageGeneration(context.Background(), []byte(`{"model":"grok-2-image","prompt":"x"}`))

			var refusal *ProviderRefusalError
			if tc.wantRefuse {
				if !errors.As(err, &refusal) {
					t.Fatalf("err = %v, want *ProviderRefusalError", err)
				}
				if refusal.Status != http.StatusForbidden || refusal.Code != ZeroDataRetentionCode {
					t.Errorf("refusal = %+v, want 403 %s", refusal, ZeroDataRetentionCode)
				}
				if out != nil {
					t.Errorf("out = %q, want nil (handler synthesizes)", out)
				}
			} else if err != nil {
				t.Fatalf("unexpected err: %v", err)
			}
		})
	}
}

func TestOpenAIImageProvider_WatermarkGuard(t *testing.T) {
	cases := []struct {
		name       string
		header     string // "" = absent
		refuse     bool
		wantRefuse bool
	}{
		{"watermarked refused", "true", true, true},
		{"absent passes", "", true, false},
		{"false passes", "false", true, false},
		{"guard off ignores true", "true", false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tc.header != "" {
					w.Header().Set("x-watermark", tc.header)
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"created":1,"data":[{"b64_json":"AAAA"}]}`)
			}))
			defer srv.Close()

			p := NewOpenAIImageProvider(srv.URL, "sk", imageSpecs(), nil, nil).WithRefuseWatermark(tc.refuse)
			out, err := p.ImageGeneration(context.Background(), []byte(`{"model":"grok-2-image","prompt":"x"}`))

			if tc.wantRefuse {
				refusal, ok := errors.AsType[*ProviderRefusalError](err)
				if !ok {
					t.Fatalf("err = %v, want *ProviderRefusalError", err)
				}
				if refusal.Status != http.StatusForbidden || refusal.Code != WatermarkedOutputCode {
					t.Errorf("refusal = %+v, want 403 %s", refusal, WatermarkedOutputCode)
				}
				if out != nil {
					t.Errorf("out = %q, want nil (handler synthesizes)", out)
				}
			} else if err != nil {
				t.Fatalf("unexpected err: %v", err)
			}
		})
	}
}

// TestOpenAIImageProvider_Edit_Multipart verifies the edit path posts
// multipart/form-data with the image + forced b64_json format.
func TestOpenAIImageProvider_Edit_Multipart(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/images/edits" {
			t.Errorf("path = %q, want /images/edits", r.URL.Path)
		}
		mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if mt != "multipart/form-data" {
			t.Errorf("content-type = %q, want multipart/form-data", mt)
		}
		if err := r.ParseMultipartForm(1 << 20); err != nil {
			t.Fatalf("parse multipart: %v", err)
		}
		if r.FormValue("response_format") != "b64_json" {
			t.Errorf("response_format = %q, want b64_json", r.FormValue("response_format"))
		}
		if r.FormValue("model") != "grok-2-image" {
			t.Errorf("model = %q", r.FormValue("model"))
		}
		if _, _, err := r.FormFile("image"); err != nil {
			t.Errorf("missing image file: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"created":1,"data":[{"b64_json":"BBBB"}]}`)
	}))
	defer srv.Close()

	p := NewOpenAIImageProvider(srv.URL, "sk", imageSpecs(), nil, nil)
	out, err := p.ImageEdit(context.Background(), ImageEditRequest{
		Model:  "grok-2-image",
		Prompt: "make it blue",
		Image:  []byte("PNGDATA"),
	})
	if err != nil {
		t.Fatalf("ImageEdit: %v", err)
	}
	if !strings.Contains(string(out), `"b64_json":"BBBB"`) {
		t.Errorf("out = %q", out)
	}
}

// pngBytes/jpegBytes/webpBytes/gifBytes are minimal magic-number prefixes
// http.DetectContentType recognizes — enough to exercise sniffImageMIME.
const (
	pngBytes  = "\x89PNG\r\n\x1a\n\x00\x00\x00\x0d"
	jpegBytes = "\xff\xd8\xff\xe0\x00\x10JFIF"
	webpBytes = "RIFF\x00\x00\x00\x00WEBPVP8 "
	gifBytes  = "GIF89a\x01\x00\x01\x00"
)

// TestOpenAIImageProvider_XAI_Edit_JSONBody verifies that for an xAI-dialect
// upstream the edit request is application/json with the source image as an
// {url:data-uri, type:image_url} object — NOT the OpenAI multipart shape xAI
// rejects — with response_format forced to b64_json.
func TestOpenAIImageProvider_XAI_Edit_JSONBody(t *testing.T) {
	var gotCT string
	var body map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/images/edits" {
			t.Errorf("path = %q, want /images/edits", r.URL.Path)
		}
		gotCT, _, _ = strings.Cut(r.Header.Get("Content-Type"), ";")
		_ = json.NewDecoder(r.Body).Decode(&body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"created":1,"data":[{"b64_json":"CCCC"}]}`)
	}))
	defer srv.Close()

	p := NewOpenAIImageProvider(srv.URL, "sk", imageSpecs(), nil, nil).WithDialect(inject.DialectXAI)
	out, err := p.ImageEdit(context.Background(), ImageEditRequest{
		Model:  "grok-imagine-image-quality",
		Prompt: "make it blue",
		Image:  []byte(pngBytes),
	})
	if err != nil {
		t.Fatalf("ImageEdit: %v", err)
	}
	if gotCT != "application/json" {
		t.Errorf("content-type = %q, want application/json", gotCT)
	}
	if body["model"] != "grok-imagine-image-quality" || body["prompt"] != "make it blue" {
		t.Errorf("body model/prompt = %v", body)
	}
	if body["response_format"] != "b64_json" {
		t.Errorf("response_format = %v, want b64_json", body["response_format"])
	}
	img, ok := body["image"].(map[string]any)
	if !ok {
		t.Fatalf("image = %v, want an object", body["image"])
	}
	if img["type"] != "image_url" {
		t.Errorf("image.type = %v, want image_url", img["type"])
	}
	if url, _ := img["url"].(string); !strings.HasPrefix(url, "data:image/png;base64,") {
		t.Errorf("image.url = %q, want a data:image/png;base64, URI", url)
	}
	if !strings.Contains(string(out), `"b64_json":"CCCC"`) {
		t.Errorf("out = %q", out)
	}
}

// TestOpenAIImageProvider_XAI_Edit_SizeTranslated verifies the resolved size is
// translated into xAI's aspect_ratio/resolution on the EDIT path, not dropped.
// The drop was a real billing bug: the node prices the image from the size it
// resolved, so a request that carries no size renders xAI's 1k default while
// being billed at whatever the operator's default_size said. `size` itself must
// never go out — xAI answers 400 "Argument not supported: size".
func TestOpenAIImageProvider_XAI_Edit_SizeTranslated(t *testing.T) {
	cases := []struct {
		name           string
		size           string
		wantAspect     string
		wantResolution string // "" ⇒ key must be absent
	}{
		{"2k square", "2048x2048", "1:1", "2k"},
		{"1k square", "1024x1024", "1:1", "1k"},
		{"2k wide", "2816x1584", "16:9", "2k"},
		{"bare ratio has no pixel scale", "16:9", "16:9", ""},
		{"empty size sends neither", "", "", ""},
		{"auto sends neither", "auto", "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var body map[string]any
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_ = json.NewDecoder(r.Body).Decode(&body)
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"created":1,"data":[{"b64_json":"CCCC"}]}`)
			}))
			defer srv.Close()

			p := NewOpenAIImageProvider(srv.URL, "sk", imageSpecs(), nil, nil).WithDialect(inject.DialectXAI)
			if _, err := p.ImageEdit(context.Background(), ImageEditRequest{
				Model:  "grok-imagine-image-quality",
				Prompt: "x",
				Image:  []byte(pngBytes),
				Size:   tc.size,
			}); err != nil {
				t.Fatalf("ImageEdit: %v", err)
			}
			if _, has := body["size"]; has {
				t.Errorf("body carries size=%v; xAI 400s on it", body["size"])
			}
			if tc.wantAspect == "" {
				if _, has := body["aspect_ratio"]; has {
					t.Errorf("aspect_ratio = %v, want absent", body["aspect_ratio"])
				}
			} else if got := body["aspect_ratio"]; got != tc.wantAspect {
				t.Errorf("aspect_ratio = %v, want %q", got, tc.wantAspect)
			}
			if tc.wantResolution == "" {
				if _, has := body["resolution"]; has {
					t.Errorf("resolution = %v, want absent", body["resolution"])
				}
			} else if got := body["resolution"]; got != tc.wantResolution {
				t.Errorf("resolution = %v, want %q", got, tc.wantResolution)
			}
		})
	}
}

// TestOpenAIImageProvider_XAI_Edit_DropsMask verifies a mask is dropped on the
// xAI edit path (xAI has no mask analog).
func TestOpenAIImageProvider_XAI_Edit_DropsMask(t *testing.T) {
	var body map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"created":1,"data":[{"b64_json":"CCCC"}]}`)
	}))
	defer srv.Close()

	p := NewOpenAIImageProvider(srv.URL, "sk", imageSpecs(), nil, nil).WithDialect(inject.DialectXAI)
	_, err := p.ImageEdit(context.Background(), ImageEditRequest{
		Model:  "grok-imagine-image-quality",
		Prompt: "x",
		Image:  []byte(pngBytes),
		Mask:   []byte(pngBytes),
	})
	if err != nil {
		t.Fatalf("ImageEdit: %v", err)
	}
	if _, has := body["mask"]; has {
		t.Errorf("body carries a mask; want it dropped for xAI: %v", body)
	}
}

// TestOpenAIImageProvider_XAI_Edit_MIMEFromContent verifies the data: URI MIME
// is sniffed from the image bytes, not assumed png.
func TestOpenAIImageProvider_XAI_Edit_MIMEFromContent(t *testing.T) {
	cases := []struct {
		name string
		img  string
		want string
	}{
		{"png", pngBytes, "data:image/png;base64,"},
		{"jpeg", jpegBytes, "data:image/jpeg;base64,"},
		{"webp", webpBytes, "data:image/webp;base64,"},
		{"gif", gifBytes, "data:image/gif;base64,"},
		{"unknown falls back to png", "not-an-image", "data:image/png;base64,"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var body map[string]any
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_ = json.NewDecoder(r.Body).Decode(&body)
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"created":1,"data":[{"b64_json":"CCCC"}]}`)
			}))
			defer srv.Close()

			p := NewOpenAIImageProvider(srv.URL, "sk", imageSpecs(), nil, nil).WithDialect(inject.DialectXAI)
			_, err := p.ImageEdit(context.Background(), ImageEditRequest{
				Model:  "grok-imagine-image-quality",
				Prompt: "x",
				Image:  []byte(tc.img),
			})
			if err != nil {
				t.Fatalf("ImageEdit: %v", err)
			}
			img, _ := body["image"].(map[string]any)
			if url, _ := img["url"].(string); !strings.HasPrefix(url, tc.want) {
				t.Errorf("image.url = %q, want prefix %q", url, tc.want)
			}
		})
	}
}

// TestOpenAIImageProvider_XAI_Generation_Allowlist verifies the xAI generation
// body drops OpenAI-only params xAI rejects (size/quality/style/output_format),
// translates size → aspect_ratio + resolution, keeps model/prompt/n, and forces
// response_format=b64_json.
func TestOpenAIImageProvider_XAI_Generation_Allowlist(t *testing.T) {
	var body map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"created":1,"data":[{"b64_json":"AAAA"}]}`)
	}))
	defer srv.Close()

	p := NewOpenAIImageProvider(srv.URL, "sk", imageSpecs(), nil, nil).WithDialect(inject.DialectXAI)
	_, err := p.ImageGeneration(context.Background(), []byte(`{"model":"grok-imagine-image-quality","prompt":"a cat","n":2,"size":"1792x1024","quality":"high","style":"vivid","output_format":"webp","stream":true}`))
	if err != nil {
		t.Fatalf("ImageGeneration: %v", err)
	}
	for _, k := range []string{"size", "quality", "style", "output_format", "stream"} {
		if _, has := body[k]; has {
			t.Errorf("body still carries %q; want it dropped for xAI: %v", k, body)
		}
	}
	if body["model"] != "grok-imagine-image-quality" || body["prompt"] != "a cat" {
		t.Errorf("model/prompt not preserved: %v", body)
	}
	if n, _ := body["n"].(float64); n != 2 {
		t.Errorf("n = %v, want 2", body["n"])
	}
	if body["response_format"] != "b64_json" {
		t.Errorf("response_format = %v, want b64_json", body["response_format"])
	}
	if body["aspect_ratio"] != "16:9" {
		t.Errorf("aspect_ratio = %v, want 16:9 (from 1792x1024)", body["aspect_ratio"])
	}
	if body["resolution"] != "1k" {
		t.Errorf("resolution = %v, want 1k (1792x1024 = 1.84 MP, under the 1536² area threshold)", body["resolution"])
	}
}

// TestXAIAspectResolution covers the size → aspect_ratio/resolution mapping:
// pixel sizes yield both, ratio tokens yield aspect only, auto/empty yield
// neither, and an arbitrary ratio snaps to the nearest supported enum.
func TestXAIAspectResolution(t *testing.T) {
	cases := []struct {
		size    string
		aspect  string
		resolut string
	}{
		{"1024x1024", "1:1", "1k"},
		{"512x512", "1:1", "1k"},
		// Tiering is by AREA (>= 1536²), not long edge — xAI's tiers are area
		// tiers. These two are 1.84 MP, far nearer the 1k tier (16:9 1k is
		// 1280x720) than the 2k one (2816x1584), so they must not buy a 2k
		// render the node would then bill as 1k-sized.
		{"1792x1024", "16:9", "1k"},
		{"1024x1792", "9:16", "1k"},
		// A wide size resolved against a 1024² default: long edge 1536 used to
		// trip the 2k tier despite being under a megapixel. (2.4 snaps to 2:1,
		// the nearest enum xAI actually accepts — there is no 21:9.)
		{"1536x640", "2:1", "1k"},
		{"2048x2048", "1:1", "2k"},
		{"2688x1536", "16:9", "2k"},
		{"1024x768", "4:3", "1k"},
		{"1500x1000", "3:2", "1k"},
		{"16:9", "16:9", ""},
		{"9:16", "9:16", ""},
		{"7:5", "4:3", ""}, // 1.4 snaps to 4:3 (1.333), the nearest enum
		{"auto", "", ""},
		{"", "", ""},
		{"large", "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.size, func(t *testing.T) {
			gotA, gotR := xaiAspectResolution(tc.size)
			if gotA != tc.aspect || gotR != tc.resolut {
				t.Errorf("xaiAspectResolution(%q) = (%q,%q), want (%q,%q)", tc.size, gotA, gotR, tc.aspect, tc.resolut)
			}
		})
	}
}

// TestOpenAIImageProvider_XAI_Generation_PreservesCallerAspectRatio verifies a
// caller-provided aspect_ratio is not clobbered by size translation (size is
// still dropped, resolution still derived).
func TestOpenAIImageProvider_XAI_Generation_PreservesCallerAspectRatio(t *testing.T) {
	var body map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"created":1,"data":[{"b64_json":"AAAA"}]}`)
	}))
	defer srv.Close()

	p := NewOpenAIImageProvider(srv.URL, "sk", imageSpecs(), nil, nil).WithDialect(inject.DialectXAI)
	_, err := p.ImageGeneration(context.Background(), []byte(`{"model":"m","prompt":"x","size":"1024x1024","aspect_ratio":"21:9"}`))
	if err != nil {
		t.Fatalf("ImageGeneration: %v", err)
	}
	if body["aspect_ratio"] != "21:9" {
		t.Errorf("aspect_ratio = %v, want caller's 21:9 (not clobbered)", body["aspect_ratio"])
	}
	if body["resolution"] != "1k" {
		t.Errorf("resolution = %v, want 1k (derived from 1024x1024)", body["resolution"])
	}
	if _, has := body["size"]; has {
		t.Errorf("size not dropped: %v", body)
	}
}

// TestOpenAIImageProvider_Generic_Generation_ForwardsSize pins that the generic
// (non-xAI) path is unchanged — size passes through verbatim.
func TestOpenAIImageProvider_Generic_Generation_ForwardsSize(t *testing.T) {
	var body map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"created":1,"data":[{"b64_json":"AAAA"}]}`)
	}))
	defer srv.Close()

	p := NewOpenAIImageProvider(srv.URL, "sk", imageSpecs(), nil, nil) // no dialect → generic
	_, err := p.ImageGeneration(context.Background(), []byte(`{"model":"m","prompt":"x","size":"1024x1024"}`))
	if err != nil {
		t.Fatalf("ImageGeneration: %v", err)
	}
	if body["size"] != "1024x1024" {
		t.Errorf("size = %v, want 1024x1024 forwarded verbatim on the generic path", body["size"])
	}
	if _, has := body["aspect_ratio"]; has {
		t.Errorf("generic path added aspect_ratio; want it untouched: %v", body)
	}
}

// TestOpenAIImageProvider_XAI_Response_MimeToOutputFormat verifies the xAI
// response is normalized so mime_type is mirrored onto output_format (the key
// the client reads), and that a response without mime_type is passed through.
func TestOpenAIImageProvider_XAI_Response_MimeToOutputFormat(t *testing.T) {
	cases := []struct {
		name string
		resp string
		want string // substring expected in the returned bytes (empty ⇒ verbatim)
	}{
		{"jpeg mime mirrored", `{"created":1,"data":[{"b64_json":"AAAA","mime_type":"image/jpeg"}]}`, `"output_format":"image/jpeg"`},
		{"no mime passthrough", `{"created":1,"data":[{"b64_json":"AAAA"}]}`, ``},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, tc.resp)
			}))
			defer srv.Close()

			p := NewOpenAIImageProvider(srv.URL, "sk", imageSpecs(), nil, nil).WithDialect(inject.DialectXAI)
			out, err := p.ImageGeneration(context.Background(), []byte(`{"model":"m","prompt":"x"}`))
			if err != nil {
				t.Fatalf("ImageGeneration: %v", err)
			}
			if tc.want != "" && !strings.Contains(string(out), tc.want) {
				t.Errorf("out = %s, want it to contain %q", out, tc.want)
			}
			if tc.want == "" && string(out) != tc.resp {
				t.Errorf("out = %s, want verbatim %s", out, tc.resp)
			}
		})
	}
}

// TestOpenAIImageProvider_XAI_Edit_SendsN verifies n>1 is forwarded on the xAI
// edit body (xAI honors it) and omitted for the n==1 default.
func TestOpenAIImageProvider_XAI_Edit_SendsN(t *testing.T) {
	two := 2
	one := 1
	cases := []struct {
		name  string
		n     *int
		wantN bool
	}{
		{"n=2 forwarded", &two, true},
		{"n=1 omitted", &one, false},
		{"nil omitted", nil, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var body map[string]any
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_ = json.NewDecoder(r.Body).Decode(&body)
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"created":1,"data":[{"b64_json":"CCCC"}]}`)
			}))
			defer srv.Close()

			p := NewOpenAIImageProvider(srv.URL, "sk", imageSpecs(), nil, nil).WithDialect(inject.DialectXAI)
			_, err := p.ImageEdit(context.Background(), ImageEditRequest{Model: "m", Prompt: "x", Image: []byte(pngBytes), N: tc.n})
			if err != nil {
				t.Fatalf("ImageEdit: %v", err)
			}
			_, hasN := body["n"]
			if hasN != tc.wantN {
				t.Errorf("body has n = %v, want %v (body=%v)", hasN, tc.wantN, body)
			}
		})
	}
}

// TestOpenAIImageProvider_XAI_URLResponseErrors confirms the url-only guard
// still fires on the xAI response path (finalizeXAIImageResponse).
func TestOpenAIImageProvider_XAI_URLResponseErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"created":1,"data":[{"url":"https://cdn.example/img.png"}]}`)
	}))
	defer srv.Close()

	p := NewOpenAIImageProvider(srv.URL, "sk", imageSpecs(), nil, nil).WithDialect(inject.DialectXAI)
	_, err := p.ImageGeneration(context.Background(), []byte(`{"model":"m","prompt":"x"}`))
	if err == nil || !strings.Contains(err.Error(), "b64_json") {
		t.Fatalf("err = %v, want a b64_json contract error", err)
	}
}

// TestOpenAIImageProvider_DiscoveredModels_Reachability confirms the probe
// returns declared ids on a reachable backend and errors on an unreachable one.
func TestOpenAIImageProvider_DiscoveredModels_Reachability(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/models" {
			t.Errorf("path = %q, want /models", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"data":[]}`)
	}))

	p := NewOpenAIImageProvider(srv.URL, "sk", imageSpecs(), nil, nil)
	got, err := p.DiscoveredModels(context.Background())
	if err != nil {
		t.Fatalf("DiscoveredModels: %v", err)
	}
	m, ok := got["grok-2-image"]
	if !ok {
		t.Fatalf("missing declared model; got %+v", got)
	}
	if len(m.OutputModalities) != 1 || m.OutputModalities[0] != "image" {
		t.Errorf("output modalities = %v, want [image]", m.OutputModalities)
	}
	// ServesEdit=true → input includes image.
	if len(m.InputModalities) != 2 {
		t.Errorf("input modalities = %v, want [text image]", m.InputModalities)
	}

	srv.Close() // now unreachable
	if _, err := p.DiscoveredModels(context.Background()); err == nil {
		t.Error("want error on unreachable backend, got nil")
	}
}
