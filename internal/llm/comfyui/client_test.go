/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package comfyui

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNew_RejectsBadURL(t *testing.T) {
	cases := []struct {
		name string
		base string
	}{
		{"empty", ""},
		{"scheme only", "http://"},
		{"ftp scheme", "ftp://localhost:8000"},
		{"no scheme", "localhost:8000"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := New(tc.base, nil); err == nil {
				t.Errorf("New(%q) = nil err, want error", tc.base)
			}
		})
	}
}

func TestNew_StripsTrailingSlashAndKeepsBasePath(t *testing.T) {
	c, err := New("http://example.com:8000/comfy/", nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := c.BaseURL(); got != "http://example.com:8000/comfy" {
		t.Errorf("BaseURL = %q", got)
	}
}

func TestSubmitPrompt_HappyPath(t *testing.T) {
	var (
		gotPath string
		gotCT   string
		gotBody []byte
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotCT = r.Header.Get("Content-Type")
		gotBody, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"prompt_id":"abc-123","number":7,"node_errors":{}}`))
	}))
	defer srv.Close()

	c, err := New(srv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	workflow := json.RawMessage(`{"3":{"class_type":"KSampler"}}`)
	resp, err := c.SubmitPrompt(context.Background(), workflow, "client-xyz")
	if err != nil {
		t.Fatal(err)
	}
	if resp.PromptID != "abc-123" {
		t.Errorf("PromptID = %q", resp.PromptID)
	}
	if resp.Number != 7 {
		t.Errorf("Number = %d", resp.Number)
	}

	if gotPath != "/prompt" {
		t.Errorf("path = %q", gotPath)
	}
	if gotCT != "application/json" {
		t.Errorf("Content-Type = %q", gotCT)
	}

	var sent struct {
		Prompt   json.RawMessage `json:"prompt"`
		ClientID string          `json:"client_id"`
	}
	if err := json.Unmarshal(gotBody, &sent); err != nil {
		t.Fatalf("decode sent body: %v", err)
	}
	if sent.ClientID != "client-xyz" {
		t.Errorf("client_id = %q", sent.ClientID)
	}
	if string(sent.Prompt) != string(workflow) {
		t.Errorf("workflow mismatch: %s", sent.Prompt)
	}
}

func TestSubmitPrompt_NodeErrorsRejected(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"prompt_id":"x","number":1,"node_errors":{"6":{"errors":["bad text"]}}}`))
	}))
	defer srv.Close()

	c, _ := New(srv.URL, nil)
	_, err := c.SubmitPrompt(context.Background(), json.RawMessage(`{}`), "cid")
	if err == nil {
		t.Fatal("want error on node_errors")
	}
	// The error must NOT include the response body — node_errors can echo
	// prompt text, and the no-prompt-in-logs invariant covers error strings.
	if strings.Contains(err.Error(), "bad text") {
		t.Errorf("error leaked node_errors payload: %v", err)
	}
}

func TestSubmitPrompt_NonOKStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":{"message":"prompt has invalid graph"}}`))
	}))
	defer srv.Close()

	c, _ := New(srv.URL, nil)
	_, err := c.SubmitPrompt(context.Background(), json.RawMessage(`{}`), "cid")
	if err == nil {
		t.Fatal("want error on 400")
	}
	if !strings.Contains(err.Error(), "status 400") {
		t.Errorf("error missing status: %v", err)
	}
	// Same privacy rule for non-OK bodies.
	if strings.Contains(err.Error(), "invalid graph") {
		t.Errorf("error leaked response body: %v", err)
	}
}

func TestHistory_HappyPath(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/history/abc-123" {
			t.Errorf("path = %q", r.URL.Path)
		}
		_, _ = w.Write([]byte(`{
			"abc-123": {
				"outputs": {
					"9": {"images": [
						{"filename": "out.png", "subfolder": "", "type": "output"}
					]}
				},
				"status": {"status_str": "success", "completed": true}
			}
		}`))
	}))
	defer srv.Close()

	c, _ := New(srv.URL, nil)
	entry, err := c.History(context.Background(), "abc-123")
	if err != nil {
		t.Fatal(err)
	}
	if entry == nil {
		t.Fatal("entry = nil")
	}
	if !entry.Status.Completed {
		t.Errorf("Completed = false")
	}
	imgs := entry.Outputs["9"].Images
	if len(imgs) != 1 || imgs[0].Filename != "out.png" || imgs[0].Type != "output" {
		t.Errorf("Images = %+v", imgs)
	}
}

func TestHistory_NotYetPresent(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	c, _ := New(srv.URL, nil)
	entry, err := c.History(context.Background(), "abc-123")
	if err != nil {
		t.Fatalf("History returned error for empty map: %v", err)
	}
	if entry != nil {
		t.Errorf("entry = %+v, want nil", entry)
	}
}

func TestView_HappyPath(t *testing.T) {
	pngBytes := []byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/view" {
			t.Errorf("path = %q", r.URL.Path)
		}
		q := r.URL.Query()
		if q.Get("filename") != "out.png" {
			t.Errorf("filename = %q", q.Get("filename"))
		}
		if q.Get("subfolder") != "thumbs" {
			t.Errorf("subfolder = %q", q.Get("subfolder"))
		}
		if q.Get("type") != "output" {
			t.Errorf("type = %q", q.Get("type"))
		}
		w.Header().Set("Content-Type", "image/png")
		_, _ = w.Write(pngBytes)
	}))
	defer srv.Close()

	c, _ := New(srv.URL, nil)
	got, err := c.View(context.Background(), ImageRef{Filename: "out.png", Subfolder: "thumbs", Type: "output"}, "")
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(pngBytes) {
		t.Errorf("body mismatch (%d bytes)", len(got))
	}
}

func TestView_OmitsEmptyOptionalQueryParams(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if _, ok := q["subfolder"]; ok {
			t.Errorf("subfolder should be omitted, got %q", q.Get("subfolder"))
		}
		if _, ok := q["type"]; ok {
			t.Errorf("type should be omitted, got %q", q.Get("type"))
		}
		if _, ok := q["preview"]; ok {
			t.Errorf("preview should be omitted for empty format, got %q", q.Get("preview"))
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	c, _ := New(srv.URL, nil)
	if _, err := c.View(context.Background(), ImageRef{Filename: "x.png"}, ""); err != nil {
		t.Fatal(err)
	}
}

// TestView_PreviewReencodeParam asserts a non-empty preview format is
// forwarded to ComfyUI as the `preview=<format>;<quality>` query param so it
// re-encodes the output server-side; an empty format omits it (covered by
// TestView_OmitsEmptyOptionalQueryParams).
func TestView_PreviewReencodeParam(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got, want := r.URL.Query().Get("preview"), "webp;"+viewPreviewQuality; got != want {
			t.Errorf("preview = %q, want %q", got, want)
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	c, _ := New(srv.URL, nil)
	if _, err := c.View(context.Background(), ImageRef{Filename: "out.png", Type: "output"}, "webp"); err != nil {
		t.Fatal(err)
	}
}

func TestView_NotFound(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("not found"))
	}))
	defer srv.Close()

	c, _ := New(srv.URL, nil)
	_, err := c.View(context.Background(), ImageRef{Filename: "missing.png"}, "")
	if err == nil {
		t.Fatal("want error")
	}
	if !strings.Contains(err.Error(), "status 404") {
		t.Errorf("error missing status: %v", err)
	}
}

func TestSystemStats_HappyPath(t *testing.T) {
	stats := `{"system":{"os":"linux"},"devices":[{"name":"cuda:0","vram_total":24000000000}]}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/system_stats" {
			t.Errorf("path = %q", r.URL.Path)
		}
		_, _ = w.Write([]byte(stats))
	}))
	defer srv.Close()

	c, _ := New(srv.URL, nil)
	got, err := c.SystemStats(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != stats {
		t.Errorf("body mismatch: %s", got)
	}
}

func TestWebSocketURL(t *testing.T) {
	cases := []struct {
		name string
		base string
		want string
	}{
		{"http to ws", "http://127.0.0.1:8000", "ws://127.0.0.1:8000/ws?clientId=cid"},
		{"https to wss", "https://comfy.example.com", "wss://comfy.example.com/ws?clientId=cid"},
		{"with base path", "http://host:9000/comfy", "ws://host:9000/comfy/ws?clientId=cid"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, err := New(tc.base, nil)
			if err != nil {
				t.Fatal(err)
			}
			if got := c.WebSocketURL("cid"); got != tc.want {
				t.Errorf("WebSocketURL = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestNewWithOptions_InjectsAPIKeyHeader(t *testing.T) {
	// Every HTTP method must carry X-API-Key when APIKey is set. The
	// methods share `Client.do`, so this test exercises the central
	// injection point through each public entry point.
	var seenKeys []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenKeys = append(seenKeys, r.Header.Get("X-API-Key"))
		switch r.URL.Path {
		case "/prompt":
			_, _ = w.Write([]byte(`{"prompt_id":"p","number":1}`))
		case "/history/p":
			_, _ = w.Write([]byte(`{}`))
		case "/view":
			_, _ = w.Write([]byte("png"))
		case "/system_stats":
			_, _ = w.Write([]byte(`{}`))
		default:
			t.Errorf("unexpected path %q", r.URL.Path)
		}
	}))
	defer srv.Close()

	c, err := NewWithOptions(srv.URL, Options{APIKey: "secret-k"})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := c.SubmitPrompt(ctx, json.RawMessage(`{}`), "cid"); err != nil {
		t.Fatalf("SubmitPrompt: %v", err)
	}
	if _, err := c.History(ctx, "p"); err != nil {
		t.Fatalf("History: %v", err)
	}
	if _, err := c.View(ctx, ImageRef{Filename: "x.png"}, ""); err != nil {
		t.Fatalf("View: %v", err)
	}
	if _, err := c.SystemStats(ctx); err != nil {
		t.Fatalf("SystemStats: %v", err)
	}
	if len(seenKeys) != 4 {
		t.Fatalf("got %d requests, want 4", len(seenKeys))
	}
	for i, k := range seenKeys {
		if k != "secret-k" {
			t.Errorf("request %d X-API-Key = %q, want %q", i, k, "secret-k")
		}
	}
}

func TestNewWithOptions_NoHeaderWhenAPIKeyEmpty(t *testing.T) {
	// Self-hosted path: empty APIKey must NOT add an X-API-Key header.
	// Guards against accidental injection of a blank value.
	var saw string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		saw = r.Header.Get("X-API-Key")
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	c, err := NewWithOptions(srv.URL, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.SystemStats(context.Background()); err != nil {
		t.Fatal(err)
	}
	if saw != "" {
		t.Errorf("X-API-Key = %q, want empty", saw)
	}
}

func TestWebSocketURL_Cloud(t *testing.T) {
	cases := []struct {
		name string
		base string
		opts Options
		want string
	}{
		{
			name: "api key appended as token",
			base: "https://cloud.comfy.org",
			opts: Options{APIKey: "k"},
			want: "wss://cloud.comfy.org/ws?clientId=cid&token=k",
		},
		{
			name: "ws path override drops base path prefix",
			base: "https://cloud.comfy.org/api",
			opts: Options{APIKey: "k", WSPath: "/ws"},
			want: "wss://cloud.comfy.org/ws?clientId=cid&token=k",
		},
		{
			name: "token absent when api key unset",
			base: "http://127.0.0.1:8000",
			opts: Options{},
			want: "ws://127.0.0.1:8000/ws?clientId=cid",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, err := NewWithOptions(tc.base, tc.opts)
			if err != nil {
				t.Fatal(err)
			}
			if got := c.WebSocketURL("cid"); got != tc.want {
				t.Errorf("WebSocketURL = %q\nwant %q", got, tc.want)
			}
		})
	}
}

func TestView_FollowsCrossHost302(t *testing.T) {
	// Comfy Cloud's /api/view returns a 302 to a temporary signed URL
	// on a different host. The default http.Client follows up to 10
	// redirects across hosts; this test pins that behavior so a future
	// CheckRedirect override would fail loudly.
	pngBytes := []byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a, 0x42, 0x42}

	// "Signed URL" server — different host, no auth.
	signed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("X-API-Key"); got != "" {
			// The X-API-Key MUST NOT be forwarded to the redirect target
			// (Go's default redirect policy strips sensitive headers
			// across hosts as of 1.18; this assertion guards that).
			t.Errorf("signed-URL host saw X-API-Key = %q", got)
		}
		w.Header().Set("Content-Type", "image/png")
		_, _ = w.Write(pngBytes)
	}))
	defer signed.Close()

	// "API" server — issues the 302.
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/view" {
			t.Errorf("path = %q", r.URL.Path)
		}
		if got := r.Header.Get("X-API-Key"); got != "secret" {
			t.Errorf("api host X-API-Key = %q", got)
		}
		http.Redirect(w, r, signed.URL+"/blob/abcd.png", http.StatusFound)
	}))
	defer api.Close()

	c, err := NewWithOptions(api.URL, Options{APIKey: "secret"})
	if err != nil {
		t.Fatal(err)
	}
	got, err := c.View(context.Background(), ImageRef{Filename: "out.png", Type: "output"}, "")
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(pngBytes) {
		t.Errorf("body mismatch (%d bytes)", len(got))
	}
}

func TestNewWithOptions_StripsAPIKeyEvenWithCustomHTTPClient(t *testing.T) {
	// Regression guard: callers supplying their own *http.Client must
	// still get the cross-host X-API-Key strip applied. NewWithOptions
	// shallow-copies the client and composes its CheckRedirect with
	// the caller's; verify both effects:
	//   1. The caller's *http.Client is not mutated (their CheckRedirect
	//      field stays nil here).
	//   2. The signed-URL host on a cross-host 302 never sees X-API-Key.
	pngBytes := []byte{0x89, 'P', 'N', 'G', 0x00}

	signed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("X-API-Key"); got != "" {
			t.Errorf("signed-URL host saw X-API-Key = %q (cross-host strip not applied)", got)
		}
		_, _ = w.Write(pngBytes)
	}))
	defer signed.Close()

	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, signed.URL+"/blob/abcd.png", http.StatusFound)
	}))
	defer api.Close()

	userClient := &http.Client{} // no CheckRedirect set
	c, err := NewWithOptions(api.URL, Options{APIKey: "secret", HTTPClient: userClient})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.View(context.Background(), ImageRef{Filename: "out.png"}, ""); err != nil {
		t.Fatal(err)
	}
	if userClient.CheckRedirect != nil {
		t.Errorf("caller's *http.Client.CheckRedirect was mutated; want shallow-copy to leave it untouched")
	}
}

func TestNewWithOptions_PreservesCallerCheckRedirect(t *testing.T) {
	// When a caller supplies an *http.Client with its own CheckRedirect,
	// NewWithOptions must compose (not replace) it. Both behaviors must
	// fire on a cross-host redirect: strip X-API-Key, and run the
	// caller's policy.
	pngBytes := []byte{0x89, 'P', 'N', 'G'}
	signed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("X-API-Key"); got != "" {
			t.Errorf("signed-URL host saw X-API-Key = %q", got)
		}
		_, _ = w.Write(pngBytes)
	}))
	defer signed.Close()
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, signed.URL+"/blob/x.png", http.StatusFound)
	}))
	defer api.Close()

	var callerCalls int
	userClient := &http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			callerCalls++
			return nil
		},
	}
	c, err := NewWithOptions(api.URL, Options{APIKey: "secret", HTTPClient: userClient})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.View(context.Background(), ImageRef{Filename: "out.png"}, ""); err != nil {
		t.Fatal(err)
	}
	if callerCalls != 1 {
		t.Errorf("caller CheckRedirect called %d times, want 1", callerCalls)
	}
}

func TestSubmitPrompt_ContextCanceled(t *testing.T) {
	// Server hangs forever; ctx cancellation must abort the request.
	hang := make(chan struct{})
	defer close(hang)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-hang
	}))
	defer srv.Close()

	c, _ := New(srv.URL, nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := c.SubmitPrompt(ctx, json.RawMessage(`{}`), "cid")
	if err == nil {
		t.Fatal("want error on canceled context")
	}
}

func TestUploadImage_HappyPath(t *testing.T) {
	var gotContentType, gotMethod string
	var gotPath string
	var gotImageName string
	var gotImageBody []byte
	var gotType, gotOverwrite string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotContentType = r.Header.Get("Content-Type")
		gotMethod = r.Method
		gotPath = r.URL.Path
		if err := r.ParseMultipartForm(10 << 20); err != nil {
			t.Fatalf("ParseMultipartForm: %v", err)
		}
		gotType = r.FormValue("type")
		gotOverwrite = r.FormValue("overwrite")
		files := r.MultipartForm.File["image"]
		if len(files) != 1 {
			t.Fatalf("want 1 image file, got %d", len(files))
		}
		gotImageName = files[0].Filename
		f, err := files[0].Open()
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		gotImageBody, _ = io.ReadAll(f)

		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"name":"abc.png","subfolder":"","type":"input"}`))
	}))
	defer srv.Close()

	c, _ := New(srv.URL, nil)
	got, err := c.UploadImage(context.Background(), "abc.png", strings.NewReader("PNGBYTES"))
	if err != nil {
		t.Fatalf("UploadImage: %v", err)
	}
	if gotMethod != "POST" {
		t.Errorf("method = %q", gotMethod)
	}
	if gotPath != "/upload/image" {
		t.Errorf("path = %q", gotPath)
	}
	if !strings.HasPrefix(gotContentType, "multipart/form-data") {
		t.Errorf("Content-Type = %q", gotContentType)
	}
	if gotImageName != "abc.png" {
		t.Errorf("image filename = %q", gotImageName)
	}
	if string(gotImageBody) != "PNGBYTES" {
		t.Errorf("image bytes = %q", gotImageBody)
	}
	if gotType != "input" || gotOverwrite != "true" {
		t.Errorf("type=%q overwrite=%q", gotType, gotOverwrite)
	}
	if got.Name != "abc.png" {
		t.Errorf("response Name = %q", got.Name)
	}
	if got.AssetID != "" {
		t.Errorf("AssetID = %q, want empty (self-hosted shape)", got.AssetID)
	}
}

func TestUploadImage_CapturesCloudAssetID(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"name":"x.png","subfolder":"","type":"input","id":"550e8400-e29b-41d4-a716-446655440000"}`))
	}))
	defer srv.Close()

	c, _ := New(srv.URL, nil)
	got, err := c.UploadImage(context.Background(), "x.png", strings.NewReader("BYTES"))
	if err != nil {
		t.Fatal(err)
	}
	if got.AssetID != "550e8400-e29b-41d4-a716-446655440000" {
		t.Errorf("AssetID = %q", got.AssetID)
	}
}

func TestIsSelfHosted(t *testing.T) {
	self, _ := New("http://127.0.0.1:8000", nil)
	if !self.IsSelfHosted() {
		t.Error("no-API-key client should report self-hosted")
	}
	cloud, _ := NewWithOptions("https://cloud.comfy.org/api", Options{APIKey: "k"})
	if cloud.IsSelfHosted() {
		t.Error("API-key client (Cloud) should not report self-hosted")
	}
}

func TestDeleteAsset_EmptyIDIsNoOp(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("DELETE should not be invoked when assetID is empty")
	}))
	defer srv.Close()
	c, _ := New(srv.URL, nil)
	if err := c.DeleteAsset(context.Background(), ""); err != nil {
		t.Errorf("DeleteAsset(\"\") = %v, want nil", err)
	}
}

func TestDeleteAsset_HappyPath(t *testing.T) {
	var gotMethod, gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.Path
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	c, _ := New(srv.URL, nil)
	if err := c.DeleteAsset(context.Background(), "550e8400-e29b-41d4-a716-446655440000"); err != nil {
		t.Errorf("DeleteAsset: %v", err)
	}
	if gotMethod != "DELETE" {
		t.Errorf("method = %q", gotMethod)
	}
	// Bare base (no path): the request path is the resource path itself.
	if gotPath != "/assets/550e8400-e29b-41d4-a716-446655440000" {
		t.Errorf("path = %q", gotPath)
	}
}

// TestDeleteAsset_PathRelativeToAPIBase is the regression guard for the
// doubled-/api bug: Comfy Cloud's base URL ends in /api, so the delete
// must resolve to a single /api/assets/{id}, not /api/api/assets/{id}
// (which 404s). Every other client method is bare-path for the same
// reason; DeleteAsset must match.
func TestDeleteAsset_PathRelativeToAPIBase(t *testing.T) {
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	c, err := NewWithOptions(srv.URL+"/api", Options{})
	if err != nil {
		t.Fatalf("NewWithOptions: %v", err)
	}
	if err := c.DeleteAsset(context.Background(), "ca499336-6e8e-4b05-9b85-4643eec8673a"); err != nil {
		t.Errorf("DeleteAsset: %v", err)
	}
	if gotPath != "/api/assets/ca499336-6e8e-4b05-9b85-4643eec8673a" {
		t.Errorf("path = %q, want /api/assets/<id> (no doubled /api)", gotPath)
	}
}

// TestImageRef_UnmarshalJSON_ParsesAssetID covers the Cloud asset-UUID
// probe added so output/temp cleanup can DELETE generated assets. The
// documented filename/type fields must survive; the asset id is probed
// under asset_id / id / uuid and stays empty on the self-hosted shape
// (no id field) — exactly the signal the cleanup path keys on to skip
// the DELETE.
func TestImageRef_UnmarshalJSON_ParsesAssetID(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"asset_id field", `{"filename":"o.png","subfolder":"","type":"output","asset_id":"a1"}`, "a1"},
		{"id field", `{"filename":"o.png","type":"output","id":"a2"}`, "a2"},
		{"uuid field", `{"filename":"o.png","type":"output","uuid":"a3"}`, "a3"},
		{"no id (self-hosted)", `{"filename":"o.png","subfolder":"","type":"output"}`, ""},
		{"empty id ignored", `{"filename":"o.png","type":"output","id":""}`, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var ref ImageRef
			if err := json.Unmarshal([]byte(tc.in), &ref); err != nil {
				t.Fatalf("unmarshal: %v", err)
			}
			if ref.AssetID != tc.want {
				t.Errorf("AssetID = %q, want %q", ref.AssetID, tc.want)
			}
			// Documented fields must still decode.
			if ref.Filename != "o.png" {
				t.Errorf("Filename = %q, want o.png", ref.Filename)
			}
			if ref.Type != "output" {
				t.Errorf("Type = %q, want output", ref.Type)
			}
		})
	}
}
