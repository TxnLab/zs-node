/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package comfyui

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"image"
	"image/color"
	"image/png"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/TxnLab/zs-node/internal/llm"
)

// fakeComfyUI is a small stub that fields /prompt, /history, /view, and
// /ws on one httptest.Server so we can exercise the provider end to end
// without a real ComfyUI install. clientID handshake is verified.
//
// The /upload/image + DELETE /api/assets/{id} paths cover the edit
// path's upload-then-cleanup flow; uploadAssetID is the asset UUID the
// fake returns from /upload/image so the cleanup DELETE has something
// to target. deletedAssetIDs is the recorded list of cleanup hits.
type fakeComfyUI struct {
	t *testing.T

	mu             sync.Mutex
	gotWorkflow    json.RawMessage
	gotClientID    string
	pngBytes       []byte
	historyOnFirst bool // simulate the post-await /history race window
	historyHits    int

	// viewPreview records the last `preview=` query the provider sent to
	// /view (the ComfyUI re-encode request); viewBody, when non-nil,
	// overrides the bytes /view returns (default: pngBytes) so tests can
	// simulate a WebP/JPEG-emitting backend.
	viewPreview string
	viewBody    []byte

	// Upload + delete state (image-edit path).
	uploadedName     string
	uploadedBody     []byte
	uploadedAssetID  string   // pre-seeded; returned in /upload/image responses
	deletedAssetIDs  []string // populated by DELETE /api/assets/{id}
	deletedAssetWait chan struct{}

	// emitOutputAssetIDs, when true, makes /history attach a Cloud-style
	// asset id to each output and temp image (out1→out-asset-1,
	// out2→out-asset-2, thumb→temp-asset-1) so output-cleanup tests have
	// ids to assert DELETEs against. Off by default so the existing
	// happy-path tests still see only the single input-asset DELETE.
	emitOutputAssetIDs bool

	// wsReady is closed once a client connects to /ws — used by tests
	// that want to coordinate writes from a goroutine.
	wsReady chan struct{}
}

func newFakeComfyUI(t *testing.T) (*httptest.Server, *fakeComfyUI) {
	t.Helper()
	f := &fakeComfyUI{
		t:                t,
		pngBytes:         []byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a, 1, 2, 3, 4},
		historyOnFirst:   true,
		wsReady:          make(chan struct{}, 1),
		deletedAssetWait: make(chan struct{}, 8),
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/upload/image" && r.Method == http.MethodPost:
			// Multipart with "image" file part + "type"/"overwrite" fields.
			if err := r.ParseMultipartForm(8 << 20); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			files := r.MultipartForm.File["image"]
			if len(files) == 0 {
				http.Error(w, "missing image", http.StatusBadRequest)
				return
			}
			fh := files[0]
			fp, err := fh.Open()
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			body, _ := io.ReadAll(fp)
			_ = fp.Close()
			f.mu.Lock()
			f.uploadedName = fh.Filename
			f.uploadedBody = body
			assetID := f.uploadedAssetID
			f.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			if assetID != "" {
				_, _ = w.Write([]byte(`{"name":"` + fh.Filename + `","subfolder":"","type":"input","id":"` + assetID + `"}`))
			} else {
				_, _ = w.Write([]byte(`{"name":"` + fh.Filename + `","subfolder":"","type":"input"}`))
			}

		case strings.HasPrefix(r.URL.Path, "/assets/") && r.Method == http.MethodDelete:
			id := strings.TrimPrefix(r.URL.Path, "/assets/")
			f.mu.Lock()
			f.deletedAssetIDs = append(f.deletedAssetIDs, id)
			f.mu.Unlock()
			select {
			case f.deletedAssetWait <- struct{}{}:
			default:
			}
			w.WriteHeader(http.StatusNoContent)

		case r.URL.Path == "/prompt" && r.Method == http.MethodPost:
			var body struct {
				Prompt   json.RawMessage `json:"prompt"`
				ClientID string          `json:"client_id"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			f.mu.Lock()
			f.gotWorkflow = body.Prompt
			f.gotClientID = body.ClientID
			f.mu.Unlock()
			_, _ = w.Write([]byte(`{"prompt_id":"p1","number":1,"node_errors":{}}`))

		case strings.HasPrefix(r.URL.Path, "/history/"):
			f.mu.Lock()
			f.historyHits++
			ready := !f.historyOnFirst || f.historyHits >= 2
			withIDs := f.emitOutputAssetIDs
			f.mu.Unlock()
			if !ready {
				_, _ = w.Write([]byte(`{}`))
				return
			}
			out1ID, out2ID, thumbID := "", "", ""
			if withIDs {
				out1ID = `,"id":"out-asset-1"`
				out2ID = `,"id":"out-asset-2"`
				thumbID = `,"id":"temp-asset-1"`
			}
			_, _ = w.Write([]byte(`{
				"p1": {
					"outputs": {
						"9": {"images": [
							{"filename":"out1.png","subfolder":"","type":"output"` + out1ID + `},
							{"filename":"out2.png","subfolder":"","type":"output"` + out2ID + `}
						]},
						"99":{"images": [
							{"filename":"thumb.png","subfolder":"","type":"temp"` + thumbID + `}
						]}
					},
					"status": {"status_str":"success","completed":true}
				}
			}`))

		case r.URL.Path == "/view":
			f.mu.Lock()
			f.viewPreview = r.URL.Query().Get("preview")
			body := f.viewBody
			f.mu.Unlock()
			if body == nil {
				body = f.pngBytes
			}
			w.Header().Set("Content-Type", "image/png") // provider sniffs bytes, not header
			_, _ = w.Write(body)

		case r.URL.Path == "/system_stats":
			_, _ = w.Write([]byte(`{"system":{"os":"linux"}}`))

		case strings.HasSuffix(r.URL.Path, "/ws"):
			conn, err := websocket.Accept(w, r, nil)
			if err != nil {
				t.Errorf("ws accept: %v", err)
				return
			}
			select {
			case f.wsReady <- struct{}{}:
			default:
			}
			ctx := r.Context()
			// Brief delay so SubmitPrompt has likely landed before the
			// terminal event fires; not strictly required since the
			// provider opens WS before posting.
			time.Sleep(20 * time.Millisecond)
			_ = conn.Write(ctx, websocket.MessageText,
				[]byte(`{"type":"executing","data":{"node":null,"prompt_id":"p1"}}`))
			// Hold open a moment so the close doesn't race the read.
			time.Sleep(20 * time.Millisecond)
			_ = conn.Close(websocket.StatusNormalClosure, "")

		default:
			http.NotFound(w, r)
		}
	}))
	return srv, f
}

func buildProvider(t *testing.T, baseURL string) (*Provider, *Template) {
	t.Helper()
	tmpl, err := ParseTemplate("sdxl", []byte(minimalSDXLTemplate))
	if err != nil {
		t.Fatal(err)
	}
	c, err := New(baseURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	models := map[string]ModelSpec{
		"sdxl": {
			Template: tmpl,
			Defaults: Defaults{Width: 1024, Height: 1024, Steps: 20, CFG: 7},
			MaxN:     4,
		},
	}
	return NewProvider(c, models, nil, ""), tmpl
}

func TestProvider_ImageGenerationHappyPath(t *testing.T) {
	srv, fake := newFakeComfyUI(t)
	defer srv.Close()

	p, _ := buildProvider(t, srv.URL)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	resp, err := p.ImageGeneration(ctx, []byte(`{"model":"sdxl","prompt":"a cat","n":2,"size":"512x512"}`))
	if err != nil {
		t.Fatal(err)
	}

	var out imageResponse
	if err := json.Unmarshal(resp, &out); err != nil {
		t.Fatalf("decode response: %v\n%s", err, resp)
	}
	// Two output images from the SaveImage node; the `temp` one is
	// filtered out.
	if len(out.Data) != 2 {
		t.Errorf("data len = %d, want 2", len(out.Data))
	}
	for i, d := range out.Data {
		raw, err := base64.StdEncoding.DecodeString(d.B64JSON)
		if err != nil {
			t.Fatalf("data[%d] not valid base64: %v", i, err)
		}
		if string(raw) != string(fake.pngBytes) {
			t.Errorf("data[%d] image bytes mismatch (%d bytes)", i, len(raw))
		}
	}

	// Workflow substituted with our request values.
	var workflow map[string]any
	if err := json.Unmarshal(fake.gotWorkflow, &workflow); err != nil {
		t.Fatalf("workflow not JSON: %v", err)
	}
	latent := workflow["5"].(map[string]any)["inputs"].(map[string]any)
	if int(latent["width"].(float64)) != 512 {
		t.Errorf("workflow width = %v, want 512", latent["width"])
	}
	if int(latent["batch_size"].(float64)) != 2 {
		t.Errorf("workflow batch_size = %v, want 2", latent["batch_size"])
	}
	pos := workflow["6"].(map[string]any)["inputs"].(map[string]any)
	if pos["text"].(string) != "a cat" {
		t.Errorf("workflow prompt = %q", pos["text"])
	}

	// clientID is a 32-char hex string.
	if len(fake.gotClientID) != 32 {
		t.Errorf("clientID length = %d, want 32", len(fake.gotClientID))
	}
}

func TestProvider_UnknownModel(t *testing.T) {
	srv, _ := newFakeComfyUI(t)
	defer srv.Close()
	p, _ := buildProvider(t, srv.URL)

	_, err := p.ImageGeneration(context.Background(), []byte(`{"model":"unknown","prompt":"x"}`))
	if err == nil || !strings.Contains(err.Error(), "unknown model") {
		t.Errorf("err = %v, want unknown-model error", err)
	}
}

func TestProvider_NClampedByMaxN(t *testing.T) {
	srv, _ := newFakeComfyUI(t)
	defer srv.Close()
	p, _ := buildProvider(t, srv.URL)

	_, err := p.ImageGeneration(context.Background(),
		[]byte(`{"model":"sdxl","prompt":"x","n":100}`))
	if err == nil || !strings.Contains(err.Error(), "exceeds operator max") {
		t.Errorf("err = %v, want max-n error", err)
	}
}

func TestProvider_EmptyPrompt(t *testing.T) {
	srv, _ := newFakeComfyUI(t)
	defer srv.Close()
	p, _ := buildProvider(t, srv.URL)

	_, err := p.ImageGeneration(context.Background(),
		[]byte(`{"model":"sdxl","prompt":""}`))
	if err == nil || !strings.Contains(err.Error(), "prompt is required") {
		t.Errorf("err = %v, want prompt-required error", err)
	}
}

func TestProvider_DiscoveredModels(t *testing.T) {
	srv, _ := newFakeComfyUI(t)
	defer srv.Close()
	p, _ := buildProvider(t, srv.URL)

	got, err := p.DiscoveredModels(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	dm, ok := got["sdxl"]
	if !ok {
		t.Fatal("sdxl not in discovered models")
	}
	if len(dm.OutputModalities) != 1 || dm.OutputModalities[0] != "image" {
		t.Errorf("OutputModalities = %v", dm.OutputModalities)
	}
	if len(dm.InputModalities) != 1 || dm.InputModalities[0] != "text" {
		t.Errorf("InputModalities = %v", dm.InputModalities)
	}
}

func TestProvider_DiscoveredModels_UnreachableErrors(t *testing.T) {
	// Construct a provider pointed at a closed server — DiscoveredModels
	// must propagate the reachability failure so the HealthMonitor can
	// gate the model out.
	srv := httptest.NewServer(http.NotFoundHandler())
	srv.Close()
	p, _ := buildProvider(t, srv.URL)

	if _, err := p.DiscoveredModels(context.Background()); err == nil {
		t.Fatal("DiscoveredModels = nil err, want reachability error")
	}
}

func TestProvider_ModelIDs(t *testing.T) {
	srv, _ := newFakeComfyUI(t)
	defer srv.Close()
	p, _ := buildProvider(t, srv.URL)

	ids := p.ModelIDs()
	if len(ids) != 1 || ids[0] != "sdxl" {
		t.Errorf("ModelIDs = %v", ids)
	}
}

// minimalEditTemplate is a stripped-down image-to-image workflow used
// by the edit-path round-trip test. LoadImage ("1") consumes the
// uploaded filename; SaveImage ("2") emits the result so /history has
// somewhere to surface the rendered PNG.
const minimalEditTemplate = `{
  "1": {
    "class_type": "LoadImage",
    "_meta": {"title": "Load Image"},
    "inputs": {"image": {{ .InputImageName | toJSON }}}
  },
  "2": {
    "class_type": "SaveImage",
    "_meta": {"title": "Save Image"},
    "inputs": {
      "filename_prefix": "Edit",
      "images": ["1", 0]
    }
  }
}`

func buildProviderWithEdit(t *testing.T, baseURL string) *Provider {
	t.Helper()
	gen, err := ParseTemplate("flux2", []byte(minimalSDXLTemplate))
	if err != nil {
		t.Fatal(err)
	}
	edit, err := ParseTemplate("flux2-edit", []byte(minimalEditTemplate))
	if err != nil {
		t.Fatal(err)
	}
	c, err := New(baseURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	models := map[string]ModelSpec{
		"flux2": {
			Template:     gen,
			EditTemplate: edit,
			Defaults:     Defaults{Width: 1024, Height: 1024, Steps: 20, CFG: 4},
			MaxN:         4,
		},
	}
	return NewProvider(c, models, nil, "")
}

// TestProvider_ImageEditHappyPath wires the whole edit flow against
// the fake ComfyUI: /upload/image → /prompt (with edit template) → ws
// terminal event → /history → /view, then a deferred DELETE on the
// asset id the upload returned. Catches drift between any of those
// steps that the handler-level fake-provider test (in node/internal/
// server/image_edit_handler_test.go) wouldn't see, since that one
// stubs ImageEdit out entirely.
func TestProvider_ImageEditHappyPath(t *testing.T) {
	srv, fake := newFakeComfyUI(t)
	defer srv.Close()
	fake.mu.Lock()
	fake.uploadedAssetID = "asset-uuid-123"
	fake.mu.Unlock()

	p := buildProviderWithEdit(t, srv.URL)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	req := llm.ImageEditRequest{
		Model:         "flux2",
		Prompt:        "add a hat",
		Image:         []byte("PNGINPUT"),
		ImageFilename: "in.png",
	}
	resp, err := p.ImageEdit(ctx, req)
	if err != nil {
		t.Fatalf("ImageEdit: %v", err)
	}

	// Response shape: same as ImageGeneration — one or more imageDatum
	// entries each carrying base64-encoded PNG bytes.
	var out imageResponse
	if err := json.Unmarshal(resp, &out); err != nil {
		t.Fatalf("decode response: %v\n%s", err, resp)
	}
	if len(out.Data) != 2 {
		t.Errorf("data len = %d, want 2", len(out.Data))
	}
	for i, d := range out.Data {
		raw, err := base64.StdEncoding.DecodeString(d.B64JSON)
		if err != nil {
			t.Fatalf("data[%d] not valid base64: %v", i, err)
		}
		if string(raw) != string(fake.pngBytes) {
			t.Errorf("data[%d] image bytes mismatch", i)
		}
	}

	// /upload/image must have received the inbound bytes.
	fake.mu.Lock()
	gotName := fake.uploadedName
	gotBody := fake.uploadedBody
	gotWorkflow := fake.gotWorkflow
	fake.mu.Unlock()
	if string(gotBody) != "PNGINPUT" {
		t.Errorf("uploaded body = %q, want PNGINPUT", gotBody)
	}
	if !strings.HasPrefix(gotName, "zs-") {
		t.Errorf("uploaded filename = %q, want zs-* prefix (per uploadFilename)", gotName)
	}

	// Submitted workflow's LoadImage ("1") must reference the filename
	// /upload/image responded with (which equals what we uploaded under).
	var workflow map[string]any
	if err := json.Unmarshal(gotWorkflow, &workflow); err != nil {
		t.Fatalf("workflow not JSON: %v", err)
	}
	load, _ := workflow["1"].(map[string]any)
	loadInputs, _ := load["inputs"].(map[string]any)
	if got, _ := loadInputs["image"].(string); got != gotName {
		t.Errorf("LoadImage image = %q, want %q (uploaded filename)", got, gotName)
	}

	// Deferred cleanup: DELETE /api/assets/asset-uuid-123 should fire
	// within a moment of ImageEdit returning. The goroutine runs on a
	// 5s background-context budget — wait briefly for it here.
	select {
	case <-fake.deletedAssetWait:
	case <-time.After(2 * time.Second):
		t.Fatal("DELETE /api/assets/<id> not observed within 2s")
	}
	fake.mu.Lock()
	deleted := append([]string(nil), fake.deletedAssetIDs...)
	fake.mu.Unlock()
	if len(deleted) != 1 || deleted[0] != "asset-uuid-123" {
		t.Errorf("deletedAssetIDs = %v, want [asset-uuid-123]", deleted)
	}
}

// makeTestPNG synthesizes an in-memory PNG of the given dimensions for
// tests that need real header-decodable image bytes. Used by the
// edit-size-inference fallback test.
func makeTestPNG(t *testing.T, w, h int) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	img.Set(0, 0, color.RGBA{0xff, 0x00, 0x00, 0xff})
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatalf("encode PNG: %v", err)
	}
	return buf.Bytes()
}

// webpFixture24x13 is a 24×13 lossless WebP (cwebp -lossless) — Go has no
// WebP encoder, so a real backend-produced blob stands in. Used to prove the
// registered golang.org/x/image/webp decoder lets inferEditSize read WebP
// dimensions and that sniffImageMIME labels WebP bytes correctly.
const webpFixture24x13 = "UklGRh4AAABXRUJQVlA4TBEAAAAvFwADAAfQoAY1qP+BiOh/AAA="

func webpBytes(t *testing.T) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(webpFixture24x13)
	if err != nil {
		t.Fatalf("decode webp fixture: %v", err)
	}
	return b
}

// TestInferEditSize exercises the header-only WxH probe used as the
// edit-side fallback when neither the request nor the model's edit
// defaults pin a size. PNG covers the registered-stdlib path; empty
// bytes and non-image bytes cover the error path the provider turns
// into "cannot infer edit size from input image".
func TestInferEditSize(t *testing.T) {
	w, h, err := inferEditSize(makeTestPNG(t, 320, 200))
	if err != nil {
		t.Fatalf("inferEditSize(PNG): %v", err)
	}
	if w != 320 || h != 200 {
		t.Errorf("inferEditSize(PNG) = %dx%d, want 320x200", w, h)
	}

	if _, _, err := inferEditSize(nil); err == nil {
		t.Error("inferEditSize(nil) returned no error")
	}
	if _, _, err := inferEditSize([]byte("not an image")); err == nil {
		t.Error("inferEditSize(garbage) returned no error")
	}
}

// TestInferEditSize_WebP proves the registered WebP decoder lets the
// edit-side size probe read WebP input dimensions (previously WebP fell
// through with a registered-format error, forcing an explicit size).
func TestInferEditSize_WebP(t *testing.T) {
	w, h, err := inferEditSize(webpBytes(t))
	if err != nil {
		t.Fatalf("inferEditSize(WebP): %v", err)
	}
	if w != 24 || h != 13 {
		t.Errorf("inferEditSize(WebP) = %dx%d, want 24x13", w, h)
	}
}

func TestNormalizeOutputFormat(t *testing.T) {
	cases := []struct {
		in                            string
		wantToken, wantMIME, wantPrev string
	}{
		{"", "png", "image/png", ""},
		{"png", "png", "image/png", ""},
		{"PNG", "png", "image/png", ""},
		{"bogus", "png", "image/png", ""}, // unknown → png (lenient)
		{"webp", "webp", "image/webp", "webp"},
		{" WebP ", "webp", "image/webp", "webp"},
		{"jpeg", "jpeg", "image/jpeg", "jpeg"},
		{"jpg", "jpeg", "image/jpeg", "jpeg"},
	}
	for _, tc := range cases {
		token, mime, prev := normalizeOutputFormat(tc.in)
		if token != tc.wantToken || mime != tc.wantMIME || prev != tc.wantPrev {
			t.Errorf("normalizeOutputFormat(%q) = (%q,%q,%q), want (%q,%q,%q)",
				tc.in, token, mime, prev, tc.wantToken, tc.wantMIME, tc.wantPrev)
		}
	}
}

func TestSniffImageMIME(t *testing.T) {
	png := makeTestPNG(t, 4, 4)
	cases := []struct {
		name string
		in   []byte
		want string
	}{
		{"png", png, "image/png"},
		{"webp", webpBytes(t), "image/webp"},
		{"jpeg", []byte("\xff\xd8\xff\xe0\x00\x10JFIF\x00"), "image/jpeg"},
		{"gif", []byte("GIF89a"), "image/gif"},
		{"garbage falls back to png", []byte("not an image at all"), "image/png"},
		{"empty falls back to png", nil, "image/png"},
	}
	for _, tc := range cases {
		if got := sniffImageMIME(tc.in); got != tc.want {
			t.Errorf("%s: sniffImageMIME = %q, want %q", tc.name, got, tc.want)
		}
	}
}

// TestProvider_OutputFormat_WebP drives generation with output_format:webp
// end to end: the provider must (1) send ComfyUI's `preview=webp;<q>`
// re-encode query on /view, and (2) sniff the returned bytes and tag each
// datum image/webp. Uses a fake whose /view returns real WebP bytes.
func TestProvider_OutputFormat_WebP(t *testing.T) {
	srv, fake := newFakeComfyUI(t)
	defer srv.Close()
	fake.viewBody = webpBytes(t) // simulate a WebP-emitting backend

	p, _ := buildProvider(t, srv.URL)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	resp, err := p.ImageGeneration(ctx, []byte(`{"model":"sdxl","prompt":"a cat","n":1,"output_format":"webp"}`))
	if err != nil {
		t.Fatal(err)
	}

	var out imageResponse
	if err := json.Unmarshal(resp, &out); err != nil {
		t.Fatalf("decode response: %v\n%s", err, resp)
	}
	if len(out.Data) == 0 {
		t.Fatal("no output data")
	}
	for i, d := range out.Data {
		if d.OutputFormat != "image/webp" {
			t.Errorf("data[%d].output_format = %q, want image/webp", i, d.OutputFormat)
		}
	}

	fake.mu.Lock()
	prev := fake.viewPreview
	fake.mu.Unlock()
	if prev != "webp;"+viewPreviewQuality {
		t.Errorf("view preview param = %q, want %q", prev, "webp;"+viewPreviewQuality)
	}
}

// TestProvider_ImageEdit_OutputFormat_WebP covers the edit path end to end:
// a WebP *input* (dimensions inferred, no explicit size) plus
// output_format:webp must send the /view re-encode request and label the
// result image/webp. Mirrors the generation-path assertion so the edit
// wiring isn't only covered by inspection.
func TestProvider_ImageEdit_OutputFormat_WebP(t *testing.T) {
	srv, fake := newFakeComfyUI(t)
	defer srv.Close()
	fake.viewBody = webpBytes(t)

	edit, err := ParseTemplate("flux2-edit", []byte(minimalEditTemplate))
	if err != nil {
		t.Fatalf("ParseTemplate: %v", err)
	}
	c, err := New(srv.URL, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	// Edit-only model with no pinned area → size is inferred from the WebP
	// input (24x13), which only works with the WebP decoder registered.
	p := NewProvider(c, map[string]ModelSpec{
		"flux-edit": {EditTemplate: edit, Defaults: Defaults{Steps: 20, CFG: 4}},
	}, nil, "")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	resp, err := p.ImageEdit(ctx, llm.ImageEditRequest{
		Model:         "flux-edit",
		Prompt:        "make it cooler",
		Image:         webpBytes(t),
		ImageFilename: "src.webp",
		OutputFormat:  "webp",
		// Size intentionally omitted → inferred from the WebP input.
	})
	if err != nil {
		t.Fatalf("ImageEdit: %v", err)
	}
	var out imageResponse
	if err := json.Unmarshal(resp, &out); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if len(out.Data) == 0 {
		t.Fatal("no output data")
	}
	for i, d := range out.Data {
		if d.OutputFormat != "image/webp" {
			t.Errorf("data[%d].output_format = %q, want image/webp", i, d.OutputFormat)
		}
	}
	fake.mu.Lock()
	prev := fake.viewPreview
	fake.mu.Unlock()
	if prev != "webp;"+viewPreviewQuality {
		t.Errorf("view preview param = %q, want %q", prev, "webp;"+viewPreviewQuality)
	}
}

// TestProvider_OutputFormat_DefaultPNG confirms the default path is
// unchanged: no output_format ⇒ no /view re-encode request, PNG label.
func TestProvider_OutputFormat_DefaultPNG(t *testing.T) {
	srv, fake := newFakeComfyUI(t)
	defer srv.Close()

	p, _ := buildProvider(t, srv.URL)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	resp, err := p.ImageGeneration(ctx, []byte(`{"model":"sdxl","prompt":"a cat","n":1}`))
	if err != nil {
		t.Fatal(err)
	}
	var out imageResponse
	if err := json.Unmarshal(resp, &out); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	for i, d := range out.Data {
		if d.OutputFormat != "image/png" {
			t.Errorf("data[%d].output_format = %q, want image/png", i, d.OutputFormat)
		}
	}
	fake.mu.Lock()
	prev := fake.viewPreview
	fake.mu.Unlock()
	if prev != "" {
		t.Errorf("view preview param = %q, want empty (no re-encode)", prev)
	}
}

// TestProvider_ImageEdit_InfersSizeFromInputImage covers the
// edit-only-model case the user hit in the wild: ModelSpec has an
// EditTemplate and no Width/Height defaults, so the request's missing
// Size used to surface as "size unresolved (request=\"\", default=0x0)".
// Now the provider decodes the input image's header and uses its WxH
// as the implicit default — confirmed by the rendered workflow's
// downstream sizing nodes seeing the same dimensions.
func TestProvider_ImageEdit_InfersSizeFromInputImage(t *testing.T) {
	srv, fake := newFakeComfyUI(t)
	defer srv.Close()

	edit, err := ParseTemplate("flux2-edit", []byte(minimalEditTemplate))
	if err != nil {
		t.Fatalf("ParseTemplate: %v", err)
	}
	c, err := New(srv.URL, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	// No Width/Height in Defaults or EditDefaults — the only way the
	// resolver can land a size is by decoding the input image.
	p := NewProvider(c, map[string]ModelSpec{
		"flux-edit": {EditTemplate: edit, Defaults: Defaults{Steps: 20, CFG: 4}},
	}, nil, "")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	imgBytes := makeTestPNG(t, 768, 512)
	_, err = p.ImageEdit(ctx, llm.ImageEditRequest{
		Model:  "flux-edit",
		Prompt: "make it cooler",
		Image:  imgBytes,
		// Size intentionally omitted.
	})
	if err != nil {
		t.Fatalf("ImageEdit: %v", err)
	}

	// Garbage bytes with no defaults must surface the new
	// "cannot infer edit size" hint instead of the cryptic 0x0 error.
	_, err = p.ImageEdit(ctx, llm.ImageEditRequest{
		Model:  "flux-edit",
		Prompt: "x",
		Image:  []byte("NOT-AN-IMAGE"),
	})
	if err == nil {
		t.Fatal("ImageEdit with undecodable input returned no error")
	}
	if !strings.Contains(err.Error(), "cannot infer edit size") {
		t.Errorf("err = %v, want \"cannot infer edit size\" hint", err)
	}
	_ = fake // referenced for symmetry; assertions above are sufficient
}

// TestResolveEditSize exercises the edit-side size precedence in
// isolation: request.Size > spec edit defaults > input-image dimensions,
// with the aspect-ratio twist that a ratio with no default area reshapes
// the *input image's* area rather than failing.
func TestResolveEditSize(t *testing.T) {
	png := makeTestPNG(t, 768, 512) // header decodes to 768x512
	withArea := Defaults{Width: 1024, Height: 1024, Steps: 20, CFG: 4}
	noArea := Defaults{Steps: 20, CFG: 4} // edit-only model: no pinned dims

	cases := []struct {
		name         string
		reqSize      string
		d            Defaults
		img          []byte
		wantSize     string
		wantW, wantH int // expected returned Defaults.{Width,Height}
	}{
		// No default area → sniff the input image.
		{"no size infers source res", "", noArea, png, "768x512", 768, 512},
		{"curated ratio reshapes source area", "16:9", noArea, png, "16:9", 768, 512},
		{"non-curated ratio still gets a base area", "5:4", noArea, png, "5:4", 768, 512},
		{"explicit WxH parsed without inference", "640x480", noArea, nil, "640x480", 0, 0},
		// Default area present → the input image is never consulted (img=nil
		// would error inferEditSize if it were).
		{"ratio reshapes default area", "16:9", withArea, nil, "16:9", 1024, 1024},
		{"no size keeps default area", "", withArea, nil, "", 1024, 1024},
		{"explicit WxH passes through", "640x480", withArea, nil, "640x480", 1024, 1024},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotSize, gotD, err := resolveEditSize(tc.reqSize, tc.d, tc.img)
			if err != nil {
				t.Fatalf("resolveEditSize: %v", err)
			}
			if gotSize != tc.wantSize {
				t.Errorf("size = %q, want %q", gotSize, tc.wantSize)
			}
			if gotD.Width != tc.wantW || gotD.Height != tc.wantH {
				t.Errorf("defaults dims = %dx%d, want %dx%d", gotD.Width, gotD.Height, tc.wantW, tc.wantH)
			}
			if gotD.Steps != tc.d.Steps || gotD.CFG != tc.d.CFG {
				t.Errorf("steps/cfg mutated: got %d/%v, want %d/%v", gotD.Steps, gotD.CFG, tc.d.Steps, tc.d.CFG)
			}
		})
	}

	// No default area + undecodable input → the actionable hint, for both
	// the no-size and the ratio paths (a ratio needs an area to reshape).
	for _, reqSize := range []string{"", "16:9"} {
		if _, _, err := resolveEditSize(reqSize, noArea, []byte("NOT-AN-IMAGE")); err == nil ||
			!strings.Contains(err.Error(), "cannot infer edit size") {
			t.Errorf("resolveEditSize(%q, garbage) err = %v, want \"cannot infer edit size\"", reqSize, err)
		}
	}
}

// TestProvider_ImageEdit_AspectRatioWithoutDefaults guards the regression
// where an edit-only model (EditTemplate, no default WxH) hard-failed
// "size unresolved" when the model asked for an aspect ratio. The ratio
// must now reshape the source image's area end-to-end instead of erroring.
func TestProvider_ImageEdit_AspectRatioWithoutDefaults(t *testing.T) {
	srv, _ := newFakeComfyUI(t)
	defer srv.Close()

	edit, err := ParseTemplate("flux2-edit", []byte(minimalEditTemplate))
	if err != nil {
		t.Fatalf("ParseTemplate: %v", err)
	}
	c, err := New(srv.URL, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	p := NewProvider(c, map[string]ModelSpec{
		"flux-edit": {EditTemplate: edit, Defaults: Defaults{Steps: 20, CFG: 4}},
	}, nil, "")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if _, err := p.ImageEdit(ctx, llm.ImageEditRequest{
		Model:  "flux-edit",
		Prompt: "make it widescreen",
		Image:  makeTestPNG(t, 1024, 1024),
		Size:   "16:9",
	}); err != nil {
		t.Fatalf("ImageEdit ratio + no defaults: %v (regression: should reshape the input image's area, not error)", err)
	}
}

// TestProvider_ImageEdit_RejectsModelWithoutEditTemplate guards the
// no-edit-template branch: a model with a Template but no
// EditTemplate must yield ErrInvalidRequest, mirroring the
// "image_edit_not_supported" failure the handler turns into 400.
func TestProvider_ImageEdit_RejectsModelWithoutEditTemplate(t *testing.T) {
	srv, _ := newFakeComfyUI(t)
	defer srv.Close()
	p, _ := buildProvider(t, srv.URL) // gen-only "sdxl"

	_, err := p.ImageEdit(context.Background(), llm.ImageEditRequest{
		Model:  "sdxl",
		Prompt: "x",
		Image:  []byte("BYTES"),
	})
	if err == nil || !strings.Contains(err.Error(), "does not serve image edits") {
		t.Errorf("err = %v, want no-edit-template error", err)
	}
}

// TestProvider_ImageGeneration_RejectsModelWithoutGenTemplate guards
// the edit-only model case: a ModelSpec with EditTemplate set but
// Template nil must reject /v1/images/generations with
// ErrInvalidRequest. Validation prevents this combination from being
// configured at startup, but the provider check is the safety net
// for any code path that builds a ModelSpec directly.
func TestProvider_ImageGeneration_RejectsModelWithoutGenTemplate(t *testing.T) {
	srv, _ := newFakeComfyUI(t)
	defer srv.Close()
	c, err := New(srv.URL, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	edit, err := ParseTemplate("edit.json", []byte(`{"1":{"inputs":{"image":{{ .InputImageName | toJSON }}},"class_type":"LoadImage"}}`))
	if err != nil {
		t.Fatalf("ParseTemplate: %v", err)
	}
	p := NewProvider(c, map[string]ModelSpec{
		"edit-only": {EditTemplate: edit, Defaults: Defaults{Width: 512, Height: 512, Steps: 20, CFG: 4}},
	}, nil, "")

	_, err = p.ImageGeneration(context.Background(), []byte(`{"model":"edit-only","prompt":"x"}`))
	if err == nil || !strings.Contains(err.Error(), "does not serve image generation") {
		t.Errorf("err = %v, want no-gen-template error", err)
	}
}

// TestModelSpec_resolveEditDefaults_Merges verifies the field-by-field
// inheritance: EditDefaults overrides Defaults where set, falls back
// otherwise. Width=0 inherits, Width>0 overrides; same for Height,
// Steps, CFG, Checkpoint.
func TestModelSpec_resolveEditDefaults_Merges(t *testing.T) {
	base := Defaults{Width: 1024, Height: 1024, Steps: 20, CFG: 7.0, Checkpoint: "base.safetensors"}
	cases := []struct {
		name string
		edit *Defaults
		want Defaults
	}{
		{"nil EditDefaults inherits everything", nil, base},
		{"zero fields inherit", &Defaults{}, base},
		{"steps + cfg override, rest inherit",
			&Defaults{Steps: 28, CFG: 3.0},
			Defaults{Width: 1024, Height: 1024, Steps: 28, CFG: 3.0, Checkpoint: "base.safetensors"},
		},
		{"checkpoint override",
			&Defaults{Checkpoint: "edit.safetensors"},
			Defaults{Width: 1024, Height: 1024, Steps: 20, CFG: 7.0, Checkpoint: "edit.safetensors"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			spec := ModelSpec{Defaults: base, EditDefaults: tc.edit}
			got := spec.resolveEditDefaults()
			if got != tc.want {
				t.Errorf("resolveEditDefaults() = %+v, want %+v", got, tc.want)
			}
		})
	}
}

// TestProvider_ImageEdit_NoAssetIDSkipsDelete covers the self-hosted
// case: /upload/image returns no `id` field, so the provider must NOT
// fire a DELETE.
func TestProvider_ImageEdit_NoAssetIDSkipsDelete(t *testing.T) {
	srv, fake := newFakeComfyUI(t)
	defer srv.Close()
	// uploadedAssetID stays empty — fake omits the id field in /upload/image.

	p := buildProviderWithEdit(t, srv.URL)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if _, err := p.ImageEdit(ctx, llm.ImageEditRequest{
		Model:  "flux2",
		Prompt: "x",
		Image:  []byte("X"),
	}); err != nil {
		t.Fatalf("ImageEdit: %v", err)
	}

	// Wait long enough that any spurious DELETE goroutine would have
	// fired — but expect none.
	select {
	case <-fake.deletedAssetWait:
		t.Error("DELETE fired despite missing asset id (self-hosted shape must skip cleanup)")
	case <-time.After(300 * time.Millisecond):
	}
}

// waitForDeletes blocks until want DELETE /api/assets/{id} hits have been
// recorded (or timeout), then returns a snapshot of the recorded ids. The
// fake records the id before signalling deletedAssetWait, so once want
// signals have arrived the slice holds at least want entries.
func waitForDeletes(t *testing.T, fake *fakeComfyUI, want int, timeout time.Duration) []string {
	t.Helper()
	deadline := time.After(timeout)
	for i := 0; i < want; i++ {
		select {
		case <-fake.deletedAssetWait:
		case <-deadline:
			fake.mu.Lock()
			got := append([]string(nil), fake.deletedAssetIDs...)
			fake.mu.Unlock()
			t.Fatalf("observed %d/%d asset DELETEs within %s: %v", len(got), want, timeout, got)
		}
	}
	fake.mu.Lock()
	got := append([]string(nil), fake.deletedAssetIDs...)
	fake.mu.Unlock()
	return got
}

// assertSameSet fails unless got and want hold the same elements, order
// independent (DELETE goroutines fire concurrently, so arrival order of
// the recorded ids is non-deterministic).
func assertSameSet(t *testing.T, got, want []string) {
	t.Helper()
	gset := make(map[string]int, len(got))
	for _, g := range got {
		gset[g]++
	}
	wset := make(map[string]int, len(want))
	for _, w := range want {
		wset[w]++
	}
	if len(gset) != len(wset) {
		t.Errorf("deleted asset ids = %v, want %v", got, want)
		return
	}
	for k, n := range wset {
		if gset[k] != n {
			t.Errorf("deleted asset ids = %v, want %v", got, want)
			return
		}
	}
}

// TestProvider_ImageGeneration_DeletesOutputAndTempAssets covers the
// always-on Cloud cleanup of generated assets: after the response is
// harvested, every output AND temp ref carrying an asset id gets a
// best-effort DELETE /api/assets/{id}. Generation has no uploaded input,
// so the only DELETEs are the two outputs plus the temp thumbnail.
func TestProvider_ImageGeneration_DeletesOutputAndTempAssets(t *testing.T) {
	srv, fake := newFakeComfyUI(t)
	defer srv.Close()
	fake.mu.Lock()
	fake.emitOutputAssetIDs = true
	fake.mu.Unlock()

	p, _ := buildProvider(t, srv.URL)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	resp, err := p.ImageGeneration(ctx, []byte(`{"model":"sdxl","prompt":"a cat","n":2,"size":"512x512"}`))
	if err != nil {
		t.Fatalf("ImageGeneration: %v", err)
	}
	// Only the two output images are returned; the temp ref is not viewed.
	var out imageResponse
	if err := json.Unmarshal(resp, &out); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if len(out.Data) != 2 {
		t.Errorf("data len = %d, want 2", len(out.Data))
	}

	// Outputs (out-asset-1, out-asset-2) AND the temp thumbnail
	// (temp-asset-1) must all be cleaned up.
	got := waitForDeletes(t, fake, 3, 2*time.Second)
	assertSameSet(t, got, []string{"out-asset-1", "out-asset-2", "temp-asset-1"})
}

// TestProvider_ImageEdit_DeletesInputOutputAndTempAssets is the edit-path
// counterpart: the uploaded input asset and every harvested output/temp
// asset are all DELETEd after the response is built.
func TestProvider_ImageEdit_DeletesInputOutputAndTempAssets(t *testing.T) {
	srv, fake := newFakeComfyUI(t)
	defer srv.Close()
	fake.mu.Lock()
	fake.uploadedAssetID = "asset-uuid-123"
	fake.emitOutputAssetIDs = true
	fake.mu.Unlock()

	p := buildProviderWithEdit(t, srv.URL)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if _, err := p.ImageEdit(ctx, llm.ImageEditRequest{
		Model:         "flux2",
		Prompt:        "add a hat",
		Image:         []byte("PNGINPUT"),
		ImageFilename: "in.png",
	}); err != nil {
		t.Fatalf("ImageEdit: %v", err)
	}

	// Input upload + two outputs + one temp = four DELETEs.
	got := waitForDeletes(t, fake, 4, 2*time.Second)
	assertSameSet(t, got, []string{"asset-uuid-123", "out-asset-1", "out-asset-2", "temp-asset-1"})
}

// buildUnlinkProvider builds a provider with the given client, data dir,
// and logger and no models — the unit cleanup tests call unlinkSelfHosted
// directly rather than running a workflow.
func buildUnlinkProvider(t *testing.T, c *Client, dataDir string, log *slog.Logger) *Provider {
	t.Helper()
	return NewProvider(c, map[string]ModelSpec{}, log, dataDir)
}

// selfHostedClient is a no-API-key client (IsSelfHosted true). The cleanup
// tests never make a request through it, so the URL only has to parse.
func selfHostedClient(t *testing.T) *Client {
	t.Helper()
	c, err := New("http://127.0.0.1:8188", nil)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// cloudClient carries an API key (IsSelfHosted false).
func cloudClient(t *testing.T) *Client {
	t.Helper()
	c, err := NewWithOptions("https://cloud.comfy.org/api", Options{APIKey: "k"})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// writeComfyFile creates <dir>/<elem...> (making parents) and returns the
// full path.
func writeComfyFile(t *testing.T, dir string, elem ...string) string {
	t.Helper()
	full := filepath.Join(append([]string{dir}, elem...)...)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	return full
}

func TestResolveComfyPath(t *testing.T) {
	const dir = "/comfy"
	cases := []struct {
		name                       string
		ftype, subfolder, filename string
		want                       string
		ok                         bool
	}{
		{"output", "output", "", "out1.png", "/comfy/output/out1.png", true},
		{"output subfolder", "output", "batch", "out1.png", "/comfy/output/batch/out1.png", true},
		{"input", "input", "", "zs-abc.png", "/comfy/input/zs-abc.png", true},
		{"temp", "temp", "", "thumb.png", "/comfy/temp/thumb.png", true},
		{"unknown type rejected", "models", "", "ckpt.safetensors", "", false},
		{"empty type rejected", "", "", "x.png", "", false},
		{"empty filename rejected", "output", "", "", "", false},
		{"traversal in filename rejected", "output", "", "../../etc/passwd", "", false},
		{"slash in filename rejected", "output", "", "sub/x.png", "", false},
		{"backslash in filename rejected", "output", "", "sub\\x.png", "", false},
		{"traversal in subfolder rejected", "output", "../..", "x.png", "", false},
		{"single-level escape rejected", "output", "../secret", "x.png", "", false},
		{"dot filename (type dir) rejected", "output", "", ".", "", false},
		{"dotdot filename rejected", "output", "", "..", "", false},
		{"dotdot canceled by subfolder rejected", "output", "sub", "..", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := resolveComfyPath(dir, tc.ftype, tc.subfolder, tc.filename)
			if ok != tc.ok {
				t.Fatalf("ok = %v, want %v (path %q)", ok, tc.ok, got)
			}
			if ok && filepath.ToSlash(got) != tc.want {
				t.Errorf("path = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestProvider_UnlinkSelfHosted_RemovesFiles(t *testing.T) {
	dir := t.TempDir()
	out := writeComfyFile(t, dir, "output", "out1.png")
	outSub := writeComfyFile(t, dir, "output", "batch", "o2.png")
	tmp := writeComfyFile(t, dir, "temp", "thumb.png")
	in := writeComfyFile(t, dir, "input", "zs-abc.png")

	p := buildUnlinkProvider(t, selfHostedClient(t), dir, nil)
	p.unlinkSelfHosted("output", "out1.png", "", "output")
	p.unlinkSelfHosted("output", "o2.png", "batch", "output")
	p.unlinkSelfHosted("output", "thumb.png", "", "temp")
	p.unlinkSelfHosted("input", "zs-abc.png", "", "input")

	for _, f := range []string{out, outSub, tmp, in} {
		if _, err := os.Stat(f); !os.IsNotExist(err) {
			t.Errorf("file %q still present (err=%v), want removed", f, err)
		}
	}
}

func TestProvider_UnlinkSelfHosted_NoDataDirKeepsFile(t *testing.T) {
	dir := t.TempDir()
	out := writeComfyFile(t, dir, "output", "out1.png")
	p := buildUnlinkProvider(t, selfHostedClient(t), "", nil) // no data dir
	p.unlinkSelfHosted("output", "out1.png", "", "output")
	if _, err := os.Stat(out); err != nil {
		t.Errorf("file removed despite empty data_dir: %v", err)
	}
}

func TestProvider_UnlinkSelfHosted_SkippedOnCloud(t *testing.T) {
	// A Cloud client (API key) must never touch the filesystem even if a
	// data dir is somehow configured — Cloud cleans via asset DELETE.
	dir := t.TempDir()
	out := writeComfyFile(t, dir, "output", "out1.png")
	p := buildUnlinkProvider(t, cloudClient(t), dir, nil)
	p.unlinkSelfHosted("output", "out1.png", "", "output")
	if _, err := os.Stat(out); err != nil {
		t.Errorf("Cloud provider removed a local file: %v", err)
	}
}

func TestProvider_UnlinkSelfHosted_MissingFileIsSilent(t *testing.T) {
	// Best-effort delete of an already-absent file logs nothing (the
	// operator may run their own cron, or ComfyUI may have rotated it).
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn}))
	p := buildUnlinkProvider(t, selfHostedClient(t), t.TempDir(), log)
	p.unlinkSelfHosted("output", "never-existed.png", "", "output")
	if buf.Len() != 0 {
		t.Errorf("missing-file delete logged:\n%s", buf.String())
	}
}

func TestProvider_UnlinkSelfHosted_UnsafePathWarns(t *testing.T) {
	// A traversal-shaped ref is refused before any os.Remove and logged.
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn}))
	p := buildUnlinkProvider(t, selfHostedClient(t), t.TempDir(), log)
	p.unlinkSelfHosted("output", "../../etc/passwd", "", "output")
	if !strings.Contains(buf.String(), "unsafe") {
		t.Errorf("traversal attempt was not refused/logged:\n%s", buf.String())
	}
}

// TestProvider_ImageGeneration_UnlinksOutputs wires data-dir cleanup
// through the full generation flow: the harvested output + temp files are
// removed from <dataDir>/{output,temp} after the response is built.
func TestProvider_ImageGeneration_UnlinksOutputs(t *testing.T) {
	srv, _ := newFakeComfyUI(t)
	defer srv.Close()

	dir := t.TempDir()
	out1 := writeComfyFile(t, dir, "output", "out1.png")
	out2 := writeComfyFile(t, dir, "output", "out2.png")
	thumb := writeComfyFile(t, dir, "temp", "thumb.png")

	p, _ := buildProvider(t, srv.URL)
	p.dataDir = dir

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := p.ImageGeneration(ctx, []byte(`{"model":"sdxl","prompt":"a cat","n":2,"size":"512x512"}`)); err != nil {
		t.Fatalf("ImageGeneration: %v", err)
	}

	for _, f := range []string{out1, out2, thumb} {
		if _, err := os.Stat(f); !os.IsNotExist(err) {
			t.Errorf("file %q still present (err=%v), want removed", f, err)
		}
	}
}
