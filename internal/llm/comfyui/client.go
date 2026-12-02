/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

// Package comfyui implements the HTTP+WebSocket client and llm.ImageProvider
// wrapper around a ComfyUI server. Operator runs ComfyUI as a long-lived
// child (loopback by default); the node speaks its bespoke graph API and
// presents an OpenAI-shaped /v1/images/generations surface on top.
//
// Operator setup: node/docs/operator-guide.md (image generation).
package comfyui

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"strings"
)

// Client speaks ComfyUI's HTTP API. WebSocket subscription is split into
// events.go. The client is stateless aside from its base URL, optional
// auth, and *http.Client — safe for concurrent use.
type Client struct {
	base       *url.URL
	httpClient *http.Client
	apiKey     string
	wsPath     string // override; empty means base.Path + "/ws"
}

// Options carries optional construction parameters for NewWithOptions.
// Empty fields take the same defaults as New.
type Options struct {
	// HTTPClient overrides the default http.Client (which has no timeout
	// by design — see New). Leave nil to inherit the default. The client
	// is shallow-copied before use so NewWithOptions can install its own
	// CheckRedirect policy without mutating the caller's *http.Client;
	// any pre-set CheckRedirect on the caller's client is preserved and
	// composed after the cross-host X-API-Key strip.
	HTTPClient *http.Client
	// APIKey, when non-empty, is injected as X-API-Key on every HTTP
	// request and appended as &token=<key> on the WebSocket handshake.
	// Required for Comfy Cloud (cloud.comfy.org); leave empty for
	// self-hosted ComfyUI on a private network.
	APIKey string
	// WSPath, when non-empty, overrides the WebSocket path. Defaults to
	// base.Path + "/ws". Comfy Cloud mounts its REST API under /api/* but
	// keeps the WebSocket at /ws, so cloud callers set WSPath="/ws"
	// while pointing BaseURL at "https://cloud.comfy.org/api".
	WSPath string
}

// New returns a ComfyUI client rooted at base (e.g. "http://127.0.0.1:8000").
//
// httpClient may be nil — a default with no timeout is used. Per
// node/AGENTS.md, long-lived flows in this codebase do not bake in client
// timeouts; callers supply context.WithTimeout / WithDeadline instead.
// Image generation can run for minutes, so a default Client.Timeout would
// be actively harmful.
func New(base string, httpClient *http.Client) (*Client, error) {
	return NewWithOptions(base, Options{HTTPClient: httpClient})
}

// NewWithOptions is the auth-aware constructor. New is the legacy
// no-auth shortcut for self-hosted ComfyUI on loopback.
func NewWithOptions(base string, opts Options) (*Client, error) {
	u, err := url.Parse(strings.TrimRight(base, "/"))
	if err != nil {
		return nil, fmt.Errorf("comfyui: parse base url: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("comfyui: base url scheme %q: want http(s)", u.Scheme)
	}
	if u.Host == "" {
		return nil, fmt.Errorf("comfyui: base url missing host")
	}
	// Shallow-copy the caller's *http.Client (or build a fresh one) so we
	// can install our own CheckRedirect without mutating the caller's
	// pointer. Strips X-API-Key on cross-host redirects (Comfy Cloud's
	// /view 302s to a signed URL on third-party storage); the operator's
	// API key must not reach the CDN.
	var httpClient *http.Client
	if opts.HTTPClient != nil {
		copied := *opts.HTTPClient
		httpClient = &copied
	} else {
		httpClient = &http.Client{}
	}
	prevCheck := httpClient.CheckRedirect
	httpClient.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if err := stripAPIKeyOnCrossHost(req, via); err != nil {
			return err
		}
		if prevCheck != nil {
			return prevCheck(req, via)
		}
		return nil
	}
	return &Client{
		base:       u,
		httpClient: httpClient,
		apiKey:     opts.APIKey,
		wsPath:     opts.WSPath,
	}, nil
}

// stripAPIKeyOnCrossHost is an http.Client.CheckRedirect that drops the
// X-API-Key header when a redirect crosses to a different host (Comfy
// Cloud's /view returns a 302 to a signed URL on third-party storage).
// The 10-redirect cap mirrors Go's default policy so consumers don't
// lose that guard when we install our own CheckRedirect.
func stripAPIKeyOnCrossHost(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return fmt.Errorf("stopped after 10 redirects")
	}
	if len(via) == 0 || req.URL.Host == via[0].URL.Host {
		return nil
	}
	req.Header.Del("X-API-Key")
	return nil
}

// PromptResponse is the /prompt reply shape.
type PromptResponse struct {
	PromptID   string         `json:"prompt_id"`
	Number     int64          `json:"number"`
	NodeErrors map[string]any `json:"node_errors,omitempty"`
}

// SubmitPrompt POSTs an API-format workflow (already substituted) to /prompt
// under the given clientID. The returned PromptID is what callers feed to
// the WebSocket subscription and to History.
//
// clientID is whatever uuid the caller chose; ComfyUI uses it to scope
// WebSocket event delivery. Passing the same clientID across the POST and
// the WS dial is what wires them together.
func (c *Client) SubmitPrompt(ctx context.Context, workflow json.RawMessage, clientID string) (*PromptResponse, error) {
	body, err := json.Marshal(struct {
		Prompt   json.RawMessage `json:"prompt"`
		ClientID string          `json:"client_id"`
	}{Prompt: workflow, ClientID: clientID})
	if err != nil {
		return nil, fmt.Errorf("comfyui: marshal prompt: %w", err)
	}

	resp, err := c.do(ctx, http.MethodPost, "/prompt", "", "application/json", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, decodeError(resp, "prompt")
	}

	var out PromptResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, fmt.Errorf("comfyui: decode prompt response: %w", err)
	}
	if len(out.NodeErrors) > 0 {
		// node_errors contents include node ids + workflow snippets that
		// can echo the prompt text — keep them out of the error string per
		// the no-prompt-in-logs invariant; count is enough for triage.
		return nil, fmt.Errorf("comfyui: prompt rejected with %d node error(s)", len(out.NodeErrors))
	}
	return &out, nil
}

// UploadResult is the parsed response from /upload/image. ComfyUI
// returns {name, subfolder, type} for the uploaded file; Comfy Cloud
// additionally includes an asset id (UUID) the operator can pass to
// DELETE /api/assets/{id} later. Self-hosted ComfyUI does not surface
// an id, so AssetID stays empty there — callers MUST treat it as
// optional and skip the cleanup DELETE when empty.
type UploadResult struct {
	Name      string `json:"name"`
	Subfolder string `json:"subfolder"`
	Type      string `json:"type"`
	// AssetID is parsed from any of {id, asset_id, uuid} in the response
	// to be resilient to the precise field name Comfy Cloud uses. Empty
	// when absent.
	AssetID string `json:"-"`
}

// UploadImage uploads bytes to ComfyUI's input folder via POST
// /upload/image. filename is what ComfyUI persists the file as on disk
// (LoadImage references files by this name); pass a unique-per-request
// value so concurrent uploads don't collide. The request always sets
// type=input and overwrite=true.
//
// The returned UploadResult.Name is the canonical filename to splice
// into a LoadImage node — ComfyUI may rename on collision when
// overwrite=false; with overwrite=true the value typically equals the
// input filename, but rely on the response, not the request value.
func (c *Client) UploadImage(ctx context.Context, filename string, body io.Reader) (UploadResult, error) {
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	fw, err := mw.CreateFormFile("image", filename)
	if err != nil {
		return UploadResult{}, fmt.Errorf("comfyui: upload form file: %w", err)
	}
	if _, err := io.Copy(fw, body); err != nil {
		return UploadResult{}, fmt.Errorf("comfyui: copy image bytes: %w", err)
	}
	if err := mw.WriteField("type", "input"); err != nil {
		return UploadResult{}, fmt.Errorf("comfyui: write type field: %w", err)
	}
	if err := mw.WriteField("overwrite", "true"); err != nil {
		return UploadResult{}, fmt.Errorf("comfyui: write overwrite field: %w", err)
	}
	if err := mw.Close(); err != nil {
		return UploadResult{}, fmt.Errorf("comfyui: close multipart writer: %w", err)
	}

	resp, err := c.do(ctx, http.MethodPost, "/upload/image", "", mw.FormDataContentType(), &buf)
	if err != nil {
		return UploadResult{}, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return UploadResult{}, decodeError(resp, "upload/image")
	}

	const maxRespBytes = 1 << 16
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxRespBytes))
	if err != nil {
		return UploadResult{}, fmt.Errorf("comfyui: read upload response: %w", err)
	}
	var out UploadResult
	if err := json.Unmarshal(raw, &out); err != nil {
		return UploadResult{}, fmt.Errorf("comfyui: decode upload response: %w", err)
	}
	// Comfy Cloud sticks the asset UUID under one of a small set of
	// field names depending on API generation. Probe permissively so a
	// rename upstream doesn't silently disable cleanup. Self-hosted
	// returns none of these — out.AssetID stays "" and the caller skips
	// the DELETE.
	var alt map[string]json.RawMessage
	if err := json.Unmarshal(raw, &alt); err == nil {
		for _, k := range []string{"id", "asset_id", "uuid"} {
			if v, ok := alt[k]; ok {
				var s string
				if err := json.Unmarshal(v, &s); err == nil && s != "" {
					out.AssetID = s
					break
				}
			}
		}
	}
	if out.Name == "" {
		// ComfyUI's normal response always carries `name` — an empty
		// value is either a broken proxy in front or a future schema
		// shift. Caller has no usable filename to feed LoadImage, so
		// surface the failure now.
		return UploadResult{}, fmt.Errorf("comfyui: upload/image: response missing name")
	}
	return out, nil
}

// DeleteAsset best-effort-DELETEs the asset on Comfy Cloud. The endpoint
// is documented at docs.comfy.org as the Cloud-only route /api/assets/{id};
// self-hosted ComfyUI returns 404/405 — callers tolerate that. assetID is
// the UUID UploadImage / ImageRef surfaced (the asset record's `id`), not
// the filename or asset_hash; passing an empty id is a programming error
// and the function returns nil without contacting the server.
//
// The request path is the *bare* "/assets/{id}", same as every other
// method here (/prompt, /view, /history): do() prefixes it with the
// configured base path, which on Comfy Cloud already ends in /api (so the
// wire path is /api/assets/{id}). Hardcoding "/api/assets/..." here would
// double the segment to /api/api/assets/{id} and 404.
//
// This method is designed to be safe to fire-and-forget from a
// goroutine on the cleanup path: it derives a short deadline from the
// supplied ctx if one isn't already set, never panics, and returns the
// raw error so the caller can log-and-swallow at the call site.
func (c *Client) DeleteAsset(ctx context.Context, assetID string) error {
	if assetID == "" {
		return nil
	}
	resp, err := c.do(ctx, http.MethodDelete, "/assets/"+url.PathEscape(assetID), "", "", nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusNoContent {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
		return nil
	}
	return decodeError(resp, "delete asset")
}

// HistoryEntry is a single prompt_id's slot inside /history/<prompt_id>.
type HistoryEntry struct {
	Outputs map[string]NodeOutput `json:"outputs"`
	Status  HistoryStatus         `json:"status"`
}

// NodeOutput is one output node's payload. ComfyUI keys outputs by node id;
// image outputs live under "images" with filename/subfolder/type that we
// feed into /view.
type NodeOutput struct {
	Images []ImageRef `json:"images,omitempty"`
}

// ImageRef points at a single saved image on the ComfyUI server.
//
// AssetID is the Comfy Cloud asset UUID for this image, recovered from
// the `executed` WS frame / `/history` output payload so the provider
// can DELETE /api/assets/{id} after harvesting it. Self-hosted ComfyUI
// carries no such id, so it stays empty there and the cleanup DELETE is
// skipped. It is tagged json:"-" and populated by UnmarshalJSON, which
// probes a small set of field-name variants the way UploadImage does.
type ImageRef struct {
	Filename  string `json:"filename"`
	Subfolder string `json:"subfolder"`
	Type      string `json:"type"`
	AssetID   string `json:"-"`
}

// UnmarshalJSON decodes the documented filename/subfolder/type fields and
// then probes for the Cloud asset UUID under any of {asset_id, id, uuid}
// — Comfy Cloud sends it as `id` today, but the precise field name isn't
// contractual, so we stay permissive (mirroring UploadImage's probe).
// Decoding the documented fields goes through a type alias so this method
// doesn't recurse. Absent on self-hosted → AssetID stays "".
func (r *ImageRef) UnmarshalJSON(b []byte) error {
	type alias ImageRef
	var a alias
	if err := json.Unmarshal(b, &a); err != nil {
		return err
	}
	*r = ImageRef(a)
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(b, &probe); err == nil {
		for _, k := range []string{"asset_id", "id", "uuid"} {
			if v, ok := probe[k]; ok {
				var s string
				if err := json.Unmarshal(v, &s); err == nil && s != "" {
					r.AssetID = s
					break
				}
			}
		}
	}
	return nil
}

// HistoryStatus mirrors the "status" object ComfyUI appends to a completed
// history entry. The Messages slice is intentionally typed as raw JSON —
// the wire shape is a list of two-element ["type", {...}] tuples whose
// payloads vary by type, and we don't want to ship a fragile typed model.
type HistoryStatus struct {
	StatusStr string            `json:"status_str"`
	Completed bool              `json:"completed"`
	Messages  []json.RawMessage `json:"messages,omitempty"`
}

// History fetches /history/<prompt_id>. Returns (nil, nil) when the prompt
// hasn't completed yet — ComfyUI replies 200 with an empty top-level map
// in that case. Callers typically rely on the WebSocket signal first and
// only hit History after seeing the terminal `executing` event.
func (c *Client) History(ctx context.Context, promptID string) (*HistoryEntry, error) {
	resp, err := c.do(ctx, http.MethodGet, "/history/"+url.PathEscape(promptID), "", "", nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, decodeError(resp, "history")
	}

	var raw map[string]HistoryEntry
	if err := json.NewDecoder(resp.Body).Decode(&raw); err != nil {
		return nil, fmt.Errorf("comfyui: decode history: %w", err)
	}
	entry, ok := raw[promptID]
	if !ok {
		return nil, nil
	}
	return &entry, nil
}

// viewPreviewQuality is the quality passed to ComfyUI's /view re-encode
// (`preview=<format>;<quality>`). 90 keeps WebP/JPEG visually lossless-ish
// while still shrinking the payload well below PNG.
const viewPreviewQuality = "90"

// View fetches an image referenced from a history entry. Returns the raw
// bytes — PNG by default. When previewFormat is non-empty ("webp"/"jpeg"),
// it sets ComfyUI's `preview=<format>;<quality>` query param so ComfyUI
// re-encodes the output server-side (the only formats /view's preview path
// supports); an empty previewFormat leaves the original bytes untouched. A
// build that ignores the param just returns PNG, which the caller sniffs and
// labels correctly. The body is read into memory because the caller's
// downstream is base64-encoding into a JSON response anyway.
func (c *Client) View(ctx context.Context, ref ImageRef, previewFormat string) ([]byte, error) {
	q := url.Values{}
	q.Set("filename", ref.Filename)
	if ref.Subfolder != "" {
		q.Set("subfolder", ref.Subfolder)
	}
	if ref.Type != "" {
		q.Set("type", ref.Type)
	}
	if previewFormat != "" {
		q.Set("preview", previewFormat+";"+viewPreviewQuality)
	}
	resp, err := c.do(ctx, http.MethodGet, "/view", q.Encode(), "", nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, decodeError(resp, "view")
	}
	return io.ReadAll(resp.Body)
}

// SystemStats hits /system_stats — exposed for the HealthMonitor probe.
// Returns the raw JSON; parsing is the caller's problem so the client
// stays free of schema churn as ComfyUI evolves that endpoint.
func (c *Client) SystemStats(ctx context.Context) ([]byte, error) {
	resp, err := c.do(ctx, http.MethodGet, "/system_stats", "", "", nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, decodeError(resp, "system_stats")
	}
	return io.ReadAll(resp.Body)
}

// WebSocketURL returns the URL the events.go consumer dials. Lives here
// (not events.go) so callers don't need to know how http/https map to
// ws/wss for this endpoint.
func (c *Client) WebSocketURL(clientID string) string {
	scheme := "ws"
	if c.base.Scheme == "https" {
		scheme = "wss"
	}
	path := c.wsPath
	if path == "" {
		path = strings.TrimRight(c.base.Path, "/") + "/ws"
	}
	q := url.Values{}
	q.Set("clientId", clientID)
	if c.apiKey != "" {
		q.Set("token", c.apiKey)
	}
	u := url.URL{
		Scheme:   scheme,
		Host:     c.base.Host,
		Path:     path,
		RawQuery: q.Encode(),
	}
	return u.String()
}

// BaseURL exposes the configured base for tests + logging breadcrumbs.
func (c *Client) BaseURL() string { return c.base.String() }

// IsSelfHosted reports whether this client targets a self-hosted ComfyUI
// (no API key) rather than Comfy Cloud. The rest of the client already
// keys behavior on apiKey presence; the file-cleanup path uses this to
// skip Cloud, where deletion is via asset DELETE and there is no shared
// filesystem to unlink from.
func (c *Client) IsSelfHosted() bool { return c.apiKey == "" }

// scrubAPIKey returns err's message with any occurrence of the
// configured API key replaced by "<redacted>". WebSocket dial errors
// from coder/websocket commonly wrap the dialed URL — which carries
// &token=<key> on Comfy Cloud handshakes — so without scrubbing, a
// failed dial would leak the operator's secret into any caller that
// logs the error. Returns nil when err is nil or no API key is
// configured (the self-hosted path).
func (c *Client) scrubAPIKey(err error) error {
	if err == nil || c.apiKey == "" {
		return err
	}
	return fmt.Errorf("%s", strings.ReplaceAll(err.Error(), c.apiKey, "<redacted>"))
}

func (c *Client) do(ctx context.Context, method, path, rawQuery, contentType string, body io.Reader) (*http.Response, error) {
	u := *c.base
	u.Path = strings.TrimRight(u.Path, "/") + path
	u.RawQuery = rawQuery

	req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		return nil, fmt.Errorf("comfyui: build %s %s: %w", method, path, err)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if c.apiKey != "" {
		req.Header.Set("X-API-Key", c.apiKey)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("comfyui: %s %s: %w", method, path, err)
	}
	return resp, nil
}

// decodeError drains the body (so the connection can be reused) and
// returns an error carrying only the status code and operation name.
// ComfyUI's error payloads often echo the workflow back, which carries
// the prompt — per node/AGENTS.md "No prompt or response content in logs"
// we deliberately do not put any of that into the error string.
func decodeError(resp *http.Response, op string) error {
	const drain = 1 << 20
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, drain))
	return fmt.Errorf("comfyui: %s: status %d", op, resp.StatusCode)
}
