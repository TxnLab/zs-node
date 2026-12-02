/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

// Package tools defines the interface a node-side built-in tool
// implements, and a registry that maps hayai tool types to their
// implementations. The node's handler uses the registry to advertise
// tools on /v1/zs/details, rewrite incoming request bodies, and
// dispatch tool calls the LLM emits back against local executors.
package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"

	prototools "github.com/TxnLab/zerosignal/go/tools"
	"github.com/TxnLab/zs-node/internal/llm"
)

// Tool is a single built-in tool implementation. Type and Definition
// together drive the advertisement surface; Execute runs the tool and
// returns the string content the LLM will see as the tool-result
// message's content (chat) or function_call_output.output (responses).
//
// Implementations are expected to be goroutine-safe — the handler may
// execute multiple tool calls from the same iteration in parallel.
type Tool interface {
	Type() prototools.BuiltinToolType
	Definition() prototools.BuiltinToolDef
	Execute(ctx context.Context, args json.RawMessage) (result string, err error)
}

// ToolWithEffects is an optional capability a tool can implement to
// emit client-visible effects alongside its LLM-facing content. The
// node's tool loop type-asserts each tool for this interface and falls
// back to plain Execute when not implemented, so existing stub tools
// stay valid.
//
// The returned ToolEffect drives:
//   - response.output_text.annotation.added frames (streaming) or
//     message.content[0].annotations entries (non-streaming) — one per
//     CitationEffect.
//   - A zs_*_call marker item inside response.output[] (non-stream)
//     and a response.output_item.added/.done pair (streaming) — once
//     per CallItem.
//
// startCitationNumber is the 1-based number the tool should use for its
// FIRST citation when rendering an LLM-facing source list (e.g. "[5]
// Title — URL"). The tool loop threads a running count across all
// hayai-tool calls in one turn so multiple searches don't restart at
// [1] and confuse the model when it cites across them. Tools that
// don't render numbered source lists in their output may ignore it.
//
// The tool MUST NOT include raw queries or full result bodies in the
// CallItem — that's exactly the data hayai keeps node-internal.
type ToolWithEffects interface {
	Tool
	ExecuteWithEffects(ctx context.Context, args json.RawMessage, startCitationNumber int) (result string, effects prototools.ToolEffect, err error)
}

// ImageTool is the optional capability a built-in tool implements when it
// produces images by dispatching to the node's llm.ImageProvider
// (zs_image_generation / zs_image_edit). The tool stays a
// stateless singleton in the Registry; the per-request state it needs —
// the image backend, the operator-bound image model id, the per-call
// ceiling, and the remaining per-request budget — is threaded in via
// ImageToolDeps by the server's tool loop (executeBuiltinCalls), which
// type-asserts each tool for this interface before falling back to
// ToolWithEffects / Tool.
//
// ExecuteImage returns the same (content, effect) pair as
// ToolWithEffects plus the produced images as
// []prototools.ImageAttachment so the Responses tool loop can feed them
// back to the model as input_image content parts on the next iteration.
// content is the short JSON status string the model sees; the effect's
// CallItem is the rich image marker (with the b64 result) the client
// renders. Recoverable failures (bad args, provider error, exhausted
// budget) are returned as an error-string content + a failed marker +
// nil images + nil err, matching the websearch idiom — the model can
// observe and recover. A non-nil err is reserved for unexpected internal
// faults and is converted to a tool-error payload by the loop.
//
// The tool enforces the budget itself: when the requested n (clamped to
// deps.MaxN) exceeds deps.BudgetRemaining it returns the graceful
// exhausted-budget error string WITHOUT dispatching. The loop debits the
// budget by len(images) (actual produced) on return.
type ImageTool interface {
	Tool
	ExecuteImage(ctx context.Context, args json.RawMessage, deps ImageToolDeps) (result string, effect prototools.ToolEffect, images []prototools.ImageAttachment, used ImageToolUsage, err error)
}

// ImageToolUsage reports what the tool actually rendered, for billing.
//
// Sizes carries one canonical "WxH" per produced image, MEASURED off the bytes
// the backend returned (imagecommon.MeasuredSizes) and clamped to the
// operator's MaxSize — not the size the model asked for, and not the size the
// node resolved. Measuring is what keeps the price tied to the pixels actually
// delivered: a backend is free to ignore the size it was handed (xAI's edit
// endpoint did exactly that), and its resolution tiers need not be
// area-preserving across aspect ratios. When the bytes can't be decoded the
// entry falls back to the resolved size, so it is never empty-per-image and
// never zero.
//
// It is a slice, not a scalar, because n > 1 need not yield identical sizes;
// the tool loop bills Σ over the slice rather than count × one size.
//
// Quality is the resolved tier ("" / "low" / "medium" / "high" / ...); the edit
// tool has no quality knob and always reports "".
type ImageToolUsage struct {
	Sizes   []string
	Quality string
}

// ImageToolDeps carries the per-request state an ImageTool needs. The
// Registry holds none of this — executeBuiltinCalls builds it fresh per
// tool call from the Server's image provider + the admitted chat model's
// image_tools config + the request's remaining budget.
type ImageToolDeps struct {
	// Provider is the node's image backend — the same seam the dedicated
	// /v1/images/{generations,edits} routes use.
	Provider llm.ImageProvider
	// ImageModel is the operator-bound image model id the tool dispatches
	// into (chat model's image_tools.{generation,edit}.model). The LLM
	// never names it, so its id doesn't leak into prompts.
	ImageModel string
	// MaxN is the operator's per-call ceiling on n (defense-in-depth on
	// top of the proxy-sized budget). 0 means no per-call clamp.
	MaxN int
	// MaxSize / MaxQuality cap the size + quality the model may request. The
	// tool shrinks an over-cap request to MaxSize's area (keeping its aspect
	// ratio) and clamps quality down; the request still succeeds and the
	// reduction is surfaced in the tool note. Billing measures what the backend
	// returned, also bounded by MaxSize (see ImageToolUsage) — so the per-image
	// charge stays within the cap the reserve was sized against however the
	// backend behaves. Empty MaxSize ⇒ the 1024²-standard reference cap.
	MaxSize    string
	MaxQuality string
	// DefaultSize / DefaultQuality fill in the size/quality when the model omits
	// them (parity with the dedicated route). DefaultSize is additionally the
	// FLOOR — a smaller request is raised to its area, and a bare aspect ratio
	// is resolved at that area — so the model can't select a cheaper tier than
	// the operator serves. Empty ⇒ no default and no floor (the backend picks).
	// DefaultQuality is unused by the edit tool, which has no quality knob.
	// imagecommon.EffectiveSizeQuality applies all four in one place.
	DefaultSize    string
	DefaultQuality string
	// BudgetRemaining is how many images this request may still produce
	// for THIS tool across the whole loop. The tool refuses gracefully
	// when the (clamped) requested n exceeds it.
	BudgetRemaining int
	// SourceImage is the fallback source for zs_image_edit: the most
	// recent image already in the conversation (a `data:` URL or raw
	// base64), resolved by the tool loop from the request's input[]. When
	// the model calls the edit tool WITHOUT an `image` arg — which it must,
	// since it can't reproduce a prior image's base64 — the tool edits
	// this. Empty when there's no image in context. Unused by generation.
	SourceImage string
}

// Registry is the node-local collection of built-in tools that are
// currently enabled. The zero value is NOT ready for use — callers
// should use NewRegistry.
type Registry struct {
	tools map[prototools.BuiltinToolType]Tool
}

// NewRegistry returns an empty registry. Configured tools are added
// with Register during node startup.
func NewRegistry() *Registry {
	return &Registry{tools: map[prototools.BuiltinToolType]Tool{}}
}

// Register adds a tool to the registry. A second registration of the
// same type overwrites the first — typical flow is that main.go
// constructs tools once, so double-registration is a caller bug rather
// than a supported operation.
//
// Register panics when the tool's Definition().Name differs from
// string(Definition().Type) or its Type() differs from the definition's:
// SPEC §3d requires Name == string(Type) — the rewriter sets the upstream
// function name to Name and the response interceptor matches tool_calls by
// the hayai type set, so a mismatch silently orphans every call the model
// makes to this tool. All registration happens at node startup from
// compile-time definitions, so a panic is a fail-fast on a programmer
// error, never a runtime input.
func (r *Registry) Register(t Tool) {
	if t == nil {
		return
	}
	def := t.Definition()
	if def.Name != string(def.Type) {
		panic(fmt.Sprintf("tools: %q registered with Name %q — SPEC §3d requires Name == string(Type)", def.Type, def.Name))
	}
	if t.Type() != def.Type {
		panic(fmt.Sprintf("tools: Tool.Type() %q disagrees with Definition().Type %q", t.Type(), def.Type))
	}
	r.tools[t.Type()] = t
}

// Get looks up a tool by its hayai type. Returns ok=false when the
// type is not registered (either unknown, or explicitly disabled in
// config).
func (r *Registry) Get(t prototools.BuiltinToolType) (Tool, bool) {
	if r == nil {
		return nil, false
	}
	tool, ok := r.tools[t]
	return tool, ok
}

// Defs returns a map of type → definition suitable for passing to
// prototools.RewriteBuiltinToolsChat / RewriteBuiltinToolsResponses.
// Callers must not mutate the returned map.
func (r *Registry) Defs() map[prototools.BuiltinToolType]prototools.BuiltinToolDef {
	if r == nil {
		return nil
	}
	out := make(map[prototools.BuiltinToolType]prototools.BuiltinToolDef, len(r.tools))
	for k, v := range r.tools {
		out[k] = v.Definition()
	}
	return out
}

// List returns the full tool definitions in alphabetical order by type.
// It is the rewrite/dispatch surface (Defs feeds the rewriter); the
// type-only advertisement uses AdvertList instead.
func (r *Registry) List() []prototools.BuiltinToolDef {
	if r == nil {
		return nil
	}
	out := make([]prototools.BuiltinToolDef, 0, len(r.tools))
	for _, t := range r.tools {
		out = append(out, t.Definition())
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Type < out[j].Type })
	return out
}

// AdvertList returns the registered tools' type-only advertised form, in
// the same stable order as List, for /v1/zs/details. Only the bare
// `type` is published (SPEC §3d) — name/description/parameters stay
// node-internal — to keep the polled discovery payload small.
func (r *Registry) AdvertList() []prototools.BuiltinToolAdvert {
	if r == nil {
		return nil
	}
	defs := r.List()
	out := make([]prototools.BuiltinToolAdvert, len(defs))
	for i, d := range defs {
		out[i] = d.Advert()
	}
	return out
}

// Len returns the number of registered tools.
func (r *Registry) Len() int {
	if r == nil {
		return 0
	}
	return len(r.tools)
}
