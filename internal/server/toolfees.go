/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: FSL-1.1-ALv2
 */

package server

import (
	"encoding/json"
	"log/slog"

	"github.com/TxnLab/zerosignal/go/inject"
)

// Per-call tool-fee metering (SPEC.md "Per-call tool pricing"). The node bills a
// per-call fee for (a) vendor server-side tools the upstream executed and billed
// the operator for (web_search, x_search, ...) and (b) the node's own zs_
// built-ins the operator opted into charging for. Counts accumulate on
// requestContext across the request; buildReceipt prices them via
// toolFeeMicroUSDC into the ExtraMicroUSDC surcharge, clamped to BaseMax.

// meterVendorToolCalls extracts the vendor server-side tool-call counts from one
// completed upstream response and adds them to rc.vendorToolCounts. respOrFrame
// is raw upstream JSON: a non-stream body carries top-level `usage` + `output[]`;
// a /v1/responses terminal SSE event nests them under `response`; a chat usage
// chunk carries `usage`. Structured-usage dialects (xAI
// server_side_tool_usage_details, Anthropic server_tool_use) meter from `usage`
// alone, so streaming works from the terminal frame; OpenAI-style output-item
// counting needs `output[]`, present on a non-stream body. No-op when vendor
// pricing is inactive or nothing was found. Call it once per upstream response
// so multi-iteration loops sum correctly without double-counting.
func (s *Server) meterVendorToolCalls(rc *requestContext, respOrFrame []byte) {
	if rc == nil || !rc.toolPricing.VendorActive {
		return
	}
	usage, output := extractUsageAndOutput(respOrFrame)
	if len(usage) == 0 && len(output) == 0 {
		return
	}
	counts := inject.CountServerSideToolCalls(rc.toolPricing.Dialect, usage, output)
	if len(counts) == 0 {
		return
	}
	if rc.vendorToolCounts == nil {
		rc.vendorToolCounts = make(map[string]int, len(counts))
	}
	for name, n := range counts {
		rc.vendorToolCounts[name] += n
	}
}

// recordZsToolCall records one execution of a priced node zs_ built-in (keyed by
// its zs_ type string) so buildReceipt can bill it. The node counts its own
// executions directly — it runs each zs_ tool itself — so no usage parsing is
// involved. Free (unpriced) zs_ tools are recorded too; toolFeeMicroUSDC prices
// only the ones with a configured rate, so the count is harmless when free.
func (rc *requestContext) recordZsToolCall(zsType string) {
	if zsType == "" {
		return
	}
	if rc.zsToolCounts == nil {
		rc.zsToolCounts = make(map[string]int, 4)
	}
	rc.zsToolCounts[zsType]++
}

// extractUsageAndOutput pulls the `usage` object and `output[]` array from an
// upstream response in any of its shapes: a non-stream chat/responses body
// (top-level), a /v1/responses terminal SSE event (nested under `response`), or
// a chat usage chunk (top-level `usage`, no output). Either return may be nil.
func extractUsageAndOutput(b []byte) (usage json.RawMessage, output []json.RawMessage) {
	if len(b) == 0 {
		return nil, nil
	}
	var top struct {
		Usage    json.RawMessage   `json:"usage"`
		Output   []json.RawMessage `json:"output"`
		Response *struct {
			Usage  json.RawMessage   `json:"usage"`
			Output []json.RawMessage `json:"output"`
		} `json:"response"`
	}
	if err := json.Unmarshal(b, &top); err != nil {
		return nil, nil
	}
	if top.Response != nil && (len(top.Response.Usage) > 0 || len(top.Response.Output) > 0) {
		return top.Response.Usage, top.Response.Output
	}
	return top.Usage, top.Output
}

// toolFeeMicroUSDC sums the per-call fees for the vendor server-side tool calls
// and priced node zs_ built-in calls this request ran, from the accumulated
// counts and the resolved rate table. Zero when no priced tool ran (so the
// no-tool-pricing path bills byte-identically to before).
func (s *Server) toolFeeMicroUSDC(rc *requestContext) uint64 {
	var fee uint64
	for name, n := range rc.vendorToolCounts {
		if n <= 0 {
			continue
		}
		if rate, ok := rc.toolPricing.VendorRate(name); ok {
			fee = satAddFee(fee, rate, n)
		}
	}
	for name, n := range rc.zsToolCounts {
		if n <= 0 {
			continue
		}
		if rate, ok := rc.toolPricing.ZsRate(name); ok {
			fee = satAddFee(fee, rate, n)
		}
	}
	return fee
}

const (
	// strippedToolWarnCap bounds how many distinct names warnStrippedVendorTools
	// remembers. The names come from caller-supplied tools[].type, so the dedupe
	// map must not grow without bound. On overflow the map RESETS rather than
	// freezing: a caller can send hundreds of junk tool types in one request, and
	// a frozen map would let that mute the operator's diagnostic permanently —
	// the opposite of what this warning exists for.
	strippedToolWarnCap = 256
	// strippedToolWarnPerCall bounds how many new names a SINGLE request may
	// introduce, so one junk-laden body can't churn the whole cap by itself.
	strippedToolWarnPerCall = 8
)

// warnStrippedVendorTools emits a one-shot WARN naming each tool the pricing
// sanitizer removed from a request, deduped per name for the process lifetime.
// Without it the strip is silent, and an operator whose caller reports a missing
// tool has nothing to grep for. The remedy depends on WHY it went — telling an
// operator to price a tool they already priced, or to price a top-level search
// field that can't be priced at all, is worse than saying nothing.
//
// Names only. Tool arguments, request bodies, and any prompt or response content
// are never logged (SPEC.md "Prompt and response non-retention") — a tool name is
// the same class of metadata as the model name logged alongside it.
func (s *Server) warnStrippedVendorTools(model string, stripped []inject.StrippedTool) {
	if len(stripped) == 0 || s.log == nil {
		return
	}
	added := 0
	for _, st := range stripped {
		name := safeToolLogName(st.Name)
		if name == "" {
			continue
		}
		if _, seen := s.strippedToolWarned.Load(name); seen {
			continue
		}
		if added >= strippedToolWarnPerCall {
			return
		}
		// Reset rather than freeze once full, so a flood of junk names can't
		// permanently suppress the signal an operator actually needs.
		if s.strippedToolWarnN.Load() >= strippedToolWarnCap {
			s.strippedToolWarned.Clear()
			s.strippedToolWarnN.Store(0)
		}
		if _, raced := s.strippedToolWarned.LoadOrStore(name, struct{}{}); raced {
			continue
		}
		s.strippedToolWarnN.Add(1)
		added++
		s.log.Warn(strippedToolAdvice(st.Reason),
			slog.String("tool", name),
			slog.String("model", model),
		)
	}
}

// strippedToolAdvice maps a strip reason to the remedy that actually applies.
// Every message starts with the same phrase so one grep finds them all.
func strippedToolAdvice(r inject.StripReason) string {
	const prefix = "tool pricing stripped a vendor server-side tool from a request; the caller will not see it. "
	switch r {
	case inject.StripStrictChat:
		return prefix + "It IS priced, but /v1/chat/completions has no call-cap knob, so it is not offered there. " +
			"Set zs.tool_pricing.vendor.chat_server_tools: allow to offer it uncapped, price it at " +
			"usd_per_1k_calls: 0, or steer callers to /v1/responses where the cap is enforced"
	case inject.StripChatSearchField:
		return prefix + "This is a top-level chat search field, not a tools[] entry — naming it under " +
			"zs.tool_pricing.tools does nothing. It follows the web_search rate: price web_search " +
			"(usd_per_1k_calls: 0 to pass it through free) or set vendor.chat_server_tools: allow"
	default:
		return prefix + "Price it under zs.tool_pricing.tools " +
			"(usd_per_1k_calls: 0 passes it through free), set " +
			"zs.tool_pricing.default_usd_per_1k_calls, or set vendor.enabled: false"
	}
}

// safeToolLogName bounds a caller-supplied tool identifier before it reaches
// slog: truncated to 64 characters, with anything outside [a-z0-9_.-] replaced by
// '_'. Without this a hostile caller controls the contents of a log line.
func safeToolLogName(s string) string {
	const maxLen = 64
	if len(s) > maxLen {
		s = s[:maxLen]
	}
	out := make([]rune, 0, len(s))
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '_', r == '.', r == '-':
			out = append(out, r)
		case r >= 'A' && r <= 'Z':
			out = append(out, r+('a'-'A'))
		default:
			out = append(out, '_')
		}
	}
	return string(out)
}

// satAddFee returns fee + rate×n, saturating at uint64 max rather than wrapping
// on absurd operator self-config (a giant usd_per_1k_calls). Overflow can only
// be reached by an operator over-pricing its own tools; the receipt then clamps
// the total to BaseMax anyway, so saturation is safe and self-limiting.
func satAddFee(fee, rate uint64, n int) uint64 {
	const maxU64 = ^uint64(0)
	if rate == 0 || n <= 0 {
		return fee
	}
	un := uint64(n)
	if un > maxU64/rate {
		return maxU64
	}
	prod := rate * un
	if prod > maxU64-fee {
		return maxU64
	}
	return fee + prod
}
