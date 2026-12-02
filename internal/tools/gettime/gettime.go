/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

// Package gettime implements the zs_get_time built-in tool: a trivial,
// instant tool that reports the node's current clock. It complements the
// proactive current-date system context the chat clients seed — the seed
// gives the model passive date awareness every turn, while this tool lets
// the model fetch the precise current time (and a local time in a requested
// IANA timezone) on demand, e.g. for "what time is it in Tokyo?" or
// elapsed-time reasoning.
//
// The tool is opt-in like the other free built-ins (SPEC §3d): clients that
// splice every advertised tool (client/, tui) pick it up automatically; the
// node never force-injects it.
package gettime

import (
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"time"

	prototools "github.com/TxnLab/zerosignal/go/tools"
)

// Type is the hayai wire type this tool advertises.
const Type prototools.BuiltinToolType = "zs_get_time"

// Config holds the tool's (minimal) dependencies. The tool has no operator-
// tunable knobs beyond the enable flag handled in node config.
type Config struct {
	// Logger receives operator-side diagnostics. Nil → slog.Default().
	Logger *slog.Logger

	// Now is overridable in tests; production uses time.Now. Nil → time.Now.
	Now func() time.Time
}

// Tool implements tools.Tool. It is stateless and goroutine-safe.
type Tool struct {
	log *slog.Logger
	now func() time.Time
}

// New returns a Tool wired with the given Config, applying defaults for any
// zero values.
func New(cfg Config) *Tool {
	log := cfg.Logger
	if log == nil {
		log = slog.Default()
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	return &Tool{log: log, now: now}
}

// Type reports the hayai wire type.
func (t *Tool) Type() prototools.BuiltinToolType { return Type }

// Definition returns the BuiltinToolDef the node advertises on
// /v1/zs/details and the rewriter substitutes into the upstream request.
func (t *Tool) Definition() prototools.BuiltinToolDef {
	return prototools.BuiltinToolDef{
		Type: Type,
		Name: string(Type),
		Description: "Return the current date and time. Call this when the user asks what " +
			"the date or time is, or whenever you need the precise current time — for " +
			"scheduling, recency checks, or elapsed-time reasoning. Returns UTC by default; " +
			"pass an IANA `timezone` (e.g. \"America/New_York\", \"Asia/Tokyo\") to also get " +
			"the local time there. Call this at most once per response — the returned time is " +
			"accurate for the whole turn, so do not call it again after you have a result.",
		Parameters: json.RawMessage(`{
			"type":"object",
			"properties":{
				"timezone":{"type":"string","description":"Optional IANA timezone name (e.g. \"America/New_York\", \"Asia/Tokyo\", \"UTC\"). When set, the result also reports the local time in that zone. Defaults to UTC."}
			},
			"additionalProperties":false
		}`),
	}
}

// timeArgs is the shape Execute parses from the LLM's arguments JSON.
type timeArgs struct {
	Timezone string `json:"timezone,omitempty"`
}

// Execute returns the current time as a small JSON object. Like websearch,
// recoverable input problems (malformed args, unknown timezone) come back as
// an {"error":"..."} payload rather than a Go error, so the model can see
// the problem and retry on the next turn; a Go error is reserved for
// unexpected internal faults (here, only a marshal failure that can't occur
// in practice).
func (t *Tool) Execute(_ context.Context, rawArgs json.RawMessage) (string, error) {
	var a timeArgs
	if len(rawArgs) > 0 {
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return errorPayload("invalid arguments: " + err.Error()), nil
		}
	}

	now := t.now().UTC()
	out := map[string]any{
		"utc":     now.Format(time.RFC3339),
		"unix":    now.Unix(),
		"weekday": now.Weekday().String(),
	}

	if tz := strings.TrimSpace(a.Timezone); tz != "" {
		loc, err := time.LoadLocation(tz)
		if err != nil {
			return errorPayload("unknown timezone: " + tz), nil
		}
		out["timezone"] = tz
		out["local"] = now.In(loc).Format(time.RFC3339)
	}

	b, err := json.Marshal(out)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func errorPayload(msg string) string {
	b, _ := json.Marshal(map[string]string{"error": msg})
	return string(b)
}
