/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package gettime

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// fixedClock is a deterministic Now for the tool so assertions don't race
// the wall clock. 2026-05-27T14:30:05Z is a Wednesday.
var fixedClock = func() time.Time {
	return time.Date(2026, 5, 27, 14, 30, 5, 0, time.UTC)
}

func newTestTool() *Tool { return New(Config{Now: fixedClock}) }

func TestDefinition(t *testing.T) {
	def := newTestTool().Definition()
	if def.Type != Type {
		t.Errorf("Type = %q, want %q", def.Type, Type)
	}
	if def.Name != string(Type) {
		t.Errorf("Name = %q, want %q", def.Name, string(Type))
	}
	if def.Type != "zs_get_time" {
		t.Errorf("wire type drifted: %q", def.Type)
	}
	// The description carries a usage-discipline nudge (call at most once per
	// response) to curb small models re-issuing the same call within a turn.
	// Guard it so the clause isn't dropped by an unrelated edit.
	if !strings.Contains(strings.ToLower(def.Description), "at most once") {
		t.Errorf("description missing the once-per-response nudge: %q", def.Description)
	}
	// Parameters must be valid JSON so the rewriter can splice it verbatim.
	var schema map[string]any
	if err := json.Unmarshal(def.Parameters, &schema); err != nil {
		t.Fatalf("Parameters not valid JSON: %v", err)
	}
	if schema["type"] != "object" {
		t.Errorf("Parameters.type = %v, want object", schema["type"])
	}
}

func TestExecute_UTCOnly(t *testing.T) {
	got, err := newTestTool().Execute(context.Background(), nil)
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(got), &out); err != nil {
		t.Fatalf("result not valid JSON: %v\n%s", err, got)
	}
	if utc, _ := out["utc"].(string); utc != "2026-05-27T14:30:05Z" {
		t.Errorf("utc = %q, want 2026-05-27T14:30:05Z", utc)
	}
	// JSON numbers decode to float64.
	if unix, _ := out["unix"].(float64); int64(unix) != fixedClock().Unix() {
		t.Errorf("unix = %v, want %d", out["unix"], fixedClock().Unix())
	}
	if wd, _ := out["weekday"].(string); wd != "Wednesday" {
		t.Errorf("weekday = %q, want Wednesday", wd)
	}
	// No timezone requested → no local/timezone fields.
	if _, ok := out["local"]; ok {
		t.Errorf("unexpected local field without timezone arg: %s", got)
	}
	if _, ok := out["timezone"]; ok {
		t.Errorf("unexpected timezone field without timezone arg: %s", got)
	}
}

func TestExecute_WithTimezone(t *testing.T) {
	got, err := newTestTool().Execute(context.Background(), json.RawMessage(`{"timezone":"Asia/Tokyo"}`))
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(got), &out); err != nil {
		t.Fatalf("result not valid JSON: %v\n%s", err, got)
	}
	if tz, _ := out["timezone"].(string); tz != "Asia/Tokyo" {
		t.Errorf("timezone = %q, want Asia/Tokyo", tz)
	}
	local, _ := out["local"].(string)
	parsed, err := time.Parse(time.RFC3339, local)
	if err != nil {
		t.Fatalf("local not RFC3339: %v (%q)", err, local)
	}
	// The local time must be the same instant as the UTC reading.
	if !parsed.Equal(fixedClock()) {
		t.Errorf("local %s is a different instant than %s", parsed, fixedClock())
	}
	// Tokyo is UTC+9, fixed UTC offset (no DST), so the wall-clock reads 23:30.
	if parsed.Format("2006-01-02T15:04:05") != "2026-05-27T23:30:05" {
		t.Errorf("local wall clock = %q, want 2026-05-27T23:30:05", parsed.Format("2006-01-02T15:04:05"))
	}
}

func TestExecute_UnknownTimezone(t *testing.T) {
	got, err := newTestTool().Execute(context.Background(), json.RawMessage(`{"timezone":"Not/AZone"}`))
	if err != nil {
		t.Fatalf("Execute returned a Go error for a recoverable input problem: %v", err)
	}
	var out map[string]string
	if err := json.Unmarshal([]byte(got), &out); err != nil {
		t.Fatalf("result not valid JSON: %v\n%s", err, got)
	}
	if out["error"] == "" {
		t.Errorf("expected an error payload, got %s", got)
	}
}

func TestExecute_MalformedArgs(t *testing.T) {
	// timezone is typed string; a number fails to unmarshal → error payload,
	// not a Go error.
	got, err := newTestTool().Execute(context.Background(), json.RawMessage(`{"timezone":123}`))
	if err != nil {
		t.Fatalf("Execute returned a Go error for malformed args: %v", err)
	}
	var out map[string]string
	if err := json.Unmarshal([]byte(got), &out); err != nil {
		t.Fatalf("result not valid JSON: %v\n%s", err, got)
	}
	if out["error"] == "" {
		t.Errorf("expected an error payload, got %s", got)
	}
}
