/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package config

import (
	"context"
	"fmt"
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TxnLab/zerosignal/go/selection"

	"github.com/TxnLab/zs-node/internal/provenance"
)

func TestLoad_DefaultsAndYAML(t *testing.T) {
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "config.yaml")

	yaml := `
server:
  listen: "0.0.0.0:7777"
  read_timeout: "5s"
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  models:
    gpt-test:
      pricing:
        input_rate: 0.00015
        output_rate: 0.0006
llm:
  provider: "openai_passthrough"
  openai:
    base_url: "https://example.com/v1/"
    api_key: "sk-yaml"
`
	if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := Load(yamlPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Server.Listen != "0.0.0.0:7777" {
		t.Errorf("Listen = %q", cfg.Server.Listen)
	}
	if cfg.Server.ReadTimeout != 5*time.Second {
		t.Errorf("ReadTimeout = %v", cfg.Server.ReadTimeout)
	}
	// idle timeout still default
	if cfg.Server.IdleTimeout != 120*time.Second {
		t.Errorf("IdleTimeout = %v, want default 120s", cfg.Server.IdleTimeout)
	}
	// SSE keepalive interval still default
	if cfg.Server.SSEKeepAliveInterval != 15*time.Second {
		t.Errorf("SSEKeepAliveInterval = %v, want default 15s", cfg.Server.SSEKeepAliveInterval)
	}
	if cfg.LLM.OpenAI.BaseURL != "https://example.com/v1" {
		t.Errorf("BaseURL = %q (trailing slash not trimmed)", cfg.LLM.OpenAI.BaseURL)
	}
	if cfg.LLM.OpenAI.APIKey != "sk-yaml" {
		t.Errorf("APIKey = %q", cfg.LLM.OpenAI.APIKey)
	}
}

func TestLoad_EnvOverridesYAML(t *testing.T) {
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "config.yaml")

	yaml := `
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  models:
    gpt-test:
      pricing:
        input_rate: 0.00015
        output_rate: 0.0006
llm:
  openai:
    base_url: "https://yaml.example.com"
    api_key: "sk-yaml"
`
	if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Setenv("NODE_SERVER_LISTEN", "127.0.0.1:9999")
	t.Setenv("NODE_SERVER_SSE_KEEPALIVE_INTERVAL", "5s")
	t.Setenv("NODE_LLM_OPENAI_BASE_URL", "https://env.example.com")
	t.Setenv("NODE_LLM_OPENAI_API_KEY", "sk-env")

	cfg, err := Load(yamlPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Server.Listen != "127.0.0.1:9999" {
		t.Errorf("Listen = %q, want env override", cfg.Server.Listen)
	}
	if cfg.Server.SSEKeepAliveInterval != 5*time.Second {
		t.Errorf("SSEKeepAliveInterval = %v, want env override 5s", cfg.Server.SSEKeepAliveInterval)
	}
	if cfg.LLM.OpenAI.BaseURL != "https://env.example.com" {
		t.Errorf("BaseURL = %q, want env override", cfg.LLM.OpenAI.BaseURL)
	}
	if cfg.LLM.OpenAI.APIKey != "sk-env" {
		t.Errorf("APIKey = %q, want env override", cfg.LLM.OpenAI.APIKey)
	}
}

// A negative sse_keepalive_interval is a typo that would silently disable the
// keepalive; validate() clamps it to 0 (explicitly disabled) rather than
// letting a stray "-5s" turn the protection off unnoticed.
func TestLoad_NegativeSSEKeepAliveClampedToZero(t *testing.T) {
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "config.yaml")
	yaml := `
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  models:
    gpt-test:
      pricing:
        input_rate: 0.00015
        output_rate: 0.0006
llm:
  openai:
    base_url: "https://yaml.example.com"
    api_key: "sk-yaml"
`
	if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NODE_SERVER_SSE_KEEPALIVE_INTERVAL", "-5s")

	cfg, err := Load(yamlPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Server.SSEKeepAliveInterval != 0 {
		t.Errorf("SSEKeepAliveInterval = %v, want 0 (negative clamped)", cfg.Server.SSEKeepAliveInterval)
	}
}

// capturingHandler records every slog.Record it is handed, so a test can assert
// on what was emitted — or, for TestLoad_EmitsNoLogs, that nothing was.
type capturingHandler struct{ records []slog.Record }

func (h *capturingHandler) Enabled(context.Context, slog.Level) bool { return true }
func (h *capturingHandler) Handle(_ context.Context, r slog.Record) error {
	h.records = append(h.records, r)
	return nil
}
func (h *capturingHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *capturingHandler) WithGroup(string) slog.Handler      { return h }

// diagnosticConfigYAML triggers three of Load's operator-facing notices at once:
// an INFO from applyFrontierHFSources (glm-5.2 is frontier-whitelisted with
// public weights and declares no source), and WARNs from
// warnReserveEnforcementOff (enforce_input_budget defaults on) and
// warnIfBaseURLLacksAPIPath (base_url has no path segment).
const diagnosticConfigYAML = `
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  reserve:
    enforce_input_budget: false
  models:
    glm-5.2:
      pricing:
        input_rate: 0.00015
        output_rate: 0.0006
llm:
  openai:
    base_url: "https://yaml.example.com"
    api_key: "sk-yaml"
`

// TestLoad_EmitsNoLogs is the regression guard for the deferred-diagnostics
// contract: Load runs BEFORE main.go has built a logger from cfg.Logging, so
// anything it logs itself goes to slog's built-in default handler —
// unstructured stderr text with no severity field, ignoring logging.level, and
// bucketed as ERROR by any collector that classifies by stream. Load must
// therefore collect notices, never emit them. Asserting on the default handler
// (rather than on a specific message) catches any new slog.Default() call added
// anywhere under Load, which is the failure mode this locks out.
func TestLoad_EmitsNoLogs(t *testing.T) {
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(yamlPath, []byte(diagnosticConfigYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	cap := &capturingHandler{}
	prev := slog.Default()
	slog.SetDefault(slog.New(cap))
	t.Cleanup(func() { slog.SetDefault(prev) })

	cfg, err := Load(yamlPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(cap.records) != 0 {
		for _, r := range cap.records {
			t.Errorf("Load logged through slog.Default(): [%s] %s", r.Level, r.Message)
		}
		t.Fatalf("Load emitted %d log record(s); it must collect them as diagnostics instead (see Config.diags)", len(cap.records))
	}
	// Proves the config genuinely raised notices, so a Load that silently
	// stopped producing them can't pass this test vacuously.
	if len(cfg.Diagnostics()) == 0 {
		t.Fatal("expected Load to collect diagnostics for this config; got none")
	}
}

// TestLoad_Diagnostics checks the notices survive to the caller with their true
// levels — that is what lets the daemon replay them through the configured
// logger at the right severity instead of having them all read as ERROR.
func TestLoad_Diagnostics(t *testing.T) {
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(yamlPath, []byte(diagnosticConfigYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := Load(yamlPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	want := []struct {
		level    slog.Level
		contains string
	}{
		{slog.LevelInfo, "advertised the public HuggingFace repo"},
		{slog.LevelWarn, "enforce_input_budget is OFF"},
		{slog.LevelWarn, "base_url has no path segment"},
	}
	for _, w := range want {
		found := false
		for _, d := range cfg.Diagnostics() {
			if strings.Contains(d.Msg, w.contains) {
				found = true
				if d.Level != w.level {
					t.Errorf("diagnostic %q: Level = %v, want %v", w.contains, d.Level, w.level)
				}
			}
		}
		if !found {
			t.Errorf("missing diagnostic containing %q; got %d diagnostic(s)", w.contains, len(cfg.Diagnostics()))
		}
	}

	// The frontier-HF notice must name the model it mutated — that attr is the
	// only way an operator can tell WHICH model had a source minted for it.
	for _, d := range cfg.Diagnostics() {
		if !strings.Contains(d.Msg, "advertised the public HuggingFace repo") {
			continue
		}
		var models string
		for _, a := range d.Attrs {
			if a.Key == "models" {
				models = a.Value.String()
			}
		}
		if !strings.Contains(models, "glm-5.2") {
			t.Errorf("frontier-HF diagnostic models attr = %q, want it to name glm-5.2", models)
		}
	}
}

// TestLoad_StaleInjectUsageChunkKeyIgnored guards the backward-compat promise
// for removing the zs.inject_usage_chunk knob: a config that still carries the
// key must load without error (yaml ignores unknown fields), so an operator's
// existing config keeps working — the key is simply a no-op now.
func TestLoad_StaleInjectUsageChunkKeyIgnored(t *testing.T) {
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "config.yaml")
	yaml := `
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  inject_usage_chunk: false
  models:
    gpt-test:
      pricing:
        input_rate: 0.00015
        output_rate: 0.0006
llm:
  openai:
    base_url: "https://yaml.example.com"
    api_key: "sk-yaml"
`
	if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(yamlPath); err != nil {
		t.Fatalf("Load rejected a config with a stale inject_usage_chunk key: %v", err)
	}
}

func TestLoad_NFDRecordName(t *testing.T) {
	build := func(t *testing.T, recordLine string) string {
		dir := t.TempDir()
		yamlPath := filepath.Join(dir, "config.yaml")
		yaml := `
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
` + recordLine + `  models:
    gpt-test:
      pricing:
        input_rate: 0.00015
        output_rate: 0.0006
llm:
  provider: "openai_passthrough"
  openai:
    api_key: "sk-x"
`
		if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
			t.Fatal(err)
		}
		return yamlPath
	}

	t.Run("omitted defaults to apex (empty)", func(t *testing.T) {
		cfg, err := Load(build(t, ""))
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if cfg.Zs.NFDRecordName != "" {
			t.Errorf("NFDRecordName = %q, want empty (apex)", cfg.Zs.NFDRecordName)
		}
	})

	t.Run("valid label accepted", func(t *testing.T) {
		cfg, err := Load(build(t, "  nfd_record_name: \"node1\"\n"))
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if cfg.Zs.NFDRecordName != "node1" {
			t.Errorf("NFDRecordName = %q, want node1", cfg.Zs.NFDRecordName)
		}
	})

	t.Run("invalid label rejected at load", func(t *testing.T) {
		_, err := Load(build(t, "  nfd_record_name: \"Node1\"\n"))
		if err == nil || !strings.Contains(err.Error(), "nfd_record_name") {
			t.Fatalf("want nfd_record_name validation error, got %v", err)
		}
	})

	t.Run("yaml whitespace trimmed", func(t *testing.T) {
		// Stray whitespace in YAML is normalized the same way the env
		// path trims it, rather than rejected.
		cfg, err := Load(build(t, "  nfd_record_name: \"  node1  \"\n"))
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if cfg.Zs.NFDRecordName != "node1" {
			t.Errorf("NFDRecordName = %q, want trimmed node1", cfg.Zs.NFDRecordName)
		}
	})

	t.Run("env override applied", func(t *testing.T) {
		yamlPath := build(t, "  nfd_record_name: \"node1\"\n")
		t.Setenv("NODE_ZS_NFD_RECORD_NAME", "node2")
		cfg, err := Load(yamlPath)
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if cfg.Zs.NFDRecordName != "node2" {
			t.Errorf("NFDRecordName = %q, want env override node2", cfg.Zs.NFDRecordName)
		}
	})
}

func TestLoad_MissingAPIKey(t *testing.T) {
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "config.yaml")
	yaml := `
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  models:
    gpt-test:
      pricing:
        input_rate: 0.00015
        output_rate: 0.0006
`
	if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}

	_, err := Load(yamlPath)
	if err == nil || !strings.Contains(err.Error(), "api_key") {
		t.Errorf("want api_key error, got %v", err)
	}
}

// paidModeYAML returns a minimal valid YAML so tests below can tweak
// individual fields and assert what validate rejects. Pass an empty
// overlay string for a happy-path config.
func paidModeYAML(overlay string) string {
	return `
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  models:
    gpt-test:
      pricing:
        input_rate: 0.00015
        output_rate: 0.0006
  oracle:
    source: "coingecko"
    refresh_interval: "30s"
    max_staleness: "5m"
    min_algo_usd: 0.01
    http_timeout: "10s"
` + overlay + `
llm:
  provider: "openai_passthrough"
  openai:
    api_key: "sk-test"
`
}

func TestLoad_USDRatesParsedAsFloat(t *testing.T) {
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(yamlPath, []byte(paidModeYAML("")), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(yamlPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	entry, ok := cfg.Zs.Models["gpt-test"]
	if !ok {
		t.Fatal("gpt-test not found in Models")
	}
	if entry.Pricing == nil {
		t.Fatal("gpt-test has no pricing")
	}
	p := *entry.Pricing
	if p.InputRate == nil || *p.InputRate != 0.00015 {
		t.Errorf("InputRate = %v, want 0.00015", p.InputRate)
	}
	if p.OutputRate == nil || *p.OutputRate != 0.0006 {
		t.Errorf("OutputRate = %v, want 0.0006", p.OutputRate)
	}
}

func TestLoad_OracleDefaultsApply(t *testing.T) {
	// When the YAML omits the oracle block entirely, defaults() should
	// still leave valid values in place — the config has the coingecko
	// source, the refresh interval, etc., all set from defaults().
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "config.yaml")
	yaml := `
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  models:
    gpt-test:
      pricing:
        input_rate: 0.00015
        output_rate: 0.0006
llm:
  provider: "openai_passthrough"
  openai:
    api_key: "sk-test"
`
	if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(yamlPath)
	if err != nil {
		t.Fatalf("Load (oracle block omitted): %v", err)
	}
	if cfg.Zs.Oracle.Source != "coingecko" {
		t.Errorf("Oracle.Source = %q, want default \"coingecko\"", cfg.Zs.Oracle.Source)
	}
	if cfg.Zs.Oracle.RefreshInterval != 30*time.Second {
		t.Errorf("RefreshInterval = %v, want 30s", cfg.Zs.Oracle.RefreshInterval)
	}
	if cfg.Zs.Oracle.MaxStaleness != 5*time.Minute {
		t.Errorf("MaxStaleness = %v, want 5m", cfg.Zs.Oracle.MaxStaleness)
	}
	if cfg.Zs.Oracle.MinAlgoUSD != 0.01 {
		t.Errorf("MinAlgoUSD = %v, want 0.01", cfg.Zs.Oracle.MinAlgoUSD)
	}
	if cfg.Zs.Oracle.HTTPTimeout != 10*time.Second {
		t.Errorf("HTTPTimeout = %v, want 10s", cfg.Zs.Oracle.HTTPTimeout)
	}
	// Per-request minimum charge: with no min_charge block, the token
	// component defaults to 1000 (the pre-min_charge behavior) and the
	// µALGO component is off.
	if cfg.Zs.MinCharge.OutputTokens != 1000 {
		t.Errorf("MinCharge.OutputTokens default = %d, want 1000", cfg.Zs.MinCharge.OutputTokens)
	}
	if cfg.Zs.MinCharge.AlgoTxns != 0 {
		t.Errorf("MinCharge.AlgoTxns default = %d, want 0 (opt-in)", cfg.Zs.MinCharge.AlgoTxns)
	}
	// Reserve: the inference-time input-budget check is ON by default (the
	// operator's protection against an under-declared input_count), with the
	// advertised tool headroom and tolerance at their defaults.
	if !cfg.Zs.Reserve.EnforceInputBudget {
		t.Error("Reserve.EnforceInputBudget default = false, want true (protection on by default)")
	}
	if cfg.Zs.Reserve.ToolHeadroomPerIteration != 4000 {
		t.Errorf("Reserve.ToolHeadroomPerIteration default = %d, want 4000", cfg.Zs.Reserve.ToolHeadroomPerIteration)
	}
	if cfg.Zs.Reserve.InputBudgetTolerance != 0.10 {
		t.Errorf("Reserve.InputBudgetTolerance default = %v, want 0.10", cfg.Zs.Reserve.InputBudgetTolerance)
	}
}

// zs.reserve.min_input_count is retired. Operators' configs still carry it, so
// it must keep loading (and its siblings keep applying) rather than fail boot
// the day decoding turns strict.
func TestLoad_RetiredMinInputCountStillLoads(t *testing.T) {
	yamlPath := filepath.Join(t.TempDir(), "config.yaml")
	yaml := `
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  reserve:
    min_input_count: 1024
    tool_headroom_per_iteration: 1234
  models:
    gpt-test:
      pricing:
        input_rate: 0.00015
        output_rate: 0.0006
llm:
  provider: "openai_passthrough"
  openai:
    api_key: "sk-test"
`
	if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(yamlPath)
	if err != nil {
		t.Fatalf("Load with the retired key: %v", err)
	}
	if cfg.Zs.Reserve.ToolHeadroomPerIteration != 1234 {
		t.Errorf("Reserve.ToolHeadroomPerIteration = %d, want 1234", cfg.Zs.Reserve.ToolHeadroomPerIteration)
	}

	// TEE nodes load the same document from the environment, a separate decode.
	t.Setenv(ConfigYAMLEnv, yaml)
	cfg, err = Load("")
	if err != nil {
		t.Fatalf("inline Load with the retired key: %v", err)
	}
	if cfg.Zs.Reserve.ToolHeadroomPerIteration != 1234 {
		t.Errorf("inline Reserve.ToolHeadroomPerIteration = %d, want 1234", cfg.Zs.Reserve.ToolHeadroomPerIteration)
	}
}

func TestLoad_HealthCheckDefaultsAndOverrides(t *testing.T) {
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "config.yaml")
	yaml := `
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  models:
    gpt-test:
      pricing:
        input_rate: 0.00015
        output_rate: 0.0006
llm:
  provider: "openai_passthrough"
  openai:
    api_key: "sk-test"
`
	if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}

	// Defaults when the block is omitted entirely.
	cfg, err := Load(yamlPath)
	if err != nil {
		t.Fatalf("Load (health_check omitted): %v", err)
	}
	if cfg.LLM.HealthCheck.Interval != 30*time.Second {
		t.Errorf("HealthCheck.Interval = %v, want default 30s", cfg.LLM.HealthCheck.Interval)
	}
	if cfg.LLM.HealthCheck.Timeout != 5*time.Second {
		t.Errorf("HealthCheck.Timeout = %v, want default 5s", cfg.LLM.HealthCheck.Timeout)
	}
	if cfg.LLM.HealthCheck.FailureThreshold != 2 {
		t.Errorf("HealthCheck.FailureThreshold = %d, want default 2", cfg.LLM.HealthCheck.FailureThreshold)
	}

	// Env overrides, including the too-tight-interval floor and the
	// failure-threshold clamp.
	t.Setenv("NODE_LLM_HEALTH_CHECK_INTERVAL", "1s")
	t.Setenv("NODE_LLM_HEALTH_CHECK_TIMEOUT", "2s")
	t.Setenv("NODE_LLM_HEALTH_CHECK_FAILURE_THRESHOLD", "0")
	cfg, err = Load(yamlPath)
	if err != nil {
		t.Fatalf("Load (health_check env overrides): %v", err)
	}
	if cfg.LLM.HealthCheck.Interval != minLLMHealthCheckInterval {
		t.Errorf("HealthCheck.Interval = %v, want floored to %v", cfg.LLM.HealthCheck.Interval, minLLMHealthCheckInterval)
	}
	if cfg.LLM.HealthCheck.Timeout != 2*time.Second {
		t.Errorf("HealthCheck.Timeout = %v, want 2s", cfg.LLM.HealthCheck.Timeout)
	}
	if cfg.LLM.HealthCheck.FailureThreshold != 1 {
		t.Errorf("HealthCheck.FailureThreshold = %d, want clamped to 1", cfg.LLM.HealthCheck.FailureThreshold)
	}
}

func TestLoad_OpenAIRetryDefaultsAndOverrides(t *testing.T) {
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "config.yaml")
	yaml := `
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  models:
    gpt-test:
      pricing:
        input_rate: 0.00015
        output_rate: 0.0006
llm:
  provider: "openai_passthrough"
  openai:
    api_key: "sk-test"
`
	if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}

	// Defaults when the retry knobs are omitted.
	cfg, err := Load(yamlPath)
	if err != nil {
		t.Fatalf("Load (retry omitted): %v", err)
	}
	o := cfg.LLM.OpenAI
	if o.MaxRetries != defaultLLMMaxRetries {
		t.Errorf("MaxRetries = %d, want %d", o.MaxRetries, defaultLLMMaxRetries)
	}
	if o.RetryBaseDelay != defaultLLMRetryBaseDelay || o.RetryMaxDelay != defaultLLMRetryMaxDelay || o.RetryTotalCap != defaultLLMRetryTotalCap {
		t.Errorf("retry delays = (%s,%s,%s), want (%s,%s,%s)",
			o.RetryBaseDelay, o.RetryMaxDelay, o.RetryTotalCap,
			defaultLLMRetryBaseDelay, defaultLLMRetryMaxDelay, defaultLLMRetryTotalCap)
	}

	// Env overrides, including a partial override (only max_retries set):
	// the delays must backfill from defaults rather than stay zero.
	t.Setenv("NODE_LLM_OPENAI_MAX_RETRIES", "1")
	cfg, err = Load(yamlPath)
	if err != nil {
		t.Fatalf("Load (partial retry env): %v", err)
	}
	o = cfg.LLM.OpenAI
	if o.MaxRetries != 1 {
		t.Errorf("MaxRetries = %d, want 1", o.MaxRetries)
	}
	if o.RetryBaseDelay != defaultLLMRetryBaseDelay || o.RetryMaxDelay != defaultLLMRetryMaxDelay || o.RetryTotalCap != defaultLLMRetryTotalCap {
		t.Errorf("partial override left delays unfilled: (%s,%s,%s)", o.RetryBaseDelay, o.RetryMaxDelay, o.RetryTotalCap)
	}

	t.Setenv("NODE_LLM_OPENAI_RETRY_BASE_DELAY", "100ms")
	t.Setenv("NODE_LLM_OPENAI_RETRY_MAX_DELAY", "1s")
	t.Setenv("NODE_LLM_OPENAI_RETRY_TOTAL_CAP", "3s")
	cfg, err = Load(yamlPath)
	if err != nil {
		t.Fatalf("Load (full retry env): %v", err)
	}
	o = cfg.LLM.OpenAI
	if o.RetryBaseDelay != 100*time.Millisecond || o.RetryMaxDelay != time.Second || o.RetryTotalCap != 3*time.Second {
		t.Errorf("retry env overrides not applied: (%s,%s,%s)", o.RetryBaseDelay, o.RetryMaxDelay, o.RetryTotalCap)
	}
}

func TestValidate_RejectsOpenAIRetryOutOfRange(t *testing.T) {
	mkYAML := func(retry string) string {
		return `
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  models:
    gpt-test:
      pricing:
        input_rate: 0.00015
        output_rate: 0.0006
llm:
  provider: "openai_passthrough"
  openai:
    api_key: "sk-test"
` + retry
	}
	cases := []struct {
		name, retry, wantSubstr string
	}{
		{"too many retries", "    max_retries: 99\n", "max_retries must be <="},
		{"negative retries", "    max_retries: -1\n", "max_retries must be >= 0"},
		{"max_delay below base", "    retry_base_delay: \"2s\"\n    retry_max_delay: \"500ms\"\n", "retry_max_delay"},
		{"total cap too large", "    retry_total_cap: \"5m\"\n", "retry_total_cap must be <="},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			yamlPath := filepath.Join(t.TempDir(), "config.yaml")
			if err := os.WriteFile(yamlPath, []byte(mkYAML(c.retry)), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := Load(yamlPath)
			if err == nil || !strings.Contains(err.Error(), c.wantSubstr) {
				t.Errorf("want error containing %q, got %v", c.wantSubstr, err)
			}
		})
	}
}

func TestValidate_RejectsHealthCheckTimeoutNotLessThanInterval(t *testing.T) {
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "config.yaml")
	yaml := `
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  models:
    gpt-test:
      pricing:
        input_rate: 0.00015
        output_rate: 0.0006
llm:
  provider: "openai_passthrough"
  openai:
    api_key: "sk-test"
  health_check:
    interval: "10s"
    timeout: "10s"
`
	if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(yamlPath)
	if err == nil || !strings.Contains(err.Error(), "health_check.timeout") {
		t.Errorf("want health_check.timeout ordering error, got %v", err)
	}
}

func minChargeYAML(body string) string {
	return `
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
` + body + `  models:
    gpt-test:
      pricing:
        input_rate: 0.00015
        output_rate: 0.0006
llm:
  provider: "openai_passthrough"
  openai:
    api_key: "sk-test"
`
}

// TestLoad_MinCharge covers the min_charge config block: an explicit
// pair parses verbatim; setting only algo_txns keeps OutputTokens at
// the 1000 default (yaml.Unmarshal-on-top-of-defaults merge); an
// explicit output_tokens: 0 disables the token component.
func TestLoad_MinCharge(t *testing.T) {
	cases := []struct {
		name         string
		block        string
		wantTokens   uint64
		wantAlgoTxns uint64
	}{
		{"explicit pair", "  min_charge:\n    output_tokens: 500\n    algo_txns: 9\n", 500, 9},
		{"only algo_txns keeps token default", "  min_charge:\n    algo_txns: 9\n", 1000, 9},
		{"output_tokens 0 disables token component", "  min_charge:\n    output_tokens: 0\n", 0, 0},
		{"empty block keeps both defaults", "  min_charge: {}\n", 1000, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			yamlPath := filepath.Join(dir, "config.yaml")
			if err := os.WriteFile(yamlPath, []byte(minChargeYAML(tc.block)), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg, err := Load(yamlPath)
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			if cfg.Zs.MinCharge.OutputTokens != tc.wantTokens {
				t.Errorf("OutputTokens = %d, want %d", cfg.Zs.MinCharge.OutputTokens, tc.wantTokens)
			}
			if cfg.Zs.MinCharge.AlgoTxns != tc.wantAlgoTxns {
				t.Errorf("AlgoTxns = %d, want %d", cfg.Zs.MinCharge.AlgoTxns, tc.wantAlgoTxns)
			}
		})
	}
}

// TestValidate_RejectsImplausibleMinCharge: the unit-confusion guards
// in validateMinChargeConfig reject a min_charge value far beyond any
// sane setting (someone pasting microUSDC into a token-count field, or
// µALGO into a minTxnFee-unit field). 0 stays valid (disables the
// component) — covered by TestLoad_MinCharge.
func TestValidate_RejectsImplausibleMinCharge(t *testing.T) {
	cases := []struct {
		name      string
		block     string
		wantInErr string
	}{
		{"oversized output_tokens", "  min_charge:\n    output_tokens: 5000000\n", "output_tokens"},
		{"oversized algo_txns", "  min_charge:\n    algo_txns: 5000000\n", "algo_txns"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			yamlPath := filepath.Join(dir, "config.yaml")
			if err := os.WriteFile(yamlPath, []byte(minChargeYAML(tc.block)), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := Load(yamlPath)
			if err == nil || !strings.Contains(err.Error(), tc.wantInErr) || !strings.Contains(err.Error(), "implausibly large") {
				t.Errorf("want implausible-%s rejection, got %v", tc.wantInErr, err)
			}
		})
	}
}

func TestValidate_RejectsNegativeRate(t *testing.T) {
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "config.yaml")
	yaml := `
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  models:
    gpt-test:
      pricing:
        input_rate: -0.1
        output_rate: 0.5
llm:
  provider: "openai_passthrough"
  openai:
    api_key: "sk-test"
`
	if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(yamlPath)
	if err == nil || !strings.Contains(err.Error(), "must be >= 0") {
		t.Errorf("want negative-rate rejection, got %v", err)
	}
}

func TestValidate_RejectsMalformedSource(t *testing.T) {
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "config.yaml")
	yaml := `
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  models:
    gpt-test:
      source: "not-a-real-ref"
      pricing:
        input_rate: 0.1
        output_rate: 0.5
llm:
  provider: "openai_passthrough"
  openai:
    api_key: "sk-test"
`
	if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(yamlPath)
	if err == nil || !strings.Contains(err.Error(), "malformed") {
		t.Errorf("want malformed source rejection, got %v", err)
	}
}

func TestLoad_ProvenanceGateAlwaysOn(t *testing.T) {
	dir := t.TempDir()
	write := func(extra string) *Config {
		yamlPath := filepath.Join(dir, "config.yaml")
		yaml := `
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  models:
    gpt-test:
      pricing:
        input_rate: 0.1
        output_rate: 0.5
` + extra + `
llm:
  provider: "openai_passthrough"
  openai:
    api_key: "sk-test"
`
		if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := Load(yamlPath)
		if err != nil {
			t.Fatalf("load: %v", err)
		}
		return cfg
	}

	// Omitted provenance block → gate ON (seeded in defaults()).
	if !write("").Zs.Provenance.RequireProvenance() {
		t.Error("provenance gate should be ON for a loaded config")
	}
	// The gate has no operator-facing off-switch: a stale `provenance:
	// {require: false}` (e.g. copied from an old config) must be silently
	// ignored, not honored — the gate stays ON.
	cfg := write("  provenance:\n    require: false")
	if !cfg.Zs.Provenance.RequireProvenance() {
		t.Error("provenance.require: false must be ignored — the gate cannot be disabled from YAML")
	}
}

// TestLoad_DiscoverHuggingFaceDefaultsOn: HF Hub taxonomy discovery is ON for a
// loaded config (default seeded in defaults()); an explicit
// `coordinates.discover_huggingface: false` opts out.
func TestLoad_DiscoverHuggingFaceDefaultsOn(t *testing.T) {
	dir := t.TempDir()
	write := func(extra string) *Config {
		yamlPath := filepath.Join(dir, "config.yaml")
		yaml := `
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  models:
    gpt-4o-mini:
      pricing:
        input_rate: 0.1
        output_rate: 0.5
` + extra + `
llm:
  provider: "openai_passthrough"
  openai:
    api_key: "sk-test"
`
		if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := Load(yamlPath)
		if err != nil {
			t.Fatalf("load: %v", err)
		}
		return cfg
	}

	// Omitted coordinates block → discovery ON (default seeded in defaults()).
	if !write("").Zs.Coordinates.DiscoverHuggingFace {
		t.Error("discover_huggingface should default ON for a loaded config")
	}
	// Explicit opt-out → OFF.
	cfg := write("  coordinates:\n    discover_huggingface: false")
	if cfg.Zs.Coordinates.DiscoverHuggingFace {
		t.Error("coordinates.discover_huggingface: false should opt out")
	}
}

// TestGateDroppedModels_ExemptsImage: the gate's would-drop set covers only
// non-image text models lacking a checkable identity. Image-route models (an
// Image block) are exempt regardless of source; linked/frontier text models
// are kept; an unlinked text model is the only one dropped.
func TestGateDroppedModels_ExemptsImage(t *testing.T) {
	h := &HayaiConfig{
		Models: map[string]ModelConfig{
			"qwen-local": {Source: "hf:Qwen/Qwen2.5-7B-Instruct"},                            // linked text → kept
			"gpt-4o":     {},                                                                 // frontier text → kept
			"mystery":    {},                                                                 // unlinked text → dropped
			"sdxl-comfy": {Image: &ImageConfig{}},                                            // image, no source → exempt
			"flux-hf":    {Source: "hf:black-forest-labs/FLUX.1-dev", Image: &ImageConfig{}}, // image + source → exempt
		},
	}
	dropped := GateDroppedModels(h)
	if len(dropped) != 1 || dropped[0] != "mystery" {
		t.Errorf("GateDroppedModels = %v, want [mystery] (image models exempt; linked/frontier text kept)", dropped)
	}
}

// TestInferModelSources: an org/model-shaped id with no source gets an implicit
// "hf:<id>"; explicit sources, frontier ids, non-org/model ids, and image
// models are all left untouched.
func TestInferModelSources(t *testing.T) {
	h := &HayaiConfig{
		Models: map[string]ModelConfig{
			// bare org/model id, no source → inferred
			"AEON-7/Gemma-4-26B-A4B-it-Uncensored-NVFP4": {},
			// explicit source wins, never overwritten (even though the id is
			// itself org/model-shaped)
			"google/gemma-3-27b": {Source: "hf:someone-else/renamed"},
			// frontier id → skipped (whitelist is its identity)
			"gpt-4o-mini": {},
			// org-QUALIFIED closed-frontier spelling → skipped: it IS org/model-
			// shaped, so the old guard would have minted a nonexistent
			// "hf:x-ai/grok-4.5"; provenance.Frontier now folds the vendor prefix
			// so the whitelist claims it and no bogus source is inferred.
			"x-ai/grok-4.5": {},
			// not org/model-shaped (no slash) → skipped, stays gate-droppable
			"mystery-model": {},
			// image model, no source → skipped (gate-exempt, no single HF repo)
			"sdxl-comfy": {Image: &ImageConfig{}},
		},
	}
	diags := inferModelSources(h)

	// The inference is a guess the operator may need to correct, so it must
	// come back as a notice naming what it touched — returned, not logged,
	// because Load has no logger yet (see Config.diags).
	if len(diags) != 1 {
		t.Fatalf("inferModelSources returned %d diagnostic(s), want 1", len(diags))
	}
	if diags[0].Level != slog.LevelInfo {
		t.Errorf("diagnostic Level = %v, want INFO", diags[0].Level)
	}
	if !strings.Contains(diags[0].Msg, "inferred an implicit HuggingFace source") {
		t.Errorf("unexpected diagnostic message: %q", diags[0].Msg)
	}

	if got := h.Models["AEON-7/Gemma-4-26B-A4B-it-Uncensored-NVFP4"].Source; got != "hf:AEON-7/Gemma-4-26B-A4B-it-Uncensored-NVFP4" {
		t.Errorf("bare org/model id: Source = %q, want inferred hf:<id>", got)
	}
	if got := h.Models["google/gemma-3-27b"].Source; got != "hf:someone-else/renamed" {
		t.Errorf("explicit source must not be overwritten; Source = %q", got)
	}
	if got := h.Models["gpt-4o-mini"].Source; got != "" {
		t.Errorf("frontier id must not get an inferred source; Source = %q", got)
	}
	if got := h.Models["x-ai/grok-4.5"].Source; got != "" {
		t.Errorf("org-qualified frontier id must not get an inferred source; Source = %q", got)
	}
	if got := h.Models["mystery-model"].Source; got != "" {
		t.Errorf("non-org/model id must not be inferred; Source = %q", got)
	}
	if got := h.Models["sdxl-comfy"].Source; got != "" {
		t.Errorf("image model must not get an inferred source; Source = %q", got)
	}
}

// TestApplyFrontierHFSources: a whitelisted model with public open weights gets
// its real HF repo advertised as source, so a hosted-API spelling clusters with
// a self-hosted / passthrough operator serving the same repo. Closed-weights
// frontier ids, hosted-only GLM variants, explicit sources, and image models are
// all left sourceless / untouched.
func TestApplyFrontierHFSources(t *testing.T) {
	h := &HayaiConfig{
		Models: map[string]ModelConfig{
			// whitelisted open-weights GLM, no source → gets the real HF repo
			"glm-5.2": {},
			// explicit source wins, never overwritten
			"glm-4.6": {Source: "hf:someone/pinned"},
			// closed-weights frontier id → no public repo, stays sourceless
			"gpt-4o": {},
			// hosted-only GLM (whitelisted but no public open-weights repo) → skipped
			"glm-4-flash": {},
			// whitelisted open-weights but an image model → gate-exempt, skipped.
			// Must be an id that IS in the repo map, or the image guard is never
			// the reason it's skipped and the assertion below proves nothing.
			"glm-4.5": {Image: &ImageConfig{}},
		},
	}
	diags := applyFrontierHFSources(h)

	// Minting a source on the operator's behalf is an attestation they may want
	// to override, so it must come back as a notice naming what it touched —
	// returned, not logged, because Load has no logger yet (see Config.diags).
	if len(diags) != 1 {
		t.Fatalf("applyFrontierHFSources returned %d diagnostic(s), want 1", len(diags))
	}
	if diags[0].Level != slog.LevelInfo {
		t.Errorf("diagnostic Level = %v, want INFO", diags[0].Level)
	}
	if !strings.Contains(diags[0].Msg, "advertised the public HuggingFace repo") {
		t.Errorf("unexpected diagnostic message: %q", diags[0].Msg)
	}

	if got := h.Models["glm-5.2"].Source; got != "hf:zai-org/GLM-5.2" {
		t.Errorf("open-weights whitelisted id: Source = %q, want hf:zai-org/GLM-5.2", got)
	}
	if got := h.Models["glm-4.6"].Source; got != "hf:someone/pinned" {
		t.Errorf("explicit source must not be overwritten; Source = %q", got)
	}
	if got := h.Models["gpt-4o"].Source; got != "" {
		t.Errorf("closed-weights frontier id must stay sourceless; Source = %q", got)
	}
	if got := h.Models["glm-4-flash"].Source; got != "" {
		t.Errorf("hosted-only GLM must stay sourceless; Source = %q", got)
	}
	if got := h.Models["glm-4.5"].Source; got != "" {
		t.Errorf("image model must not get a source; Source = %q", got)
	}
}

// TestLoad_InfersSourceRescuesGateAndGroups: end-to-end via Load — a bare
// org/model-shaped id with no source is auto-linked, so (a) the provenance gate
// no longer drops it, and (b) it converges with a peer that spelled the same
// repo differently under an explicit source (same parsed repo = one grouping
// key). A non-org/model id with no source is NOT rescued and stays droppable.
func TestLoad_InfersSourceRescuesGateAndGroups(t *testing.T) {
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "config.yaml")
	yaml := `
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  default_pricing:
    input_rate: 0.1
    output_rate: 0.5
  models:
    google/gemma-3-27b:            # bare org/model id, no source → inferred
      pricing: {}
    gemma-renamed:                 # a peer's rename, explicit source at the same repo
      source: "hf:google/gemma-3-27b"
      pricing: {}
    just-a-name:                   # no slash, no source → NOT rescued
      pricing: {}
llm:
  provider: "openai_passthrough"
  openai:
    api_key: "sk-test"
`
	if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(yamlPath)
	if err != nil {
		t.Fatalf("load: %v", err)
	}

	// The bare org/model id was auto-linked and survives to /v1/zs/details
	// via SourceFor.
	got, ok := cfg.Zs.SourceFor("google/gemma-3-27b")
	if !ok || got != "hf:google/gemma-3-27b" {
		t.Fatalf("SourceFor(google/gemma-3-27b) = %q,%v; want inferred hf:google/gemma-3-27b", got, ok)
	}

	// Grouping: the inferred id and the explicitly-sourced peer parse to the
	// same canonical repo, so consumers cluster them as one model.
	repoA, _ := provenance.Gate("google/gemma-3-27b", got)
	explicit, _ := cfg.Zs.SourceFor("gemma-renamed")
	repoB, _ := provenance.Gate("gemma-renamed", explicit)
	if repoA == "" || repoA != repoB {
		t.Errorf("grouping keys diverge: %q vs %q (both should be google/gemma-3-27b)", repoA, repoB)
	}

	// Only the un-rescuable no-slash id remains gate-droppable.
	dropped := GateDroppedModels(&cfg.Zs)
	if len(dropped) != 1 || dropped[0] != "just-a-name" {
		t.Errorf("GateDroppedModels = %v, want [just-a-name] (org/model id auto-linked)", dropped)
	}
}

// TestLoad_FrontierHFSourceGroupsHostedWithPassthrough: end-to-end via Load — a
// z.ai-hosted "glm-5.2" (frontier-whitelisted, no source) gets its real HF repo
// advertised as source, so it converges with a passthrough operator serving the
// same repo under the org/model id "zai-org/GLM-5.2" (auto-inferred). Both parse
// to one grouping key. A closed-weights frontier id stays sourceless.
func TestLoad_FrontierHFSourceGroupsHostedWithPassthrough(t *testing.T) {
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "config.yaml")
	yaml := `
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  default_pricing:
    input_rate: 0.1
    output_rate: 0.5
  models:
    glm-5.2:              # z.ai hosted, whitelisted, no source → gets hf:zai-org/GLM-5.2
      pricing: {}
    zai-org/GLM-5.2:      # a passthrough peer's org/model id → inferred hf:zai-org/GLM-5.2
      pricing: {}
    gpt-4o:               # closed-weights frontier id → stays sourceless
      pricing: {}
llm:
  provider: "openai_passthrough"
  openai:
    api_key: "sk-test"
`
	if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(yamlPath)
	if err != nil {
		t.Fatalf("load: %v", err)
	}

	hosted, ok := cfg.Zs.SourceFor("glm-5.2")
	if !ok || hosted != "hf:zai-org/GLM-5.2" {
		t.Fatalf("SourceFor(glm-5.2) = %q,%v; want hf:zai-org/GLM-5.2", hosted, ok)
	}
	passthrough, _ := cfg.Zs.SourceFor("zai-org/GLM-5.2")

	// Both resolve to the same canonical grouping key, so hosted and passthrough
	// cluster as one model. Gate/ParseRef preserve case — the repo strings match
	// here because the map spells the repo exactly as the passthrough operator's
	// id does. A casing drift between the two is absorbed downstream, by the
	// client's modelIdentityKey (which lowercases), not here.
	repoHosted, _ := provenance.Gate("glm-5.2", hosted)
	repoPass, _ := provenance.Gate("zai-org/GLM-5.2", passthrough)
	if repoHosted == "" || repoHosted != repoPass {
		t.Errorf("grouping keys diverge: hosted %q vs passthrough %q", repoHosted, repoPass)
	}

	// The closed-weights frontier id must NOT gain a source.
	if got, _ := cfg.Zs.SourceFor("gpt-4o"); got != "" {
		t.Errorf("SourceFor(gpt-4o) = %q; closed-weights frontier id must stay sourceless", got)
	}
}

func TestValidate_RejectsOversizedRate(t *testing.T) {
	// Operator typo: 15 (intended 0.00015) should be rejected as likely
	// unit confusion.
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "config.yaml")
	yaml := `
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  models:
    gpt-test:
      pricing:
        input_rate: 1500
        output_rate: 0.5
llm:
  provider: "openai_passthrough"
  openai:
    api_key: "sk-test"
`
	if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(yamlPath)
	if err == nil || !strings.Contains(err.Error(), "unit confusion") {
		t.Errorf("want unit-confusion error, got %v", err)
	}
}

func TestValidate_AcceptsDefaultPricingWithoutModelPricing(t *testing.T) {
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "config.yaml")
	yaml := `
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  default_pricing:
    input_rate: 0.15
    output_rate: 0.60
llm:
  provider: "openai_passthrough"
  openai:
    api_key: "sk-test"
`
	if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(yamlPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Zs.DefaultPricing == nil {
		t.Fatal("DefaultPricing not loaded")
	}
	if cfg.Zs.DefaultPricing.InputRate == nil || *cfg.Zs.DefaultPricing.InputRate != 0.15 {
		t.Errorf("DefaultPricing.InputRate = %v, want 0.15", cfg.Zs.DefaultPricing.InputRate)
	}
}

func TestValidate_AllowsZeroRatePlaceholderWhenDefaultSet(t *testing.T) {
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "config.yaml")
	yaml := `
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  default_pricing:
    input_rate: 0.15
    output_rate: 0.60
    inherits-default: {}
  models:
    explicit-override:
      pricing:
        input_rate: 5.00
        output_rate: 15.00
llm:
  provider: "openai_passthrough"
  openai:
    api_key: "sk-test"
`
	if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(yamlPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	got, ok := cfg.Zs.ResolveModelPricing("inherits-default")
	if !ok || got.InputRate != 0.15 || got.OutputRate != 0.60 {
		t.Errorf("inherits-default resolved to %+v ok=%v, want default rates", got, ok)
	}
	got, ok = cfg.Zs.ResolveModelPricing("explicit-override")
	if !ok || got.InputRate != 5.00 || got.OutputRate != 15.00 {
		t.Errorf("explicit-override resolved to %+v ok=%v, want explicit rates", got, ok)
	}
	got, ok = cfg.Zs.ResolveModelPricing("never-listed")
	if !ok || got.InputRate != 0.15 || got.OutputRate != 0.60 {
		t.Errorf("never-listed resolved to %+v ok=%v, want default rates", got, ok)
	}
}

// TestModelPricing_CacheReadRateResolution pins D2 of the cached-token
// pricing design: an unset cache_read_rate resolves to the (resolved)
// input_rate — no discount, byte-identical to pre-cache billing — while an
// explicit 0 stays 0 (free cached reads) and an explicit value is preserved.
func TestModelPricing_CacheReadRateResolution(t *testing.T) {
	cases := []struct {
		name string
		in   ModelPricing
		want float64
	}{
		{"unset_collapses_to_input_rate", ModelPricing{InputRate: Rate(0.15), OutputRate: Rate(0.60)}, 0.15},
		{"explicit_zero_is_free", ModelPricing{InputRate: Rate(0.15), OutputRate: Rate(0.60), CacheReadRate: Rate(0)}, 0},
		{"explicit_value_preserved", ModelPricing{InputRate: Rate(0.15), OutputRate: Rate(0.60), CacheReadRate: Rate(0.0375)}, 0.0375},
		{"unset_with_free_input_stays_zero", ModelPricing{InputRate: Rate(0), OutputRate: Rate(0)}, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.in.resolved().CacheReadRate; got != tc.want {
				t.Errorf("resolved().CacheReadRate = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestValidatePricingRates_CacheReadRate pins the cache_read_rate <= input_rate
// invariant SPEC §3a's charge formula relies on: an unset rate (resolved to
// input_rate) and a genuine discount pass; an explicit rate above input_rate —
// including a paid cache rate on a free-input model — is rejected at startup.
func TestValidatePricingRates_CacheReadRate(t *testing.T) {
	cases := []struct {
		name    string
		in      ModelPricing
		wantErr bool
	}{
		{"unset_equals_input_ok", ModelPricing{InputRate: Rate(0.15), OutputRate: Rate(0.60)}, false},
		{"discount_ok", ModelPricing{InputRate: Rate(0.15), OutputRate: Rate(0.60), CacheReadRate: Rate(0.0375)}, false},
		{"equal_ok", ModelPricing{InputRate: Rate(0.15), OutputRate: Rate(0.60), CacheReadRate: Rate(0.15)}, false},
		{"free_reads_ok", ModelPricing{InputRate: Rate(0.15), OutputRate: Rate(0.60), CacheReadRate: Rate(0)}, false},
		{"above_input_rejected", ModelPricing{InputRate: Rate(0.15), OutputRate: Rate(0.60), CacheReadRate: Rate(0.20)}, true},
		{"paid_cache_on_free_input_rejected", ModelPricing{InputRate: Rate(0), OutputRate: Rate(0), CacheReadRate: Rate(0.05)}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := validatePricingRates("test", tc.in.resolved())
			if tc.wantErr && err == nil {
				t.Errorf("validatePricingRates(%+v) = nil, want error", tc.in)
			}
			if !tc.wantErr && err != nil {
				t.Errorf("validatePricingRates(%+v) = %v, want nil", tc.in, err)
			}
		})
	}
}

// TestModelPricing_LongContextResolution pins long-context (high) tier
// resolution: the threshold + high input/output carry through; an unset high
// cache_read_rate carries the BASE discount forward scaled by the input rate's
// step-up (or collapses to the high input_rate when there is no base discount to
// carry); an explicit high cache rate is preserved; and a nil (or zero-threshold)
// LongContext leaves the tier zeroed (flat pricing).
func TestModelPricing_LongContextResolution(t *testing.T) {
	base := ModelPricing{InputRate: Rate(2.0), OutputRate: Rate(6.0), CacheReadRate: Rate(0.30)}

	t.Run("no_tier", func(t *testing.T) {
		if got := base.resolved().LongContextThresholdTokens; got != 0 {
			t.Fatalf("expected no tier, got threshold %d", got)
		}
	})
	t.Run("tier_unset_cache_carries_the_base_discount_forward", func(t *testing.T) {
		p := base
		p.LongContext = &LongContextPricing{ThresholdTokens: 200000, InputRate: Rate(4.0), OutputRate: Rate(12.0)}
		r := p.resolved()
		if r.LongContextThresholdTokens != 200000 || r.LongContextInputRate != 4.0 || r.LongContextOutputRate != 12.0 {
			t.Fatalf("tier not resolved: %+v", r)
		}
		// base cache 0.30 scaled by the input step-up 4.0/2.0 = 0.60 — exactly
		// xAI's published high-tier cached rate. Collapsing to the high input rate
		// (4.0) instead would leave the high rate unadvertised, which is what breaks
		// pre-9.3 payers.
		if r.LongContextCacheReadRate != 0.60 {
			t.Fatalf("unset high cache_read_rate should carry the base discount forward as 0.60, got %v", r.LongContextCacheReadRate)
		}
		if !(r.LongContextCacheReadRate < r.LongContextInputRate) {
			t.Fatalf("the carried-forward rate must stay a strict discount so it is advertised, got %v vs %v",
				r.LongContextCacheReadRate, r.LongContextInputRate)
		}
	})
	t.Run("tier_unset_cache_collapses_to_high_input_without_a_base_discount", func(t *testing.T) {
		p := ModelPricing{InputRate: Rate(2.0), OutputRate: Rate(6.0)}
		p.LongContext = &LongContextPricing{ThresholdTokens: 200000, InputRate: Rate(4.0), OutputRate: Rate(12.0)}
		// No base discount to carry, so the base rule applies: unset collapses to
		// the tier's own input rate (and stays unadvertised, correctly).
		if got := p.resolved().LongContextCacheReadRate; got != 4.0 {
			t.Fatalf("expected the high input rate 4.0 with no base discount to carry, got %v", got)
		}
	})
	t.Run("tier_unset_cache_is_rounded_not_raw_float", func(t *testing.T) {
		// The carried-forward rate is the ONE computed value in ResolvedPricing —
		// everything else is copied from config — and it reaches two places where
		// float noise is visible: the advertised /v1/zs/details rate and the
		// config_hash. xAI's exact 2x is clean in binary, but an uneven step-up is
		// not: 0.07 x (1.25/0.5) evaluates to 0.17500000000000001665, and
		// usdRateToMicroUSDCPer1M CEILING-divides, so the raw product signs
		// 175001 microUSDC/1M where the operator meant 175000.
		p := ModelPricing{InputRate: Rate(0.5), OutputRate: Rate(1.5), CacheReadRate: Rate(0.07)}
		p.LongContext = &LongContextPricing{ThresholdTokens: 200000, InputRate: Rate(1.25), OutputRate: Rate(3.75)}
		got := p.resolved().LongContextCacheReadRate
		if got != 0.175 {
			t.Fatalf("carried rate = %.20g, want exactly 0.175 (the raw product is 0.17500000000000001665)", got)
		}
		// Assert the consequence, not just the float: a bare != 0.175 would also
		// pass if someone rounded to a coarser precision that happened to hit it.
		if micro := uint64(math.Ceil(got * 1_000_000)); micro != 175_000 {
			t.Errorf("ceiling-converts to %d microUSDC/1M, want 175000", micro)
		}
	})
	t.Run("rounding_never_erases_the_discount", func(t *testing.T) {
		// The safety clamp. A base discount within a rounding step of the base
		// input rate would round UP to the high input rate — and advertisedModels
		// publishes the high cache-read rate only on a STRICT discount, so the
		// rate would vanish from /v1/zs/details and a pre-9.3 payer would bound
		// the high-tier ticket against the base discount and refuse every one.
		// validatePricingRates would not catch it (it rejects only cache > input),
		// so the exact product has to win here.
		p := ModelPricing{InputRate: Rate(1.0), OutputRate: Rate(2.0), CacheReadRate: Rate(0.99999)}
		p.LongContext = &LongContextPricing{ThresholdTokens: 200000, InputRate: Rate(1.0), OutputRate: Rate(2.0)}
		r := p.resolved()
		if r.LongContextCacheReadRate >= r.LongContextInputRate {
			t.Fatalf("carried rate %v reached the high input rate %v — it would stop being advertised",
				r.LongContextCacheReadRate, r.LongContextInputRate)
		}
		if r.LongContextCacheReadRate != 0.99999 {
			t.Errorf("carried rate = %v, want the unrounded 0.99999", r.LongContextCacheReadRate)
		}
	})
	t.Run("tier_explicit_cache_preserved", func(t *testing.T) {
		p := base
		p.LongContext = &LongContextPricing{ThresholdTokens: 200000, InputRate: Rate(4.0), OutputRate: Rate(12.0), CacheReadRate: Rate(0.60)}
		if got := p.resolved().LongContextCacheReadRate; got != 0.60 {
			t.Fatalf("explicit high cache_read_rate should be preserved, got %v", got)
		}
	})
	t.Run("zero_threshold_is_no_tier", func(t *testing.T) {
		p := base
		p.LongContext = &LongContextPricing{ThresholdTokens: 0, InputRate: Rate(4.0), OutputRate: Rate(12.0)}
		if got := p.resolved().LongContextThresholdTokens; got != 0 {
			t.Fatalf("threshold 0 should resolve to no tier, got %d", got)
		}
	})
}

// TestResolvedPricing_EffectiveForInput pins the tier collapse used at reserve:
// below the threshold the base rates apply, at/above it the high rates, the
// boundary is inclusive, and a tier-less config is a no-op for any input count.
func TestResolvedPricing_EffectiveForInput(t *testing.T) {
	tiered := ModelPricing{
		InputRate: Rate(2.0), OutputRate: Rate(6.0), CacheReadRate: Rate(0.30),
		LongContext: &LongContextPricing{ThresholdTokens: 200000, InputRate: Rate(4.0), OutputRate: Rate(12.0), CacheReadRate: Rate(0.60)},
	}.resolved()

	if below := tiered.EffectiveForInput(199_999); below.InputRate != 2.0 || below.OutputRate != 6.0 || below.CacheReadRate != 0.30 {
		t.Fatalf("below threshold should keep base rates, got %+v", below)
	}
	if at := tiered.EffectiveForInput(200_000); at.InputRate != 4.0 || at.OutputRate != 12.0 || at.CacheReadRate != 0.60 {
		t.Fatalf("at threshold should use high rates (inclusive boundary), got %+v", at)
	}
	if above := tiered.EffectiveForInput(500_000); above.InputRate != 4.0 {
		t.Fatalf("above threshold should use high input rate, got %v", above.InputRate)
	}
	flat := ModelPricing{InputRate: Rate(2.0), OutputRate: Rate(6.0)}.resolved()
	if got := flat.EffectiveForInput(10_000_000); got.InputRate != 2.0 {
		t.Fatalf("no tier should be a no-op, got %v", got.InputRate)
	}
}

// TestValidateLongContextPricing pins tier validation: a coherent surcharge
// passes; a missing threshold, a missing high rate, a high rate below its base (a
// discount, not a surcharge), a high cache-read above the high input rate, a tier
// on a fully-free model, and a base cache discount the high tier fails to carry
// forward are each rejected at startup.
func TestValidateLongContextPricing(t *testing.T) {
	// withTier's base DISCOUNTS cached reads (0.30 < 2.0), so every tier it builds
	// must declare a high-tier cache discount too — see the noCacheBase cases below
	// for the un-discounted base, where the high tier is free to omit one.
	withTier := func(lc *LongContextPricing) ModelPricing {
		return ModelPricing{InputRate: Rate(2.0), OutputRate: Rate(6.0), CacheReadRate: Rate(0.30), LongContext: lc}
	}
	noCacheBase := func(lc *LongContextPricing) ModelPricing {
		return ModelPricing{InputRate: Rate(2.0), OutputRate: Rate(6.0), LongContext: lc}
	}
	cases := []struct {
		name    string
		in      ModelPricing
		wantErr bool
	}{
		{"absent_ok", ModelPricing{InputRate: Rate(2.0), OutputRate: Rate(6.0)}, false},
		{"valid_surcharge_ok", withTier(&LongContextPricing{ThresholdTokens: 200000, InputRate: Rate(4.0), OutputRate: Rate(12.0), CacheReadRate: Rate(0.60)}), false},
		// No base cache discount ⇒ nothing to carry forward, so the high tier may
		// leave its cache-read unset (it collapses to the high input rate).
		{"unset_high_cache_ok_without_base_discount", noCacheBase(&LongContextPricing{ThresholdTokens: 200000, InputRate: Rate(4.0), OutputRate: Rate(12.0)}), false},
		{"equal_high_ok_without_base_discount", noCacheBase(&LongContextPricing{ThresholdTokens: 200000, InputRate: Rate(2.0), OutputRate: Rate(6.0)}), false},
		// An UNSET high cache-read is fine when the base discounts — resolved()
		// carries the discount forward scaled by the input step-up, so the high rate
		// still ends up advertised.
		{"base_discount_with_unset_high_cache_ok", withTier(&LongContextPricing{ThresholdTokens: 200000, InputRate: Rate(4.0), OutputRate: Rate(12.0)}), false},
		// Explicitly throwing the discount away is refused: an undiscounted high
		// rate is never advertised, cache_read_bound then has nothing to check in
		// the high tier, and a pre-tier verifier bounds the high-tier ticket's cache
		// rate against the BASE discount and refuses it.
		{"base_discount_with_explicit_undiscounted_high_cache_rejected", withTier(&LongContextPricing{ThresholdTokens: 200000, InputRate: Rate(4.0), OutputRate: Rate(12.0), CacheReadRate: Rate(4.0)}), true},
		{"base_discount_with_free_high_cache_ok", withTier(&LongContextPricing{ThresholdTokens: 200000, InputRate: Rate(4.0), OutputRate: Rate(12.0), CacheReadRate: Rate(0)}), false},
		{"zero_threshold_rejected", withTier(&LongContextPricing{ThresholdTokens: 0, InputRate: Rate(4.0), OutputRate: Rate(12.0)}), true},
		{"missing_high_input_rejected", withTier(&LongContextPricing{ThresholdTokens: 200000, OutputRate: Rate(12.0)}), true},
		{"missing_high_output_rejected", withTier(&LongContextPricing{ThresholdTokens: 200000, InputRate: Rate(4.0)}), true},
		{"high_input_below_base_rejected", withTier(&LongContextPricing{ThresholdTokens: 200000, InputRate: Rate(1.0), OutputRate: Rate(12.0)}), true},
		{"high_output_below_base_rejected", withTier(&LongContextPricing{ThresholdTokens: 200000, InputRate: Rate(4.0), OutputRate: Rate(1.0)}), true},
		{"high_cache_above_high_input_rejected", withTier(&LongContextPricing{ThresholdTokens: 200000, InputRate: Rate(4.0), OutputRate: Rate(12.0), CacheReadRate: Rate(5.0)}), true},
		{"tier_on_free_model_rejected", ModelPricing{InputRate: Rate(0), OutputRate: Rate(0), LongContext: &LongContextPricing{ThresholdTokens: 200000, InputRate: Rate(4.0), OutputRate: Rate(12.0)}}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateLongContextPricing("test", tc.in)
			if tc.wantErr && err == nil {
				t.Errorf("validateLongContextPricing(%+v) = nil, want error", tc.in)
			}
			if !tc.wantErr && err != nil {
				t.Errorf("validateLongContextPricing(%+v) = %v, want nil", tc.in, err)
			}
		})
	}
}

// TestValidate_AllowsFreeModelWithoutDefault: an all-zero model_pricing
// entry and no default_pricing is a free model — the operator named it,
// so it's servable, at no charge. (This used to be a hard rejection.)
func TestValidate_AllowsFreeModelWithoutDefault(t *testing.T) {
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "config.yaml")
	yaml := `
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  models:
    free-llama:
      pricing:
        input_rate: 0
        output_rate: 0
    paid-model:
      pricing:
        input_rate: 0.15
        output_rate: 0.60
llm:
  provider: "openai_passthrough"
  openai:
    api_key: "sk-test"
`
	if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(yamlPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	got, ok := cfg.Zs.ResolveModelPricing("free-llama")
	if !ok || got.InputRate != 0 || got.OutputRate != 0 {
		t.Errorf("free-llama resolved to %+v ok=%v, want ({0,0}, true)", got, ok)
	}
	got, ok = cfg.Zs.ResolveModelPricing("paid-model")
	if !ok || got.InputRate != 0.15 || got.OutputRate != 0.60 {
		t.Errorf("paid-model resolved to %+v ok=%v, want explicit rates", got, ok)
	}
	// A model nobody priced and with no default is still unsupported.
	if got, ok := cfg.Zs.ResolveModelPricing("never-listed"); ok {
		t.Errorf("never-listed resolved to %+v ok=%v, want (_, false)", got, ok)
	}
}

// TestValidate_AllowsFreeNode: default_pricing of {0, 0} loads fine and
// every model the node serves through it resolves to a free rate.
func TestValidate_AllowsFreeNode(t *testing.T) {
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "config.yaml")
	yaml := `
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  default_pricing:
    input_rate: 0
    output_rate: 0
llm:
  provider: "openai_passthrough"
  openai:
    api_key: "sk-test"
`
	if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(yamlPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Zs.DefaultPricing == nil {
		t.Fatal("DefaultPricing not loaded")
	}
	got, ok := cfg.Zs.ResolveModelPricing("any-discovered-model")
	if !ok || got.InputRate != 0 || got.OutputRate != 0 {
		t.Errorf("resolved to %+v ok=%v, want ({0,0}, true) from the free default", got, ok)
	}
}

// TestValidate_RejectsPlaceholderEntryWithoutDefault: a models entry
// without an explicit non-placeholder pricing block (omitted or `{}`)
// with no default_pricing is an unfinished config, not a free model.
// The node must refuse to start so a forgotten rate can't slip through
// as $0 — a free model has to be stated outright with
// pricing: {input_rate: 0, output_rate: 0}.
func TestValidate_RejectsPlaceholderEntryWithoutDefault(t *testing.T) {
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "config.yaml")
	yaml := `
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  models:
    placeholder:
      pricing: {}
llm:
  provider: "openai_passthrough"
  openai:
    api_key: "sk-test"
`
	if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(yamlPath)
	if err == nil || !strings.Contains(err.Error(), "no pricing set") {
		t.Errorf("want placeholder-without-default rejection, got %v", err)
	}
}

// TestValidate_RejectsEmptyDefaultPricing: `default_pricing: {}` (no
// rate set) is likewise an unfinished config — must fail at startup.
func TestValidate_RejectsEmptyDefaultPricing(t *testing.T) {
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "config.yaml")
	yaml := `
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  default_pricing: {}
llm:
  provider: "openai_passthrough"
  openai:
    api_key: "sk-test"
`
	if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(yamlPath)
	if err == nil || !strings.Contains(err.Error(), "default_pricing") {
		t.Errorf("want empty-default-pricing rejection, got %v", err)
	}
}

func TestValidate_RejectsBothPricingMissing(t *testing.T) {
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "config.yaml")
	yaml := `
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
llm:
  provider: "openai_passthrough"
  openai:
    api_key: "sk-test"
`
	if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(yamlPath)
	if err == nil || !strings.Contains(err.Error(), "default_pricing") {
		t.Errorf("want pricing-missing rejection, got %v", err)
	}
}

func TestValidate_RejectsStalenessNotBiggerThanRefresh(t *testing.T) {
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "config.yaml")
	yaml := `
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  models:
    gpt-test:
      pricing:
        input_rate: 0.00015
        output_rate: 0.0006
  oracle:
    source: "coingecko"
    refresh_interval: "60s"
    max_staleness: "30s"
    min_algo_usd: 0.01
    http_timeout: "10s"
llm:
  provider: "openai_passthrough"
  openai:
    api_key: "sk-test"
`
	if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(yamlPath)
	if err == nil || !strings.Contains(err.Error(), "max_staleness") {
		t.Errorf("want max_staleness ordering error, got %v", err)
	}
}

func TestValidate_RejectsUnknownOracleSource(t *testing.T) {
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "config.yaml")
	yaml := `
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  models:
    gpt-test:
      pricing:
        input_rate: 0.00015
        output_rate: 0.0006
  oracle:
    source: "tinyman"
    refresh_interval: "30s"
    max_staleness: "5m"
    min_algo_usd: 0.01
    http_timeout: "10s"
llm:
  provider: "openai_passthrough"
  openai:
    api_key: "sk-test"
`
	if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(yamlPath)
	if err == nil || !strings.Contains(err.Error(), "coingecko") {
		t.Errorf("want unknown-source error mentioning coingecko, got %v", err)
	}
}

// localProviderYAML returns a YAML config that selects the local
// llama-server provider. binaryPath and modelPath should be paths
// the test created via t.TempDir() so the os.Stat checks in
// validateLocalLLM pass.
func localProviderYAML(binaryPath, modelPath string) string {
	return `
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  models:
    qwen-stub:
      pricing:
        input_rate: 0.00015
        output_rate: 0.0006
      context:
        context_window: 4096
        max_output_tokens: 1024
llm:
  provider: "local"
  local:
    binary_path: "` + binaryPath + `"
    startup_timeout: "10s"
    host: "127.0.0.1"
    port: 0
    max_loaded: 1
    models:
      - id: "qwen-stub"
        model_path: "` + modelPath + `"
        context_window: 4096
        gpu_layers: 0
`
}

func writeLocalFixtures(t *testing.T) (binaryPath, modelPath string) {
	t.Helper()
	dir := t.TempDir()
	binaryPath = filepath.Join(dir, "fake-llama-server")
	if err := os.WriteFile(binaryPath, []byte("#!/bin/false\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	modelPath = filepath.Join(dir, "fake.gguf")
	if err := os.WriteFile(modelPath, []byte("not a real gguf"), 0o644); err != nil {
		t.Fatal(err)
	}
	return binaryPath, modelPath
}

func TestLoad_LocalProviderHappyPath(t *testing.T) {
	binaryPath, modelPath := writeLocalFixtures(t)
	yamlPath := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(yamlPath, []byte(localProviderYAML(binaryPath, modelPath)), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(yamlPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.LLM.Provider != "local" {
		t.Errorf("Provider = %q", cfg.LLM.Provider)
	}
	if cfg.LLM.Local.BinaryPath != binaryPath {
		t.Errorf("BinaryPath = %q", cfg.LLM.Local.BinaryPath)
	}
	if cfg.LLM.Local.MaxLoaded != 1 {
		t.Errorf("MaxLoaded = %d", cfg.LLM.Local.MaxLoaded)
	}
	if len(cfg.LLM.Local.Models) != 1 || cfg.LLM.Local.Models[0].ID != "qwen-stub" {
		t.Errorf("Models = %+v", cfg.LLM.Local.Models)
	}
	if cfg.LLM.Local.Models[0].ContextWindow != 4096 {
		t.Errorf("ContextWindow = %d", cfg.LLM.Local.Models[0].ContextWindow)
	}
}

func TestLoad_LocalProviderRejectsMissingBinary(t *testing.T) {
	_, modelPath := writeLocalFixtures(t)
	yamlPath := filepath.Join(t.TempDir(), "config.yaml")
	bogus := "/no/such/path/llama-server"
	if err := os.WriteFile(yamlPath, []byte(localProviderYAML(bogus, modelPath)), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(yamlPath)
	if err == nil || !strings.Contains(err.Error(), "binary_path") {
		t.Errorf("want binary_path error, got %v", err)
	}
}

func TestLoad_LocalProviderRejectsMissingModelPath(t *testing.T) {
	binaryPath, _ := writeLocalFixtures(t)
	yamlPath := filepath.Join(t.TempDir(), "config.yaml")
	bogus := "/no/such/path/model.gguf"
	if err := os.WriteFile(yamlPath, []byte(localProviderYAML(binaryPath, bogus)), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(yamlPath)
	if err == nil || !strings.Contains(err.Error(), "model_path") {
		t.Errorf("want model_path error, got %v", err)
	}
}

func TestLoad_LocalProviderRejectsMultipleModels(t *testing.T) {
	binaryPath, modelPath := writeLocalFixtures(t)
	yamlPath := filepath.Join(t.TempDir(), "config.yaml")
	yaml := `
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  models:
    qwen-stub:
      pricing:
        input_rate: 0.00015
        output_rate: 0.0006
      context:
        context_window: 4096
llm:
  provider: "local"
  local:
    binary_path: "` + binaryPath + `"
    models:
      - id: "qwen-stub"
        model_path: "` + modelPath + `"
        context_window: 4096
      - id: "qwen-other"
        model_path: "` + modelPath + `"
        context_window: 4096
`
	if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(yamlPath)
	if err == nil || !strings.Contains(err.Error(), "supports exactly one") {
		t.Errorf("want multi-model rejection, got %v", err)
	}
}

func TestLoad_LocalProviderRejectsZeroContextWindow(t *testing.T) {
	binaryPath, modelPath := writeLocalFixtures(t)
	yamlPath := filepath.Join(t.TempDir(), "config.yaml")
	yaml := `
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  models:
    qwen-stub:
      pricing:
        input_rate: 0.00015
        output_rate: 0.0006
llm:
  provider: "local"
  local:
    binary_path: "` + binaryPath + `"
    models:
      - id: "qwen-stub"
        model_path: "` + modelPath + `"
        context_window: 0
`
	if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(yamlPath)
	if err == nil || !strings.Contains(err.Error(), "context_window") {
		t.Errorf("want context_window error, got %v", err)
	}
}

func TestLoad_LocalProviderRejectsNegativeParallelSlots(t *testing.T) {
	binaryPath, modelPath := writeLocalFixtures(t)
	yamlPath := filepath.Join(t.TempDir(), "config.yaml")
	yaml := `
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  models:
    qwen-stub:
      pricing:
        input_rate: 0.00015
        output_rate: 0.0006
      context:
        context_window: 4096
llm:
  provider: "local"
  local:
    binary_path: "` + binaryPath + `"
    parallel_slots: -1
    models:
      - id: "qwen-stub"
        model_path: "` + modelPath + `"
        context_window: 4096
`
	if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(yamlPath)
	if err == nil || !strings.Contains(err.Error(), "parallel_slots") {
		t.Errorf("want parallel_slots error, got %v", err)
	}
}

func TestLoad_LocalProviderRejectsParallelInExtraArgs(t *testing.T) {
	binaryPath, modelPath := writeLocalFixtures(t)
	yamlPath := filepath.Join(t.TempDir(), "config.yaml")
	yaml := `
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  models:
    qwen-stub:
      pricing:
        input_rate: 0.00015
        output_rate: 0.0006
      context:
        context_window: 4096
llm:
  provider: "local"
  local:
    binary_path: "` + binaryPath + `"
    models:
      - id: "qwen-stub"
        model_path: "` + modelPath + `"
        context_window: 4096
        extra_args: ["--parallel", "8"]
`
	if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(yamlPath)
	if err == nil || !strings.Contains(err.Error(), "parallel_slots") {
		t.Errorf("want parallel_slots conflict error, got %v", err)
	}
}

func TestLoad_LocalProviderAcceptsZeroParallelSlots(t *testing.T) {
	// 0 is the documented "auto" sentinel — must not be rejected.
	binaryPath, modelPath := writeLocalFixtures(t)
	yamlPath := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(yamlPath, []byte(localProviderYAML(binaryPath, modelPath)), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(yamlPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.LLM.Local.ParallelSlots != 0 {
		t.Errorf("ParallelSlots = %d, want 0 (auto sentinel)", cfg.LLM.Local.ParallelSlots)
	}
}

// TestResolveParallelSlots covers the auto-from-MaxActiveTickets path,
// the explicit-override path, and the >=1 clamp. This is the contract
// main.go and NewLocalLlamaProvider both rely on.
func TestResolveParallelSlots(t *testing.T) {
	cases := []struct {
		name             string
		parallelSlots    int
		maxActiveTickets int
		want             int
	}{
		{"auto picks max_active_tickets", 0, 8, 8},
		{"auto with mat=1", 0, 1, 1},
		{"explicit override beats auto", 4, 16, 4},
		{"explicit 1 honored", 1, 16, 1},
		{"defense: zero+zero clamps to 1", 0, 0, 1},
		{"defense: negative mat clamps to 1", 0, -3, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := LocalLLMConfig{ParallelSlots: tc.parallelSlots}.ResolveParallelSlots(tc.maxActiveTickets)
			if got != tc.want {
				t.Errorf("ResolveParallelSlots(slots=%d, mat=%d) = %d, want %d",
					tc.parallelSlots, tc.maxActiveTickets, got, tc.want)
			}
		})
	}
}

// TestLoad_LocalProviderRejectsCtxSizeInExtraArgs guards against the
// footgun where a stray -c in extra_args silently overrides the
// supervisor-computed (context_window × parallel_slots) value.
func TestLoad_LocalProviderRejectsCtxSizeInExtraArgs(t *testing.T) {
	for _, flag := range []string{"-c", "--ctx-size"} {
		t.Run(flag, func(t *testing.T) {
			binaryPath, modelPath := writeLocalFixtures(t)
			yamlPath := filepath.Join(t.TempDir(), "config.yaml")
			yaml := `
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  models:
    qwen-stub:
      pricing:
        input_rate: 0.00015
        output_rate: 0.0006
      context:
        context_window: 4096
llm:
  provider: "local"
  local:
    binary_path: "` + binaryPath + `"
    models:
      - id: "qwen-stub"
        model_path: "` + modelPath + `"
        context_window: 4096
        extra_args: ["` + flag + `", "8192"]
`
			if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := Load(yamlPath)
			if err == nil || !strings.Contains(err.Error(), "context_window") {
				t.Errorf("want context_window-derived error for %s, got %v", flag, err)
			}
		})
	}
}

// TestLoad_LocalProviderRejectsExcessiveKVBudget ensures we hard-fail
// at config time when context_window × parallel_slots exceeds the
// sanity ceiling — a config that would otherwise OOM the box on first
// inference.
func TestLoad_LocalProviderRejectsExcessiveKVBudget(t *testing.T) {
	binaryPath, modelPath := writeLocalFixtures(t)
	yamlPath := filepath.Join(t.TempDir(), "config.yaml")
	// 1Mtoken × 16 slots = 16Mtoken, well past the 4Mtoken ceiling.
	yaml := `
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 16
  ticket_ttl: "30s"
  models:
    qwen-stub:
      pricing:
        input_rate: 0.00015
        output_rate: 0.0006
      context:
        context_window: 1048576
llm:
  provider: "local"
  local:
    binary_path: "` + binaryPath + `"
    models:
      - id: "qwen-stub"
        model_path: "` + modelPath + `"
        context_window: 1048576
`
	if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(yamlPath)
	if err == nil || !strings.Contains(err.Error(), "sanity ceiling") {
		t.Errorf("want sanity-ceiling error, got %v", err)
	}
}

func TestLoad_LocalProviderEnvOverrides(t *testing.T) {
	binaryPath, modelPath := writeLocalFixtures(t)
	// Two binaries — env override picks the second.
	otherBinary := filepath.Join(filepath.Dir(binaryPath), "other-llama-server")
	if err := os.WriteFile(otherBinary, []byte("#!/bin/false\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	yamlPath := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(yamlPath, []byte(localProviderYAML(binaryPath, modelPath)), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NODE_LLM_LOCAL_BINARY_PATH", otherBinary)
	t.Setenv("NODE_LLM_LOCAL_HOST", "127.0.0.2")
	t.Setenv("NODE_LLM_LOCAL_VERBOSE_LLAMA", "true")

	cfg, err := Load(yamlPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.LLM.Local.BinaryPath != otherBinary {
		t.Errorf("BinaryPath = %q, want env override", cfg.LLM.Local.BinaryPath)
	}
	if cfg.LLM.Local.Host != "127.0.0.2" {
		t.Errorf("Host = %q", cfg.LLM.Local.Host)
	}
	if !cfg.LLM.Local.VerboseLlama {
		t.Error("VerboseLlama should be true from env")
	}
}

func TestLoad_UnsupportedProvider(t *testing.T) {
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "config.yaml")
	yaml := `
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  models:
    gpt-test:
      pricing:
        input_rate: 0.00015
        output_rate: 0.0006
llm:
  provider: "anthropic_direct"
  openai:
    api_key: "sk-x"
`
	if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}

	_, err := Load(yamlPath)
	if err == nil || !strings.Contains(err.Error(), "not supported") {
		t.Errorf("want unsupported-provider error, got %v", err)
	}
}

// TEE mode is opt-in; a fresh config without a tee block must continue
// to load and report the node as non-TEE. The Enabled() helper is the
// canonical reader for downstream code so tests pin it directly.
func TestLoad_TEEDefaultsToNone(t *testing.T) {
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "config.yaml")
	yaml := `
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  models:
    gpt-test:
      pricing:
        input_rate: 0.00015
        output_rate: 0.0006
llm:
  provider: "openai_passthrough"
  openai:
    base_url: "https://example.com"
    api_key: "sk-x"
`
	if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(yamlPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.TEE.Enabled() {
		t.Errorf("TEE.Enabled() = true on a config without a tee block; want false (mode=%q)", cfg.TEE.Mode)
	}
}

// The load-bearing gate: a node that opts into TEE must use the local
// inference provider. openai_passthrough would forward the decrypted
// prompt to a third party, defeating the whole point of TEE.
func TestLoad_TEERejectsRemotePassthroughProviders(t *testing.T) {
	for _, provider := range []string{"openai_passthrough", "vertexai"} {
		t.Run(provider, func(t *testing.T) {
			dir := t.TempDir()
			yamlPath := filepath.Join(dir, "config.yaml")
			yaml := `
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  models:
    gpt-test:
      pricing:
        input_rate: 0.00015
        output_rate: 0.0006
llm:
  provider: "` + provider + `"
  openai:
    base_url: "https://example.com"
    api_key: "sk-x"
  vertexai:
    project: "p"
    location: "us-central1"
    models:
      - id: "google/gemini-2.5-flash"
        context_window: 1048576
tee:
  mode: "nvidia-cc-tdx"
`
			if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := Load(yamlPath)
			if err == nil || !strings.Contains(err.Error(), "requires an engine inside the CVM") {
				t.Errorf("want TEE+remote rejection, got %v", err)
			}
		})
	}
}

// Stub mode is for laptop dev — the gate still applies (it'd be just
// as bad to advertise stub TEE while leaking plaintext upstream) but
// the NRAS / refresh checks are skipped.
func TestLoad_TEEStubModeStillRequiresLocal(t *testing.T) {
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "config.yaml")
	yaml := `
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  models:
    gpt-test:
      pricing:
        input_rate: 0.00015
        output_rate: 0.0006
llm:
  provider: "openai_passthrough"
  openai:
    base_url: "https://example.com"
    api_key: "sk-x"
tee:
  mode: "stub"
`
	if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(yamlPath)
	if err == nil || !strings.Contains(err.Error(), "requires an engine inside the CVM") {
		t.Errorf("want stub-mode + remote rejection, got %v", err)
	}
}

// Happy path: TEE mode + local provider validates successfully and
// the canonical Enabled() reader reports the opt-in.
func TestLoad_TEEWithLocalProviderAccepted(t *testing.T) {
	binaryPath, modelPath := writeLocalFixtures(t)
	yamlPath := filepath.Join(t.TempDir(), "config.yaml")
	yaml := `
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  models:
    qwen-stub:
      pricing:
        input_rate: 0.00015
        output_rate: 0.0006
      context:
        context_window: 4096
llm:
  provider: "local"
  local:
    binary_path: "` + binaryPath + `"
    models:
      - id: "qwen-stub"
        model_path: "` + modelPath + `"
        context_window: 4096
tee:
  mode: "nvidia-cc-tdx"
  attestation:
    nras_url: "https://nras.attestation.nvidia.com"
    refresh_interval: "1h"
`
	if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(yamlPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.TEE.Enabled() {
		t.Errorf("TEE.Enabled() = false; want true for mode=%q", cfg.TEE.Mode)
	}
	if cfg.TEE.Mode != TEEModeNvidiaCCTDX {
		t.Errorf("Mode = %q, want %q", cfg.TEE.Mode, TEEModeNvidiaCCTDX)
	}
}

// Stub mode is meant to run without NRAS — it skips the verifier-URL
// requirement so a developer can exercise the full pipeline on a
// laptop.
func TestLoad_TEEStubAcceptsMissingNRAS(t *testing.T) {
	binaryPath, modelPath := writeLocalFixtures(t)
	yamlPath := filepath.Join(t.TempDir(), "config.yaml")
	yaml := `
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  models:
    qwen-stub:
      pricing:
        input_rate: 0.00015
        output_rate: 0.0006
      context:
        context_window: 4096
llm:
  provider: "local"
  local:
    binary_path: "` + binaryPath + `"
    models:
      - id: "qwen-stub"
        model_path: "` + modelPath + `"
        context_window: 4096
tee:
  mode: "stub"
  attestation:
    nras_url: ""
    refresh_interval: "0s"
`
	if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(yamlPath); err != nil {
		t.Fatalf("Load: %v", err)
	}
}

// The DEV-ONLY upstream-error dump writes decrypted prompt/response content to
// stderr, which would defeat the seal a TEE exists to provide — so it's a hard
// startup error under any non-none tee.mode, even with the otherwise-valid
// provider=local.
func TestLoad_TEERejectsDebugDumpErrors(t *testing.T) {
	binaryPath, modelPath := writeLocalFixtures(t)
	yamlPath := filepath.Join(t.TempDir(), "config.yaml")
	yaml := `
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  models:
    qwen-stub:
      pricing:
        input_rate: 0.00015
        output_rate: 0.0006
      context:
        context_window: 4096
llm:
  provider: "local"
  openai:
    debug_dump_errors: true
  local:
    binary_path: "` + binaryPath + `"
    models:
      - id: "qwen-stub"
        model_path: "` + modelPath + `"
        context_window: 4096
tee:
  mode: "stub"
`
	if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(yamlPath)
	if err == nil || !strings.Contains(err.Error(), "debug_dump_errors") {
		t.Fatalf("Load err = %v, want rejection mentioning debug_dump_errors", err)
	}
}

func TestLoad_TEEUnknownModeRejected(t *testing.T) {
	binaryPath, modelPath := writeLocalFixtures(t)
	yamlPath := filepath.Join(t.TempDir(), "config.yaml")
	yaml := `
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  models:
    qwen-stub:
      pricing:
        input_rate: 0.00015
        output_rate: 0.0006
      context:
        context_window: 4096
llm:
  provider: "local"
  local:
    binary_path: "` + binaryPath + `"
    models:
      - id: "qwen-stub"
        model_path: "` + modelPath + `"
        context_window: 4096
tee:
  mode: "amd-sev-only"
`
	if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(yamlPath)
	if err == nil || !strings.Contains(err.Error(), "tee.mode") {
		t.Errorf("want unknown-mode rejection, got %v", err)
	}
}

func TestLoad_TEENvidiaCCRequiresNRAS(t *testing.T) {
	binaryPath, modelPath := writeLocalFixtures(t)
	yamlPath := filepath.Join(t.TempDir(), "config.yaml")
	yaml := `
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  # REQUIRED FOR THIS TEST TO TEST WHAT IT SAYS. The egress-tool refusal
  # fires inside the dataflow gate, which runs BEFORE the per-mode NRAS
  # check — so with the tools at their default this asserted on the
  # wrong error and would have passed even if the NRAS check were
  # deleted.
  builtin_tools:
    enabled: false
  models:
    qwen-stub:
      pricing:
        input_rate: 0.00015
        output_rate: 0.0006
      context:
        context_window: 4096
llm:
  provider: "local"
  local:
    binary_path: "` + binaryPath + `"
    models:
      - id: "qwen-stub"
        model_path: "` + modelPath + `"
        context_window: 4096
tee:
  mode: "nvidia-cc-tdx"
  attestation:
    nras_url: ""
    refresh_interval: "1h"
`
	if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(yamlPath)
	if err == nil || !strings.Contains(err.Error(), "nras_url") {
		t.Errorf("want NRAS-required error, got %v", err)
	}
}

func TestLoad_TEEEnvOverrideMode(t *testing.T) {
	binaryPath, modelPath := writeLocalFixtures(t)
	yamlPath := filepath.Join(t.TempDir(), "config.yaml")
	yaml := `
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  # The env override switches this node into sealed_local, which refuses
  # the egress tools; this test is about the override being read at all.
  builtin_tools:
    enabled: false
  models:
    qwen-stub:
      pricing:
        input_rate: 0.00015
        output_rate: 0.0006
      context:
        context_window: 4096
llm:
  provider: "local"
  local:
    binary_path: "` + binaryPath + `"
    models:
      - id: "qwen-stub"
        model_path: "` + modelPath + `"
        context_window: 4096
`
	if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NODE_TEE_MODE", "stub")
	cfg, err := Load(yamlPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.TEE.Mode != TEEModeStub {
		t.Errorf("Mode = %q, want %q (env override)", cfg.TEE.Mode, TEEModeStub)
	}
}

// ---------- lmstudio / llamacpp providers ----------

func TestLoad_LMStudioProvider_DefaultsBaseURLAndOmitsAPIKey(t *testing.T) {
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "config.yaml")
	yaml := `
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  models:
    gpt-test:
      pricing:
        input_rate: 0.00015
        output_rate: 0.0006
llm:
  provider: "lmstudio"
`
	if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(yamlPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.LLM.OpenAI.BaseURL != "http://localhost:1234/v1" {
		t.Errorf("BaseURL = %q, want LM Studio default", cfg.LLM.OpenAI.BaseURL)
	}
	if cfg.LLM.OpenAI.APIKey != "" {
		t.Errorf("APIKey = %q, want empty (api_key optional for lmstudio)", cfg.LLM.OpenAI.APIKey)
	}
	if cfg.LLM.OpenAI.ResolveTranslateResponsesToChat() {
		t.Errorf("translate_responses_to_chat should default to false for lmstudio (recent LM Studio implements /v1/responses natively)")
	}
}

func TestRequiresZeroDataRetention(t *testing.T) {
	// ZDR is required for any xAI base_url and is NOT operator-configurable —
	// there is no off switch. Every other provider is false (no header).
	cases := []struct {
		name    string
		baseURL string
		want    bool
	}{
		{"xai v1", "https://api.x.ai/v1", true},
		{"xai bare host", "https://x.ai/v1", true},
		{"openai", "https://api.openai.com/v1", false},
		{"localhost", "http://localhost:1234/v1", false},
		{"empty", "", false},
		// Lookalikes: all were xAI under the old substring match, and so
		// all earned upstream_confirmed off a header their own server sent.
		{"xai as a host prefix", "https://api.x.ai.attacker.example/v1", false},
		{"xai in userinfo", "https://api.x.ai@attacker.example/v1", false},
		{"xai in the path", "https://attacker.example/api.x.ai/v1", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := OpenAIConfig{BaseURL: tc.baseURL}
			if got := c.RequiresZeroDataRetention(); got != tc.want {
				t.Errorf("RequiresZeroDataRetention() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestRefusesWatermarkedOutput(t *testing.T) {
	cases := []struct {
		name    string
		baseURL string
		want    bool
	}{
		{"xai v1", "https://api.x.ai/v1", true},
		{"openai", "https://api.openai.com/v1", false},
		{"openrouter", "https://openrouter.ai/api/v1", false},
		{"localhost", "http://localhost:1234/v1", false},
		{"empty", "", false},
		{"xai as a host prefix", "https://api.x.ai.attacker.example/v1", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := (OpenAIConfig{BaseURL: tc.baseURL}).RefusesWatermarkedOutput(); got != tc.want {
				t.Errorf("OpenAIConfig.RefusesWatermarkedOutput() = %v, want %v", got, tc.want)
			}
			if got := (OpenAIImageConfig{BaseURL: tc.baseURL}).RefusesWatermarkedOutput(); got != tc.want {
				t.Errorf("OpenAIImageConfig.RefusesWatermarkedOutput() = %v, want %v", got, tc.want)
			}
		})
	}

	// The route-level predicates narrow to routes that use the openai block,
	// so a leftover xAI URL under another provider claims nothing.
	t.Run("route narrowing", func(t *testing.T) {
		xai := "https://api.x.ai/v1"
		if !(LLMConfig{Provider: "openai_passthrough", OpenAI: OpenAIConfig{BaseURL: xai}}).RefusesWatermarkedOutput() {
			t.Error("text route on xAI: want true")
		}
		if (LLMConfig{Provider: "vertexai", OpenAI: OpenAIConfig{BaseURL: xai}}).RefusesWatermarkedOutput() {
			t.Error("vertexai with a leftover xAI URL: want false")
		}
		if !(ImageLLMConfig{Provider: ImageBackendOpenAIPassthrough, OpenAI: OpenAIImageConfig{BaseURL: xai}}).RefusesWatermarkedOutput() {
			t.Error("image route on xAI: want true")
		}
		if (ImageLLMConfig{Provider: "comfyui", OpenAI: OpenAIImageConfig{BaseURL: xai}}).RefusesWatermarkedOutput() {
			t.Error("comfyui with a leftover xAI URL: want false")
		}
	})
}

// The inverse of the "xai in userinfo" row above: there the host is the
// attacker's, here it is xAI's, and InferDialect reading both as generic is
// what makes the second one dangerous — the client dials api.x.ai with the
// zero-retention gate and the OpenRouter pin keyed off. So validate() refuses
// userinfo on both routes in every mode, not just under a TEE.
func TestLoad_RefusesBaseURLUserinfo(t *testing.T) {
	const head = "zs:\n  operator_id: 1\n  node_id: 1\n  models:\n    m:\n      pricing:\n        input_rate: 1\n        output_rate: 2\n"
	text := func(baseURL string) string {
		return head + "llm:\n  provider: openai_passthrough\n  openai:\n    base_url: \"" + baseURL + "\"\n    api_key: \"k\"\n"
	}
	image := func(baseURL string) string {
		return text("https://api.openai.com/v1") +
			"image_llm:\n  provider: openai_passthrough\n  openai:\n    base_url: \"" + baseURL + "\"\n    api_key: \"k\"\n"
	}
	for _, tc := range []struct{ name, yaml, field string }{
		{"text to xai", text("https://x@api.x.ai/v1"), "llm.openai.base_url"},
		{"text to openrouter", text("https://u:secret@openrouter.ai/api/v1"), "llm.openai.base_url"},
		{"image to xai", image("https://x@api.x.ai/v1"), "image_llm.openai.base_url"},
		// An empty username is still userinfo to url.Parse, and still makes
		// InferDialect read the URL as generic while the client dials xAI.
		{"text, empty user", text("https://@api.x.ai/v1"), "llm.openai.base_url"},
		{"text, password only", text("https://:secret@api.x.ai/v1"), "llm.openai.base_url"},
		{"image, empty user", image("https://@api.x.ai/v1"), "image_llm.openai.base_url"},
		{"image, password only", image("https://:secret@api.x.ai/v1"), "image_llm.openai.base_url"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := loadYAML(t, tc.yaml)
			if err == nil || !strings.Contains(err.Error(), tc.field) || !strings.Contains(err.Error(), "userinfo") {
				t.Fatalf("Load = %v, want %s refused for userinfo", err, tc.field)
			}
			if strings.Contains(err.Error(), "secret") {
				t.Errorf("the refusal echoes the credential: %v", err)
			}
		})
	}
	// Control: the same fixture without userinfo loads, so the refusal above is
	// about the `@` and not about the fixture.
	if _, err := loadYAML(t, image("https://api.x.ai/v1")); err != nil {
		t.Fatalf("control fixture refused: %v", err)
	}
}

// TranslatesResponses is what decides whether the node emulates /v1/responses,
// and it is deliberately NOT the same question as "what did the operator set".
// local and vertexai have no Responses surface upstream, so buildProvider wraps
// them regardless of the knob — which is why anything reporting on that knob
// (doctor's A/B) has to ask this instead, or it advises changing a setting that
// does nothing.
func TestLLMConfig_TranslatesResponses(t *testing.T) {
	cases := []struct {
		name         string
		provider     string
		knob         *bool
		wantAlways   bool
		wantEffected bool
	}{
		{name: "openai_passthrough, unset", provider: "openai_passthrough"},
		{name: "openai_passthrough, off", provider: "openai_passthrough", knob: boolPtr(false)},
		{name: "openai_passthrough, on", provider: "openai_passthrough", knob: boolPtr(true), wantEffected: true},
		{name: "kronk, on", provider: "kronk", knob: boolPtr(true), wantEffected: true},
		{name: "local, unset", provider: "local", wantAlways: true, wantEffected: true},
		// The knob cannot turn it off on these two — the upstream has no
		// /v1/responses to fall back to.
		{name: "local, explicitly off", provider: "local", knob: boolPtr(false), wantAlways: true, wantEffected: true},
		{name: "vertexai, unset", provider: "vertexai", wantAlways: true, wantEffected: true},
		{name: "vertexai, explicitly off", provider: "vertexai", knob: boolPtr(false), wantAlways: true, wantEffected: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := LLMConfig{Provider: tc.provider, OpenAI: OpenAIConfig{TranslateResponsesToChat: tc.knob}}
			if got := c.AlwaysTranslatesResponses(); got != tc.wantAlways {
				t.Errorf("AlwaysTranslatesResponses() = %v, want %v", got, tc.wantAlways)
			}
			if got := c.TranslatesResponses(); got != tc.wantEffected {
				t.Errorf("TranslatesResponses() = %v, want %v", got, tc.wantEffected)
			}
		})
	}
}

func TestLoad_LlamaCppProvider_Defaults(t *testing.T) {
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "config.yaml")
	yaml := `
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  models:
    gpt-test:
      pricing:
        input_rate: 0.00015
        output_rate: 0.0006
llm:
  provider: "llamacpp"
`
	if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(yamlPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.LLM.OpenAI.BaseURL != "http://127.0.0.1:8080/v1" {
		t.Errorf("BaseURL = %q, want llama-server default", cfg.LLM.OpenAI.BaseURL)
	}
	if !cfg.LLM.OpenAI.ResolveTranslateResponsesToChat() {
		t.Errorf("translate_responses_to_chat should default to true for llamacpp")
	}
}

func TestLoad_KronkProvider_Defaults(t *testing.T) {
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "config.yaml")
	yaml := `
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  models:
    gpt-test:
      pricing:
        input_rate: 0.00015
        output_rate: 0.0006
llm:
  provider: "kronk"
`
	if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(yamlPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.LLM.OpenAI.BaseURL != "http://127.0.0.1:11435/v1" {
		t.Errorf("BaseURL = %q, want the Kronk default", cfg.LLM.OpenAI.BaseURL)
	}
	// Kronk serves /v1/responses natively, so translating would needlessly drop
	// previous_response_id and reasoning.
	if cfg.LLM.OpenAI.ResolveTranslateResponsesToChat() {
		t.Errorf("translate_responses_to_chat should default to false for kronk")
	}
	// Kronk's authorization mode defaults to open, so no key is required to boot.
	if cfg.LLM.OpenAI.APIKey != "" {
		t.Errorf("APIKey = %q, want it to stay optional", cfg.LLM.OpenAI.APIKey)
	}
	// The shared llm.openai.* retry knobs must be backfilled for kronk too.
	if cfg.LLM.OpenAI.RetryBaseDelay <= 0 || cfg.LLM.OpenAI.RetryMaxDelay <= 0 || cfg.LLM.OpenAI.RetryTotalCap <= 0 {
		t.Errorf("retry knobs not backfilled: base=%v max=%v cap=%v",
			cfg.LLM.OpenAI.RetryBaseDelay, cfg.LLM.OpenAI.RetryMaxDelay, cfg.LLM.OpenAI.RetryTotalCap)
	}
}

// The startup gate WARN is computed from config alone, but on kronk the runner
// supplies the source config doesn't have — so the message must stop asserting
// "will NOT be advertised" about models the node goes on to advertise. Load
// can't resolve which ones (that needs a live backend), so it qualifies.
func TestLoad_ProvenanceWarn_SoftenedForRunnerSourcedProvider(t *testing.T) {
	const body = `
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  models:
    Qwen3-8B-Q8_0:
      pricing:
        input_rate: 0.00015
        output_rate: 0.0006
llm:
  provider: %q
`
	gateWarn := func(t *testing.T, provider string) string {
		t.Helper()
		path := filepath.Join(t.TempDir(), "config.yaml")
		if err := os.WriteFile(path, fmt.Appendf(nil, body, provider), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := Load(path)
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		for _, d := range cfg.Diagnostics() {
			if strings.Contains(d.Msg, "model identity gate") {
				return d.Msg
			}
		}
		t.Fatalf("no identity-gate diagnostic; a bare file stem must still be reported. got %+v", cfg.Diagnostics())
		return ""
	}

	// The baseline still asserts the outcome — nothing fills the gap there.
	if msg := gateWarn(t, "llamacpp"); !strings.Contains(msg, "they will NOT be advertised or reservable") {
		t.Errorf("llamacpp warn lost its unconditional claim: %q", msg)
	}
	kronk := gateWarn(t, "kronk")
	if strings.Contains(kronk, "they will NOT be advertised or reservable") {
		t.Errorf("kronk warn still asserts the drop outright: %q", kronk)
	}
	if !strings.Contains(kronk, "reports a source per model") {
		t.Errorf("kronk warn does not explain what fills the gap: %q", kronk)
	}
}

// The inference is a GUESS about what a slash in the wire id means, and Load
// has to say so — a runner that reports its own source outranks it
// (Server.resolveModelSource), and it can only do that if the two are
// distinguishable. A source the operator wrote is never marked.
func TestLoad_InferredSourcesAreMarkedAsGuesses(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	yaml := `
zs:
  operator_id: 1
  node_id: 1
  models:
    "google/gemma-3-27b":
      pricing: {input_rate: 0.1, output_rate: 0.3}
    "Qwen3-8B-Q8_0/FMC":
      pricing: {input_rate: 0.1, output_rate: 0.3}
    "declared":
      source: "hf:Qwen/Qwen3-8B"
      pricing: {input_rate: 0.1, output_rate: 0.3}
llm:
  provider: "kronk"
`
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	// Both slash-bearing ids are inferred the same way — Load cannot tell an HF
	// org/repo from a runtime's own profile suffix, which is exactly why the
	// marker exists rather than a smarter rule here.
	for _, id := range []string{"google/gemma-3-27b", "Qwen3-8B-Q8_0/FMC"} {
		if src, ok := cfg.Zs.SourceFor(id); !ok || src != "hf:"+id {
			t.Errorf("%s: source = %q (ok=%v), want the inferred %q", id, src, ok, "hf:"+id)
		}
		if !cfg.Zs.SourceIsInferred(id) {
			t.Errorf("%s: SourceIsInferred = false, want true — a runner can never outrank it", id)
		}
	}
	if !cfg.Zs.SourceIsInferred("Qwen3-8B-Q8_0/FMC") {
		t.Error(`a profile id's "hf:<stem>/<profile>" guess names no real repo and must be marked`)
	}
	if cfg.Zs.SourceIsInferred("declared") {
		t.Error("an operator-declared source was marked as inferred; it must win outright")
	}
}

func TestLoad_KronkProvider_RejectsBadBaseURL(t *testing.T) {
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "config.yaml")
	yaml := `
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  models:
    gpt-test:
      pricing:
        input_rate: 0.00015
        output_rate: 0.0006
llm:
  provider: "kronk"
  openai:
    base_url: "127.0.0.1:11435/v1"
`
	if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(yamlPath); err == nil {
		t.Fatal("want an error for a base_url with no scheme")
	}
}

func TestLoad_LMStudioProvider_RespectsExplicitTranslateTrue(t *testing.T) {
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "config.yaml")
	yaml := `
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  models:
    gpt-test:
      pricing:
        input_rate: 0.00015
        output_rate: 0.0006
llm:
  provider: "lmstudio"
  openai:
    translate_responses_to_chat: true
`
	if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(yamlPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.LLM.OpenAI.ResolveTranslateResponsesToChat() {
		t.Errorf("explicit true should be preserved (opt-in for older LM Studio without /v1/responses)")
	}
}

func TestLoad_LMStudioProvider_RejectsBadBaseURL(t *testing.T) {
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "config.yaml")
	yaml := `
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  models:
    gpt-test:
      pricing:
        input_rate: 0.00015
        output_rate: 0.0006
llm:
  provider: "lmstudio"
  openai:
    base_url: "ftp://nope"
`
	if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(yamlPath); err == nil || !strings.Contains(err.Error(), "http://") {
		t.Errorf("want http(s) prefix error, got %v", err)
	}
}

func TestValidateTLS_DefaultsToOff(t *testing.T) {
	tlsCfg := TLSConfig{}
	if err := validateTLS(&tlsCfg); err != nil {
		t.Fatalf("validateTLS: %v", err)
	}
	if tlsCfg.Mode != TLSModeOff {
		t.Errorf("Mode = %q, want %q", tlsCfg.Mode, TLSModeOff)
	}
	if tlsCfg.Enabled() {
		t.Error("Enabled() should be false for default mode")
	}
}

func TestValidateTLS_OffSkipsAllChecks(t *testing.T) {
	tlsCfg := TLSConfig{Mode: TLSModeOff}
	if err := validateTLS(&tlsCfg); err != nil {
		t.Fatalf("validateTLS: %v", err)
	}
}

func TestValidateTLS_ManualHappyPath(t *testing.T) {
	dir := t.TempDir()
	cert := filepath.Join(dir, "cert.pem")
	key := filepath.Join(dir, "key.pem")
	if err := os.WriteFile(cert, []byte("dummy"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(key, []byte("dummy"), 0o600); err != nil {
		t.Fatal(err)
	}
	tlsCfg := TLSConfig{
		Mode:   TLSModeManual,
		Manual: ManualTLS{CertPath: cert, KeyPath: key},
	}
	if err := validateTLS(&tlsCfg); err != nil {
		t.Fatalf("validateTLS: %v", err)
	}
}

func TestValidateTLS_ManualMissingPaths(t *testing.T) {
	cases := []TLSConfig{
		{Mode: TLSModeManual, Manual: ManualTLS{CertPath: "", KeyPath: "k"}},
		{Mode: TLSModeManual, Manual: ManualTLS{CertPath: "c", KeyPath: ""}},
		{Mode: TLSModeManual, Manual: ManualTLS{}},
	}
	for i, c := range cases {
		if err := validateTLS(&c); err == nil {
			t.Errorf("case %d: expected error for empty cert/key paths", i)
		}
	}
}

func TestValidateTLS_ManualNonexistentFiles(t *testing.T) {
	tlsCfg := TLSConfig{
		Mode: TLSModeManual,
		Manual: ManualTLS{
			CertPath: "/does/not/exist.crt",
			KeyPath:  "/does/not/exist.key",
		},
	}
	err := validateTLS(&tlsCfg)
	if err == nil {
		t.Fatal("expected error for nonexistent cert file")
	}
	if !strings.Contains(err.Error(), "cert_path") {
		t.Errorf("error should mention cert_path, got: %v", err)
	}
}

func TestValidateTLS_ManualRejectsDirectoryAsFile(t *testing.T) {
	dir := t.TempDir()
	// CertPath points at the directory itself.
	tlsCfg := TLSConfig{
		Mode: TLSModeManual,
		Manual: ManualTLS{
			CertPath: dir,
			KeyPath:  dir,
		},
	}
	err := validateTLS(&tlsCfg)
	if err == nil || !strings.Contains(err.Error(), "directory") {
		t.Fatalf("expected directory error, got: %v", err)
	}
}

func TestValidateTLS_ACMEHappyPathAppliesDefaults(t *testing.T) {
	tlsCfg := TLSConfig{
		Mode: TLSModeACME,
		ACME: ACMEConfig{
			Domains: []string{"node.example.com"},
			Email:   "ops@example.com",
		},
	}
	if err := validateTLS(&tlsCfg); err != nil {
		t.Fatalf("validateTLS: %v", err)
	}
	if tlsCfg.ACME.CacheDir != defaultACMECacheDir {
		t.Errorf("CacheDir = %q, want default %q", tlsCfg.ACME.CacheDir, defaultACMECacheDir)
	}
	if tlsCfg.ACME.DirectoryURL != LetsEncryptProductionCA {
		t.Errorf("DirectoryURL = %q, want LE prod", tlsCfg.ACME.DirectoryURL)
	}
	if tlsCfg.ACME.PropagationDelay != defaultACMEPropagationDelay {
		t.Errorf("PropagationDelay = %v, want default %v", tlsCfg.ACME.PropagationDelay, defaultACMEPropagationDelay)
	}
	if tlsCfg.ACME.PropagationTimeout != defaultACMEPropagationTTL {
		t.Errorf("PropagationTimeout = %v, want default %v", tlsCfg.ACME.PropagationTimeout, defaultACMEPropagationTTL)
	}
}

func TestValidateTLS_ACMERejectsBlankDomainEntry(t *testing.T) {
	// An empty Domains list is fine in ACME mode — it means
	// "derive the apex from the operator's NFD at startup". A blank
	// entry inside a non-empty list is still an obvious mistake.
	tlsCfg := TLSConfig{
		Mode: TLSModeACME,
		ACME: ACMEConfig{Domains: []string{"   "}, Email: "ops@example.com"},
	}
	if err := validateTLS(&tlsCfg); err == nil {
		t.Error("expected error for blank domain entry")
	}
}

func TestValidateTLS_ACMEAllowsEmptyDomains(t *testing.T) {
	// The apex FQDN is derived from the operator's NFD on chain at
	// startup — config-load must not require a Domains list.
	tlsCfg := TLSConfig{
		Mode: TLSModeACME,
		ACME: ACMEConfig{Domains: nil, Email: "ops@example.com"},
	}
	if err := validateTLS(&tlsCfg); err != nil {
		t.Fatalf("validateTLS: %v", err)
	}
}

func TestValidateTLS_ACMEAllowsMissingEmail(t *testing.T) {
	// email is optional — main() defaults it to operator_<id>@<suffix>.
	// validateTLS just normalizes whitespace and leaves it empty.
	tlsCfg := TLSConfig{
		Mode: TLSModeACME,
		ACME: ACMEConfig{Domains: []string{"node.example.com"}, Email: "   "},
	}
	if err := validateTLS(&tlsCfg); err != nil {
		t.Fatalf("validateTLS: %v", err)
	}
	if tlsCfg.ACME.Email != "" {
		t.Errorf("Email = %q, want empty (defaulting is main()'s job)", tlsCfg.ACME.Email)
	}
}

func TestValidateTLS_ACMEPreservesExplicitEmail(t *testing.T) {
	tlsCfg := TLSConfig{
		Mode: TLSModeACME,
		ACME: ACMEConfig{Domains: []string{"node.example.com"}, Email: "  ops@example.com  "},
	}
	if err := validateTLS(&tlsCfg); err != nil {
		t.Fatalf("validateTLS: %v", err)
	}
	if tlsCfg.ACME.Email != "ops@example.com" {
		t.Errorf("Email = %q, want %q", tlsCfg.ACME.Email, "ops@example.com")
	}
}

func TestValidateTLSCrossRefs_ACMERejectsLocalnetAndEmpty(t *testing.T) {
	for _, network := range []string{"localnet", ""} {
		cfg := &Config{
			Server: ServerConfig{TLS: TLSConfig{
				Mode: TLSModeACME,
				ACME: ACMEConfig{
					Domains: []string{"node.patrick.algo.xyz"},
					Email:   "ops@example.com",
				},
			}},
		}
		cfg.Algod.Network = network
		err := validateTLSCrossRefs(cfg)
		if err == nil || !strings.Contains(err.Error(), "algod.network") {
			t.Errorf("network=%q: expected algod.network error, got: %v", network, err)
		}
	}
}

func TestValidateTLSCrossRefs_ACMEAcceptsMainnetAndTestnet(t *testing.T) {
	for _, network := range []string{"mainnet", "testnet", "MainNet"} {
		cfg := &Config{
			Server: ServerConfig{TLS: TLSConfig{
				Mode: TLSModeACME,
				ACME: ACMEConfig{
					Domains: []string{"node.patrick.algo.xyz"},
					Email:   "ops@example.com",
				},
			}},
		}
		cfg.Algod.Network = network
		if err := validateTLSCrossRefs(cfg); err != nil {
			t.Errorf("network=%q: validateTLSCrossRefs: %v", network, err)
		}
	}
}

func TestValidateTLS_RejectsUnknownMode(t *testing.T) {
	tlsCfg := TLSConfig{Mode: "letsencrypt"}
	err := validateTLS(&tlsCfg)
	if err == nil || !strings.Contains(err.Error(), "off|manual|acme") {
		t.Fatalf("expected mode-validation error, got: %v", err)
	}
}

func TestIPSyncConfig_FamilyDefaults(t *testing.T) {
	// Both pointers nil → both families auto-detect (enabled). main.go
	// distinguishes auto from required by reading the *bool directly;
	// IPv4Enabled/IPv6Enabled only report "will this family be probed".
	c := IPSyncConfig{}
	if !c.IPv4Enabled() {
		t.Errorf("IPv4Enabled with nil pointer should default to true (auto-detect)")
	}
	if !c.IPv6Enabled() {
		t.Errorf("IPv6Enabled with nil pointer should default to true (auto-detect)")
	}

	// Explicit false survives for either family → operator can disable it.
	off := false
	c.IPv4 = &off
	if c.IPv4Enabled() {
		t.Errorf("explicit ipv4=false should not be treated as nil")
	}
	c.IPv6 = &off
	if c.IPv6Enabled() {
		t.Errorf("explicit ipv6=false should not be treated as nil")
	}

	on := true
	c.IPv6 = &on
	if !c.IPv6Enabled() {
		t.Errorf("explicit ipv6=true should not be treated as nil")
	}
}

func TestValidateTLS_IPSync_RejectsBothFamiliesOff(t *testing.T) {
	// Both families default to auto-detect; the error only fires when the
	// operator explicitly turned both off while leaving the loop enabled
	// — a loop that ticks forever doing nothing.
	off := false
	tlsCfg := TLSConfig{
		Mode:   TLSModeManual,
		Manual: ManualTLS{CertPath: writeTempFile(t), KeyPath: writeTempFile(t)},
		IPSync: IPSyncConfig{Enabled: true, IPv4: &off, IPv6: &off},
	}
	err := validateTLS(&tlsCfg)
	if err == nil || !strings.Contains(err.Error(), "ipv4 and ipv6 cannot both be false") {
		t.Fatalf("expected family-required error, got: %v", err)
	}
}

func TestValidateTLS_IPSync_DefaultsAutoDetectBoth(t *testing.T) {
	// ip_sync.enabled with neither family set is valid: both auto-detect.
	tlsCfg := TLSConfig{
		Mode:   TLSModeManual,
		Manual: ManualTLS{CertPath: writeTempFile(t), KeyPath: writeTempFile(t)},
		IPSync: IPSyncConfig{Enabled: true},
	}
	if err := validateTLS(&tlsCfg); err != nil {
		t.Fatalf("validateTLS: %v", err)
	}
	if !tlsCfg.IPSync.IPv4Enabled() || !tlsCfg.IPSync.IPv6Enabled() {
		t.Fatalf("both families should be enabled by default, got ipv4=%v ipv6=%v",
			tlsCfg.IPSync.IPv4Enabled(), tlsCfg.IPSync.IPv6Enabled())
	}
}

func TestValidateTLS_IPSync_AcceptsV6Only(t *testing.T) {
	on, off := true, false
	tlsCfg := TLSConfig{
		Mode:   TLSModeManual,
		Manual: ManualTLS{CertPath: writeTempFile(t), KeyPath: writeTempFile(t)},
		IPSync: IPSyncConfig{Enabled: true, IPv4: &off, IPv6: &on},
	}
	if err := validateTLS(&tlsCfg); err != nil {
		t.Fatalf("validateTLS: %v", err)
	}
}

func TestValidateTLS_IPSync_TTLDefaultsToInterval(t *testing.T) {
	// The published record must not outlive the cadence at which the loop
	// can notice the address moved, or resolvers keep handing clients an
	// address we already replaced — so the TTL default tracks the interval
	// default. Pinned here because the coupling is intent, not arithmetic:
	// nothing in the code derives one from the other.
	tlsCfg := TLSConfig{
		Mode:   TLSModeManual,
		Manual: ManualTLS{CertPath: writeTempFile(t), KeyPath: writeTempFile(t)},
		IPSync: IPSyncConfig{Enabled: true},
	}
	if err := validateTLS(&tlsCfg); err != nil {
		t.Fatalf("validateTLS: %v", err)
	}
	if tlsCfg.IPSync.Interval != time.Minute {
		t.Errorf("Interval = %v, want 1m", tlsCfg.IPSync.Interval)
	}
	if tlsCfg.IPSync.TTL != time.Minute {
		t.Errorf("TTL = %v, want 1m", tlsCfg.IPSync.TTL)
	}
	if tlsCfg.IPSync.TTL != tlsCfg.IPSync.Interval {
		t.Errorf("TTL (%v) should default to the tick interval (%v)",
			tlsCfg.IPSync.TTL, tlsCfg.IPSync.Interval)
	}
}

func TestIPSyncConfig_URLEnabledDefault(t *testing.T) {
	// URL pointer nil → URL reconcile is on by default (matches the
	// "defaulted on" intent in the operator's request and mirrors the
	// ipv4/ipv6 tri-state pattern).
	c := IPSyncConfig{}
	if !c.URLEnabled() {
		t.Errorf("URLEnabled with nil pointer should default to true")
	}

	off := false
	c.URL = URLSyncConfig{Enabled: &off}
	if c.URLEnabled() {
		t.Errorf("explicit url.enabled=false should not be treated as nil")
	}

	on := true
	c.URL = URLSyncConfig{Enabled: &on}
	if !c.URLEnabled() {
		t.Errorf("explicit url.enabled=true should not be treated as nil")
	}
}

// TestValidateTLSCrossRefs_URLSync_RequiresACME locks in that URL
// reconcile is gated on ACME mode. Manual mode operators must set
// url.enabled: false explicitly — the default-on behavior would
// otherwise publish a URL whose cert won't match.
func TestValidateTLSCrossRefs_URLSync_RequiresACME(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{TLS: TLSConfig{
			Mode: TLSModeManual,
			Manual: ManualTLS{
				CertPath: writeTempFile(t),
				KeyPath:  writeTempFile(t),
			},
			IPSync: IPSyncConfig{Enabled: true}, // url defaults to enabled
		}},
	}
	cfg.Algod.Network = "testnet"
	cfg.Zs.EscrowAppID = 999

	err := validateTLSCrossRefs(cfg)
	if err == nil || !strings.Contains(err.Error(), "url.enabled requires") {
		t.Fatalf("expected url.enabled requires acme error, got: %v", err)
	}
}

// TestValidateTLSCrossRefs_URLSync_RequiresEscrowAppID locks in that
// URL reconcile cannot run without an escrow app id — there's no way
// to submit updateNodeUrl otherwise.
func TestValidateTLSCrossRefs_URLSync_RequiresEscrowAppID(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{TLS: TLSConfig{
			Mode: TLSModeACME,
			ACME: ACMEConfig{
				Domains: []string{"node.patrick.algo.xyz"},
				Email:   "ops@example.com",
			},
			IPSync: IPSyncConfig{Enabled: true},
		}},
	}
	cfg.Algod.Network = "testnet"
	// EscrowAppID intentionally zero.

	err := validateTLSCrossRefs(cfg)
	if err == nil || !strings.Contains(err.Error(), "escrow_app_id") {
		t.Fatalf("expected escrow_app_id error, got: %v", err)
	}
}

// TestValidateTLSCrossRefs_URLSync_DisabledSkipsPreconditions confirms
// that operators who manage baseUrl out-of-band (url.enabled: false)
// can run manual TLS or zero escrow_app_id without failing startup.
func TestValidateTLSCrossRefs_URLSync_DisabledSkipsPreconditions(t *testing.T) {
	off := false
	cfg := &Config{
		Server: ServerConfig{TLS: TLSConfig{
			Mode: TLSModeManual,
			Manual: ManualTLS{
				CertPath: writeTempFile(t),
				KeyPath:  writeTempFile(t),
			},
			IPSync: IPSyncConfig{
				Enabled: true,
				URL:     URLSyncConfig{Enabled: &off},
			},
		}},
	}
	cfg.Algod.Network = "testnet"
	// EscrowAppID intentionally zero — url.enabled: false makes it irrelevant.

	if err := validateTLSCrossRefs(cfg); err != nil {
		t.Fatalf("validateTLSCrossRefs: %v", err)
	}
}

func TestApplyTLSEnv_URLSync_Override(t *testing.T) {
	t.Setenv("NODE_SERVER_TLS_IP_SYNC_URL_ENABLED", "false")
	var tlsCfg TLSConfig
	applyTLSEnv(&tlsCfg)
	if tlsCfg.IPSync.URL.Enabled == nil {
		t.Fatalf("URL.Enabled should be a non-nil bool ptr after env override")
	}
	if *tlsCfg.IPSync.URL.Enabled {
		t.Fatalf("URL.Enabled should be false from env, got true")
	}
	if tlsCfg.IPSync.URLEnabled() {
		t.Fatalf("URLEnabled() should be false after explicit env override to false")
	}
}

func writeTempFile(t *testing.T) string {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "tls-*")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	return f.Name()
}

func TestLoad_UnknownProviderRejected(t *testing.T) {
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "config.yaml")
	yaml := `
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  models:
    gpt-test:
      pricing:
        input_rate: 0.00015
        output_rate: 0.0006
llm:
  provider: "ollama"
`
	if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(yamlPath); err == nil || !strings.Contains(err.Error(), "ollama") {
		t.Errorf("want unsupported-provider error, got %v", err)
	}
}

// TestValidateSigningBalanceConfig exercises the advisory signing-balance
// poller's bounds: 0 disables a sub-feature (valid), negatives are rejected,
// and a positive-but-too-tight poll cadence is floored rather than rejected
// (mirrors validateLLMHealthCheck so a "5s"-for-"5m" typo can't hammer algod).
func TestValidateSigningBalanceConfig(t *testing.T) {
	t.Run("zero is valid (poller disabled)", func(t *testing.T) {
		sb := SigningBalanceConfig{}
		if err := validateSigningBalanceConfig(&sb); err != nil {
			t.Fatalf("zero config rejected: %v", err)
		}
	})
	t.Run("defaults pass untouched", func(t *testing.T) {
		sb := SigningBalanceConfig{PollInterval: 5 * time.Minute, Timeout: 10 * time.Second, WarnBelowAlgos: 5}
		if err := validateSigningBalanceConfig(&sb); err != nil {
			t.Fatalf("default config rejected: %v", err)
		}
		if sb.PollInterval != 5*time.Minute {
			t.Errorf("poll_interval mutated: %s", sb.PollInterval)
		}
	})
	t.Run("too-tight interval is floored, not rejected", func(t *testing.T) {
		sb := SigningBalanceConfig{PollInterval: time.Second}
		if err := validateSigningBalanceConfig(&sb); err != nil {
			t.Fatalf("tight interval rejected: %v", err)
		}
		if sb.PollInterval != minSigningBalancePollInterval {
			t.Errorf("poll_interval = %s, want floored to %s", sb.PollInterval, minSigningBalancePollInterval)
		}
	})
	for _, tc := range []struct {
		name string
		sb   SigningBalanceConfig
		want string
	}{
		{"negative interval", SigningBalanceConfig{PollInterval: -time.Minute}, "poll_interval"},
		{"negative timeout", SigningBalanceConfig{Timeout: -time.Second}, "timeout"},
		{"negative warn", SigningBalanceConfig{WarnBelowAlgos: -1}, "warn_below_algos"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc := tc
			if err := validateSigningBalanceConfig(&tc.sb); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("want error containing %q, got %v", tc.want, err)
			}
		})
	}
}

// The default low-balance WARN must sit above the spendable floor under which
// routers stop sending traffic, or the operator hears about it after the fact.
func TestSigningBalanceDefaultWarnAboveRoutingFloor(t *testing.T) {
	d := defaults()
	if d.Zs.SigningBalance.WarnBelowAlgos != 10 {
		t.Errorf("default warn_below_algos = %v, want 10", d.Zs.SigningBalance.WarnBelowAlgos)
	}
	floor := float64(selection.MinSignerSpendableMicroAlgos) / 1_000_000
	if d.Zs.SigningBalance.WarnBelowAlgos <= floor {
		t.Errorf("default warn_below_algos %v is not above the %v ALGO routing floor", d.Zs.SigningBalance.WarnBelowAlgos, floor)
	}
}

func TestSigningBalanceWarnBelowMicroAlgos(t *testing.T) {
	for _, tc := range []struct {
		algos float64
		want  uint64
	}{
		{0, 0},
		{-1, 0},
		{10, 10_000_000},
		{5, 5_000_000},
		{4.9999999, 4_999_999}, // truncated, never rounded up past the floor
		{0.0000001, 0},         // under one microAlgo is no threshold at all
	} {
		if got := (SigningBalanceConfig{WarnBelowAlgos: tc.algos}).WarnBelowMicroAlgos(); got != tc.want {
			t.Errorf("WarnBelowMicroAlgos(%v) = %d, want %d", tc.algos, got, tc.want)
		}
	}
}

func TestWarnSigningBalanceBelowRoutingFloor(t *testing.T) {
	for _, tc := range []struct {
		name         string
		warn         float64
		poll         time.Duration
		relay        bool
		wantWarnDiag bool
		wantPollDiag bool
	}{
		{"below floor warns", 3, 5 * time.Minute, false, true, false},
		// The monitor's WARN and ERROR both use strict `<`, so a threshold equal
		// to the floor fires on the same poll as the ERROR — no advance notice.
		{"at floor warns", 5, 5 * time.Minute, false, true, false},
		// Truncated to microAlgos exactly as the monitor does: 4.9999999 is
		// 4_999_999 µALGO, below the floor.
		{"sub-microAlgo under the floor warns", 4.9999999, 5 * time.Minute, false, true, false},
		{"one microAlgo above the floor is fine", 5.000001, 5 * time.Minute, false, false, false},
		{"default is fine", 10, 5 * time.Minute, false, false, false},
		{"zero disables the WARN on purpose", 0, 5 * time.Minute, false, false, false},
		{"poller off silences both logs", 10, 0, false, false, true},
		{"poller off reports only the poller", 3, 0, false, false, true},
		{"relay-only is never a routing target", 3, 5 * time.Minute, true, false, false},
		{"relay-only may turn the poller off", 3, 0, true, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &Config{}
			cfg.Zs.RelayOnly = tc.relay
			cfg.Zs.SigningBalance = SigningBalanceConfig{PollInterval: tc.poll, WarnBelowAlgos: tc.warn}
			warnSigningBalanceBelowRoutingFloor(cfg)
			var gotWarn, gotPoll bool
			for _, d := range cfg.Diagnostics() {
				if d.Level != slog.LevelWarn {
					continue
				}
				gotWarn = gotWarn || strings.Contains(d.Msg, "warn_below_algos")
				gotPoll = gotPoll || strings.Contains(d.Msg, "poll_interval is 0")
			}
			if gotWarn != tc.wantWarnDiag || gotPoll != tc.wantPollDiag {
				t.Errorf("warn_below diag = %v (want %v), poll_interval diag = %v (want %v); diags: %+v",
					gotWarn, tc.wantWarnDiag, gotPoll, tc.wantPollDiag, cfg.Diagnostics())
			}
		})
	}

	// The cases above drive the leaf; this pins that Load actually calls it.
	// The fixture is 5, the value the old example config shipped uncommented —
	// the one upgrading operators actually carry.
	t.Run("Load reaches it", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "config.yaml")
		yaml := "zs:\n  operator_id: 1\n  node_id: 1\n  signing_balance:\n    warn_below_algos: 5\n  models:\n    m:\n      pricing:\n        input_rate: 1\n        output_rate: 2\n" +
			"llm:\n  provider: openai_passthrough\n  openai:\n    base_url: \"https://api.openai.com/v1\"\n    api_key: \"k\"\n"
		if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := Load(path)
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if cfg.Zs.SigningBalance.WarnBelowAlgos != 5 {
			t.Fatalf("precondition: fixture warn_below_algos = %v, want 5", cfg.Zs.SigningBalance.WarnBelowAlgos)
		}
		for _, d := range cfg.Diagnostics() {
			if strings.Contains(d.Msg, "zs.signing_balance.warn_below_algos") {
				return
			}
		}
		t.Fatalf("Load() never emitted the below-routing-floor warning; got %+v", cfg.Diagnostics())
	})
}

// TestBuiltinToolsDefaultsAndClamps locks the tool-loop iteration knobs:
// the raised absolute-cap default + ceiling, and the new stall-guard
// default + clamp. A zero/negative value fills the default (operators can
// turn a tool off without re-specifying every knob), and an out-of-range
// value clamps rather than erroring.
func TestBuiltinToolsDefaultsAndClamps(t *testing.T) {
	// defaults() seeds the real operator-facing defaults.
	d := defaults()
	if d.Zs.BuiltinTools.MaxIterations != 20 {
		t.Errorf("default MaxIterations = %d, want 20", d.Zs.BuiltinTools.MaxIterations)
	}
	if d.Zs.BuiltinTools.MaxStalledIterations != 3 {
		t.Errorf("default MaxStalledIterations = %d, want 3", d.Zs.BuiltinTools.MaxStalledIterations)
	}

	cases := []struct {
		name      string
		in        BuiltinToolsConfig
		wantIter  int
		wantStall int
	}{
		{"zero fills defaults", BuiltinToolsConfig{}, 20, 3},
		{"negative fills defaults", BuiltinToolsConfig{MaxIterations: -1, MaxStalledIterations: -4}, 20, 3},
		{"over-cap clamps", BuiltinToolsConfig{MaxIterations: 999, MaxStalledIterations: 999}, 20, 10},
		{"in-range preserved", BuiltinToolsConfig{MaxIterations: 8, MaxStalledIterations: 5}, 8, 5},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			bt := tc.in
			if err := validateBuiltinTools(&bt); err != nil {
				t.Fatalf("validateBuiltinTools: %v", err)
			}
			if bt.MaxIterations != tc.wantIter {
				t.Errorf("MaxIterations = %d, want %d", bt.MaxIterations, tc.wantIter)
			}
			if bt.MaxStalledIterations != tc.wantStall {
				t.Errorf("MaxStalledIterations = %d, want %d", bt.MaxStalledIterations, tc.wantStall)
			}
		})
	}
}

// A long_context threshold at or above the model's own declared context window
// can never fire: reserve clamps input_count to context_window − max_output_count
// (tokenize.ReserveInputCount) and max_output_count is always >= 1, so the clamped
// count is strictly below the window and IsLongContext is false for every request.
// The operator would pay the upstream's surcharge and bill the base rate, silently
// and forever — which is exactly what an operator who adds long_context to the old
// `context_window: 200000` reject-workaround would get. Refuse it at startup, and
// prove the reachable shape still loads (with the base cache discount carried
// forward into the tier).
func TestValidate_LongContextThresholdVersusContextWindow(t *testing.T) {
	write := func(t *testing.T, window string) string {
		t.Helper()
		yamlPath := filepath.Join(t.TempDir(), "config.yaml")
		yaml := `
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  models:
    grok-4.5:
      pricing:
        input_rate: 2.0
        output_rate: 6.0
        cache_read_rate: 0.30
        long_context:
          threshold_tokens: 200000
          input_rate: 4.0
          output_rate: 12.0
      context:
        context_window: ` + window + `
llm:
  provider: "openai_passthrough"
  openai:
    api_key: "sk-test"
`
		if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
			t.Fatal(err)
		}
		return yamlPath
	}

	t.Run("threshold below the window loads", func(t *testing.T) {
		cfg, err := Load(write(t, "256000"))
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		r, ok := cfg.Zs.ResolveModelPricing("grok-4.5")
		if !ok || r.LongContextThresholdTokens != 200000 {
			t.Fatalf("tier not resolved: %+v ok=%v", r, ok)
		}
		// The unset high cache-read carries the base discount forward scaled by the
		// input step-up: 0.30 x (4.0/2.0) = 0.60, xAI's published figure.
		if r.LongContextCacheReadRate != 0.60 {
			t.Errorf("high cache_read_rate = %v, want 0.60 carried forward", r.LongContextCacheReadRate)
		}
	})

	t.Run("threshold equal to the window is refused", func(t *testing.T) {
		_, err := Load(write(t, "200000"))
		if err == nil {
			t.Fatal("a threshold equal to the context window must be refused — the surcharge can never bill")
		}
		if !strings.Contains(err.Error(), "threshold_tokens") || !strings.Contains(err.Error(), "context_window") {
			t.Errorf("error must name both fields so the operator knows what to change; got %v", err)
		}
	})

	t.Run("threshold above the window is refused", func(t *testing.T) {
		if _, err := Load(write(t, "131072")); err == nil {
			t.Fatal("a threshold above the context window must be refused")
		}
	})

	t.Run("an undeclared window is not second-guessed", func(t *testing.T) {
		// context_window 0 = no declared cap; discovery supplies the ceiling at
		// runtime, so the tier may well be reachable.
		if _, err := Load(write(t, "0")); err != nil {
			t.Fatalf("no declared window must not be rejected: %v", err)
		}
	})
}

// A declared max_output_tokens at or above the model's context_window makes the
// node unroutable for that model: a reservation covers input+output, so the fit
// check every caller runs becomes input + window <= window (false for any
// non-empty prompt) and the node's own reserve gate refuses it too. The config
// still loads on purpose — a node already running this way must report the
// problem on restart, not refuse to come back up — so the warning is the only
// thing that surfaces it.
func TestLoad_WarnsOnUnroutableOutputCap(t *testing.T) {
	const tmpl = `
zs:
  operator_id: 1
  node_id: 1
  models:
    m:
      pricing:
        input_rate: 0.1
        output_rate: 0.2
      context:
        context_window: 32768
        max_output_tokens: %d
llm:
  openai:
    base_url: "https://example.com/v1"
    api_key: "sk-yaml"
`
	load := func(t *testing.T, maxOut uint64) *Config {
		t.Helper()
		p := filepath.Join(t.TempDir(), "config.yaml")
		if err := os.WriteFile(p, []byte(fmt.Sprintf(tmpl, maxOut)), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := Load(p)
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		return cfg
	}
	warned := func(cfg *Config) bool {
		for _, d := range cfg.Diagnostics() {
			if strings.Contains(d.Msg, "is at or above context_window") {
				if d.Level != slog.LevelWarn {
					return false
				}
				return true
			}
		}
		return false
	}

	if !warned(load(t, 32768)) {
		t.Error("a cap equal to the window produced no warning")
	}
	if !warned(load(t, 40000)) {
		t.Error("a cap above the window produced no warning")
	}
	if warned(load(t, 8192)) {
		t.Error("a cap below the window warned; nothing is wrong with it")
	}
}
