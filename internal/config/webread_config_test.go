/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TxnLab/zs-node/internal/tools/webread"
)

// webReadYAML is a minimal serving config. builtinTools is spliced INSIDE the
// zs block (so it must be indented two spaces), not appended to the document —
// appending would nest it under whichever block happens to come last.
func webReadYAML(builtinTools string) string {
	return `
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
` + builtinTools + `  models:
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

func loadWebRead(t *testing.T, builtinTools string) *Config {
	t.Helper()
	yamlPath := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(yamlPath, []byte(webReadYAML(builtinTools)), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(yamlPath)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	return cfg
}

func TestLoad_WebReadDefaults(t *testing.T) {
	wr := loadWebRead(t, "").Zs.BuiltinTools.WebRead

	if wr.MaxBytes != 64*1024 {
		t.Errorf("MaxBytes = %d, want %d", wr.MaxBytes, 64*1024)
	}
	if wr.MaxDownload != 4*1024*1024 {
		t.Errorf("MaxDownload = %d, want %d", wr.MaxDownload, 4*1024*1024)
	}
	if wr.MaxConcurrent != webread.DefaultMaxConcurrent {
		t.Errorf("MaxConcurrent = %d, want %d", wr.MaxConcurrent, webread.DefaultMaxConcurrent)
	}
	if wr.Timeout != 15*time.Second {
		t.Errorf("Timeout = %v, want 15s", wr.Timeout)
	}
	// The SSRF guard must be on unless an operator explicitly opts out.
	if wr.AllowPrivateTargets {
		t.Error("AllowPrivateTargets defaults to true — the guard must be on by default")
	}
	if !wr.IsEnabled() {
		t.Error("web_read should be enabled by default")
	}
}

func TestLoad_WebReadYAMLOverrides(t *testing.T) {
	wr := loadWebRead(t, `  builtin_tools:
    web_read:
      max_bytes: 2048
      max_download: 4096
      max_concurrent: 1
      timeout: "3s"
      allow_private_targets: true
`).Zs.BuiltinTools.WebRead

	if wr.MaxBytes != 2048 {
		t.Errorf("MaxBytes = %d, want 2048", wr.MaxBytes)
	}
	if wr.MaxDownload != 4096 {
		t.Errorf("MaxDownload = %d, want 4096", wr.MaxDownload)
	}
	if wr.MaxConcurrent != 1 {
		t.Errorf("MaxConcurrent = %d, want 1", wr.MaxConcurrent)
	}
	if wr.Timeout != 3*time.Second {
		t.Errorf("Timeout = %v, want 3s", wr.Timeout)
	}
	if !wr.AllowPrivateTargets {
		t.Error("AllowPrivateTargets = false, want true")
	}
}

func TestLoad_WebReadEnvOverrides(t *testing.T) {
	t.Setenv("NODE_ZS_BUILTIN_TOOLS_WEB_READ_MAX_BYTES", "1234")
	t.Setenv("NODE_ZS_BUILTIN_TOOLS_WEB_READ_MAX_DOWNLOAD", "567890")
	t.Setenv("NODE_ZS_BUILTIN_TOOLS_WEB_READ_MAX_CONCURRENT", "2")
	t.Setenv("NODE_ZS_BUILTIN_TOOLS_WEB_READ_TIMEOUT", "7s")
	t.Setenv("NODE_ZS_BUILTIN_TOOLS_WEB_READ_ALLOW_PRIVATE_TARGETS", "true")

	// Env must win over YAML, not merely over the defaults.
	wr := loadWebRead(t, `  builtin_tools:
    web_read:
      max_bytes: 2048
      max_download: 4096
      timeout: "3s"
`).Zs.BuiltinTools.WebRead

	if wr.MaxBytes != 1234 {
		t.Errorf("MaxBytes = %d, want 1234", wr.MaxBytes)
	}
	if wr.MaxDownload != 567890 {
		t.Errorf("MaxDownload = %d, want 567890", wr.MaxDownload)
	}
	if wr.MaxConcurrent != 2 {
		t.Errorf("MaxConcurrent = %d, want 2 from env", wr.MaxConcurrent)
	}
	if wr.Timeout != 7*time.Second {
		t.Errorf("Timeout = %v, want 7s", wr.Timeout)
	}
	if !wr.AllowPrivateTargets {
		t.Error("AllowPrivateTargets = false, want true from env")
	}
}

func TestValidate_RejectsBadWebReadCaps(t *testing.T) {
	cases := []struct {
		name, block, wantSubstr string
	}{
		{
			"negative max_bytes",
			"      max_bytes: -1\n",
			"max_bytes must be >= 0",
		},
		{
			"negative max_download",
			"      max_download: -1\n",
			"max_download must be >= 0",
		},
		{
			// Unsatisfiable: the tool would refuse any page large enough to
			// fill the markdown budget.
			"max_download below max_bytes",
			"      max_bytes: 65536\n      max_download: 1024\n",
			"max_download (1024) must be >= max_bytes (65536)",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			yamlPath := filepath.Join(t.TempDir(), "config.yaml")
			body := webReadYAML("  builtin_tools:\n    web_read:\n" + c.block)
			if err := os.WriteFile(yamlPath, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := Load(yamlPath); err == nil || !strings.Contains(err.Error(), c.wantSubstr) {
				t.Errorf("want error containing %q, got %v", c.wantSubstr, err)
			}
		})
	}
}

// Zero means "use the package default at construction time", so a zero on
// either side must not trip the max_download >= max_bytes cross-check when the
// resulting effective values are consistent.
func TestValidate_WebReadZeroCapsAreDefaults(t *testing.T) {
	cfg := loadWebRead(t, `  builtin_tools:
    web_read:
      max_bytes: 0
      max_download: 0
`)
	wr := cfg.Zs.BuiltinTools.WebRead
	if wr.MaxBytes != 0 || wr.MaxDownload != 0 {
		t.Fatalf("explicit zeros were rewritten: max_bytes=%d max_download=%d", wr.MaxBytes, wr.MaxDownload)
	}
}

// The cross-check must compare EFFECTIVE values. defaults() pre-populates both
// fields, so a raw 0 reaching validate() means the operator wrote it
// deliberately — and webread.New maps it back to the package default. Comparing
// raw values would let these configs boot and then refuse every read forever.
func TestValidate_WebReadEffectiveCapsCompared(t *testing.T) {
	cases := []struct {
		name, block, wantSubstr string
	}{
		{
			// Explicit 0 → effective 4 MiB, which is < the 10 MB max_bytes.
			"explicit zero max_download vs oversized max_bytes",
			"      max_bytes: 10000000\n      max_download: 0\n",
			"must be >= max_bytes",
		},
		{
			// Omitted max_download → already 4 MiB here → same conflict.
			"omitted max_download vs oversized max_bytes",
			"      max_bytes: 10000000\n",
			"must be >= max_bytes",
		},
		{
			// Explicit 0 max_bytes → effective 64 KiB > the 1000 max_download.
			"explicit zero max_bytes vs tiny max_download",
			"      max_bytes: 0\n      max_download: 1000\n",
			"must be >= max_bytes",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			yamlPath := filepath.Join(t.TempDir(), "config.yaml")
			body := webReadYAML("  builtin_tools:\n    web_read:\n" + c.block)
			if err := os.WriteFile(yamlPath, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := Load(yamlPath); err == nil || !strings.Contains(err.Error(), c.wantSubstr) {
				t.Errorf("want error containing %q, got %v", c.wantSubstr, err)
			}
		})
	}
}
