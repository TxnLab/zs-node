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

	"github.com/TxnLab/zs-node/internal/eviction"
)

// evictionBase is a minimal relay-only config (the simplest shape that loads
// cleanly with on-chain wiring) plus an eviction block. The %s is the
// eviction YAML body (indented under hayai).
const evictionBase = `
server:
  listen: "0.0.0.0:7777"
algod:
  network: testnet
zs:
  operator_id: 7
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  escrow_app_id: 12345
  relay_only: true
%s`

func loadEvictionConfig(t *testing.T, evictionYAML string) (*Config, error) {
	t.Helper()
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "config.yaml")
	body := strings.Replace(evictionBase, "%s", evictionYAML, 1)
	if err := os.WriteFile(yamlPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return Load(yamlPath)
}

func TestSelfEviction_EnabledByDefault(t *testing.T) {
	cfg, err := loadEvictionConfig(t, "")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	s := cfg.Zs.SelfEviction
	if !s.Enabled {
		t.Error("SelfEviction.Enabled = false, want true (on by default)")
	}
	if s.Interval != eviction.DefaultSelfCheckInterval {
		t.Errorf("Interval = %s, want default %s", s.Interval, eviction.DefaultSelfCheckInterval)
	}
	if s.Threshold != eviction.DefaultSelfCheckThreshold {
		t.Errorf("Threshold = %d, want default %d", s.Threshold, eviction.DefaultSelfCheckThreshold)
	}
}

func TestSelfEviction_DisableViaYAML(t *testing.T) {
	cfg, err := loadEvictionConfig(t, "  self_eviction:\n    enabled: false\n")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Zs.SelfEviction.Enabled {
		t.Error("self_eviction.enabled: false did not disable the watchdog")
	}
}

func TestSelfEviction_EnvDisable(t *testing.T) {
	t.Setenv("NODE_ZS_SELF_EVICTION_ENABLED", "false")
	cfg, err := loadEvictionConfig(t, "")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Zs.SelfEviction.Enabled {
		t.Error("NODE_ZS_SELF_EVICTION_ENABLED=false did not disable the watchdog")
	}
}

func TestSelfEviction_PartialOverrideKeepsDefaults(t *testing.T) {
	// Setting only interval must leave enabled (true) and threshold (default)
	// untouched — the yaml.Unmarshal-on-top-of-defaults merge.
	cfg, err := loadEvictionConfig(t, "  self_eviction:\n    interval: \"1m\"\n")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	s := cfg.Zs.SelfEviction
	if !s.Enabled {
		t.Error("partial override dropped enabled=true default")
	}
	if s.Interval != time.Minute {
		t.Errorf("Interval = %s, want 1m", s.Interval)
	}
	if s.Threshold != eviction.DefaultSelfCheckThreshold {
		t.Errorf("Threshold = %d, want default %d", s.Threshold, eviction.DefaultSelfCheckThreshold)
	}
}

func TestSelfEviction_EnvOverrides(t *testing.T) {
	t.Setenv("NODE_ZS_SELF_EVICTION_INTERVAL", "2m")
	t.Setenv("NODE_ZS_SELF_EVICTION_THRESHOLD", "5")
	cfg, err := loadEvictionConfig(t, "")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	s := cfg.Zs.SelfEviction
	if s.Interval != 2*time.Minute || s.Threshold != 5 {
		t.Errorf("env overrides not applied: %+v", s)
	}
}

func TestSelfEviction_NonPositiveTunablesDefaulted(t *testing.T) {
	cfg, err := loadEvictionConfig(t, "  self_eviction:\n    interval: \"0s\"\n    threshold: 0\n")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	s := cfg.Zs.SelfEviction
	if s.Interval != eviction.DefaultSelfCheckInterval {
		t.Errorf("zero interval not defaulted: %s", s.Interval)
	}
	if s.Threshold != eviction.DefaultSelfCheckThreshold {
		t.Errorf("zero threshold not defaulted: %d", s.Threshold)
	}
}
