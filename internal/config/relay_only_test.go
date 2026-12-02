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
)

// relayOnlyBase is a minimal relay-only config: no llm.provider, no
// image_llm.provider, no models, just the operator identity + on-chain
// wiring the relay directory needs.
const relayOnlyBase = `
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
`

// TestRelayOnly_HappyPath asserts that zs.relay_only: true with both
// inference backends omitted loads cleanly and is NOT promoted to the
// openai_passthrough default (the both-empty footgun guard). The node
// keeps llm.provider / image_llm.provider empty so the server 404s the
// prompt routes while still wiring the relay route.
func TestRelayOnly_HappyPath(t *testing.T) {
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(yamlPath, []byte(relayOnlyBase), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(yamlPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.Zs.RelayOnly {
		t.Error("RelayOnly = false, want true")
	}
	if cfg.LLM.Provider != "" {
		t.Errorf("LLM.Provider = %q, want \"\" (relay-only must not promote to openai_passthrough)", cfg.LLM.Provider)
	}
	if cfg.ImageLLM.Provider != "" {
		t.Errorf("ImageLLM.Provider = %q, want \"\"", cfg.ImageLLM.Provider)
	}
}

// TestRelayOnly_EnvOverride asserts NODE_ZS_RELAY_ONLY engages
// relay-only mode without a YAML flag (and still suppresses the
// both-empty → openai_passthrough promotion).
func TestRelayOnly_EnvOverride(t *testing.T) {
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "config.yaml")
	yaml := `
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
`
	if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NODE_ZS_RELAY_ONLY", "true")
	cfg, err := Load(yamlPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.Zs.RelayOnly {
		t.Error("RelayOnly = false after NODE_ZS_RELAY_ONLY=true")
	}
	if cfg.LLM.Provider != "" {
		t.Errorf("LLM.Provider = %q, want \"\"", cfg.LLM.Provider)
	}
}

// TestRelayOnly_RejectsTextProvider asserts that combining relay_only
// with a text backend is a contradiction — a relay serves no inference.
func TestRelayOnly_RejectsTextProvider(t *testing.T) {
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "config.yaml")
	yaml := `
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
llm:
  provider: openai_passthrough
  openai:
    base_url: "https://api.openai.com/v1"
    api_key: "sk-test"
`
	if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(yamlPath)
	if err == nil {
		t.Fatal("Load = nil err, want rejection of relay_only + llm.provider")
	}
	if !strings.Contains(err.Error(), "relay_only") || !strings.Contains(err.Error(), "llm.provider") {
		t.Errorf("err = %v, want mention of relay_only and llm.provider", err)
	}
}

// TestRelayOnly_RejectsImageProvider asserts that combining relay_only
// with an image backend is likewise rejected.
func TestRelayOnly_RejectsImageProvider(t *testing.T) {
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "config.yaml")
	yaml := `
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
image_llm:
  provider: comfyui
  comfyui:
    base_url: "http://127.0.0.1:8000"
`
	if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(yamlPath)
	if err == nil {
		t.Fatal("Load = nil err, want rejection of relay_only + image_llm.provider")
	}
	if !strings.Contains(err.Error(), "relay_only") || !strings.Contains(err.Error(), "image_llm.provider") {
		t.Errorf("err = %v, want mention of relay_only and image_llm.provider", err)
	}
}

// TestRelayOnly_RejectsDeclaredModels asserts that a relay-only node may
// not declare models — it advertises and serves none.
func TestRelayOnly_RejectsDeclaredModels(t *testing.T) {
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "config.yaml")
	yaml := `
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
  models:
    gpt-4:
      pricing: {input_rate: 1.0, output_rate: 1.0}
`
	if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(yamlPath)
	if err == nil {
		t.Fatal("Load = nil err, want rejection of relay_only with declared models")
	}
	if !strings.Contains(err.Error(), "relay_only") || !strings.Contains(err.Error(), "models") {
		t.Errorf("err = %v, want mention of relay_only and models", err)
	}
}

// TestRelayOnly_RequiresEscrowAppID asserts that relay-only mode needs a
// non-zero escrow_app_id — the relay directory and operator-record load
// both read the ZeroSignalEscrow contract.
func TestRelayOnly_RequiresEscrowAppID(t *testing.T) {
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "config.yaml")
	// localnet ships no embedded escrow_app_id preset, so this exercises the
	// relay-only requirement rather than getting an app id gap-filled (testnet
	// and mainnet now auto-fill from the build presets when unset).
	yaml := `
server:
  listen: "0.0.0.0:7777"
algod:
  network: localnet
zs:
  operator_id: 7
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  relay_only: true
`
	if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(yamlPath)
	if err == nil {
		t.Fatal("Load = nil err, want rejection of relay_only without escrow_app_id")
	}
	if !strings.Contains(err.Error(), "escrow_app_id") {
		t.Errorf("err = %v, want mention of escrow_app_id", err)
	}
}
