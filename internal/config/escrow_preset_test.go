/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package config

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// relayOnlyYAML builds a minimal relay-only config on the given network with
// an optional explicit escrow_app_id (omitted when 0 — the field is left out
// entirely so the gap-fill path is exercised). Relay-only keeps both inference
// backends empty, so the config Loads without an LLM api key.
func relayOnlyYAML(network string, escrowAppID uint64) string {
	escrowLine := ""
	if escrowAppID != 0 {
		escrowLine = fmt.Sprintf("\n  escrow_app_id: %d", escrowAppID)
	}
	return fmt.Sprintf(`
server:
  listen: "0.0.0.0:7777"
algod:
  network: %s
zs:
  operator_id: 7
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  relay_only: true%s
`, network, escrowLine)
}

func loadYAML(t *testing.T, yaml string) (*Config, error) {
	t.Helper()
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	return Load(yamlPath)
}

// TestEscrowAppID_GapFilledFromNetwork asserts that omitting zs.escrow_app_id
// on a public network falls back to the build-embedded canonical app id, so an
// operator needn't hand-configure the contract for testnet/mainnet.
func TestEscrowAppID_GapFilledFromNetwork(t *testing.T) {
	cases := []struct {
		network string
		want    uint64
	}{
		{"testnet", 765860477},
		{"mainnet", 3628061142},
	}
	for _, c := range cases {
		t.Run(c.network, func(t *testing.T) {
			cfg, err := loadYAML(t, relayOnlyYAML(c.network, 0))
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			if cfg.Zs.EscrowAppID != c.want {
				t.Errorf("EscrowAppID = %d, want %d (gap-filled from %s preset)",
					cfg.Zs.EscrowAppID, c.want, c.network)
			}
		})
	}
}

// TestEscrowAppID_ExplicitWins asserts an explicit zs.escrow_app_id is never
// overwritten by the embedded preset — a self-hoster pointing at their own
// deployment keeps it.
func TestEscrowAppID_ExplicitWins(t *testing.T) {
	cfg, err := loadYAML(t, relayOnlyYAML("mainnet", 999))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Zs.EscrowAppID != 999 {
		t.Errorf("EscrowAppID = %d, want 999 (explicit config must win over preset)", cfg.Zs.EscrowAppID)
	}
}
