/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/probe"
)

// dualRailCapConfig loads a node capping tickets at 4, beside a Solana rail
// capped at railCap ("" for none: the rails share one pool).
func dualRailCapConfig(t *testing.T, railCap string) *config.Config {
	t.Helper()
	yaml := `
server:
  listen: "0.0.0.0:7777"
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "20s"
  relay_only: true
rails:
  solana:
    chain:
      network: devnet
    zs:
      operator_id: 3
      node_id: 2
`
	if railCap != "" {
		yaml += "      max_active_tickets: " + railCap + "\n"
	}
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	return cfg
}

// A Solana rail with its own cap runs beside the node's pool, so the backend
// sees the sum: a node cap that alone matches the backend over-admits.
func TestCompareCapacity_CountsTheRailsOwnCap(t *testing.T) {
	for _, tc := range []struct {
		name, railCap string
		backend       uint64
		want          status // "" for no row
	}{
		{"one pool matching the backend", "", 4, ""},
		{"an own pool on top", "2", 4, statusFail},
		{"an own pool summing to the backend", "2", 6, ""},
		{"both under the backend", "2", 8, statusWarn},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var rep doctorReport
			compareCapacity(&rep, "m", dualRailCapConfig(t, tc.railCap), &probe.Model{MaxConcurrency: tc.backend})
			checkRailCapRow(t, rep, tc.want, tc.railCap)
		})
	}
}

func TestCompareGlobalCapacity_CountsTheRailsOwnCap(t *testing.T) {
	for _, tc := range []struct {
		name, railCap string
		slots         int
		want          status
	}{
		{"one pool matching the backend", "", 4, ""},
		{"an own pool on top", "2", 4, statusWarn},
		{"an own pool summing to the backend", "2", 6, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var rep doctorReport
			compareGlobalCapacity(&rep, dualRailCapConfig(t, tc.railCap), &probe.Report{SuggestedMaxActiveTickets: tc.slots})
			checkRailCapRow(t, rep, tc.want, tc.railCap)
		})
	}
}

func checkRailCapRow(t *testing.T, rep doctorReport, want status, railCap string) {
	t.Helper()
	if want == "" {
		if len(rep.Mismatches) != 0 {
			t.Fatalf("rows %+v, want none", rep.Mismatches)
		}
		return
	}
	if len(rep.Mismatches) != 1 {
		t.Fatalf("rows %+v, want one", rep.Mismatches)
	}
	row := rep.Mismatches[0]
	if row.Status != want {
		t.Errorf("status %q, want %q", row.Status, want)
	}
	if !strings.Contains(row.Config, "rails.solana.zs.max_active_tickets") || !strings.Contains(row.Config, "+ "+railCap) {
		t.Errorf("config side %q does not name the rail's cap", row.Config)
	}
}
