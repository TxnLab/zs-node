/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package cli

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/TxnLab/zs-node/internal/cli/service"
)

func TestEnsureEnvFile_MissingWritesTemplateAndStops(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secrets.env")

	proceed, code := ensureEnvFile(path)
	if proceed || code != 0 {
		t.Fatalf("ensureEnvFile(missing) = (proceed=%v, code=%d), want (false, 0) — must stop so the operator fills it in", proceed, code)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("template not written: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("template perm = %o, want 0600 (it will hold secrets)", perm)
	}
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(content) != service.EnvFileTemplate {
		t.Errorf("template content mismatch:\n%s", content)
	}
	// The freshly written template declares no real mnemonic (all commented).
	if service.DeclaresMnemonic(string(content)) {
		t.Error("freshly written template should not read as declaring a mnemonic")
	}
}

func TestEnsureEnvFile_PresentWithMnemonicProceeds(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secrets.env")
	if err := os.WriteFile(path, []byte("OPERATOR_SIGNING_MNEMONIC=word1 word2 word3\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if proceed, code := ensureEnvFile(path); !proceed || code != 0 {
		t.Errorf("ensureEnvFile(present+mnemonic) = (%v, %d), want (true, 0)", proceed, code)
	}
}

func TestEnsureEnvFile_PresentWithoutMnemonicProceedsWithWarning(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secrets.env")
	// Present but only a non-mnemonic var — the operator may still supply the
	// mnemonic another way, so proceed (with a warning to stderr).
	if err := os.WriteFile(path, []byte("NODE_LLM_OPENAI_API_KEY=sk-x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if proceed, code := ensureEnvFile(path); !proceed || code != 0 {
		t.Errorf("ensureEnvFile(present, no mnemonic) = (%v, %d), want (true, 0)", proceed, code)
	}
}

func TestDefaultServiceConfigPath_HonorsNodeConfig(t *testing.T) {
	t.Setenv("NODE_CONFIG", "/custom/node.yaml")
	if got := defaultServiceConfigPath(); got != "/custom/node.yaml" {
		t.Errorf("defaultServiceConfigPath() with NODE_CONFIG = %q, want /custom/node.yaml", got)
	}
}
