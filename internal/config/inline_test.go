/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package config

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// The document an attested deployment carries in its measured compose.
//
// It is a REAL, validating config rather than a two-field stub: Load runs the
// full validator, so a stub would fail for reasons that say nothing about
// where the bytes came from — which is all these tests are about.
func inlineDocWith(operatorID int) string {
	return `
server:
  listen: "0.0.0.0:9090"
zs:
  operator_id: ` + itoa(operatorID) + `
  node_id: 3
  models:
    grok-4:
      pricing:
        input_rate: 0.0003
        output_rate: 0.0015
llm:
  provider: "openai_passthrough"
  openai:
    base_url: "https://api.x.ai/v1"
    api_key: "sk-inline"
`
}

func itoa(i int) string { return strconv.Itoa(i) }

var inlineDoc = inlineDocWith(7)

func TestLoad_InlineYAMLIsAConfigSource(t *testing.T) {
	t.Setenv(ConfigYAMLEnv, inlineDoc)

	// An empty path, which is what the daemon sees when no --config is
	// given and the image ships no file.
	cfg, err := Load("")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Zs.OperatorID != 7 || cfg.Zs.NodeID != 3 {
		t.Fatalf("inline document was not applied: operator=%d node=%d",
			cfg.Zs.OperatorID, cfg.Zs.NodeID)
	}
	if cfg.LLM.OpenAI.BaseURL != "https://api.x.ai/v1" {
		t.Fatalf("inline base_url not applied: %q", cfg.LLM.OpenAI.BaseURL)
	}
	// Defaults must still be seeded underneath it, exactly as for a file —
	// the inline document is a source, not a replacement for defaults().
	if cfg.Server.Listen != "0.0.0.0:9090" {
		t.Fatalf("server.listen: %q", cfg.Server.Listen)
	}
	if cfg.Algod.Network == "" {
		t.Fatal("the zero-config network default did not run for an inline document")
	}
}

// SET-BUT-EMPTY IS THE DANGEROUS CASE, and the reason it is an error rather
// than a fall-through. A compose that writes `${SOMETHING}` for a variable
// nobody set substitutes an empty string, so the quiet reading is a node
// booting on nothing but defaults — in the one deployment whose entire claim
// is that its configuration is the measured one.
func TestLoad_InlineYAMLEmptyIsRefused(t *testing.T) {
	for _, v := range []string{"", "   ", "\n\t\n"} {
		t.Setenv(ConfigYAMLEnv, v)
		_, err := Load("")
		if err == nil {
			t.Fatalf("an empty %s (%q) was accepted", ConfigYAMLEnv, v)
		}
		if !strings.Contains(err.Error(), ConfigYAMLEnv) {
			t.Fatalf("the error does not name the variable: %v", err)
		}
	}
}

// Ambiguity is refused, not resolved. Preferring the env silently would leave
// a file on disk that looks in force and is not; preferring the file would let
// an UNMEASURED file override the measured document, which is the property
// this path exists to establish.
func TestLoad_InlineYAMLAlongsideAFileIsRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(inlineDocWith(99)), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(ConfigYAMLEnv, inlineDoc)

	_, err := Load(path)
	if err == nil {
		t.Fatal("a config file alongside the inline document was accepted")
	}
	// Both must be named, or an operator cannot tell which two things
	// collided.
	if !strings.Contains(err.Error(), ConfigYAMLEnv) || !strings.Contains(err.Error(), path) {
		t.Fatalf("the error does not name both sources: %v", err)
	}
}

// A path that does not exist is the attested deployment's normal state — the
// image ships no config file — so it must behave exactly like an empty path
// rather than trip the ambiguity check above.
func TestLoad_InlineYAMLWithAMissingFileIsFine(t *testing.T) {
	t.Setenv(ConfigYAMLEnv, inlineDoc)

	cfg, err := Load(filepath.Join(t.TempDir(), "nope.yaml"))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Zs.OperatorID != 7 {
		t.Fatalf("inline document was not applied: operator=%d", cfg.Zs.OperatorID)
	}
}

func TestLoad_InlineYAMLParseErrorNamesTheVariable(t *testing.T) {
	t.Setenv(ConfigYAMLEnv, "zs:\n  operator_id: [not, a, number\n")

	_, err := Load("")
	if err == nil {
		t.Fatal("malformed inline YAML was accepted")
	}
	// Naming a file path here would send an operator to look at a file that
	// does not exist.
	if !strings.Contains(err.Error(), ConfigYAMLEnv) {
		t.Fatalf("the parse error does not name the variable: %v", err)
	}
}

// applyEnv must still run after the inline document, and still win. That is
// how a secret reaches an attested node: the document is measured and carries
// no keys, the secret rides the unmeasured env channel, and what bounds that
// channel is the measured allowed_envs list rather than anything here.
func TestLoad_EnvStillOverridesTheInlineDocument(t *testing.T) {
	t.Setenv(ConfigYAMLEnv, inlineDoc)
	t.Setenv("NODE_LLM_OPENAI_API_KEY", "sk-from-env")

	cfg, err := Load("")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.LLM.OpenAI.APIKey != "sk-from-env" {
		t.Fatalf("applyEnv did not run after the inline document: %q", cfg.LLM.OpenAI.APIKey)
	}
	// ...and it did not clobber what the document said.
	if cfg.LLM.OpenAI.BaseURL != "https://api.x.ai/v1" {
		t.Fatalf("inline base_url lost: %q", cfg.LLM.OpenAI.BaseURL)
	}
}

// Unset means unset: the file path is the only source, exactly as before.
// Without this, every assertion above is satisfied by an implementation that
// ignores the file unconditionally.
func TestLoad_UnsetInlineLeavesTheFilePathInCharge(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(inlineDocWith(99)), 0o600); err != nil {
		t.Fatal(err)
	}
	os.Unsetenv(ConfigYAMLEnv)

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Zs.OperatorID != 99 {
		t.Fatalf("the file was not read: operator=%d", cfg.Zs.OperatorID)
	}
}
