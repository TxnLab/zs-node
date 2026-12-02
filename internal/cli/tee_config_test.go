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

	"github.com/TxnLab/zs-node/deploy/dstack"
	"github.com/TxnLab/zs-node/internal/config"
)

// dstackFitConfig is the smallest config that loads and fits the compose.
const dstackFitConfig = `zs:
  operator_id: 7
  node_id: 1
  settlement_db_path: /data/settlement.db
  models:
    grok-4:
      pricing: {input_rate: 3, output_rate: 15}
llm:
  provider: openai_passthrough
  openai:
    base_url: https://api.x.ai/v1
tee:
  mode: dstack-tdx
  dataflow: attested_passthrough
  attestation:
    evidence_cache_path: /data/attestation.json
server:
  listen: "0.0.0.0:9090"
  drain_grace: 10s
  drain_timeout: 140s
  shutdown_timeout: 15s
`

func writeTemp(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestReadComposeConfig_AcceptsAFittingConfig(t *testing.T) {
	got, err := readComposeConfig(writeTemp(t, dstackFitConfig), dstack.ShapeCPU)
	if err != nil {
		t.Fatal(err)
	}
	if got != dstackFitConfig {
		t.Error("the config is not embedded as written")
	}
	// ":9090" binds every interface too.
	body := strings.Replace(dstackFitConfig, `"0.0.0.0:9090"`, `":9090"`, 1)
	if _, err := readComposeConfig(writeTemp(t, body), dstack.ShapeCPU); err != nil {
		t.Errorf(`listen ":9090": %v`, err)
	}
}

// The CVM gets only the compose's declared secrets, so an override in this
// shell must not make a config pass that the node there reads without it.
func TestReadComposeConfig_IgnoresThisShellsOverrides(t *testing.T) {
	t.Setenv("NODE_SERVER_LISTEN", "0.0.0.0:9090")
	t.Setenv("NODE_ZS_SETTLEMENT_DB_PATH", "/data/settlement.db")
	body := strings.Replace(dstackFitConfig, `"0.0.0.0:9090"`, `"127.0.0.1:8080"`, 1)
	body = strings.Replace(body, "settlement_db_path: /data/settlement.db", "settlement_db_path: ./s.db", 1)
	_, err := readComposeConfig(writeTemp(t, body), dstack.ShapeCPU)
	if err == nil || !strings.Contains(err.Error(), "server.listen") || !strings.Contains(err.Error(), "settlement_db_path") {
		t.Errorf("readComposeConfig = %v, want both refused despite the overrides", err)
	}
	if os.Getenv("NODE_SERVER_LISTEN") != "0.0.0.0:9090" {
		t.Error("the shell's environment was not restored")
	}
}

// No evidence cache is the loader's default, and nothing to put on the volume.
func TestReadComposeConfig_NoEvidenceCacheFits(t *testing.T) {
	body := strings.Replace(dstackFitConfig, "  attestation:\n    evidence_cache_path: /data/attestation.json\n", "", 1)
	if body == dstackFitConfig {
		t.Fatal("the evidence cache is not in the fixture")
	}
	if _, err := readComposeConfig(writeTemp(t, body), dstack.ShapeCPU); err != nil {
		t.Errorf("readComposeConfig = %v", err)
	}
}

func TestReadComposeConfig_GPUShapeNeedsSealedLocal(t *testing.T) {
	_, err := readComposeConfig(writeTemp(t, dstackFitConfig), dstack.ShapeGPU)
	if err == nil || !strings.Contains(err.Error(), "sealed_local") {
		t.Errorf("an attested_passthrough config for the GPU shape: %v, want a refusal", err)
	}
}

func TestDstackConfigProblems_TLSAndIPSync(t *testing.T) {
	cfg, err := validateRendered([]byte(dstackFitConfig), defaultAPIKeyEnv, imageAPIKeyEnv)
	if err != nil {
		t.Fatal(err)
	}
	if p := dstackConfigProblems(cfg, dstack.ShapeCPU); len(p) > 0 {
		t.Fatalf("fixture: %q", p)
	}
	cfg.Server.TLS.Mode = config.TLSModeACME
	cfg.Server.TLS.IPSync.Enabled = true
	p := strings.Join(dstackConfigProblems(cfg, dstack.ShapeCPU), "\n")
	if !strings.Contains(p, "server.tls.mode") || !strings.Contains(p, "ip_sync") {
		t.Errorf("problems %q, want tls.mode and ip_sync", p)
	}
}

func TestPublishedSecret(t *testing.T) {
	for name, tc := range map[string]struct {
		body string
		want string // "" accepts
	}{
		"an api key":               {"llm:\n  openai:\n    api_key: xai-123\n", "llm.openai.api_key"},
		"an aliased scalar":        {"x: &k xai-123\nllm:\n  openai:\n    api_key: *k\n", "api_key"},
		"a key in an anchor":       {"x: &k {api_key: xai-123}\nllm:\n  openai: *k\n", "api_key"},
		"a merged key":             {"x: &k {api_key: xai-123}\nllm:\n  openai:\n    <<: *k\n", "api_key"},
		"an algod token":           {"algod:\n  token: aaaa\n", "algod.token"},
		"a query in a url":         {"chain:\n  rpc_url: https://rpc.example/?api-key=abc\n", "chain.rpc_url"},
		"userinfo in a url":        {"algod:\n  endpoint: https://u:p@algod.example\n", "algod.endpoint"},
		"a second document":        {"zs: {}\n---\nllm: {}\n", "more than one"},
		"a broken second document": {"zs: {}\n---\nllm: {openai: {api_key: sk-123}\n", "more than one"},
		"a key in a url path":      {"chain:\n  rpc_url: https://x.solana-mainnet.quiknode.pro/0123456789abcdef0123456789abcdef01234567/\n", "chain.rpc_url"},
		"an alchemy-style path":    {"chain:\n  rpc_url: https://solana-mainnet.g.alchemy.com/v2/AbCdEfGh1JkLmNoPqRsT\n", "chain.rpc_url"},
		"a uuid in a url path":     {"chain:\n  rpc_url: https://rpc.example/123e4567-e89b-12d3-a456-426614174000\n", "chain.rpc_url"},
		"a repo name in a path":    {"x:\n  url: https://huggingface.co/tinfoilsh/confidential-gpt-oss-120b\n", ""},
		"a versioned api path":     {"llm:\n  openai:\n    base_url: https://api.example.com/openai/v1\n", ""},
		"a url in a list":          {"urls: [\"https://u:p@h.example/\"]\n", "urls"},
		"a key in a list of maps":  {"x: [{api_key: k}]\n", "api_key"},
		"a mapping under a key":    {"llm:\n  openai:\n    api_key: {a: b}\n", "api_key"},
		"an upper-case key name":   {"llm:\n  openai:\n    API_KEY: k\n", "API_KEY"},
		"a 16-character run":       {"chain:\n  rpc_url: https://rpc.example/abcdefgh1234567z\n", "chain.rpc_url"},
		"a 15-character run":       {"chain:\n  rpc_url: https://rpc.example/abcdefgh1234567\n", ""},
		"a letters-only long run":  {"x:\n  url: https://example.com/internationalization\n", ""},
		"a run holding a Z":        {"chain:\n  rpc_url: https://rpc.example/ZZZZZZZZ12345678\n", "chain.rpc_url"},
		"a lower-case f uuid":      {"chain:\n  rpc_url: https://rpc.example/ffffffff-ffff-ffff-ffff-ffffffffffff\n", "chain.rpc_url"},
		"an upper-case F uuid":     {"chain:\n  rpc_url: https://rpc.example/FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF\n", "chain.rpc_url"},
		"a uuid with a char more":  {"chain:\n  rpc_url: https://rpc.example/123e4567-e89b-12d3-a456-4266141740001\n", ""},
		"deep nesting":             {"x: " + strings.Repeat("[", 70) + strings.Repeat("]", 70) + "\n", "nests too deep"},
		"userinfo with no host":    {"chain:\n  rpc_url: https://user:pw@/p\n", "chain.rpc_url"},
		"prose with a colon":       {"x:\n  note: \"note:see?this\"\n", ""},
		"an empty key":             {"llm:\n  openai:\n    api_key: \"\"\n", ""},
		"a null key":               {"llm:\n  openai:\n    api_key: ~\n", ""},
		"tokens are not token":     {"zs:\n  models:\n    m:\n      context: {max_output_tokens: 4096}\n", ""},
		"a plain url":              {"llm:\n  openai:\n    base_url: https://inference.tinfoil.sh/v1\n", ""},
	} {
		t.Run(name, func(t *testing.T) {
			err := publishedSecret([]byte(tc.body))
			switch {
			case tc.want == "" && err != nil:
				t.Errorf("refused: %v", err)
			case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
				t.Errorf("publishedSecret = %v, want a refusal mentioning %q", err, tc.want)
			}
		})
	}
}

func TestReadComposeConfig_RefusesAConfigThatDoesNotFit(t *testing.T) {
	for name, tc := range map[string]struct{ old, new, want string }{
		"no tee mode":       {"  mode: dstack-tdx\n  dataflow: attested_passthrough\n", "", "tee.mode"},
		"loopback":          {`listen: "0.0.0.0:9090"`, `listen: "127.0.0.1:9090"`, "server.listen"},
		"another port":      {`listen: "0.0.0.0:9090"`, `listen: "0.0.0.0:8443"`, "server.listen"},
		"ledger off /data":  {"settlement_db_path: /data/settlement.db", "settlement_db_path: /var/zs.db", "settlement_db_path"},
		"ledger at /data":   {"settlement_db_path: /data/settlement.db", "settlement_db_path: /data", "settlement_db_path"},
		"escaping /data":    {"settlement_db_path: /data/settlement.db", "settlement_db_path: /data/../x.db", "settlement_db_path"},
		"evidence off":      {"evidence_cache_path: /data/attestation.json", "evidence_cache_path: /tmp/a.json", "evidence_cache_path"},
		"drain at 170s":     {"drain_timeout: 140s", "drain_timeout: 145s", "stop_grace_period"},
		"an inline api key": {"    base_url: https://api.x.ai/v1\n", "    base_url: https://api.x.ai/v1\n    api_key: xai-123\n", "llm.openai.api_key"},
		"an aliased key":    {"llm:\n", "x-key: &k {api_key: xai-123}\nllm:\n", "api_key"},
		"does not load":     {"provider: openai_passthrough", "provider: no-such-provider", "does not load"},
	} {
		t.Run(name, func(t *testing.T) {
			body := strings.Replace(dstackFitConfig, tc.old, tc.new, 1)
			if body == dstackFitConfig {
				t.Fatalf("%q is not in the fixture", tc.old)
			}
			if _, err := readComposeConfig(writeTemp(t, body), dstack.ShapeCPU); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("readComposeConfig = %v, want a refusal mentioning %q", err, tc.want)
			}
		})
	}
}

// An empty api_key is how init writes the field, and holds no secret.
func TestReadComposeConfig_AnEmptyKeyIsNotASecret(t *testing.T) {
	body := strings.Replace(dstackFitConfig, "    base_url: https://api.x.ai/v1\n",
		"    base_url: https://api.x.ai/v1\n    api_key: \"\"\n", 1)
	if _, err := readComposeConfig(writeTemp(t, body), dstack.ShapeCPU); err != nil {
		t.Errorf("readComposeConfig = %v", err)
	}
}

// Into an existing compose, --config replaces the block, keeps the image and
// backs the file up.
func TestTEECompose_ConfigIntoAnExistingFileKeepsItsImage(t *testing.T) {
	dir := t.TempDir()
	compose := filepath.Join(dir, "docker-compose.yaml")
	ref := dstack.ImageRepository + "@sha256:" + strings.Repeat("cd", 32)
	if code := runTEECompose([]string{"-o", compose, "--image", ref}); code != 0 {
		t.Fatalf("emit exited %d", code)
	}
	before, err := os.ReadFile(compose)
	if err != nil {
		t.Fatal(err)
	}
	if code := runTEECompose([]string{"-o", compose, "--config", writeTemp(t, dstackFitConfig)}); code != 0 {
		t.Fatalf("--config into the file exited %d", code)
	}
	after, err := os.ReadFile(compose)
	if err != nil {
		t.Fatal(err)
	}
	want, err := dstack.WithConfig(string(before), dstackFitConfig)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != want {
		t.Error("the file is not the original with the config in its block")
	}
	if backup, err := os.ReadFile(compose + ".bak"); err != nil || string(backup) != string(before) {
		t.Errorf("backup: %v", err)
	}

	// The same config again changes nothing, the backup included.
	if code := runTEECompose([]string{"-o", compose, "--config", writeTemp(t, dstackFitConfig)}); code != 0 {
		t.Fatalf("the same --config again exited %d", code)
	}
	if got, _ := os.ReadFile(compose); string(got) != want {
		t.Error("the same config again changed the file")
	}
	// writeConfig never overwrites a backup, so a second one is a new file.
	onlyTheFileAndOneBackup := func(when string) {
		t.Helper()
		if entries, err := os.ReadDir(dir); err != nil || len(entries) != 2 {
			t.Errorf("%s: the directory holds %d files (%v), want the compose and one backup", when, len(entries), err)
		}
	}
	onlyTheFileAndOneBackup("the same config again")

	// A file that matches no release is refused, and left as it was. Another
	// config, so a missing refusal would show as a write.
	edited := strings.Replace(string(after), "restart: always", "restart: unless-stopped", 1)
	if err := os.WriteFile(compose, []byte(edited), 0o600); err != nil {
		t.Fatal(err)
	}
	other := strings.Replace(dstackFitConfig, "operator_id: 7", "operator_id: 8", 1)
	if code := runTEECompose([]string{"-o", compose, "--config", writeTemp(t, other)}); code == 0 {
		t.Error("--config into an edited skeleton exited 0")
	}
	if got, _ := os.ReadFile(compose); string(got) != edited {
		t.Error("the refused file was changed")
	}
	onlyTheFileAndOneBackup("a refused file")

	// A config that does not fit is refused before the file is touched.
	bad := strings.Replace(dstackFitConfig, `"0.0.0.0:9090"`, `"127.0.0.1:9090"`, 1)
	if code := runTEECompose([]string{"-o", compose, "--force", "--image", ref, "--config", writeTemp(t, bad)}); code == 0 {
		t.Error("a config that does not fit exited 0")
	}
	if got, _ := os.ReadFile(compose); string(got) != edited {
		t.Error("the file was changed for a refused config")
	}
}

// Every credential spelling the check knows, in any case, and the names that
// only look like one.
func TestIsSecretKey(t *testing.T) {
	for _, k := range []string{
		"api_key", "token", "password", "secret", "mnemonic",
		"image_api_key", "auth_token", "db_password", "client_secret", "signing_mnemonic",
		"API_KEY", "Token",
	} {
		if !isSecretKey(k) {
			t.Errorf("%q is not read as a secret", k)
		}
	}
	for _, k := range []string{"tokens", "max_output_tokens", "api_key_env", "secret_name", "base_url", "keyring"} {
		if isSecretKey(k) {
			t.Errorf("%q is read as a secret", k)
		}
	}
}
