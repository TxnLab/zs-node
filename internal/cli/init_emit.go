/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package cli

import (
	"bytes"
	_ "embed"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"text/template"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/TxnLab/zs-node/internal/config"
)

//go:embed templates/config.yaml.tmpl
var configTemplateSource string

// configTemplate renders a configPlan as commented YAML. A text/template is
// used rather than yaml.Marshal because the comments are half the value of a
// generated config — marshalling a config.Config would emit every defaulted
// field and no explanation of any of them.
var configTemplate = template.Must(template.New("config.yaml").Funcs(template.FuncMap{
	"yamlList": yamlList,
	"yamlKey":  yamlKey,
	"deref":    func(b *bool) bool { return b != nil && *b },
	"portOf":   portOf,
}).Parse(configTemplateSource))

// portOf extracts the port from a host:port listen address, for the
// "bind all interfaces" hint in the generated comment. Falls back to the
// whole string when it doesn't parse.
func portOf(listen string) string {
	_, port, err := net.SplitHostPort(listen)
	if err != nil {
		return strings.TrimPrefix(listen, ":")
	}
	return port
}

// renderConfig produces the YAML bytes for a plan.
func renderConfig(p *configPlan) ([]byte, error) {
	var buf bytes.Buffer
	if err := configTemplate.Execute(&buf, p); err != nil {
		return nil, fmt.Errorf("render config template: %w", err)
	}
	if p.SolanaRail != nil {
		// Marshalled rather than templated: the wizard never asks about the
		// block, so it has nothing to explain, only to carry.
		block, err := yaml.Marshal(map[string]map[string]*config.SolanaRailConfig{"rails": {"solana": p.SolanaRail}})
		if err != nil {
			return nil, fmt.Errorf("render rails.solana: %w", err)
		}
		buf.WriteString("\n# The node's Solana rail, served under rails.solana.base_path and\n# registered on Solana at https://<this node's host><base_path>.\n")
		buf.Write(block)
	}
	if len(p.TEEBlock) > 0 {
		buf.WriteString("\n")
		buf.Write(p.TEEBlock)
	}
	return buf.Bytes(), nil
}

// teeBlockIsTheCause reports whether the plan's config validates once the
// carried tee: block is left out, which makes the block the refusal's cause.
func teeBlockIsTheCause(p *configPlan) bool {
	if len(p.TEEBlock) == 0 {
		return false
	}
	bare := *p
	bare.TEEBlock = nil
	out, err := renderConfig(&bare)
	if err != nil {
		return false
	}
	_, err = validateRendered(out, p.APIKeyEnv, imageAPIKeyEnv)
	return err == nil
}

// teeBlockFrom returns path's top-level `tee:` mapping as the file writes it,
// or nil when it has none. Copied from the file rather than marshalled from
// the loaded config, because Load applies NODE_TEE_* over the file and a value
// the environment supplied must not land in it. The block's comments survive
// too.
func teeBlockFrom(path string) ([]byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, nil
	}
	top := doc.Content[0]
	for i := 0; i+1 < len(top.Content); i += 2 {
		if top.Content[i].Value != "tee" {
			continue
		}
		// An alias to an anchor elsewhere in the file would not resolve in
		// the copy, so each is replaced with what it names.
		inlineAliases(top.Content[i+1])
		var buf bytes.Buffer
		enc := yaml.NewEncoder(&buf)
		enc.SetIndent(2)
		if err := enc.Encode(&yaml.Node{Kind: yaml.MappingNode, Content: top.Content[i : i+2]}); err != nil {
			return nil, err
		}
		if err := enc.Close(); err != nil {
			return nil, err
		}
		return buf.Bytes(), nil
	}
	return nil, nil
}

// inlineAliases replaces every alias under n with a copy of the node it
// names. The copies drop their anchors, so an anchor defined inside the block
// and inlined elsewhere in it is not declared twice.
func inlineAliases(n *yaml.Node) {
	if n.Kind == yaml.AliasNode && n.Alias != nil {
		target := *n.Alias
		target.Anchor = ""
		target.Content = slices.Clone(target.Content)
		*n = target
	}
	for i, c := range n.Content {
		cp := *c
		n.Content[i] = &cp
		inlineAliases(n.Content[i])
	}
}

// validateRendered proves the generated YAML is a config the daemon will
// actually accept, by writing it to a temp file and running the real loader
// over it. That reuses the entire existing validator — provenance gate,
// pricing nil-vs-zero, TLS and image cross-refs, relay-only rules — instead of
// re-implementing any of it here.
//
// Two caveats worth knowing:
//
// config.Load also applies NODE_* environment overrides, so what this
// validates is the config the daemon would see in THIS shell, not the file in
// isolation. That is the more useful check (an env var that breaks the file
// should fail here), but a clean result doesn't guarantee the file is portable
// to an environment with different NODE_* vars set. The wizard reports the
// overrides it detects.
//
// keyEnvs names the variables the upstream API keys come from. For
// llm.provider: openai_passthrough (and the openai_passthrough image backend)
// the validator REQUIRES a key, and by design it must never be in the file —
// so when a variable is unset here, a placeholder is installed for the duration
// of the load. Otherwise a perfectly good config would be reported as invalid
// for a reason that is a property of the shell, not of the file. The wizard
// tells the operator to export the real value; see requiresAPIKeyEnv.
func validateRendered(yamlBytes []byte, keyEnvs ...string) (*config.Config, error) {
	dir, err := os.MkdirTemp("", "zs-node-init")
	if err != nil {
		return nil, fmt.Errorf("create temp dir: %w", err)
	}
	defer os.RemoveAll(dir)

	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, yamlBytes, 0o600); err != nil {
		return nil, fmt.Errorf("write temp config: %w", err)
	}
	return loadConfig(path, keyEnvs...)
}

// loadEffectiveConfig loads a config the way the DAEMON does — plain
// config.Load — falling back to a placeholder key only when that fails.
//
// Use this, not loadConfig, whenever the goal is to read a config an operator
// actually runs. loadConfig installs a placeholder into the key env vars
// unconditionally, and applyEnv overwrites the YAML value whenever the variable
// is PRESENT — so a config carrying a real `llm.openai.api_key` comes back
// carrying the placeholder instead, and its key is simply lost. That is
// harmless for validateRendered (the file it checks has no key by design) and
// wrong everywhere else.
//
// The fallback keeps the "read a config in a shell with no key exported" case
// working. The only difference between the two attempts is the key variables,
// so a retry that succeeds proves the missing key was the sole cause — the
// caller can detect it by comparing the resolved key to apiKeyPlaceholder,
// with no error-string matching.
func loadEffectiveConfig(path string, keyEnvs ...string) (*config.Config, error) {
	cfg, err := config.Load(path)
	if err == nil {
		return cfg, nil
	}
	restore := installPlaceholderKeys(keyEnvs...)
	defer restore()
	withPlaceholder, perr := config.Load(path)
	if perr != nil {
		return nil, err // the key wasn't the (only) problem — report the real failure
	}
	return withPlaceholder, nil
}

// installPlaceholderKeys forces a placeholder into every named key variable
// that is unset OR set-but-empty, returning a func that restores the
// environment.
//
// Covering set-but-empty matters: an exported NODE_LLM_OPENAI_API_KEY=""
// overrides a real key in the file, so the node refuses to start and nothing
// says the shell is why. Without this the load would just fail again and the
// caller could never reach the check that names the cause.
func installPlaceholderKeys(names ...string) func() {
	var restore []func()
	for _, name := range names {
		if name == "" {
			continue
		}
		prev, had := os.LookupEnv(name)
		if had && prev != "" {
			continue // a real key — leave it alone
		}
		if os.Setenv(name, apiKeyPlaceholder) != nil {
			continue
		}
		restore = append(restore, func() {
			if had {
				_ = os.Setenv(name, prev)
				return
			}
			_ = os.Unsetenv(name)
		})
	}
	return func() {
		for _, r := range restore {
			r()
		}
	}
}

// loadConfig runs the daemon's loader over a config file, installing a
// placeholder upstream API key when the environment has none.
//
// Both of the wizard's loads need this. Validating what it just rendered
// needs it for the reason above; reading --from needs it because an operator
// re-running the wizard to *change* their config is very often in a shell
// with no key exported — and refusing to read their existing settings for
// that reason would make the merge path unusable exactly when it's wanted.
// The placeholder only ever exists inside this call.
func loadConfig(path string, keyEnvs ...string) (*config.Config, error) {
	for _, keyEnv := range keyEnvs {
		if keyEnv == "" {
			continue
		}
		if _, set := os.LookupEnv(keyEnv); !set {
			if err := os.Setenv(keyEnv, apiKeyPlaceholder); err != nil {
				return nil, fmt.Errorf("set %s: %w", keyEnv, err)
			}
			defer os.Unsetenv(keyEnv)
		}
	}
	return config.Load(path)
}

// apiKeyPlaceholder satisfies the passthrough provider's non-empty-key rule
// during a wizard-internal load. It is never written to a file and never sent
// to a backend — the probe uses the real environment value, or no header at
// all.
const apiKeyPlaceholder = "zs-node-init-placeholder"

// requiresAPIKeyEnv reports whether the node will refuse to start without an
// upstream API key in the environment. Only openai_passthrough enforces it —
// lmstudio, llamacpp, and kronk default to unauthenticated loopback servers, so
// they leave it optional.
//
// This bites hardest on a self-hosted vLLM started without --api-key: the
// backend happily serves unauthenticated requests (the probe proves it), but
// the node still demands a non-empty key. A placeholder satisfies it.
func requiresAPIKeyEnv(provider string) bool { return provider == "openai_passthrough" }

// nodeEnvOverrides lists the NODE_* variables set in this environment that
// would override a generated field. Reported so an operator isn't surprised
// when the running daemon disagrees with the file they just wrote.
func nodeEnvOverrides() []string {
	watched := []string{
		"NODE_SERVER_LISTEN",
		"NODE_SERVER_PRIVATE_LISTEN",
		"NODE_ALGOD_NETWORK",
		"NODE_ALGOD_ENDPOINT",
		"NODE_CHAIN_RAIL",
		"NODE_CHAIN_NETWORK",
		"NODE_CHAIN_RPC_URL",
		"NODE_CHAIN_WS_URL",
		"NODE_CHAIN_PROGRAM_ID",
		"NODE_RAILS_SOLANA_CHAIN_NETWORK",
		"NODE_RAILS_SOLANA_CHAIN_RPC_URL",
		"NODE_RAILS_SOLANA_CHAIN_WS_URL",
		"NODE_RAILS_SOLANA_CHAIN_PROGRAM_ID",
		"NODE_LLM_PROVIDER",
		"NODE_LLM_OPENAI_BASE_URL",
		"NODE_ZS_OPERATOR_ID",
		"NODE_ZS_NODE_ID",
		"NODE_ZS_ESCROW_APP_ID",
		"NODE_ZS_RELAY_ONLY",
	}
	var found []string
	for _, key := range watched {
		if _, ok := os.LookupEnv(key); ok {
			found = append(found, key)
		}
	}
	return found
}

// writeConfig installs the rendered bytes at path, backing up any existing
// file first so a re-run can't silently destroy a hand-tuned config.
func writeConfig(path string, data []byte) (backup string, err error) {
	if existing, statErr := os.Stat(path); statErr == nil && !existing.IsDir() {
		prev, readErr := os.ReadFile(path)
		if readErr != nil {
			return "", fmt.Errorf("read existing %s: %w", path, readErr)
		}
		backup = path + ".bak"
		// Don't clobber an existing backup: a second re-run would otherwise
		// overwrite the ORIGINAL (saved by the first run) with the first run's
		// output, destroying the hand-tuned config the backup exists to protect.
		// Fall back to a timestamped name so no prior backup is ever lost.
		if _, err := os.Stat(backup); err == nil {
			backup = fmt.Sprintf("%s.bak.%s", path, time.Now().UTC().Format("20060102-150405"))
		}
		if err := os.WriteFile(backup, prev, 0o600); err != nil {
			return "", fmt.Errorf("write backup %s: %w", backup, err)
		}
	}
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return "", fmt.Errorf("create %s: %w", dir, err)
		}
	}
	// 0600: the file carries no secrets by construction (keys come from env),
	// but it does carry the operator's on-chain identity and pricing.
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return "", fmt.Errorf("write %s: %w", path, err)
	}
	return backup, nil
}

// diffText renders a minimal line-oriented diff between two files, enough for
// the operator to see what a --from re-run changed before confirming. Not a
// real LCS diff: it reports added and removed lines, which is what a
// regenerated file needs (blocks move wholesale, so an LCS view would not be
// more readable).
func diffText(oldData, newData []byte) string {
	oldLines := splitLines(oldData)
	newLines := splitLines(newData)
	oldSet := map[string]int{}
	for _, l := range oldLines {
		oldSet[l]++
	}
	newSet := map[string]int{}
	for _, l := range newLines {
		newSet[l]++
	}

	var b strings.Builder
	for _, l := range newLines {
		if isNoise(l) {
			continue
		}
		if newSet[l] > oldSet[l] {
			fmt.Fprintf(&b, "  + %s\n", l)
			oldSet[l]++
		}
	}
	for _, l := range oldLines {
		if isNoise(l) {
			continue
		}
		if oldSet[l] > newSet[l] {
			fmt.Fprintf(&b, "  - %s\n", l)
			newSet[l]++
		}
	}
	if b.Len() == 0 {
		return ""
	}
	return b.String()
}

// isNoise drops comment and blank lines from the diff. A regenerated file
// rewrites its header comment every run; showing that as a change would bury
// the settings that actually moved.
func isNoise(line string) bool {
	t := strings.TrimSpace(line)
	return t == "" || strings.HasPrefix(t, "#")
}

func splitLines(data []byte) []string {
	if len(data) == 0 {
		return nil
	}
	return strings.Split(strings.TrimRight(string(data), "\n"), "\n")
}
