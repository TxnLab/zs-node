/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package cli

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/TxnLab/zs-node/deploy/dstack"
	"github.com/TxnLab/zs-node/internal/config"
)

// dstackStopGrace is the compose's stop_grace_period, which both shapes fix
// in their skeleton.
const dstackStopGrace = 170 * time.Second

// readComposeConfig reads the node config `tee compose --config` embeds in a
// compose of the given shape, and refuses one that would be published with a
// secret in it or that does not fit the compose.
//
// The fit checks are the settings the compose names as required but the node
// does not enforce, because a config that gets one wrong boots and then
// breaks: payers never reach a node listening on loopback or another port, a
// ledger off the named volume is lost on restart, and a drain longer than the
// stop grace is killed with paid work in flight.
func readComposeConfig(file string, shape dstack.Shape) (string, error) {
	raw, err := os.ReadFile(file)
	if err != nil {
		return "", err
	}
	// Before the load, which would report a placeholder in its place.
	if err := publishedSecret(raw); err != nil {
		return "", fmt.Errorf("%s: %w. The compose is published to every payer, so a secret goes in the "+
			"deploy's -e file, under a name the compose declares", file, err)
	}
	cfg, err := loadAsTheCVMWould(raw)
	if err != nil {
		return "", fmt.Errorf("%s does not load: %w", file, err)
	}
	if problems := dstackConfigProblems(cfg, shape); len(problems) > 0 {
		return "", fmt.Errorf("%s does not fit the %s dstack compose:\n  - %s\n"+
			"`zs-node init --tee dstack-tdx` writes a config that does", file, shape.Name,
			strings.Join(problems, "\n  - "))
	}
	return string(raw), nil
}

// loadAsTheCVMWould loads raw with no NODE_* override but the API keys. The
// compose declares only its secrets, so an override in this shell would make
// a config pass here that the node in the CVM reads without it.
func loadAsTheCVMWould(raw []byte) (*config.Config, error) {
	keep := map[string]bool{defaultAPIKeyEnv: true, imageAPIKeyEnv: true}
	var restore []func()
	for _, kv := range os.Environ() {
		name, value, _ := strings.Cut(kv, "=")
		if !strings.HasPrefix(name, "NODE_") || keep[name] {
			continue
		}
		if err := os.Unsetenv(name); err != nil {
			return nil, err
		}
		restore = append(restore, func() { _ = os.Setenv(name, value) })
	}
	defer func() {
		for _, r := range restore {
			r()
		}
	}()
	return validateRendered(raw, defaultAPIKeyEnv, imageAPIKeyEnv)
}

// isSecretKey reports whether a config key's value is a credential.
func isSecretKey(k string) bool {
	k = strings.ToLower(k)
	return k == "api_key" || k == "token" || k == "password" || k == "secret" || k == "mnemonic" ||
		strings.HasSuffix(k, "_api_key") || strings.HasSuffix(k, "_token") ||
		strings.HasSuffix(k, "_password") || strings.HasSuffix(k, "_secret") || strings.HasSuffix(k, "_mnemonic")
}

// publishedSecret refuses a config that would publish a credential: a value
// under a secret-named key, or a URL carrying userinfo, a query or a
// token-shaped path segment, the three places endpoints put a key. Aliases are
// followed, since the loader resolves them, and every document is read, since
// the whole file is embedded.
func publishedSecret(raw []byte) error {
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	for n := 0; ; n++ {
		var doc yaml.Node
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			return nil
		}
		// The load reports a first document that does not parse. It never
		// reads a later one, so a broken second document would pass it
		// unread and be published whole.
		if err != nil && n == 0 {
			return nil
		}
		if n > 0 {
			return errors.New("the file holds more than one YAML document; the node reads the first and the " +
				"compose would publish all of them")
		}
		if err := walkForSecrets(&doc, "", 0); err != nil {
			return err
		}
	}
}

func walkForSecrets(n *yaml.Node, at string, depth int) error {
	if depth > 64 {
		return errors.New("the YAML nests too deep to check")
	}
	switch n.Kind {
	case yaml.AliasNode:
		return walkForSecrets(n.Alias, at, depth+1)
	case yaml.DocumentNode, yaml.SequenceNode:
		for _, c := range n.Content {
			if err := walkForSecrets(c, at, depth+1); err != nil {
				return err
			}
		}
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			k, v := n.Content[i], n.Content[i+1]
			name := strings.TrimPrefix(at+"."+k.Value, ".")
			if isSecretKey(k.Value) && hasValue(v) {
				return fmt.Errorf("it sets %s", name)
			}
			if err := walkForSecrets(v, name, depth+1); err != nil {
				return err
			}
		}
	case yaml.ScalarNode:
		u, err := url.Parse(n.Value)
		if err != nil || u.Scheme == "" {
			break
		}
		// Userinfo is a credential with or without a host. A query or a path
		// counts only on a URL with a host: "note:see?this" parses with a
		// scheme and a query, and is prose.
		if u.User != nil {
			return fmt.Errorf("%s is a URL with credentials, which is where an endpoint's key usually goes", at)
		}
		if u.Host == "" {
			break
		}
		if u.RawQuery != "" {
			return fmt.Errorf("%s is a URL with a query string, which is where an endpoint's key usually goes", at)
		}
		if tokenInPath(u.Path) {
			return fmt.Errorf("%s has a path segment shaped like an API key (QuickNode, Alchemy and Triton put "+
				"theirs there); use an endpoint whose URL carries no key", at)
		}
	}
	return nil
}

// tokenInPath reports a URL path segment shaped like a key: a UUID, or an
// unbroken run of 16 or more letters and digits holding both. Separated words
// such as a repository name ("confidential-gpt-oss-120b") pass, since each
// part between separators is short.
func tokenInPath(p string) bool {
	for seg := range strings.SplitSeq(p, "/") {
		if uuidShaped(seg) {
			return true
		}
		for run := range strings.FieldsFuncSeq(seg, func(r rune) bool {
			return !('a' <= r && r <= 'z' || 'A' <= r && r <= 'Z' || '0' <= r && r <= '9')
		}) {
			if len(run) >= 16 && strings.ContainsAny(run, "0123456789") &&
				strings.ContainsFunc(run, func(r rune) bool { return 'a' <= r && r <= 'z' || 'A' <= r && r <= 'Z' }) {
				return true
			}
		}
	}
	return false
}

// uuidShaped reports the 8-4-4-4-12 hex form.
func uuidShaped(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i, r := range s {
		switch i {
		case 8, 13, 18, 23:
			if r != '-' {
				return false
			}
		default:
			if !('0' <= r && r <= '9' || 'a' <= r && r <= 'f' || 'A' <= r && r <= 'F') {
				return false
			}
		}
	}
	return true
}

// hasValue reports whether v, aliases followed, holds anything other than
// null or an empty string.
func hasValue(v *yaml.Node) bool {
	for v.Kind == yaml.AliasNode && v.Alias != nil {
		v = v.Alias
	}
	if v.Kind != yaml.ScalarNode {
		return len(v.Content) > 0
	}
	return v.Tag != "!!null" && v.Value != ""
}

// dstackConfigProblems lists how cfg differs from what a compose of shape
// needs.
func dstackConfigProblems(cfg *config.Config, shape dstack.Shape) []string {
	var out []string
	if cfg.TEE.Mode != config.TEEModeDstackTDX {
		out = append(out, fmt.Sprintf("tee.mode is %q; the compose deploys a %s CVM",
			cfg.TEE.Mode, config.TEEModeDstackTDX))
	}
	// The GPU shape's engine is a sidecar the node reaches on loopback; a
	// config that forwards elsewhere leaves it idle under the measurement.
	if shape.Name == dstack.ShapeGPU.Name && cfg.TEE.Dataflow != config.TEEDataflowSealedLocal {
		out = append(out, fmt.Sprintf("tee.dataflow is %q; the %s shape measures an engine, which only %s "+
			"serves from", cfg.TEE.Dataflow, shape.Name, config.TEEDataflowSealedLocal))
	}
	if host, port, err := net.SplitHostPort(cfg.Server.Listen); err != nil || port != "9090" ||
		(host != "" && host != "0.0.0.0") {
		out = append(out, fmt.Sprintf("server.listen is %q; the compose publishes 0.0.0.0:9090, the port the "+
			"Phala gateway forwards to", cfg.Server.Listen))
	}
	if !onDataVolume(cfg.Zs.SettlementDBPath) {
		out = append(out, fmt.Sprintf("zs.settlement_db_path is %q; it must be under /data, the named volume, "+
			"or the ledger is lost on restart", cfg.Zs.SettlementDBPath))
	}
	if p := cfg.TEE.Attestation.EvidenceCachePath; p != "" && !onDataVolume(p) {
		out = append(out, fmt.Sprintf("tee.attestation.evidence_cache_path is %q; it must be under /data", p))
	}
	if sum := cfg.Server.DrainGrace + cfg.Server.DrainTimeout + cfg.Server.ShutdownTimeout; sum >= dstackStopGrace {
		out = append(out, fmt.Sprintf("server.drain_grace + drain_timeout + shutdown_timeout is %s; it must be "+
			"under the compose's %s stop_grace_period, or the drain is killed mid-flight", sum, dstackStopGrace))
	}
	if m := cfg.Server.TLS.Mode; m != "" && m != config.TLSModeOff {
		out = append(out, fmt.Sprintf("server.tls.mode is %q; the Phala gateway terminates TLS", m))
	}
	if cfg.Server.TLS.IPSync.Enabled {
		out = append(out, "server.tls.ip_sync is enabled; a CVM's address is the gateway's")
	}
	return out
}

func onDataVolume(p string) bool {
	return strings.HasPrefix(path.Clean(p), "/data/")
}
