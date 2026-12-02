/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package service

import (
	"encoding/xml"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// wellFormedXML reports whether s parses as well-formed XML (token stream to EOF
// with no error) — enough to catch unescaped interpolation breaking the plist.
func wellFormedXML(s string) error {
	dec := xml.NewDecoder(strings.NewReader(s))
	for {
		_, err := dec.Token()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

func TestRenderFor_Linux(t *testing.T) {
	out, err := renderFor("linux", Spec{
		BinPath:    "/usr/local/bin/zs-node",
		ConfigPath: "/etc/zerosignal/config.yaml",
		EnvFile:    "/etc/zerosignal/secrets.env",
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"[Unit]", "[Service]", "[Install]",
		"Type=simple",
		"DynamicUser=yes",
		"StateDirectory=zs-node",
		"EnvironmentFile=/etc/zerosignal/secrets.env",
		"ExecStart=/usr/local/bin/zs-node --config /etc/zerosignal/config.yaml",
		"KillSignal=SIGTERM",
		"Restart=on-failure",
		"ProtectSystem=strict",
		"WantedBy=multi-user.target",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("systemd unit missing %q\n%s", want, out)
		}
	}
	// DynamicUser is mutually exclusive with a fixed User=/Group=; make sure the
	// rename to the DynamicUser model didn't leave a stray User= line behind.
	if strings.Contains(out, "\nUser=") || strings.Contains(out, "\nGroup=") {
		t.Errorf("DynamicUser unit must not also set User=/Group=\n%s", out)
	}
	// TimeoutStopSec must exceed the node's whole drain budget
	// (drain_grace + drain_timeout + shutdown_timeout, defaults 20s+5m+30s=350s)
	// or systemd SIGKILLs the node mid-drain, truncating paid inference. A stale
	// 20s here (the pre-drain value) is exactly the regression a reviewer caught.
	if !strings.Contains(out, "TimeoutStopSec=400") {
		t.Errorf("systemd unit must set TimeoutStopSec=400 to cover the drain budget\n%s", out)
	}
	if strings.Contains(out, "TimeoutStopSec=20\n") {
		t.Errorf("systemd unit still has the pre-drain TimeoutStopSec=20 — the node would be SIGKILLed mid-drain\n%s", out)
	}
}

func TestRenderFor_Linux_QuotesConfigSpaces(t *testing.T) {
	out, err := renderFor("linux", Spec{
		BinPath:    "/usr/bin/zs-node",
		ConfigPath: "/etc/a b/config.yaml",
		EnvFile:    "/etc/zerosignal/secrets.env",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, `ExecStart=/usr/bin/zs-node --config "/etc/a b/config.yaml"`) {
		t.Errorf("ExecStart config path with spaces not quoted:\n%s", out)
	}
}

func TestRenderFor_Darwin(t *testing.T) {
	out, err := renderFor("darwin", Spec{
		BinPath:    "/opt/homebrew/bin/zs-node",
		ConfigPath: "/Users/op/config.yaml",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := wellFormedXML(out); err != nil {
		t.Fatalf("rendered plist is not well-formed XML: %v\n%s", err, out)
	}
	for _, want := range []string{
		"<string>" + launchdLabel + "</string>",
		"<string>/opt/homebrew/bin/zs-node</string>",
		"<string>--config</string>",
		"<string>/Users/op/config.yaml</string>",
		"<key>RunAtLoad</key>",
		"<key>KeepAlive</key>",
		"<key>StandardOutPath</key>",
		// launchd's default ExitTimeOut is 20s; the node's drain budget is ~350s,
		// so the plist must raise it or launchd SIGKILLs the node mid-drain.
		"<key>ExitTimeOut</key>",
		"<integer>400</integer>",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("plist missing %q\n%s", want, out)
		}
	}
}

func TestRenderFor_Darwin_EscapesXML(t *testing.T) {
	// A path with an XML-special char must be escaped, and the result must still
	// be well-formed.
	out, err := renderFor("darwin", Spec{BinPath: "/tmp/a&b/zs-node", ConfigPath: "/c.yaml"})
	if err != nil {
		t.Fatal(err)
	}
	if err := wellFormedXML(out); err != nil {
		t.Fatalf("escaped plist not well-formed: %v", err)
	}
	if !strings.Contains(out, "a&amp;b") {
		t.Errorf("`&` not XML-escaped:\n%s", out)
	}
	if strings.Contains(out, "a&b/") {
		t.Errorf("raw unescaped `&` present:\n%s", out)
	}
}

func TestRenderFor_Unsupported(t *testing.T) {
	if _, err := renderFor("windows", Spec{BinPath: "x"}); !errors.Is(err, ErrUnsupported) {
		t.Errorf("windows render err = %v, want ErrUnsupported", err)
	}
	if _, err := renderFor("plan9", Spec{BinPath: "x"}); !errors.Is(err, ErrUnsupported) {
		t.Errorf("plan9 render err = %v, want ErrUnsupported", err)
	}
}

func TestNeedsRoot(t *testing.T) {
	cases := map[string]bool{"linux": true, "darwin": false, "windows": false}
	for goos, want := range cases {
		if got := NeedsRoot(goos); got != want {
			t.Errorf("NeedsRoot(%q) = %v, want %v", goos, got, want)
		}
	}
}

func TestExecStartLine_Quoting(t *testing.T) {
	got := execStartLine("/bin/zs-node", []string{"--config", "/a b/c", "plain"})
	want := `/bin/zs-node --config "/a b/c" plain`
	if got != want {
		t.Errorf("execStartLine = %q, want %q", got, want)
	}
}

func TestDeclaresMnemonic(t *testing.T) {
	cases := []struct {
		name    string
		content string
		want    bool
	}{
		{"template (all commented)", EnvFileTemplate, false},
		{"empty", "", false},
		{"operator signing mnemonic", "OPERATOR_SIGNING_MNEMONIC=word1 word2 word3\n", true},
		{"generic *_MNEMONIC", "FOO_MNEMONIC=abc\n", true},
		{"cloud secret urls", "ZS_MNEMONIC_URLS=gcp://secret\n", true},
		{"commented out", "# OPERATOR_SIGNING_MNEMONIC=word1\n", false},
		{"leading whitespace + comment", "   # OPERATOR_SIGNING_MNEMONIC=word1\n", false},
		{"empty value", "OPERATOR_SIGNING_MNEMONIC=\n", false},
		{"whitespace-only value", "OPERATOR_SIGNING_MNEMONIC=   \n", false},
		{"bare MNEMONIC (no suffix underscore) rejected", "MNEMONIC=abc\n", false},
		{"indented real assignment", "\tOPERATOR_SIGNING_MNEMONIC=abc\n", true},
		{"mixed with other vars", "NODE_LLM_OPENAI_API_KEY=sk-x\nOPERATOR_SIGNING_MNEMONIC=w\n", true},
	}
	for _, c := range cases {
		if got := DeclaresMnemonic(c.content); got != c.want {
			t.Errorf("%s: DeclaresMnemonic(%q) = %v, want %v", c.name, c.content, got, c.want)
		}
	}
}

func TestUnitPath_HostOS(t *testing.T) {
	if !Supported() {
		t.Skip("no service backend on this OS")
	}
	switch runtime.GOOS {
	case "linux":
		p, err := UnitPath()
		if err != nil {
			t.Fatal(err)
		}
		if p != linuxUnitPath {
			t.Errorf("linux UnitPath = %q, want %q", p, linuxUnitPath)
		}
	case "darwin":
		home := t.TempDir()
		t.Setenv("HOME", home)
		p, err := UnitPath()
		if err != nil {
			t.Fatal(err)
		}
		want := filepath.Join(home, "Library", "LaunchAgents", launchdLabel+".plist")
		if p != want {
			t.Errorf("darwin UnitPath = %q, want %q", p, want)
		}
	}
}

func TestRemoveUnitFile_Idempotent(t *testing.T) {
	path := filepath.Join(t.TempDir(), systemdUnit)
	// Removing a file that was never written is not an error.
	if err := removeUnitFile(path); err != nil {
		t.Fatalf("removeUnitFile(missing) = %v, want nil", err)
	}
	if err := os.WriteFile(path, []byte("unit"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Present → removed.
	if err := removeUnitFile(path); err != nil {
		t.Fatalf("removeUnitFile(present) = %v, want nil", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("unit file still present after remove: stat err = %v", err)
	}
	// Removing again (now gone) is still fine.
	if err := removeUnitFile(path); err != nil {
		t.Fatalf("removeUnitFile(second) = %v, want nil", err)
	}
}
