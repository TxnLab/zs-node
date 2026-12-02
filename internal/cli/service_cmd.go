/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"

	"github.com/TxnLab/zs-node/internal/cli/service"
)

// defaultLinuxEnvFile is the systemd EnvironmentFile the generated unit sources
// secrets from, matching the operator install docs. macOS ignores it (launchd
// has no EnvironmentFile directive).
const defaultLinuxEnvFile = "/etc/zerosignal/secrets.env"

// defaultServiceConfigPath is the config path baked into the unit when --config
// is omitted. NODE_CONFIG wins if set (operators commonly export it); otherwise
// Linux defaults to the documented /etc/zerosignal/config.yaml and macOS to a
// relative config.yaml (resolved to absolute + existence-checked before use).
func defaultServiceConfigPath() string {
	if v := os.Getenv("NODE_CONFIG"); v != "" {
		return v
	}
	if runtime.GOOS == "linux" {
		return "/etc/zerosignal/config.yaml"
	}
	return "config.yaml"
}

// RunInstallService dispatches `zs-node install-service`: it writes an OS service
// unit (systemd system unit on Linux, launchd LaunchAgent on macOS) that runs the
// node under `--config`, then enables + starts it. Returns a process exit code.
func RunInstallService(args []string) int {
	fs := flag.NewFlagSet("install-service", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	configPath := fs.String("config", defaultServiceConfigPath(), "absolute path to the node config the service runs with")
	envFile := fs.String("env-file", defaultLinuxEnvFile, "systemd EnvironmentFile the unit sources secrets from (Linux only)")
	binPath := fs.String("bin", "", "path to the zs-node binary baked into the unit (default: this executable)")
	printOnly := fs.Bool("print", false, "print the generated unit and exit without installing")
	fs.Usage = func() { printInstallServiceUsage(fs.Output()) }
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	if !service.Supported() {
		fmt.Fprintln(os.Stderr, service.ErrUnsupported)
		return 1
	}

	bin := *binPath
	if bin == "" {
		exe, err := os.Executable()
		if err != nil {
			fmt.Fprintf(os.Stderr, "cannot resolve the zs-node binary path: %v\n(pass --bin /path/to/zs-node)\n", err)
			return 1
		}
		bin = exe
	}

	cfgAbs, err := filepath.Abs(*configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "cannot resolve config path %q: %v\n", *configPath, err)
		return 1
	}

	spec := service.Spec{BinPath: bin, ConfigPath: cfgAbs, EnvFile: *envFile}

	// --print renders the unit and stops — no root, no secrets, and no need for
	// the config to exist yet (it's for previewing / documenting the unit).
	if *printOnly {
		unit, err := service.Render(spec)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		fmt.Print(unit)
		return 0
	}

	// A service has no working directory, so for a real install the config must
	// be an existing absolute path. Checked before the root gate so the clearer
	// error wins.
	if _, err := os.Stat(cfgAbs); err != nil {
		fmt.Fprintf(os.Stderr, "config not found at %s\n"+
			"Pass --config /path/to/config.yaml — the service runs with no working directory, so it must be an absolute path to an existing file.\n", cfgAbs)
		return 1
	}

	// The Linux unit is system-level; installing it needs root. No self-elevation
	// (not a Linux CLI convention) — point the operator at sudo.
	if service.NeedsRoot(runtime.GOOS) && os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "install-service writes a system-level systemd unit and must run as root.\n"+
			"Re-run with sudo:\n  sudo zs-node install-service")
		return 1
	}

	// Secrets precondition (Linux only — the unit sources them via
	// EnvironmentFile). A service has no terminal to prompt on, so make sure the
	// mnemonic is in place before we start something that would crash-loop.
	if runtime.GOOS == "linux" {
		if proceed, code := ensureEnvFile(*envFile); !proceed {
			return code
		}
	}

	path, err := service.Install(spec)
	if err != nil {
		fmt.Fprintf(os.Stderr, "install-service: %v\n", err)
		if path != "" {
			fmt.Fprintf(os.Stderr, "The unit was written to %s; enable it manually with:\n  %s\n", path, service.EnableHint())
		}
		return 1
	}

	printInstallSuccess(os.Stdout, path, cfgAbs, *envFile)
	return 0
}

// RunUninstallService dispatches `zs-node uninstall-service`: it stops, disables,
// and removes the installed unit. Operator secrets and state are left in place.
func RunUninstallService(args []string) int {
	fs := flag.NewFlagSet("uninstall-service", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fs.Usage = func() { printUninstallServiceUsage(fs.Output()) }
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	if !service.Supported() {
		fmt.Fprintln(os.Stderr, service.ErrUnsupported)
		return 1
	}
	if service.NeedsRoot(runtime.GOOS) && os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "uninstall-service removes a system-level systemd unit and must run as root.\n"+
			"Re-run with sudo:\n  sudo zs-node uninstall-service")
		return 1
	}

	path, err := service.Uninstall()
	if err != nil {
		fmt.Fprintf(os.Stderr, "uninstall-service: %v\n", err)
		return 1
	}
	fmt.Fprintf(os.Stdout, "Removed the zs-node service unit at %s.\n"+
		"Secrets and state (e.g. /var/lib/zs-node) were left in place.\n", path)
	return 0
}

// ensureEnvFile enforces the "secrets exist before we start a service" rule for
// the Linux EnvironmentFile. Missing → write a 0600 template and stop with
// instructions (proceed=false, code 0 — the operator fills it in and re-runs).
// Present but declaring no mnemonic → warn and continue (the operator may supply
// it another way, e.g. ZS_MNEMONIC_URLS). Returns whether install should
// proceed and, when it should not, the process exit code to return.
func ensureEnvFile(path string) (proceed bool, code int) {
	content, err := os.ReadFile(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		if mkErr := os.MkdirAll(filepath.Dir(path), 0o755); mkErr != nil {
			fmt.Fprintf(os.Stderr, "cannot create %s: %v\n", filepath.Dir(path), mkErr)
			return false, 1
		}
		if wErr := os.WriteFile(path, []byte(service.EnvFileTemplate), 0o600); wErr != nil {
			fmt.Fprintf(os.Stderr, "cannot write env-file template %s: %v\n", path, wErr)
			return false, 1
		}
		fmt.Fprintf(os.Stdout, "No secrets file at %s — wrote a 0600 template there.\n"+
			"Add your signing mnemonic (e.g. OPERATOR_SIGNING_MNEMONIC=…), then re-run:\n  sudo zs-node install-service\n", path)
		return false, 0
	case err != nil:
		fmt.Fprintf(os.Stderr, "cannot read env-file %s: %v\n", path, err)
		return false, 1
	default:
		if !service.DeclaresMnemonic(string(content)) {
			fmt.Fprintf(os.Stderr, "warning: %s declares no *_MNEMONIC or ZS_MNEMONIC_URLS — "+
				"the node refuses to start without a signing mnemonic. Proceeding anyway.\n", path)
		}
		return true, 0
	}
}

// printInstallSuccess prints an OS-appropriate confirmation with the next steps.
func printInstallSuccess(w io.Writer, unitPath, configPath, envFile string) {
	switch runtime.GOOS {
	case "linux":
		fmt.Fprintf(w, "Installed the zs-node systemd service.\n"+
			"  unit:    %s\n"+
			"  config:  %s\n"+
			"  secrets: %s\n\n"+
			"Check it:\n"+
			"  systemctl status zs-node\n"+
			"  journalctl -u zs-node -f\n"+
			"Remove it:\n"+
			"  sudo zs-node uninstall-service\n",
			unitPath, configPath, envFile)
	case "darwin":
		fmt.Fprintf(w, "Installed the zs-node launchd agent.\n"+
			"  plist:  %s\n"+
			"  config: %s\n"+
			"  logs:   ~/Library/Logs/zs-node.log\n\n"+
			"The agent inherits your launchd session env; set the signing mnemonic with\n"+
			"  launchctl setenv OPERATOR_SIGNING_MNEMONIC \"word1 … word25\"\n"+
			"(or load it via ZS_MNEMONIC_URLS / the keystore source in your config).\n"+
			"Check it:  launchctl print gui/%d/%s\n"+
			"Remove it: zs-node uninstall-service\n",
			unitPath, configPath, os.Getuid(), "dev.txnlab.zs-node")
	}
}

func printInstallServiceUsage(w io.Writer) {
	fmt.Fprintln(w, `install-service: run zs-node under the OS service manager.

Installs a systemd system unit (Linux) or a launchd LaunchAgent (macOS) that runs
the node under --config and restarts it on failure. The OS supervisor owns the
process from there (systemctl / launchctl); there is no zs-node start/stop.

Usage:
  zs-node install-service [--config=PATH] [--env-file=PATH] [--bin=PATH] [--print]

Flags:
  --config=PATH    node config the service runs with (must be absolute + exist;
                   default $NODE_CONFIG, else /etc/zerosignal/config.yaml on Linux)
  --env-file=PATH  systemd EnvironmentFile for secrets, Linux only
                   (default /etc/zerosignal/secrets.env)
  --bin=PATH       zs-node binary baked into the unit (default: this executable)
  --print          print the generated unit and exit (no root, no install)

Linux installs a system-level unit, so it needs root: run with sudo. macOS
installs a per-user agent and does not.`)
}

func printUninstallServiceUsage(w io.Writer) {
	fmt.Fprintln(w, `uninstall-service: remove the zs-node OS service.

Stops, disables, and removes the unit installed by install-service. Idempotent —
a missing unit is not an error. Operator secrets and state are left in place.

Usage:
  zs-node uninstall-service

On Linux this removes a system-level unit, so it needs root: run with sudo.`)
}
