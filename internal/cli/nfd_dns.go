/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

// Package cli implements the node binary's admin subcommands. Each
// subcommand takes the same --config flag the daemon does, loads the
// same config + keystore, and reuses the same internal services
// (algod, NFD, etc.). Subcommands exit with status 0 on success and
// non-zero on any error; the daemon's main() routes os.Args[1] here
// before falling through to its own startup path.
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/TxnLab/zerosignal/go/algod"
	"github.com/TxnLab/zerosignal/go/keystore"

	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/nfd"
	"github.com/TxnLab/zs-node/internal/preflight"
	"github.com/TxnLab/zs-node/internal/publicip"
)

// RunNFDDNS dispatches the `zs-node nfd-dns <subcommand>` CLI.
// Returns a process exit code so the caller can pass it to
// os.Exit().
func RunNFDDNS(args []string) int {
	if len(args) == 0 {
		printNFDDNSUsage(os.Stderr)
		return 2
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "list":
		return runNFDDNSList(rest)
	case "set":
		return runNFDDNSSet(rest)
	case "set-apex":
		return runNFDDNSSetApex(rest)
	case "delete":
		return runNFDDNSDelete(rest)
	case "-h", "--help", "help":
		printNFDDNSUsage(os.Stdout)
		return 0
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q\n\n", sub)
		printNFDDNSUsage(os.Stderr)
		return 2
	}
}

func printNFDDNSUsage(w io.Writer) {
	fmt.Fprintln(w, `nfd-dns: manage the operator's NFD u.dns records.

Usage:
  zs-node nfd-dns list     [--config=PATH]
  zs-node nfd-dns set-apex [--config=PATH] [--ttl=SECONDS] [--ip-version=v4|v6|both] [--name=@|LABEL] localhost|auto|<ip>
  zs-node nfd-dns set      [--config=PATH] --name=NAME --type=TYPE --rrdata=DATA [--rrdata=DATA...] [--ttl=SECONDS]
  zs-node nfd-dns delete   [--config=PATH] --name=NAME --type=TYPE [--rrdata=DATA]

Examples:
  zs-node nfd-dns set-apex auto                       # detect public IPv4, write apex A
  zs-node nfd-dns set-apex --ip-version=both auto     # detect both, write A + AAAA in one tx
  zs-node nfd-dns set-apex --ip-version=v6 auto       # detect IPv6, write apex AAAA
  zs-node nfd-dns set-apex localhost                  # write A 127.0.0.1 (loopback model)
  zs-node nfd-dns set-apex 2001:db8::1                # explicit IPv6 (writes AAAA)
  zs-node nfd-dns set-apex --name=node1 auto          # write A under node1 (RR mode, parent NFD)
  zs-node nfd-dns delete --name=@ --type=a

Host:port discovery is handled by the operator URL on chain (read from
the operator box), not by DNS — u.dns only needs an A/AAAA record at @
so the hostname resolves; the operator URL carries scheme + port.

Notes:
  set-apex is the convenience for the common case (apex A/AAAA record).
  For literal IPs and "localhost" it picks A vs AAAA from the address
  family. For "auto" it queries https://api64.ipify.org over an IPv4-
  and/or IPv6-pinned dialer per --ip-version, and replaces the existing
  entry of each requested type (so stale records don't accumulate).
  --ip-version=both folds A + AAAA into a single u.dns update.
  --name, when omitted, defaults to zs.nfd_record_name from config so
  the one-shot seeds the same record the ip_sync daemon maintains (apex @
  when that's unset). Pass it explicitly (e.g. --name=node1) to write under
  a subdomain inside the parent NFD's u.dns — the RR-mode counterpart of
  zs.nfd_record_name, so node1.<nfd>.algo.xyz resolves without owning a
  segment NFD.

  set / delete are the lower-level forms for any record type. --rrdata
  may be repeated for multi-value records. set is upsert: if (name, type)
  already exists, --rrdata values are appended (deduped). delete
  without --rrdata removes the entire (name, type) entry; with --rrdata
  removes just that value (and drops the entry if empty).

Exit codes:
  0  full success (all requested records written)
  1  generic failure (config load, NFD resolve / write, all detectors failed)
  2  usage error (bad flag, missing/extra args, invalid IP literal)
  3  set-apex --ip-version=both partial success (one family wrote, the
     other failed detection). Useful for monitoring scripts that want
     to alert on dual-stack drift without treating it as an outage.`)
}

type stringList []string

func (s *stringList) String() string     { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error { *s = append(*s, v); return nil }

func runNFDDNSList(args []string) int {
	fs := flag.NewFlagSet("nfd-dns list", flag.ContinueOnError)
	cfgPath := fs.String("config", defaultConfigPath(), "path to YAML config file")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	app, err := loadNFDApp(*cfgPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	rec, err := app.svc.Resolve(ctx, strconv.FormatUint(app.appID, 10), nfd.ViewFull)
	if err != nil {
		fmt.Fprintf(os.Stderr, "resolve nfd %d: %v\n", app.appID, err)
		return 1
	}
	var raw string
	if rec.Properties != nil {
		raw = rec.Properties.UserDefined["dns"]
	}
	parsed, err := nfd.ParseDNSRecords(raw)
	if err != nil {
		fmt.Fprintf(os.Stderr, "parse u.dns: %v\n", err)
		return 1
	}
	suffix, _ := nfd.PublicSuffix(app.network, rec.Name)
	fmt.Printf("nfd: %s (app id %d)\n", rec.Name, app.appID)
	if suffix != "" {
		fmt.Printf("public DNS apex: %s\n", suffix)
	}
	if len(parsed) == 0 {
		fmt.Println("(no records)")
		return 0
	}
	for _, r := range parsed {
		for _, v := range r.RRData {
			fqdn := r.Name
			if suffix != "" {
				if r.Name == "@" {
					fqdn = suffix
				} else {
					fqdn = r.Name + "." + suffix
				}
			}
			fmt.Printf("  %-40s %5d  %-5s  %s\n", fqdn, r.TTL, strings.ToUpper(r.Type), v)
		}
	}
	return 0
}

func runNFDDNSSet(args []string) int {
	fs := flag.NewFlagSet("nfd-dns set", flag.ContinueOnError)
	cfgPath := fs.String("config", defaultConfigPath(), "path to YAML config file")
	name := fs.String("name", "", "record name (relative to the NFD's public suffix; use @ for apex)")
	typ := fs.String("type", "", "record type (a, aaaa, txt, srv, cname, ...)")
	ttl := fs.Int("ttl", 60, "record TTL in seconds")
	var rrData stringList
	fs.Var(&rrData, "rrdata", "record data; repeat for multi-value records")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *name == "" || *typ == "" || len(rrData) == 0 {
		fmt.Fprintln(os.Stderr, "set requires --name, --type, and at least one --rrdata")
		return 2
	}
	app, err := loadNFDApp(*cfgPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	current, nfdName, err := app.fetchRecords(ctx)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	updated := current
	for _, v := range rrData {
		updated = nfd.AddDNSValue(updated, *name, *typ, v, *ttl)
	}
	return app.commit(ctx, nfdName, current, updated, "set")
}

// apexEntry is one (rr-type, ip-literal) pair to write at the apex.
// set-apex collects one or two of these depending on the positional
// arg and --ip-version.
type apexEntry struct {
	rrType string
	ip     string
}

// detectFn is the shape of the family-pinned detectors. Production
// passes publicip.DetectV4 / DetectV6; tests substitute fakes.
type detectFn func(ctx context.Context) (string, error)

// autoDetectTimeout is the per-family budget under set-apex auto.
// Each detector gets its own deadline derived from the parent ctx
// so v4 can't starve v6 in --ip-version=both. Var (not const) so
// tests can shorten it.
var autoDetectTimeout = 10 * time.Second

// exit codes for set-apex.
const (
	exitOK             = 0
	exitGenericFailure = 1
	exitUsageError     = 2
	exitPartialFailure = 3 // dual-stack: one family wrote, the other failed
)

// validateIPVersionFlag normalizes the --ip-version value and rejects
// the flag-with-non-auto-positional combination. The flagSet form
// passes flagWasSet so the helper is unit-testable without a real
// flag.FlagSet.
func validateIPVersionFlag(rawValue, positional string, flagWasSet bool) (string, error) {
	mode := strings.ToLower(strings.TrimSpace(rawValue))
	switch mode {
	case "v4", "v6", "both":
	default:
		return "", fmt.Errorf("invalid --ip-version %q (must be v4, v6, or both)", rawValue)
	}
	if positional != "auto" && flagWasSet {
		return "", fmt.Errorf("--ip-version is only meaningful with the 'auto' positional; remove it for explicit IPs or 'localhost'")
	}
	return mode, nil
}

// resolveRecordNameFlag validates and normalizes the set-apex --name
// flag into a DNSRecord.Name. "@" is the explicit apex sentinel for the
// flag (unlike the zs.nfd_record_name config field, which uses empty
// for apex) and is accepted as-is; any other value must be a valid DNS
// label per nfd.ValidateRecordLabel. nfd.RecordName normalizes an empty
// --name="" back to "@". Factored out for unit testing without a real
// flag.FlagSet.
func resolveRecordNameFlag(rawValue string) (string, error) {
	raw := strings.TrimSpace(rawValue)
	if raw != "@" {
		if err := nfd.ValidateRecordLabel(raw); err != nil {
			return "", err
		}
	}
	return nfd.RecordName(raw), nil
}

// entriesFromLiteral handles the explicit-IP and "localhost"
// positional forms. The address family is taken from the literal
// itself, so --ip-version doesn't apply here.
func entriesFromLiteral(positional string) ([]apexEntry, error) {
	if positional == "localhost" {
		return []apexEntry{{rrType: nfd.RRTypeA, ip: "127.0.0.1"}}, nil
	}
	parsed := net.ParseIP(positional)
	if parsed == nil {
		return nil, fmt.Errorf("invalid IP %q (use localhost | auto | <ipv4-or-ipv6>)", positional)
	}
	rt := nfd.RRTypeA
	if parsed.To4() == nil {
		rt = nfd.RRTypeAAAA
	}
	return []apexEntry{{rrType: rt, ip: positional}}, nil
}

// resolveAutoEntries runs the family-pinned detectors per mode and
// returns the list of entries to write. Each detector gets its own
// derived timeout so a slow v4 can't starve v6 under --ip-version=both.
//
// Returns:
//   - entries: pairs to write (length ≥ 1 on nil err)
//   - partial: true iff mode=="both" and exactly one family failed
//   - err: non-nil only when no entry was produced (single-mode
//     failure, or "both" with both families failing)
//
// The caller maps partial → exitPartialFailure so monitoring scripts
// can distinguish full vs partial success.
func resolveAutoEntries(ctx context.Context, mode string,
	detectV4, detectV6 detectFn,
	out, errOut io.Writer) (entries []apexEntry, partial bool, err error) {

	if mode == "v4" || mode == "both" {
		d4ctx, cancel := context.WithTimeout(ctx, autoDetectTimeout)
		ip, derr := detectV4(d4ctx)
		cancel()
		switch {
		case derr != nil && mode == "v4":
			fmt.Fprintf(errOut, "auto-detect public IPv4: %v\n", derr)
			return nil, false, derr
		case derr != nil:
			// "both" with v4 down: warn, keep going so a v6-only host
			// still publishes its AAAA record.
			fmt.Fprintf(errOut, "auto-detect public IPv4: %v (continuing — both requested)\n", derr)
			partial = true
		default:
			fmt.Fprintf(out, "detected public IPv4: %s\n", ip)
			entries = append(entries, apexEntry{rrType: nfd.RRTypeA, ip: ip})
		}
	}
	if mode == "v6" || mode == "both" {
		d6ctx, cancel := context.WithTimeout(ctx, autoDetectTimeout)
		ip, derr := detectV6(d6ctx)
		cancel()
		switch {
		case derr != nil && mode == "v6":
			fmt.Fprintf(errOut, "auto-detect public IPv6: %v\n", derr)
			return nil, false, derr
		case derr != nil:
			fmt.Fprintf(errOut, "auto-detect public IPv6: %v (continuing — both requested)\n", derr)
			partial = true
		default:
			fmt.Fprintf(out, "detected public IPv6: %s\n", ip)
			entries = append(entries, apexEntry{rrType: nfd.RRTypeAAAA, ip: ip})
		}
	}
	if len(entries) == 0 {
		return nil, partial, fmt.Errorf("no public IP detected for any requested family")
	}
	return entries, partial, nil
}

func runNFDDNSSetApex(args []string) int {
	fs := flag.NewFlagSet("nfd-dns set-apex", flag.ContinueOnError)
	cfgPath := fs.String("config", defaultConfigPath(), "path to YAML config file")
	// 60s matches the ip_sync daemon's default ttl: this one-shot seeds
	// the same record that loop maintains, so a longer seed TTL would just
	// mean the first address change is served from resolver caches for
	// longer than the loop takes to notice it — and the loop's first tick
	// rewrites the record anyway (recordMatches compares TTL, not just IP).
	ttl := fs.Int("ttl", 60, "record TTL in seconds")
	ipVersion := fs.String("ip-version", "v4",
		"with auto: which family to publish — v4 (A only), v6 (AAAA only), or both (A+AAAA in one tx)")
	name := fs.String("name", "",
		"record name relative to the NFD public suffix: @ (apex) or a subdomain label like node1; "+
			"omit to use zs.nfd_record_name from config (apex when unset)")
	if err := fs.Parse(args); err != nil {
		return exitUsageError
	}
	rest := fs.Args()
	if len(rest) != 1 {
		fmt.Fprintln(os.Stderr, "set-apex requires exactly one positional argument: localhost | auto | <ip>")
		return exitUsageError
	}

	// Capture which flags the operator actually set: --ip-version gates a
	// usage check, and --name (when omitted) falls back to the configured
	// zs.nfd_record_name once the config loads in loadNFDApp below.
	ipVersionWasSet, nameWasSet := false, false
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "ip-version":
			ipVersionWasSet = true
		case "name":
			nameWasSet = true
		}
	})

	// Validate an explicit --name up front so a bad label fails before the
	// auto detector's 30s network round-trip. When --name is omitted,
	// recName is resolved from config after loadNFDApp (see below).
	var recName string
	if nameWasSet {
		r, err := resolveRecordNameFlag(*name)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return exitUsageError
		}
		recName = r
	}

	mode, err := validateIPVersionFlag(*ipVersion, rest[0], ipVersionWasSet)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return exitUsageError
	}

	var (
		entries []apexEntry
		partial bool
	)
	switch rest[0] {
	case "auto":
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		entries, partial, err = resolveAutoEntries(ctx, mode, publicip.DetectV4, publicip.DetectV6, os.Stdout, os.Stderr)
		cancel()
		if err != nil {
			if len(entries) == 0 {
				fmt.Fprintln(os.Stderr, "no public IP detected for any requested family; nothing to write")
			}
			return exitGenericFailure
		}
	default:
		entries, err = entriesFromLiteral(rest[0])
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return exitUsageError
		}
	}

	app, err := loadNFDApp(*cfgPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return exitGenericFailure
	}
	// When --name was omitted, seed the same record the ip_sync daemon
	// maintains: the configured zs.nfd_record_name (already validated
	// at config load; empty resolves to apex "@"). An explicit --name
	// always wins.
	if !nameWasSet {
		recName = nfd.RecordName(app.recordName)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	current, nfdName, err := app.fetchRecords(ctx)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return exitGenericFailure
	}
	// Replace, not append: set-apex owns the A/AAAA entries it
	// publishes at recName (apex "@" or a subdomain label). Stale
	// values from a prior run would otherwise stack up in u.dns.
	updated := current
	for _, e := range entries {
		updated = nfd.RemoveDNSEntry(updated, recName, e.rrType)
		updated = nfd.AddDNSValue(updated, recName, e.rrType, e.ip, *ttl)
	}
	if code := app.commit(ctx, nfdName, current, updated, "set-apex"); code != exitOK {
		return code
	}
	if partial {
		return exitPartialFailure
	}
	return exitOK
}

func runNFDDNSDelete(args []string) int {
	fs := flag.NewFlagSet("nfd-dns delete", flag.ContinueOnError)
	cfgPath := fs.String("config", defaultConfigPath(), "path to YAML config file")
	name := fs.String("name", "", "record name (relative to the NFD's public suffix; use @ for apex)")
	typ := fs.String("type", "", "record type (a, aaaa, txt, srv, cname, ...)")
	var rrData stringList
	fs.Var(&rrData, "rrdata", "record data; if omitted, deletes the entire (name, type) entry")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *name == "" || *typ == "" {
		fmt.Fprintln(os.Stderr, "delete requires --name and --type")
		return 2
	}
	app, err := loadNFDApp(*cfgPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	current, nfdName, err := app.fetchRecords(ctx)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	updated := current
	if len(rrData) == 0 {
		updated = nfd.RemoveDNSEntry(updated, *name, *typ)
	} else {
		for _, v := range rrData {
			updated = nfd.RemoveDNSValue(updated, *name, *typ, v)
		}
	}
	return app.commit(ctx, nfdName, current, updated, "delete")
}

// nfdApp bundles the resolved NFD service and operator metadata used
// by every subcommand. Built once per CLI invocation.
type nfdApp struct {
	svc     *nfd.Service
	appID   uint64
	network string
	// recordName is the configured zs.nfd_record_name (already
	// validated at config load; empty = apex). set-apex defaults its
	// --name flag to this so the one-shot seeds the same record the
	// ip_sync daemon maintains.
	recordName string
}

func (a *nfdApp) fetchRecords(ctx context.Context) ([]nfd.DNSRecord, string, error) {
	rec, err := a.svc.Resolve(ctx, strconv.FormatUint(a.appID, 10), nfd.ViewFull)
	if err != nil {
		return nil, "", fmt.Errorf("resolve nfd %d: %w", a.appID, err)
	}
	var raw string
	if rec.Properties != nil {
		raw = rec.Properties.UserDefined["dns"]
	}
	parsed, err := nfd.ParseDNSRecords(raw)
	if err != nil {
		return nil, "", fmt.Errorf("parse u.dns: %w", err)
	}
	return parsed, rec.Name, nil
}

func (a *nfdApp) commit(ctx context.Context, nfdName string, before, after []nfd.DNSRecord, op string) int {
	encBefore, err := nfd.EncodeDNSRecords(before)
	if err != nil {
		fmt.Fprintf(os.Stderr, "encode existing: %v\n", err)
		return 1
	}
	encAfter, err := nfd.EncodeDNSRecords(after)
	if err != nil {
		fmt.Fprintf(os.Stderr, "encode updated: %v\n", err)
		return 1
	}
	if encBefore == encAfter {
		fmt.Printf("%s: no change to u.dns on %s\n", op, nfdName)
		return 0
	}
	txID, err := a.svc.UpdateFields(ctx, nfdName, nfd.UpdateFields{
		UserDefined: map[string]string{"dns": encAfter},
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s: update %s: %v\n", op, nfdName, err)
		return 1
	}
	fmt.Printf("%s: %s u.dns updated (txid %s, %d -> %d records)\n",
		op, nfdName, txID, len(before), len(after))
	return 0
}

func loadNFDApp(configPath string) (*nfdApp, error) {
	cfg, err := config.Load(configPath)
	if err != nil {
		return nil, fmt.Errorf("config load: %w", err)
	}
	if cfg.Chain.Solana() {
		return nil, errors.New(solanaUnsupported("nfd-dns",
			"A Solana operator names itself with a name-service account, not an Algorand NFD, so there are no u.dns records to manage."))
	}
	ac, err := algod.NewClient(cfg.Algod.ResolvedEndpoint, cfg.Algod.ResolvedToken)
	if err != nil {
		return nil, fmt.Errorf("algod client: %w", err)
	}
	if err := loadOperatorFromChain(cfg, ac); err != nil {
		return nil, fmt.Errorf("operator chain load: %w", err)
	}
	if cfg.Zs.NFDAppID == 0 {
		return nil, errors.New("operator nfd_app_id is 0 (not set in config and not present on the operator box)")
	}
	// Bound the keystore load — when ZS_MNEMONIC_URLS points at a
	// cloud-secret endpoint we don't want the CLI to hang silently
	// waiting on a request that will never complete.
	ksCtx, ksCancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer ksCancel()
	ks, err := keystore.LoadFromEnv(ksCtx)
	if err != nil {
		return nil, fmt.Errorf("keystore load: %w", err)
	}
	// Mutating subcommands print "signing group → confirmed (txid …)"
	// from the NFD service. Send that to stderr so the operator sees
	// progress without polluting the stdout the read commands print
	// machine-readable output to.
	svcLogger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	svc, err := nfd.NewService(nfd.Options{
		Network:     cfg.Algod.Network,
		APIURL:      cfg.Zs.NFD.APIURL,
		Algod:       ac,
		Keystore:    ks,
		SigningAddr: cfg.Zs.SigningAddr,
		Logger:      svcLogger,
	})
	if err != nil {
		return nil, fmt.Errorf("nfd service: %w", err)
	}
	return &nfdApp{
		svc:        svc,
		appID:      cfg.Zs.NFDAppID,
		network:    cfg.Algod.Network,
		recordName: cfg.Zs.NFDRecordName,
	}, nil
}

// loadOperatorFromChain populates Hayai.OwnerAddr, SigningAddr, and NFDAppID
// from the operator + node boxes when EscrowAppID is set; a zero EscrowAppID
// is allowed and skips the lookup so a node configured for ticket-only
// admission can still run the CLI. Takes the algod client as an argument so
// the caller's single client gets reused. The read itself lives in
// internal/preflight, shared with the daemon and the init wizard.
func loadOperatorFromChain(cfg *config.Config, ac algod.Client) error {
	if cfg.Zs.EscrowAppID == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	return preflight.LoadOperatorFromChain(ctx, cfg, ac)
}

func defaultConfigPath() string {
	if v, ok := os.LookupEnv("NODE_CONFIG"); ok {
		return v
	}
	return "config.yaml"
}
