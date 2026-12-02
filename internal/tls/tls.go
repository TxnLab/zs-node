/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

// Package tls turns a validated config.TLSConfig into a *tls.Config
// for the public listener. Manual mode loads a static cert/key pair;
// ACME mode wires CertMagic with a DNS-01 solver backed by
// internal/tls/dns. The private listener is never wrapped — ops
// endpoints stay plaintext on the loopback default.
package tls

import (
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"

	"github.com/caddyserver/certmagic"

	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/tls/dns"
)

// BuildServerTLSConfig translates the TLS config block into a
// *tls.Config the public listener can wrap with tls.NewListener.
// Returns (nil, nil, nil) when TLS is disabled — callers should
// treat that as "serve plaintext, same as today".
//
// deps carries runtime services some DNS providers need (e.g. the
// NFD provider needs the live nfd.Service); it's ignored by manual
// mode and by token-based providers. Pass dns.Deps{} when nothing
// needs to be wired in.
//
// The returned cleanup func is non-nil only for ACME mode; callers
// must invoke it during shutdown so the background renewal goroutine
// stops cleanly. Manual mode has no goroutines to stop.
func BuildServerTLSConfig(ctx context.Context, cfg config.TLSConfig, deps dns.Deps, log *slog.Logger) (*tls.Config, func() error, error) {
	if !cfg.Enabled() {
		return nil, nil, nil
	}
	switch cfg.Mode {
	case config.TLSModeManual:
		tc, err := buildManual(cfg.Manual)
		if err != nil {
			return nil, nil, err
		}
		log.Info("tls enabled",
			slog.String("mode", "manual"),
			slog.String("cert_path", cfg.Manual.CertPath))
		return tc, nil, nil
	case config.TLSModeACME:
		tc, cleanup, err := buildACME(ctx, cfg.ACME, deps, log)
		if err != nil {
			return nil, nil, err
		}
		log.Info("tls enabled",
			slog.String("mode", "acme"),
			slog.Any("domains", cfg.ACME.Domains),
			slog.String("dns_provider", "nfd"),
			slog.String("email", cfg.ACME.Email),
			slog.String("directory_url", cfg.ACME.DirectoryURL),
			slog.String("cache_dir", cfg.ACME.CacheDir))
		return tc, cleanup, nil
	default:
		return nil, nil, fmt.Errorf("unknown tls mode %q (validation should have caught this)", cfg.Mode)
	}
}

func buildManual(m config.ManualTLS) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(m.CertPath, m.KeyPath)
	if err != nil {
		return nil, fmt.Errorf("load cert/key from %s + %s: %w", m.CertPath, m.KeyPath, err)
	}
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"h2", "http/1.1"},
	}, nil
}

func buildACME(ctx context.Context, a config.ACMEConfig, deps dns.Deps, log *slog.Logger) (*tls.Config, func() error, error) {
	// NFD is the only DNS provider this node supports — the registry
	// stays as a small implementation seam (test stub, future BYO-DNS
	// providers) but the YAML knob is gone since there's nothing to
	// choose between in production.
	provider, err := dns.Build("nfd", deps, nil)
	if err != nil {
		return nil, nil, err
	}

	// CertMagic uses a package-level Default config + Default cache.
	// The node is the only consumer in this process, so mutating
	// these globals is safe and matches CertMagic's intended
	// non-Caddy embedding pattern.
	//
	// CertMagic hard-codes zap; route its log lines through the
	// node's slog logger so the format matches the rest of the
	// process (otherwise CertMagic emits zap-style float-second
	// timestamps and renders first-run informational messages —
	// like "no saved ACME account yet" — with a structured "error"
	// field that looks alarming).
	cmLogger := zapToSlog(log.With(slog.String("component", "certmagic")))
	certmagic.Default.Logger = cmLogger
	certmagic.Default.Storage = &certmagic.FileStorage{Path: a.CacheDir}
	certmagic.DefaultACME.Logger = cmLogger
	certmagic.DefaultACME.Email = a.Email
	certmagic.DefaultACME.Agreed = true
	certmagic.DefaultACME.CA = a.DirectoryURL
	certmagic.DefaultACME.DNS01Solver = &certmagic.DNS01Solver{
		DNSManager: certmagic.DNSManager{
			DNSProvider:        provider,
			PropagationDelay:   a.PropagationDelay,
			PropagationTimeout: a.PropagationTimeout,
		},
	}

	magic := certmagic.NewDefault()

	manageCtx, cancel := context.WithCancel(ctx)
	if err := magic.ManageAsync(manageCtx, a.Domains); err != nil {
		cancel()
		return nil, nil, fmt.Errorf("certmagic.ManageAsync: %w", err)
	}

	tlsCfg := magic.TLSConfig()
	// CertMagic's default NextProtos starts with "acme-tls/1" so the
	// TLS-ALPN-01 fallback still works if Let's Encrypt prefers it
	// over our DNS-01 solver. Prepend HTTP/2 + HTTP/1.1 if not already
	// present so normal app traffic negotiates correctly. Dedupe is
	// defense in depth against future CertMagic versions that already
	// include them — first match wins in negotiation, but a clean
	// list is easier to reason about.
	tlsCfg.NextProtos = ensureLeadingProtos(tlsCfg.NextProtos, "h2", "http/1.1")
	tlsCfg.MinVersion = tls.VersionTLS12

	cleanup := func() error {
		cancel()
		return nil
	}
	return tlsCfg, cleanup, nil
}

// ensureLeadingProtos returns a NextProtos list with each name in head
// appearing exactly once at the front, in order, followed by any
// existing entries (with the heads removed if they appeared elsewhere).
// Used to put h2 / http/1.1 ahead of CertMagic's "acme-tls/1" without
// duplicating them when CertMagic already includes them.
func ensureLeadingProtos(existing []string, head ...string) []string {
	skip := make(map[string]bool, len(head))
	for _, p := range head {
		skip[p] = true
	}
	out := make([]string, 0, len(head)+len(existing))
	out = append(out, head...)
	for _, p := range existing {
		if skip[p] {
			continue
		}
		out = append(out, p)
	}
	return out
}
