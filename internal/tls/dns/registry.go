/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

// Package dns hosts the DNS-01 provider used by CertMagic when the
// node provisions ACME certs. NFD is the only provider exposed in
// production (the YAML knob is gone — there is no choice to make).
// The registry is kept as a tiny indirection: each real provider lives
// in its own subpackage and registers itself in init(), so a future
// provider would land without touching internal/tls/tls.go.
package dns

import (
	"fmt"
	"log/slog"
	"sort"
	"sync"

	"github.com/libdns/libdns"

	"github.com/TxnLab/zs-node/internal/nfd"
)

// Provider is the minimum DNS surface required to solve an ACME
// DNS-01 challenge: append a TXT record, then delete it once the CA
// has verified. Matches certmagic.DNSProvider's shape so values
// returned from the registry can be assigned to a CertMagic
// DNSManager directly. Future providers (NFD, Cloudflare, Route 53)
// implement this interface and register a Factory in their package
// init().
type Provider interface {
	libdns.RecordAppender
	libdns.RecordDeleter
}

// Deps carries the runtime services DNS providers need. The NFD
// provider needs the live nfd.Service plus the operator's NFDAppID +
// Network to know which NFD record to update and which public DNS
// suffix to use. A future token-based provider (Cloudflare, Route 53)
// would ignore Deps entirely and read its credentials from cfg.
//
// Fields are nil/zero when their underlying subsystem isn't
// configured. Factories are responsible for raising a clear error
// when a required dependency is absent.
type Deps struct {
	NFD      *nfd.Service
	NFDAppID uint64
	Network  string
	Logger   *slog.Logger
}

// Factory builds a Provider from runtime Deps and an optional
// provider-specific cfg map. NFD ignores cfg (its config is the live
// nfd.Service in Deps); a token-based provider would read its API
// token here.
type Factory func(deps Deps, cfg map[string]string) (Provider, error)

var (
	mu         sync.RWMutex
	registered = map[string]Factory{}
)

// Register makes f available under name. Intended to be called from
// the providing package's init(). Re-registering a name overwrites
// the prior factory; that's fine in tests but a sign of duplicate
// import in production.
func Register(name string, f Factory) {
	mu.Lock()
	defer mu.Unlock()
	registered[name] = f
}

// Build returns the Provider for name, configured with deps + cfg.
// The error names the registered providers when name is unknown so
// operators see what's actually compiled in.
func Build(name string, deps Deps, cfg map[string]string) (Provider, error) {
	mu.RLock()
	f, ok := registered[name]
	names := registeredNamesLocked()
	mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("dns provider %q is not registered (available: %v)", name, names)
	}
	return f(deps, cfg)
}

// Registered returns the sorted list of provider names currently
// available. Used by validation/CLI surfaces to render helpful errors
// without exposing the registry mutex.
func Registered() []string {
	mu.RLock()
	defer mu.RUnlock()
	return registeredNamesLocked()
}

func registeredNamesLocked() []string {
	out := make([]string, 0, len(registered))
	for n := range registered {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}
