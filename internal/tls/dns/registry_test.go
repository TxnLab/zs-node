/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package dns

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/libdns/libdns"
)

type fakeProvider struct{ name string }

func (fakeProvider) AppendRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	return recs, nil
}
func (fakeProvider) DeleteRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	return recs, nil
}

// Tests use distinct provider names rather than resetting the
// registry between subtests so init()-time registrations from
// production providers remain observable. Resetting between
// subtests would race against init() ordering.

func TestRegistry_BuildKnownProvider(t *testing.T) {
	Register("rt-known", func(_ Deps, cfg map[string]string) (Provider, error) {
		return fakeProvider{name: cfg["name"]}, nil
	})
	p, err := Build("rt-known", Deps{}, map[string]string{"name": "x"})
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if fp, ok := p.(fakeProvider); !ok || fp.name != "x" {
		t.Fatalf("got %#v, want fakeProvider{name:x}", p)
	}
}

func TestRegistry_BuildUnknownProviderListsRegistered(t *testing.T) {
	Register("rt-list-a", func(Deps, map[string]string) (Provider, error) { return fakeProvider{}, nil })
	Register("rt-list-b", func(Deps, map[string]string) (Provider, error) { return fakeProvider{}, nil })
	_, err := Build("rt-list-missing", Deps{}, nil)
	if err == nil {
		t.Fatal("expected error for unknown provider")
	}
	// At minimum, both names we just registered must appear; other
	// tests' provider names may also be in the list, which is fine.
	if !strings.Contains(err.Error(), "rt-list-a") || !strings.Contains(err.Error(), "rt-list-b") {
		t.Errorf("error should list registered providers, got: %v", err)
	}
}

func TestRegistry_FactoryErrorsPropagate(t *testing.T) {
	want := errors.New("missing api token")
	Register("rt-broken", func(Deps, map[string]string) (Provider, error) { return nil, want })
	_, err := Build("rt-broken", Deps{}, nil)
	if !errors.Is(err, want) {
		t.Fatalf("got %v, want wrap of %v", err, want)
	}
}

func TestRegistry_RegisteredIsSorted(t *testing.T) {
	got := Registered()
	for i := 1; i < len(got); i++ {
		if got[i-1] > got[i] {
			t.Errorf("Registered() not sorted: %q before %q (full: %v)", got[i-1], got[i], got)
		}
	}
}
