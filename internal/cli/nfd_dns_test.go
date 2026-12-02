/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package cli

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/TxnLab/zs-node/internal/nfd"
)

func TestResolveRecordNameFlag(t *testing.T) {
	cases := []struct {
		name       string
		raw        string
		wantName   string
		wantErrSub string
	}{
		{"default apex", "@", "@", ""},
		{"empty normalizes to apex", "", "@", ""},
		{"whitespace normalizes to apex", "   ", "@", ""},
		{"label", "node1", "node1", ""},
		{"label trimmed", "  node1  ", "node1", ""},
		{"dotted label", "api.node1", "api.node1", ""},
		{"uppercase rejected", "Node1", "", "record label"},
		{"full nfd name rejected", "node1.base.algo", "", "full NFD name"},
		{"bad segment rejected", "-node1", "", "invalid segment"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := resolveRecordNameFlag(tc.raw)
			if tc.wantErrSub == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if got != tc.wantName {
					t.Fatalf("name = %q, want %q", got, tc.wantName)
				}
				return
			}
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErrSub)
			}
			if !strings.Contains(err.Error(), tc.wantErrSub) {
				t.Fatalf("error %q does not contain %q", err.Error(), tc.wantErrSub)
			}
		})
	}
}

func TestValidateIPVersionFlag(t *testing.T) {
	cases := []struct {
		name       string
		raw        string
		positional string
		flagWasSet bool
		wantMode   string
		wantErrSub string
	}{
		{"default v4 with auto", "v4", "auto", false, "v4", ""},
		{"explicit v6 with auto", "v6", "auto", true, "v6", ""},
		{"both with auto", "both", "auto", true, "both", ""},
		{"normalizes case", "BOTH", "auto", true, "both", ""},
		{"trims whitespace", "  v6  ", "auto", true, "v6", ""},
		{"rejects unknown value", "ipv4", "auto", true, "", "must be v4, v6, or both"},
		{"rejects empty", "", "auto", true, "", "must be v4, v6, or both"},
		{"flag with localhost rejected", "v6", "localhost", true, "", "only meaningful with the 'auto' positional"},
		{"flag with literal rejected", "v6", "203.0.113.1", true, "", "only meaningful with the 'auto' positional"},
		// Default-valued flag with non-auto positional is fine — the
		// operator didn't actually pass --ip-version.
		{"default flag with literal ok", "v4", "203.0.113.1", false, "v4", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := validateIPVersionFlag(tc.raw, tc.positional, tc.flagWasSet)
			if tc.wantErrSub == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if got != tc.wantMode {
					t.Fatalf("mode = %q, want %q", got, tc.wantMode)
				}
				return
			}
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErrSub)
			}
			if !strings.Contains(err.Error(), tc.wantErrSub) {
				t.Fatalf("error %q does not contain %q", err.Error(), tc.wantErrSub)
			}
		})
	}
}

func TestEntriesFromLiteral(t *testing.T) {
	cases := []struct {
		name       string
		positional string
		want       []apexEntry
		wantErr    bool
	}{
		{"localhost → A 127.0.0.1", "localhost", []apexEntry{{nfd.RRTypeA, "127.0.0.1"}}, false},
		{"explicit v4", "203.0.113.42", []apexEntry{{nfd.RRTypeA, "203.0.113.42"}}, false},
		{"explicit v6", "2001:db8::1", []apexEntry{{nfd.RRTypeAAAA, "2001:db8::1"}}, false},
		{"non-IP rejected", "not-an-ip", nil, true},
		{"empty rejected", "", nil, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := entriesFromLiteral(tc.positional)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error for %q, got nil", tc.positional)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if len(got) != len(tc.want) {
				t.Fatalf("len = %d, want %d", len(got), len(tc.want))
			}
			for i, e := range got {
				if e != tc.want[i] {
					t.Fatalf("entry[%d] = %+v, want %+v", i, e, tc.want[i])
				}
			}
		})
	}
}

func detectStub(ip string, err error) detectFn {
	return func(context.Context) (string, error) { return ip, err }
}

func TestResolveAutoEntries(t *testing.T) {
	t.Run("v4 only success", func(t *testing.T) {
		var out, errOut bytes.Buffer
		entries, partial, err := resolveAutoEntries(context.Background(), "v4",
			detectStub("203.0.113.42", nil),
			detectStub("", errors.New("v6 should not be called")),
			&out, &errOut)
		if err != nil {
			t.Fatalf("err: %v", err)
		}
		if partial {
			t.Fatalf("partial should be false on full success")
		}
		if len(entries) != 1 || entries[0] != (apexEntry{nfd.RRTypeA, "203.0.113.42"}) {
			t.Fatalf("entries = %+v", entries)
		}
		if !strings.Contains(out.String(), "detected public IPv4: 203.0.113.42") {
			t.Fatalf("expected stdout success line, got %q", out.String())
		}
	})

	t.Run("v6 only success", func(t *testing.T) {
		var out, errOut bytes.Buffer
		entries, partial, err := resolveAutoEntries(context.Background(), "v6",
			detectStub("", errors.New("v4 should not be called")),
			detectStub("2001:db8::1", nil),
			&out, &errOut)
		if err != nil {
			t.Fatalf("err: %v", err)
		}
		if partial {
			t.Fatalf("partial should be false on full success")
		}
		if len(entries) != 1 || entries[0] != (apexEntry{nfd.RRTypeAAAA, "2001:db8::1"}) {
			t.Fatalf("entries = %+v", entries)
		}
	})

	t.Run("v4 single-mode failure surfaces err", func(t *testing.T) {
		var out, errOut bytes.Buffer
		_, partial, err := resolveAutoEntries(context.Background(), "v4",
			detectStub("", errors.New("v4 down")),
			detectStub("2001:db8::1", nil),
			&out, &errOut)
		if err == nil {
			t.Fatalf("expected v4-down error, got nil")
		}
		if partial {
			t.Fatalf("partial=true is reserved for both-mode")
		}
		if !strings.Contains(errOut.String(), "auto-detect public IPv4") {
			t.Fatalf("expected v4 stderr line, got %q", errOut.String())
		}
	})

	t.Run("both — full success", func(t *testing.T) {
		var out, errOut bytes.Buffer
		entries, partial, err := resolveAutoEntries(context.Background(), "both",
			detectStub("203.0.113.42", nil),
			detectStub("2001:db8::1", nil),
			&out, &errOut)
		if err != nil {
			t.Fatalf("err: %v", err)
		}
		if partial {
			t.Fatalf("partial should be false on full both-mode success")
		}
		if len(entries) != 2 {
			t.Fatalf("entries = %+v", entries)
		}
		if entries[0].rrType != nfd.RRTypeA || entries[1].rrType != nfd.RRTypeAAAA {
			t.Fatalf("expected A then AAAA, got %+v", entries)
		}
		if errOut.Len() != 0 {
			t.Fatalf("stderr should be empty on full success, got %q", errOut.String())
		}
	})

	t.Run("both — v4 fails, v6 wins", func(t *testing.T) {
		var out, errOut bytes.Buffer
		entries, partial, err := resolveAutoEntries(context.Background(), "both",
			detectStub("", errors.New("v4 down")),
			detectStub("2001:db8::1", nil),
			&out, &errOut)
		if err != nil {
			t.Fatalf("err should be nil when v6 succeeds: %v", err)
		}
		if !partial {
			t.Fatalf("partial should be true when only one family succeeded")
		}
		if len(entries) != 1 || entries[0].rrType != nfd.RRTypeAAAA {
			t.Fatalf("expected one AAAA entry, got %+v", entries)
		}
		if !strings.Contains(errOut.String(), "continuing — both requested") {
			t.Fatalf("expected continuing-warning on stderr, got %q", errOut.String())
		}
	})

	t.Run("both — v6 fails, v4 wins", func(t *testing.T) {
		var out, errOut bytes.Buffer
		entries, partial, err := resolveAutoEntries(context.Background(), "both",
			detectStub("203.0.113.42", nil),
			detectStub("", errors.New("v6 down")),
			&out, &errOut)
		if err != nil {
			t.Fatalf("err should be nil when v4 succeeds: %v", err)
		}
		if !partial {
			t.Fatalf("partial should be true when only one family succeeded")
		}
		if len(entries) != 1 || entries[0].rrType != nfd.RRTypeA {
			t.Fatalf("expected one A entry, got %+v", entries)
		}
	})

	t.Run("both — both fail surfaces err", func(t *testing.T) {
		var out, errOut bytes.Buffer
		_, partial, err := resolveAutoEntries(context.Background(), "both",
			detectStub("", errors.New("v4 down")),
			detectStub("", errors.New("v6 down")),
			&out, &errOut)
		if err == nil {
			t.Fatalf("expected error when both detectors fail")
		}
		if !partial {
			t.Fatalf("partial should still be set to record that some progress was attempted")
		}
	})

	t.Run("each detector gets its own deadline", func(t *testing.T) {
		// Drop the per-detect timeout to a hair so the sleeping
		// detector below blows past it; otherwise this test would
		// wait the production 10s.
		prev := autoDetectTimeout
		autoDetectTimeout = 50 * time.Millisecond
		t.Cleanup(func() { autoDetectTimeout = prev })

		// v4 sleeps until ctx fires; v6 returns instantly. If both
		// detectors shared one ctx, v6 would inherit a starved
		// deadline. With per-detector ctx, v6 has the full timeout
		// to itself.
		v4Sleeper := func(ctx context.Context) (string, error) {
			<-ctx.Done()
			return "", ctx.Err()
		}
		var out, errOut bytes.Buffer
		entries, partial, err := resolveAutoEntries(context.Background(), "both",
			v4Sleeper,
			detectStub("2001:db8::1", nil),
			&out, &errOut)
		if err != nil {
			t.Fatalf("v6 should succeed independently: %v", err)
		}
		if !partial {
			t.Fatalf("partial should be true: v4 timed out, v6 succeeded")
		}
		if len(entries) != 1 || entries[0].rrType != nfd.RRTypeAAAA {
			t.Fatalf("expected AAAA-only entries, got %+v", entries)
		}
	})
}
