/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package main

import (
	"bytes"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TxnLab/zerosignal/go/attest"
)

// runDir copies the committed 0.5.9 capture into a run directory, the shape
// dstackprobe.sh measure writes.
func runDir(t *testing.T, root, label string) string {
	t.Helper()
	dir := filepath.Join(root, label)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"ds_quote_hex.txt", "ds_info.json", "ds_event_log.json"} {
		b, err := os.ReadFile(filepath.Join("..", "testdata", f))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, f), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	meta := "label=" + label + "\nos_image=dstack-0.5.9\ninstance_type=tdx.small\n"
	if err := os.WriteFile(filepath.Join(dir, "meta.env"), []byte(meta), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

// editLog rewrites a run directory's event log through edit.
func editLog(t *testing.T, dir string, edit func([]attest.Event) []attest.Event) {
	t.Helper()
	path := filepath.Join(dir, "ds_event_log.json")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	events, err := attest.ParseEventLog(string(b))
	if err != nil {
		t.Fatal(err)
	}
	out, err := json.Marshal(edit(events))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, out, 0o644); err != nil {
		t.Fatal(err)
	}
}

// firstOn returns the index of the first event logged to imr.
func firstOn(t *testing.T, events []attest.Event, imr uint32) int {
	t.Helper()
	for i, e := range events {
		if e.IMR == imr {
			return i
		}
	}
	t.Fatalf("capture has no event on IMR %d", imr)
	return -1
}

// The capture's boot log must replay to the quote's RTMR0-2, or every
// per-event diff the report prints is unattributable. MRTD, RTMR0-2 and
// MRCONFIGID's digest half are also published by /Info's tcb_info for the
// same capture (mrconfigid as 0x01 || compose_hash), so those pins come from a
// second source; the attribute and owner fields have none.
func TestLoadRun_RealCaptureReplaysTheBootRegisters(t *testing.T) {
	c, err := loadRun(runDir(t, t.TempDir(), "a"))
	if err != nil {
		t.Fatal(err)
	}
	if c.replay != "ok" {
		t.Fatalf("boot replay = %s", c.replay)
	}
	for name, got := range map[string]string{
		"td_attributes": c.tdAttributes,
		"xfam":          c.xfam,
		"mrtd":          c.mrtd[:16],
		"rtmr0":         c.rtmr[0][:16],
		"rtmr1":         c.rtmr[1][:16],
		"rtmr2":         c.rtmr[2][:16],
		"mrconfigid":    c.mrConfigID[:16],
		"mrowner":       c.mrOwner[:16],
	} {
		want := map[string]string{
			"td_attributes": "0000001000000000",
			"xfam":          "0702000000000000",
			"mrtd":          "f06dfda6dce1cf90",
			"rtmr0":         "68102e7b524af310",
			"rtmr1":         "07e6f51aa763abfe",
			"rtmr2":         "df67e467e60edc17",
			"mrconfigid":    "016e6f3898b6c20e",
			"mrowner":       "0000000000000000",
		}[name]
		if got != want {
			t.Errorf("%s = %s, want %s", name, got, want)
		}
	}
	if c.vm.CPUCount != 1 || c.vm.MemorySize != 2<<30 || c.vm.Image != "dstack-0.5.9-bd369a8c" {
		t.Errorf("vm_config = %+v", c.vm)
	}
}

// A changed boot event must break the replay of exactly its own register, so a
// log edited or truncated in transit is reported rather than diffed as if it
// were a platform difference — on every register, not only the first.
func TestLoadRun_TamperedBootEventFailsItsRegistersReplay(t *testing.T) {
	for imr, want := range []string{"MISMATCH:rtmr0", "MISMATCH:rtmr1", "MISMATCH:rtmr2"} {
		t.Run(want, func(t *testing.T) {
			dir := runDir(t, t.TempDir(), "a")
			editLog(t, dir, func(ev []attest.Event) []attest.Event {
				ev[firstOn(t, ev, uint32(imr))].Digest = strings.Repeat("ee", 48)
				return ev
			})
			c, err := loadRun(dir)
			if err != nil {
				t.Fatal(err)
			}
			if c.replay != want {
				t.Fatalf("replay = %s, want %s", c.replay, want)
			}
		})
	}
}

// EV_NO_ACTION is logged and never extended, so one carrying any digest at
// all must leave the replay intact. The capture has none, so it is added.
func TestLoadRun_NoActionEventIsNotExtended(t *testing.T) {
	dir := runDir(t, t.TempDir(), "a")
	editLog(t, dir, func(ev []attest.Event) []attest.Event {
		return append([]attest.Event{{IMR: 0, EventType: evNoAction, Digest: strings.Repeat("ee", 48)}}, ev...)
	})
	c, err := loadRun(dir)
	if err != nil {
		t.Fatal(err)
	}
	if c.replay != "ok" {
		t.Fatalf("replay = %s, want ok", c.replay)
	}
}

// An undecodable digest says the replay could not be run at all, which is a
// different finding from "it ran and disagreed", and must be reported once.
func TestLoadRun_UndecodableDigestIsItsOwnFinding(t *testing.T) {
	dir := runDir(t, t.TempDir(), "a")
	editLog(t, dir, func(ev []attest.Event) []attest.Event {
		ev[firstOn(t, ev, 1)].Digest = "not hex"
		return ev
	})
	c, err := loadRun(dir)
	if err != nil {
		t.Fatal(err)
	}
	if c.replay != "MISMATCH:rtmr1(undecodable digest)" {
		t.Fatalf("replay = %s", c.replay)
	}
}

// Every TD report field is read from its own offset. The capture's MROWNER and
// MROWNERCONFIG are both zero, so swapping their offsets would pass on real
// data; distinct bytes at each offset pin every one.
func TestReadQuote_EachFieldAtItsOwnOffset(t *testing.T) {
	q := make([]byte, quoteHeaderLen+520+64)
	fields := []struct {
		name string
		off  int
		len  int
		fill byte
		get  func(*capture) string
	}{
		{"td_attributes", 120, 8, 0x11, func(c *capture) string { return c.tdAttributes }},
		{"xfam", bodyXFAM, 8, 0x22, func(c *capture) string { return c.xfam }},
		{"mrtd", 136, 48, 0x33, func(c *capture) string { return c.mrtd }},
		{"mrconfigid", bodyMRConfigID, 48, 0x44, func(c *capture) string { return c.mrConfigID }},
		{"mrowner", bodyMROwner, 48, 0x55, func(c *capture) string { return c.mrOwner }},
		{"mrownerconfig", bodyMROwnerConfig, 48, 0x66, func(c *capture) string { return c.mrOwnerConfig }},
		{"rtmr0", 328, 48, 0x77, func(c *capture) string { return c.rtmr[0] }},
		{"rtmr2", 328 + 96, 48, 0x88, func(c *capture) string { return c.rtmr[2] }},
	}
	for _, f := range fields {
		copy(q[quoteHeaderLen+f.off:], bytes.Repeat([]byte{f.fill}, f.len))
	}
	var c capture
	if err := c.readQuote(q); err != nil {
		t.Fatal(err)
	}
	for _, f := range fields {
		if want := hex.EncodeToString(bytes.Repeat([]byte{f.fill}, f.len)); f.get(&c) != want {
			t.Errorf("%s = %s, want %s", f.name, f.get(&c), want)
		}
	}
}

// Two runs of one image that disagree on RTMR1 must get the negative verdict
// and the event-level diff; a report that only ever says "agree" would pass
// every identical-runs test.
func TestReport_MovingRegisterGetsTheNegativeVerdict(t *testing.T) {
	root := t.TempDir()
	runDir(t, root, "a")
	b := runDir(t, root, "b")
	idx := -1
	editLog(t, b, func(ev []attest.Event) []attest.Event {
		idx = firstOn(t, ev, 1)
		ev[idx].Digest = strings.Repeat("ee", 48)
		return ev
	})
	// Write the edited log's RTMR1 into b's quote, so the run still replays and
	// the difference reads as the platform's rather than as a broken log.
	c, err := loadRun(b)
	if err != nil {
		t.Fatal(err)
	}
	acc := make([]byte, 48)
	for _, e := range eventsOf(c.events, 1) {
		d, _ := hex.DecodeString(e.Digest)
		h := sha512.New384()
		h.Write(acc)
		h.Write(d)
		acc = h.Sum(nil)
	}
	qpath := filepath.Join(b, "ds_quote_hex.txt")
	raw, err := os.ReadFile(qpath)
	if err != nil {
		t.Fatal(err)
	}
	quote, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	copy(quote[quoteHeaderLen+328+48:], acc)
	if err := os.WriteFile(qpath, []byte(hex.EncodeToString(quote)), 0o644); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	if err := run([]string{"report", root}, &out); err != nil {
		t.Fatal(err)
	}
	s := out.String()
	for _, want := range []string{
		"RTMR1         2 values",
		"verdict: MRTD/RTMR1/RTMR2 are NOT a function of the image alone",
		"boot events that differ between a and b",
		"RTMR1 differs",
		"#0 EV_EFI_BOOT_SERVICES_APPLICATION",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("report lacks %q:\n%s", want, s)
		}
	}
	if strings.Contains(s, "replay=MISMATCH") {
		t.Errorf("the edited run should still replay:\n%s", s)
	}
}

// The host comes from the control plane's node_info, the shape `phala cvms get
// --json` returned on 2026-10-23.
func TestReadHost(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cvm.json")
	if err := os.WriteFile(path, []byte(`{"node_info":{"id":18,"name":"prod9"}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := readHost(path); got != "prod9" {
		t.Errorf("host = %q, want prod9", got)
	}
	if got := readHost(filepath.Join(dir, "absent.json")); got != "" {
		t.Errorf("absent file: host = %q", got)
	}
}

// When a register moves, the diff must name the event that moved it, by
// position and type, and say nothing about registers that agree.
func TestDiffBoot_NamesTheEventThatMoved(t *testing.T) {
	root := t.TempDir()
	a, err := loadRun(runDir(t, root, "a"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := loadRun(runDir(t, root, "b"))
	if err != nil {
		t.Fatal(err)
	}
	// RTMR0's third event, as a host handing different ACPI tables would move it.
	n := 0
	for i, e := range b.events {
		if e.IMR == 0 {
			if n == 2 {
				b.events[i].Digest = strings.Repeat("ab", 48)
				break
			}
			n++
		}
	}
	b.rtmr[0] = strings.Repeat("cd", 48)
	var out bytes.Buffer
	diffBoot(a, b, &out)
	s := out.String()
	if !strings.Contains(s, "RTMR0 differs (13 vs 13 events)") ||
		!strings.Contains(s, "#2 EV_EFI_VARIABLE_DRIVER_CONFIG") {
		t.Errorf("diff does not name RTMR0's event #2:\n%s", s)
	}
	if strings.Contains(s, "RTMR1") || strings.Contains(s, "RTMR2") || strings.Contains(s, "MRTD") {
		t.Errorf("diff reports registers that agree:\n%s", s)
	}
	if strings.Count(s, "#") != 1 {
		t.Errorf("diff reports events that did not move:\n%s", s)
	}
}

// One inserted event shifts every later position. The diff must stop at the
// insertion and say so, not report the rest of the register as changed.
func TestDiffBoot_StopsWhereTheSequencesDiverge(t *testing.T) {
	root := t.TempDir()
	a, err := loadRun(runDir(t, root, "a"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := loadRun(runDir(t, root, "b"))
	if err != nil {
		t.Fatal(err)
	}
	at := firstOn(t, b.events, 0) + 1
	inserted := attest.Event{IMR: 0, EventType: 0x80000009, Digest: strings.Repeat("ee", 48)}
	b.events = append(b.events[:at:at], append([]attest.Event{inserted}, b.events[at:]...)...)
	b.rtmr[0] = strings.Repeat("cd", 48)
	var out bytes.Buffer
	diffBoot(a, b, &out)
	s := out.String()
	if !strings.Contains(s, "RTMR0 differs (13 vs 14 events)") ||
		!strings.Contains(s, "#1 onward: the event sequences diverge (EV_EFI_PLATFORM_FIRMWARE_BLOB2 vs EV_EFI_HANDOFF_TABLES)") {
		t.Errorf("diff does not stop at the inserted event:\n%s", s)
	}
	if strings.Count(s, "#") != 1 {
		t.Errorf("diff kept going past the divergence:\n%s", s)
	}
}

// Two identical captures are one value per register; the report must say
// "stable" for each and give the verdict, and write matrix.tsv with a row per run.
func TestReport_IdenticalRunsAreStable(t *testing.T) {
	root := t.TempDir()
	runDir(t, root, "a")
	runDir(t, root, "b")
	var out bytes.Buffer
	if err := run([]string{"report", root}, &out); err != nil {
		t.Fatal(err)
	}
	s := out.String()
	for _, want := range []string{
		// vm_config's image, not meta.env's os_image.
		"=== dstack-0.5.9-bd369a8c — 2 run(s) ===",
		"RTMR0         stable",
		"verdict: MRTD/RTMR1/RTMR2 agree across 2 runs; RTMR0 has 1 value(s)",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("report lacks %q:\n%s", want, s)
		}
	}
	if !strings.Contains(s, "host=unknown") {
		t.Errorf("a run with no cvm.json must say its host is unknown:\n%s", s)
	}
	tsv, err := os.ReadFile(filepath.Join(root, "matrix.tsv"))
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(tsv), "\n"); n != 3 {
		t.Errorf("matrix.tsv has %d lines, want a header and two rows", n)
	}
}
