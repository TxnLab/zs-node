/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

// Command dsmeasure reads the boot-chain registers out of dstackprobe captures
// and says which of them move with what. A verifier can pin a register per
// image only if every capture of that image agrees on it, whatever the
// instance type or host.
//
// dstackprobe.sh drives it; each run directory holds one CVM's ds_quote_hex.txt,
// ds_info.json, ds_event_log.json and meta.env.
//
//	dsmeasure row <run-dir>          one TSV row (with `header` for the header)
//	dsmeasure report <root>          every run under root, grouped by image
//	dsmeasure diff <run-a> <run-b>   the boot events that differ, per register
package main

import (
	"bufio"
	"bytes"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/TxnLab/zerosignal/go/attest"
)

// TD report body offsets of the fields no verifier reads, so attest has no
// accessor for them. Offsets are into the body, after the 48-byte header.
// MRCONFIGID is dstack's (0x01 or 0x03, then a compose-derived digest), so it
// moves with the app and says nothing about the image; MROWNER and
// MROWNERCONFIG are recorded to confirm they stay zero.
const (
	quoteHeaderLen    = 48
	bodyXFAM          = 128
	bodyMRConfigID    = 184
	bodyMROwner       = 232
	bodyMROwnerConfig = 280
	measurementLen    = 48

	evNoAction = 0x3
)

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "dsmeasure:", err)
		os.Exit(1)
	}
}

func run(args []string, w io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: dsmeasure header | row <run-dir> | report <root> | diff <run-a> <run-b>")
	}
	switch args[0] {
	case "header":
		fmt.Fprintln(w, strings.Join(columns, "\t"))
		return nil
	case "row":
		if len(args) != 2 {
			return errors.New("usage: dsmeasure row <run-dir>")
		}
		r, err := loadRun(args[1])
		if err != nil {
			return err
		}
		fmt.Fprintln(w, r.tsv())
		return nil
	case "report":
		if len(args) != 2 {
			return errors.New("usage: dsmeasure report <root>")
		}
		return report(args[1], w)
	case "diff":
		if len(args) != 3 {
			return errors.New("usage: dsmeasure diff <run-a> <run-b>")
		}
		a, err := loadRun(args[1])
		if err != nil {
			return err
		}
		b, err := loadRun(args[2])
		if err != nil {
			return err
		}
		diffBoot(a, b, w)
		return nil
	}
	return fmt.Errorf("unknown command %q", args[0])
}

// capture is one CVM's run directory, decoded.
type capture struct {
	dir  string
	meta map[string]string
	vm   vmConfig
	host string

	tdAttributes, xfam                       string
	mrtd, mrConfigID, mrOwner, mrOwnerConfig string
	rtmr                                     [4]string
	events                                   []attest.Event
	replay                                   string // "ok", or the registers whose replay disagrees with the quote
}

// vmConfig is the host-chosen launch configuration /Info publishes. These are
// the inputs the plan expects RTMR0 (and perhaps RTMR1) to vary with.
type vmConfig struct {
	CPUCount      int    `json:"cpu_count"`
	MemorySize    int64  `json:"memory_size"`
	NumGPUs       int    `json:"num_gpus"`
	NumNVSwitches int    `json:"num_nvswitches"`
	HotplugOff    bool   `json:"hotplug_off"`
	QEMUVersion   string `json:"qemu_version"`
	PCIHole64Size int64  `json:"pci_hole64_size"`
	Hugepages     bool   `json:"hugepages"`
	Image         string `json:"image"`
	OSImageHash   string `json:"os_image_hash"`
}

var columns = []string{
	"label", "os_image", "instance_type", "teepod", "host",
	"cpu_count", "memory_size", "num_gpus", "num_nvswitches", "hotplug_off", "qemu_version",
	"pci_hole64_size", "hugepages", "vm_image", "os_image_hash",
	"td_attributes", "xfam", "mrtd", "rtmr0", "rtmr1", "rtmr2",
	"mrconfigid", "mrowner", "mrownerconfig", "boot_replay",
}

func (c *capture) tsv() string {
	v := []string{
		c.meta["label"], c.meta["os_image"], c.meta["instance_type"], c.meta["teepod"], c.host,
		fmt.Sprint(c.vm.CPUCount), fmt.Sprint(c.vm.MemorySize), fmt.Sprint(c.vm.NumGPUs),
		fmt.Sprint(c.vm.NumNVSwitches), fmt.Sprint(c.vm.HotplugOff), c.vm.QEMUVersion,
		fmt.Sprint(c.vm.PCIHole64Size), fmt.Sprint(c.vm.Hugepages), c.vm.Image, c.vm.OSImageHash,
		c.tdAttributes, c.xfam, c.mrtd, c.rtmr[0], c.rtmr[1], c.rtmr[2],
		c.mrConfigID, c.mrOwner, c.mrOwnerConfig, c.replay,
	}
	return strings.Join(v, "\t")
}

func loadRun(dir string) (*capture, error) {
	c := &capture{dir: dir}
	var err error
	if c.meta, err = readMeta(filepath.Join(dir, "meta.env")); err != nil {
		return nil, err
	}
	if c.meta["label"] == "" {
		c.meta["label"] = filepath.Base(dir)
	}

	rawQuote, err := os.ReadFile(filepath.Join(dir, "ds_quote_hex.txt"))
	if err != nil {
		return nil, err
	}
	quote, err := hex.DecodeString(strings.TrimPrefix(strings.TrimSpace(string(rawQuote)), "0x"))
	if err != nil {
		return nil, fmt.Errorf("%s: quote is not hex: %w", dir, err)
	}
	if err := c.readQuote(quote); err != nil {
		return nil, fmt.Errorf("%s: %w", dir, err)
	}

	rawInfo, err := os.ReadFile(filepath.Join(dir, "ds_info.json"))
	if err != nil {
		return nil, err
	}
	var info struct {
		VMConfig string `json:"vm_config"`
	}
	if err := json.Unmarshal(rawInfo, &info); err != nil {
		return nil, fmt.Errorf("%s: ds_info.json: %w", dir, err)
	}
	if err := json.Unmarshal([]byte(info.VMConfig), &c.vm); err != nil {
		return nil, fmt.Errorf("%s: vm_config: %w", dir, err)
	}

	rawLog, err := os.ReadFile(filepath.Join(dir, "ds_event_log.json"))
	if err != nil {
		return nil, err
	}
	if c.events, err = attest.ParseEventLog(string(rawLog)); err != nil {
		return nil, fmt.Errorf("%s: %w", dir, err)
	}
	c.replay = c.replayBoot()
	c.host = readHost(filepath.Join(dir, "cvm.json"))
	return c, nil
}

// readHost returns the Phala host a CVM landed on, from `phala cvms get
// --json`, or "" when the file or the field is absent. The host matters
// because an unpinned row lands wherever the scheduler puts it, so whether two
// runs shared a host is only known after the fact.
func readHost(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	var v struct {
		NodeInfo struct {
			Name string `json:"name"`
		} `json:"node_info"`
	}
	if json.Unmarshal(b, &v) != nil {
		return ""
	}
	return v.NodeInfo.Name
}

func (c *capture) readQuote(q []byte) error {
	field := func(off, n int) (string, error) {
		start := quoteHeaderLen + off
		if len(q) < start+n {
			return "", fmt.Errorf("quote is %d bytes, too short for the field at body offset %d", len(q), off)
		}
		return hex.EncodeToString(q[start : start+n]), nil
	}
	attrs, ok := attest.QuoteTDAttributes(q)
	if !ok {
		return errors.New("quote too short for TDATTRIBUTES")
	}
	c.tdAttributes = hex.EncodeToString(attrs)
	mrtd, ok := attest.QuoteMRTD(q)
	if !ok {
		return errors.New("quote too short for MRTD")
	}
	c.mrtd = hex.EncodeToString(mrtd)
	for n := range c.rtmr {
		r, ok := attest.QuoteRTMR(q, n)
		if !ok {
			return fmt.Errorf("quote too short for RTMR%d", n)
		}
		c.rtmr[n] = hex.EncodeToString(r)
	}
	var err error
	for _, f := range []struct {
		dst      *string
		off, len int
	}{
		{&c.xfam, bodyXFAM, 8},
		{&c.mrConfigID, bodyMRConfigID, measurementLen},
		{&c.mrOwner, bodyMROwner, measurementLen},
		{&c.mrOwnerConfig, bodyMROwnerConfig, measurementLen},
	} {
		if *f.dst, err = field(f.off, f.len); err != nil {
			return err
		}
	}
	return nil
}

// replayBoot extends RTMR0-2 from the log's own digests and compares each with
// the quote. A per-event diff between two runs means something only when both
// logs replay: otherwise a missing or reordered event would read as a changed one.
//
// Boot events carry their digest (only dstack's runtime events leave it empty,
// which is why attest.ReplayRTMR3 computes one instead), so the replay here is
// SHA-384(acc || digest) over the log's values.
func (c *capture) replayBoot() string {
	var bad []string
	for n := range 3 {
		acc := make([]byte, measurementLen)
		for _, e := range c.events {
			// EV_NO_ACTION is logged but never extended, by the TCG spec.
			if e.IMR != uint32(n) || e.EventType == evNoAction {
				continue
			}
			d, err := hex.DecodeString(e.Digest)
			if err != nil || len(d) != measurementLen {
				bad = append(bad, fmt.Sprintf("rtmr%d(undecodable digest)", n))
				acc = nil
				break
			}
			h := sha512.New384()
			h.Write(acc)
			h.Write(d)
			acc = h.Sum(nil)
		}
		if acc != nil && hex.EncodeToString(acc) != c.rtmr[n] {
			bad = append(bad, fmt.Sprintf("rtmr%d", n))
		}
	}
	if len(bad) == 0 {
		return "ok"
	}
	return "MISMATCH:" + strings.Join(bad, ",")
}

func readMeta(path string) (map[string]string, error) {
	m := map[string]string{}
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return m, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	for s.Scan() {
		k, v, ok := strings.Cut(s.Text(), "=")
		if ok && !strings.HasPrefix(k, "#") {
			m[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return m, s.Err()
}

// report groups every run under root by image and, per register, lists the
// distinct values with the shapes that produced them. The verdict line answers
// whether MRTD, RTMR1 and RTMR2 depend on the image alone.
//
// Grouped by the image vm_config MEASURED, never by meta.env's os_image: that
// field is whatever the shell held when `measure` ran, and a standalone run
// against a CVM created with other settings would file it under the wrong image.
func report(root string, w io.Writer) error {
	entries, err := os.ReadDir(root)
	if errors.Is(err, os.ErrNotExist) {
		fmt.Fprintf(w, "no measurements under %s yet\n", root)
		return nil
	}
	if err != nil {
		return err
	}
	byImage := map[string][]*capture{}
	var tsv bytes.Buffer
	tsv.WriteString(strings.Join(columns, "\t") + "\n")
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		c, err := loadRun(filepath.Join(root, e.Name()))
		if err != nil {
			fmt.Fprintf(w, "skipping %s: %v\n", e.Name(), err)
			continue
		}
		byImage[c.vm.Image] = append(byImage[c.vm.Image], c)
		tsv.WriteString(c.tsv() + "\n")
	}
	if err := os.WriteFile(filepath.Join(root, "matrix.tsv"), tsv.Bytes(), 0o644); err != nil {
		return err
	}

	images := make([]string, 0, len(byImage))
	for img := range byImage {
		images = append(images, img)
	}
	sort.Strings(images)

	regs := []struct {
		name string
		get  func(*capture) string
	}{
		{"MRTD", func(c *capture) string { return c.mrtd }},
		{"RTMR0", func(c *capture) string { return c.rtmr[0] }},
		{"RTMR1", func(c *capture) string { return c.rtmr[1] }},
		{"RTMR2", func(c *capture) string { return c.rtmr[2] }},
		{"TDATTRIBUTES", func(c *capture) string { return c.tdAttributes }},
		{"XFAM", func(c *capture) string { return c.xfam }},
		// Expected to move with every deployment; shown so it is seen to.
		{"MRCONFIGID", func(c *capture) string { return c.mrConfigID }},
		{"MROWNER", func(c *capture) string { return c.mrOwner }},
		{"MROWNERCONFIG", func(c *capture) string { return c.mrOwnerConfig }},
	}
	for _, img := range images {
		runs := byImage[img]
		fmt.Fprintf(w, "\n=== %s — %d run(s) ===\n", img, len(runs))
		for _, c := range runs {
			fmt.Fprintf(w, "  %-20s %s  replay=%s\n", c.meta["label"], shape(c), c.replay)
		}
		moving := map[string]bool{}
		for _, r := range regs {
			groups := map[string][]*capture{}
			for _, c := range runs {
				groups[r.get(c)] = append(groups[r.get(c)], c)
			}
			if len(groups) == 1 {
				for v := range groups {
					fmt.Fprintf(w, "  %-13s stable    %s\n", r.name, short(v))
				}
				continue
			}
			moving[r.name] = true
			fmt.Fprintf(w, "  %-13s %d values\n", r.name, len(groups))
			vals := make([]string, 0, len(groups))
			for v := range groups {
				vals = append(vals, v)
			}
			sort.Strings(vals)
			for _, v := range vals {
				var labels []string
				for _, c := range groups[v] {
					labels = append(labels, c.meta["label"]+" ("+shape(c)+")")
				}
				fmt.Fprintf(w, "    %s  %s\n", short(v), strings.Join(labels, "; "))
			}
		}
		switch {
		case len(runs) < 2:
			fmt.Fprintln(w, "  verdict: one run — nothing can be said about what varies")
		case moving["MRTD"] || moving["RTMR1"] || moving["RTMR2"]:
			fmt.Fprintln(w, "  verdict: MRTD/RTMR1/RTMR2 are NOT a function of the image alone across these runs")
		default:
			fmt.Fprintf(w, "  verdict: MRTD/RTMR1/RTMR2 agree across %d runs; RTMR0 has %d value(s)\n",
				len(runs), distinct(runs, func(c *capture) string { return c.rtmr[0] }))
		}
		if a, b := firstDiffering(runs); a != nil {
			fmt.Fprintf(w, "  boot events that differ between %s and %s:\n", a.meta["label"], b.meta["label"])
			diffBoot(a, b, prefixWriter{w, "    "})
		}
	}
	fmt.Fprintf(w, "\nwrote %s\n", filepath.Join(root, "matrix.tsv"))
	return nil
}

func shape(c *capture) string {
	host := c.host
	if host == "" {
		host = "unknown"
	}
	if c.meta["teepod"] != "" {
		host += " (pinned " + c.meta["teepod"] + ")"
	}
	return fmt.Sprintf("%s cpu=%d mem=%dMiB gpus=%d hotplug_off=%v qemu=%s host=%s",
		c.meta["instance_type"], c.vm.CPUCount, c.vm.MemorySize>>20, c.vm.NumGPUs,
		c.vm.HotplugOff, c.vm.QEMUVersion, host)
}

func short(v string) string {
	if len(v) > 16 {
		return v[:16] + "…"
	}
	return v
}

func distinct(runs []*capture, get func(*capture) string) int {
	seen := map[string]bool{}
	for _, c := range runs {
		seen[get(c)] = true
	}
	return len(seen)
}

// firstDiffering returns the first pair of runs whose boot registers differ.
func firstDiffering(runs []*capture) (*capture, *capture) {
	for i := range runs {
		for j := i + 1; j < len(runs); j++ {
			if runs[i].mrtd != runs[j].mrtd || !slices.Equal(runs[i].rtmr[:3], runs[j].rtmr[:3]) {
				return runs[i], runs[j]
			}
		}
	}
	return nil, nil
}

// diffBoot lists, per boot register, the events at the same position in each
// log whose digests differ. Position within a register is the alignment: the
// firmware and the kernel log in a fixed order. Once the TYPE sequences
// diverge (an inserted or dropped event) every later position would read as
// changed, so the diff stops there and says so rather than aligning by guesswork.
func diffBoot(a, b *capture, w io.Writer) {
	if a.replay != "ok" || b.replay != "ok" {
		fmt.Fprintf(w, "note: a log does not replay (%s: %s, %s: %s), so a differing event may be a missing one\n",
			a.meta["label"], a.replay, b.meta["label"], b.replay)
	}
	if a.mrtd != b.mrtd {
		fmt.Fprintf(w, "MRTD differs (%s vs %s): the firmware image itself; no event log covers it\n",
			short(a.mrtd), short(b.mrtd))
	}
	for n := range 3 {
		ea, eb := eventsOf(a.events, n), eventsOf(b.events, n)
		if a.rtmr[n] == b.rtmr[n] {
			continue
		}
		fmt.Fprintf(w, "RTMR%d differs (%d vs %d events):\n", n, len(ea), len(eb))
		for i := range max(len(ea), len(eb)) {
			if i >= len(ea) || i >= len(eb) || ea[i].EventType != eb[i].EventType {
				fmt.Fprintf(w, "  #%d onward: the event sequences diverge (%s vs %s); positions after this do not align\n",
					i, typeAt(ea, i), typeAt(eb, i))
				break
			}
			if ea[i].Digest != eb[i].Digest {
				fmt.Fprintf(w, "  #%d %s %s  vs  %s  payload %d vs %d bytes\n", i,
					typeName(ea[i].EventType), short(ea[i].Digest), short(eb[i].Digest),
					len(ea[i].EventPayload)/2, len(eb[i].EventPayload)/2)
			}
		}
	}
}

func typeAt(events []attest.Event, i int) string {
	if i >= len(events) {
		return "end of log"
	}
	return typeName(events[i].EventType)
}

func eventsOf(events []attest.Event, imr int) []attest.Event {
	var out []attest.Event
	for _, e := range events {
		if e.IMR == uint32(imr) {
			out = append(out, e)
		}
	}
	return out
}

// typeName names the TCG event types a TDX boot log carries, so a diff reads
// as "the ACPI tables changed" rather than as a number.
func typeName(t uint32) string {
	switch t {
	case evNoAction:
		return "EV_NO_ACTION"
	case 0x4:
		return "EV_SEPARATOR"
	case 0x6:
		return "EV_EVENT_TAG"
	case 0xA:
		return "EV_PLATFORM_CONFIG_FLAGS"
	case 0x80000001:
		return "EV_EFI_VARIABLE_DRIVER_CONFIG"
	case 0x80000002:
		return "EV_EFI_VARIABLE_BOOT"
	case 0x80000003:
		return "EV_EFI_BOOT_SERVICES_APPLICATION"
	case 0x80000007:
		return "EV_EFI_ACTION"
	case 0x80000009:
		return "EV_EFI_HANDOFF_TABLES"
	case 0x8000000A:
		return "EV_EFI_PLATFORM_FIRMWARE_BLOB2"
	case 0x8000000B:
		return "EV_EFI_HANDOFF_TABLES2"
	case attest.DstackRuntimeEventType:
		return "DSTACK_RUNTIME"
	}
	return fmt.Sprintf("type_%#x", t)
}

type prefixWriter struct {
	w      io.Writer
	prefix string
}

func (p prefixWriter) Write(b []byte) (int, error) {
	for _, line := range strings.SplitAfter(string(b), "\n") {
		if line == "" {
			continue
		}
		if _, err := io.WriteString(p.w, p.prefix+line); err != nil {
			return 0, err
		}
	}
	return len(b), nil
}
