/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package cli

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/term"
)

// prompter reads the operator's answers. In non-interactive mode every ask
// returns its default without touching stdin, so the same code path drives
// both modes and a scripted run can't block on a hidden question.
type prompter struct {
	in     *bufio.Reader
	raw    io.Reader // underlying stdin, kept for no-echo secret reads
	out    io.Writer
	silent bool // non-interactive: always take the default
	// assumeYes short-circuits confirmations (--yes).
	assumeYes bool
	// assumeTTY makes interactive() report true without a real terminal. Set
	// only by tests, and it exists because the interactive branches are
	// otherwise reachable from a pty and nothing else — including doctor's
	// probe-cost confirmation, where honoring a "no" is what stands between an
	// operator and an unwanted bill. An unexported field on an unexported type,
	// so it widens no API.
	assumeTTY bool
	// sectionNum auto-increments per printed section so headings stay
	// contiguous (1, 2, 3…) regardless of which sections a given run skips —
	// a relay-only run has no Backend/Models sections, so hard-coded numbers
	// would show "3." and "4." with no 1 or 2.
	sectionNum int
}

func newPrompter(in io.Reader, out io.Writer, nonInteractive, assumeYes bool) *prompter {
	return &prompter{
		in:        bufio.NewReader(in),
		raw:       in,
		out:       out,
		silent:    nonInteractive,
		assumeYes: assumeYes,
	}
}

func (p *prompter) printf(format string, args ...any) {
	fmt.Fprintf(p.out, format, args...)
}

// interactive reports whether asking a question would actually reach a human.
// A caller that must not block on a prompt in a script — the doctor's
// probe-cost confirmation — uses this to pick a safe default instead.
func (p *prompter) interactive() bool {
	if p.silent {
		return false
	}
	if p.assumeTTY {
		return true
	}
	f, ok := p.raw.(*os.File)
	return ok && term.IsTerminal(int(f.Fd()))
}

// section prints an auto-numbered heading so a long wizard run stays readable.
func (p *prompter) section(title string) {
	if p.silent {
		return
	}
	p.sectionNum++
	fmt.Fprintf(p.out, "\n\033[1m%d. %s\033[0m\n", p.sectionNum, title)
}

// readLine reads one answer, returning "" on EOF so a truncated stdin falls
// back to defaults instead of erroring.
func (p *prompter) readLine() string {
	line, _ := p.readLineOK()
	return line
}

// readLineOK is readLine plus whether input remains. Every other prompt here
// either takes a default or bounds its retries at 3, so collapsing EOF into ""
// costs them nothing — but a LOOP that treats "" as "keep going" spins forever
// on a closed stdin (Ctrl-D, a closed pipe, a scripted run that runs out of
// answers). askListFiltered is that loop; it stops when ok is false.
func (p *prompter) readLineOK() (string, bool) {
	line, err := p.in.ReadString('\n')
	if err != nil && line == "" {
		return "", false
	}
	return strings.TrimSpace(line), true
}

// ask prompts for a free-text value, returning def when the operator just
// presses enter.
func (p *prompter) ask(question, def string) string {
	if p.silent {
		return def
	}
	if def != "" {
		fmt.Fprintf(p.out, "%s [%s]: ", question, def)
	} else {
		fmt.Fprintf(p.out, "%s: ", question)
	}
	if answer := p.readLine(); answer != "" {
		return answer
	}
	return def
}

// askSecret prompts for a sensitive value (an upstream API key) without
// echoing it. A blank answer is valid — a backend that needs no authentication
// takes an empty key. In non-interactive mode it returns "" without touching
// stdin, like every other ask. When stdin is not a terminal (a piped or
// scripted run) there is nothing to hide, so it falls back to a normal line
// read and the value can still be supplied.
func (p *prompter) askSecret(question string) string {
	if p.silent {
		return ""
	}
	if f, ok := p.raw.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		fmt.Fprintf(p.out, "%s: ", question)
		b, err := term.ReadPassword(int(f.Fd()))
		fmt.Fprintln(p.out) // ReadPassword consumes the newline; restore it
		if err != nil {
			return ""
		}
		return strings.TrimSpace(string(b))
	}
	return p.ask(question, "")
}

// askRequired re-prompts until a non-empty answer arrives. In non-interactive
// mode a missing value is a hard error — the caller must have supplied it.
func (p *prompter) askRequired(question, def string) (string, error) {
	if p.silent {
		if def == "" {
			return "", fmt.Errorf("%s: required in --non-interactive mode", question)
		}
		return def, nil
	}
	for i := 0; i < 3; i++ {
		if v := p.ask(question, def); v != "" {
			return v, nil
		}
		fmt.Fprintln(p.out, "  (a value is required)")
	}
	return "", fmt.Errorf("%s: no value given", question)
}

// askUint prompts for a non-negative integer, re-asking on a bad parse.
func (p *prompter) askUint(question string, def uint64) uint64 {
	for {
		raw := p.ask(question, strconv.FormatUint(def, 10))
		if raw == "" {
			return def
		}
		v, err := strconv.ParseUint(raw, 10, 64)
		if err == nil {
			return v
		}
		if p.silent {
			return def
		}
		fmt.Fprintf(p.out, "  (%q is not a whole number)\n", raw)
	}
}

// askRequiredUint prompts for a whole number that must be > 0 (0 is the
// reserved/unset id), re-asking on a zero/blank/bad entry. In silent
// (non-interactive) mode it can't re-ask, so it returns the default — the caller
// then validates and rejects a still-zero value with an actionable error.
func (p *prompter) askRequiredUint(question string, def uint64) uint64 {
	for {
		v := p.askUint(question, def)
		if v > 0 || p.silent {
			return v
		}
		fmt.Fprintf(p.out, "  (a non-zero id is required — 0 is the reserved/unset id)\n")
	}
}

// askFloat prompts for a number, re-asking on a bad parse.
func (p *prompter) askFloat(question string, def float64) float64 {
	for {
		raw := p.ask(question, trimFloat(def))
		if raw == "" {
			return def
		}
		v, err := strconv.ParseFloat(strings.TrimPrefix(raw, "$"), 64)
		if err == nil && v >= 0 {
			return v
		}
		if p.silent {
			return def
		}
		fmt.Fprintf(p.out, "  (%q is not a non-negative number)\n", raw)
	}
}

// confirm asks a yes/no question. --yes forces true; non-interactive takes
// the default.
func (p *prompter) confirm(question string, def bool) bool {
	if p.assumeYes {
		return true
	}
	if p.silent {
		return def
	}
	suffix := "[y/N]"
	if def {
		suffix = "[Y/n]"
	}
	for i := 0; i < 3; i++ {
		fmt.Fprintf(p.out, "%s %s: ", question, suffix)
		switch strings.ToLower(p.readLine()) {
		case "":
			return def
		case "y", "yes":
			return true
		case "n", "no":
			return false
		}
	}
	return def
}

// choose presents a numbered menu and returns the chosen index. Options must
// be non-empty; def is the 0-based default.
func (p *prompter) choose(question string, options []string, def int) int {
	if len(options) == 0 {
		return 0
	}
	if def < 0 || def >= len(options) {
		def = 0
	}
	if p.silent {
		return def
	}
	fmt.Fprintf(p.out, "%s\n", question)
	for i, opt := range options {
		marker := " "
		if i == def {
			marker = "*"
		}
		fmt.Fprintf(p.out, "  %s %d) %s\n", marker, i+1, opt)
	}
	for i := 0; i < 3; i++ {
		fmt.Fprintf(p.out, "choice [%d]: ", def+1)
		raw := p.readLine()
		if raw == "" {
			return def
		}
		n, err := strconv.Atoi(raw)
		if err == nil && n >= 1 && n <= len(options) {
			return n - 1
		}
		fmt.Fprintf(p.out, "  (enter 1-%d)\n", len(options))
	}
	return def
}

// askList prompts for a comma-separated list, returning def when the operator
// presses enter. An answer of "all" (or "*") returns everything in all.
func (p *prompter) askList(question string, all []string, def []string) []string {
	raw := p.ask(question+" (comma-separated, or 'all')", strings.Join(def, ","))
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return def
	}
	if raw == "all" || raw == "*" {
		return all
	}
	var out []string
	for _, part := range strings.Split(raw, ",") {
		if v := strings.TrimSpace(part); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// largeListThreshold is where the plain comma-separated prompt stops being
// usable. A self-hosted backend serves a handful of models and is unaffected;
// an aggregator publishes hundreds (416 on OpenRouter at time of writing),
// where askList rendered every id into its default string — a multi-kilobyte
// wrapped prompt line whose bare Enter onboarded the entire catalog.
const largeListThreshold = 25

// filterPageLimit caps how many matches print at once, so a filter that barely
// narrows anything can't reproduce the wall of text this replaced.
const filterPageLimit = 20

// matchIDs returns the ids matching every whitespace-separated term in query,
// case-insensitively. AND across terms rather than one substring, so "google
// flash" narrows the way an operator expects instead of matching nothing.
func matchIDs(all []string, query string) []string {
	terms := strings.Fields(strings.ToLower(query))
	if len(terms) == 0 {
		return nil
	}
	var out []string
	for _, id := range all {
		lower := strings.ToLower(id)
		ok := true
		for _, t := range terms {
			if !strings.Contains(lower, t) {
				ok = false
				break
			}
		}
		if ok {
			out = append(out, id)
		}
	}
	return out
}

// askListFiltered selects from a model list. Small lists keep the historical
// comma-separated prompt; large ones get an incremental filter loop, because
// the old prompt was unusable past a few dozen entries and its default was the
// whole list.
//
// The loop is line-based on purpose. There is no TUI dependency here — prompter
// is bufio over a cooked-mode stdin — so a real type-ahead picker would mean
// putting the terminal in raw mode and hand-rolling key handling, for a prompt
// an operator sees once per install.
//
// A large list deliberately has NO default, in interactive and non-interactive
// mode alike: selecting hundreds of models nobody chose is a worse outcome than
// selecting none, which validatePlan turns into an actionable "empty catalog"
// error naming --models.
func (p *prompter) askListFiltered(question string, all []string, def []string) []string {
	if len(all) <= largeListThreshold {
		return p.askList(question, all, def)
	}
	if p.silent {
		p.printf("%d models advertised — too many to choose a default from.\n", len(all))
		p.printf("Pass --models=a,b,c to select non-interactively; none were selected.\n")
		return nil
	}

	seen := map[string]bool{}
	var chosen []string
	add := func(id string) {
		if !seen[id] {
			seen[id] = true
			chosen = append(chosen, id)
		}
	}

	p.printf("%s\n", question)
	p.printf("  %d models available. Type part of a name to narrow them (\"gemini flash\"),\n", len(all))
	p.printf("  'all' to serve every one, or press Enter when you're done.\n")

	for {
		fmt.Fprintf(p.out, "filter (%d selected): ", len(chosen))
		raw, ok := p.readLineOK()
		if !ok {
			// Input is gone. Return what was selected rather than looping on a
			// prompt nobody can answer.
			return chosen
		}
		raw = strings.TrimSpace(raw)
		if raw == "" {
			if len(chosen) > 0 || p.confirm("Nothing selected — finish anyway?", false) {
				return chosen
			}
			continue
		}
		if raw == "all" || raw == "*" {
			return all
		}
		matches := matchIDs(all, raw)
		if len(matches) == 0 {
			p.printf("  nothing matches %q\n", raw)
			continue
		}
		if len(matches) > filterPageLimit {
			for _, id := range matches[:filterPageLimit] {
				p.printf("    %s\n", id)
			}
			p.printf("  ...and %d more. Narrow the filter to select.\n", len(matches)-filterPageLimit)
			continue
		}
		for i, id := range matches {
			mark := " "
			if seen[id] {
				mark = "*"
			}
			p.printf("  %s %2d) %s\n", mark, i+1, id)
		}
		fmt.Fprintf(p.out, "add (numbers or ids, comma-separated; 'a' for all shown; blank to re-filter): ")
		pick, ok := p.readLineOK()
		if !ok {
			return chosen
		}
		pick = strings.TrimSpace(pick)
		if pick == "" {
			continue
		}
		if pick == "a" {
			for _, id := range matches {
				add(id)
			}
			continue
		}
		for _, part := range strings.Split(pick, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			if n, err := strconv.Atoi(part); err == nil {
				if n >= 1 && n <= len(matches) {
					add(matches[n-1])
				} else {
					p.printf("  no option %d\n", n)
				}
				continue
			}
			// An id typed in full is accepted from the whole catalog, not just
			// the shown page: an operator who already knows the id shouldn't
			// have to filter to it first.
			if slices.Contains(all, part) {
				add(part)
				continue
			}
			p.printf("  %q is not an advertised model\n", part)
		}
	}
}

// trimFloat renders a float without trailing zeros, so a default of 0.15
// prints as "0.15" rather than "0.150000".
func trimFloat(v float64) string {
	return strconv.FormatFloat(v, 'f', -1, 64)
}
