/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package dstack

import (
	"errors"
	"fmt"
	"strings"

	"github.com/TxnLab/zerosignal/go/attest"
	"gopkg.in/yaml.v3"
)

// configKeyLine opens the measured config block in both shapes.
const configKeyLine = "NODE_CONFIG_YAML: |"

// WithConfig returns doc with the body of its NODE_CONFIG_YAML block replaced
// by config, and every other byte unchanged.
//
// Two checks after the splice are why this exists rather than the caller
// pasting: the skeleton digest and image are the ones doc had, so the edit
// stayed inside the lifted span, and the block parses back to config exactly,
// so the node reads the file the operator wrote rather than one an indentation
// slip cut short. A `$` is refused before either, because dstack expands
// `${VAR}` across the whole document after measuring it: a `$` in the config
// is a value the measurement does not cover.
func WithConfig(doc, config string) (string, error) {
	body, err := configBody(config)
	if err != nil {
		return "", err
	}
	lines := strings.Split(doc, "\n")
	open := -1
	for i, l := range lines {
		if strings.TrimLeft(l, " ") != configKeyLine {
			continue
		}
		if open >= 0 {
			return "", fmt.Errorf("the compose opens %q twice (lines %d and %d)", configKeyLine, open+1, i+1)
		}
		open = i
	}
	if open < 0 {
		return "", fmt.Errorf("the compose has no %q line to put the config under", configKeyLine)
	}

	keyIndent := indentOf(lines[open])
	last := open
	for i := open + 1; i < len(lines); i++ {
		if strings.Trim(lines[i], " ") == "" {
			continue
		}
		if indentOf(lines[i]) <= keyIndent {
			break
		}
		last = i
	}
	bodyIndent := strings.Repeat(" ", keyIndent+2)
	for i := open + 1; i <= last; i++ {
		if strings.Trim(lines[i], " ") != "" {
			bodyIndent = lines[i][:indentOf(lines[i])]
			break
		}
	}

	out := append([]string{}, lines[:open+1]...)
	for _, l := range strings.Split(body, "\n") {
		if l == "" {
			out = append(out, "")
			continue
		}
		out = append(out, bodyIndent+l)
	}
	out = append(out, lines[last+1:]...)
	result := strings.Join(out, "\n")

	if err := sameSkeleton(doc, result); err != nil {
		return "", err
	}
	got, err := configValue(result)
	if err != nil {
		return "", err
	}
	if got != body+"\n" {
		return "", errors.New("the compose's NODE_CONFIG_YAML does not read back as the config; " +
			"check the config's indentation")
	}
	return result, nil
}

// configBody is config as the block carries it: no leading or trailing blank
// lines, no final newline (the block's clip chomping adds one back).
func configBody(config string) (string, error) {
	if strings.ContainsRune(config, '\r') {
		return "", errors.New("the config has CRLF line endings; convert it to LF")
	}
	lines := strings.Split(config, "\n")
	// A comment counts: inside the block it is part of the value.
	for i, l := range lines {
		if strings.ContainsRune(l, '$') {
			return "", fmt.Errorf("line %d of the config contains a `$`, which dstack would expand after "+
				"measuring the compose. Secrets go in the environment entries the compose already declares", i+1)
		}
	}
	for len(lines) > 0 && strings.TrimSpace(lines[0]) == "" {
		lines = lines[1:]
	}
	for len(lines) > 0 && strings.TrimSpace(lines[len(lines)-1]) == "" {
		lines = lines[:len(lines)-1]
	}
	if len(lines) == 0 {
		return "", errors.New("the config is empty")
	}
	if indentOf(lines[0]) > 0 || strings.HasPrefix(lines[0], "\t") {
		return "", errors.New("the config's first line is indented; a YAML block reads its indentation from it")
	}
	for i, l := range lines {
		if lead := l[:len(l)-len(strings.TrimLeft(l, " \t"))]; strings.ContainsRune(lead, '\t') {
			return "", fmt.Errorf("line %d of the config is indented with a tab, which the compose's "+
				"skeleton extractor refuses", i+1)
		}
	}
	return strings.Join(lines, "\n"), nil
}

func sameSkeleton(before, after string) error {
	s0, ref0, err := attest.ExtractComposeSkeleton(before)
	if err != nil {
		return fmt.Errorf("the compose does not yield a skeleton: %w", err)
	}
	s1, ref1, err := attest.ExtractComposeSkeleton(after)
	if err != nil {
		return fmt.Errorf("with the config in place the compose does not yield a skeleton: %w", err)
	}
	if ref1 != ref0 {
		return fmt.Errorf("the config moved the compose's image reference (%s, was %s)", ref1, ref0)
	}
	if d0, d1 := attest.ComposeSkeletonDigest(s0), attest.ComposeSkeletonDigest(s1); d0 != d1 {
		return fmt.Errorf("the config moved the skeleton digest (%s, was %s): part of it landed outside "+
			"the NODE_CONFIG_YAML block", d1, d0)
	}
	return nil
}

// configValue is the NODE_CONFIG_YAML value a compose parser reads from doc.
func configValue(doc string) (string, error) {
	var parsed struct {
		Services map[string]struct {
			Environment map[string]any `yaml:"environment"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal([]byte(doc), &parsed); err != nil {
		return "", fmt.Errorf("the compose is not YAML with the config in place: %w", err)
	}
	var found []string
	for _, svc := range parsed.Services {
		if v, ok := svc.Environment["NODE_CONFIG_YAML"]; ok {
			s, _ := v.(string)
			found = append(found, s)
		}
	}
	if len(found) != 1 {
		return "", fmt.Errorf("the compose sets NODE_CONFIG_YAML on %d services, want 1", len(found))
	}
	return found[0], nil
}

func indentOf(line string) int { return len(line) - len(strings.TrimLeft(line, " ")) }
