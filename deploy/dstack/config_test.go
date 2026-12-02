/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package dstack

import (
	"strings"
	"testing"

	"github.com/TxnLab/zerosignal/go/attest"
)

var testRef = ImageRepository + "@sha256:" + strings.Repeat("ab", 32)

const testConfig = `

# A node config, with a comment and a blank line inside.
zs:
  operator_id: 7

  node_id: 1
server:
  listen: "0.0.0.0:9090"

`

func TestWithConfig_RoundTripsAndKeepsTheSkeleton(t *testing.T) {
	for _, s := range Shapes() {
		t.Run(s.Name, func(t *testing.T) {
			doc, err := s.WithImage(testRef)
			if err != nil {
				t.Fatal(err)
			}
			original, err := configValue(doc)
			if err != nil {
				t.Fatal(err)
			}

			out, err := WithConfig(doc, testConfig)
			if err != nil {
				t.Fatal(err)
			}
			got, err := configValue(out)
			if err != nil {
				t.Fatal(err)
			}
			if want := strings.Trim(testConfig, "\n") + "\n"; got != want {
				t.Errorf("NODE_CONFIG_YAML reads back as\n%q\nwant\n%q", got, want)
			}
			skeleton, ref, err := attest.ExtractComposeSkeleton(out)
			if err != nil {
				t.Fatal(err)
			}
			if d := attest.ComposeSkeletonDigest(skeleton); d != s.ReleaseSkeletonDigest || ref != testRef {
				t.Errorf("skeleton %s, image %s; want the release skeleton and %s", d, ref, testRef)
			}

			// Putting the shipped body back restores the document byte for
			// byte, so nothing outside the block moved.
			back, err := WithConfig(out, original)
			if err != nil {
				t.Fatal(err)
			}
			if back != doc {
				t.Error("re-embedding the original config does not restore the document")
			}
		})
	}
}

func TestWithConfig_ReplacesAnEarlierConfig(t *testing.T) {
	doc, err := ShapeCPU.WithImage(testRef)
	if err != nil {
		t.Fatal(err)
	}
	once, err := WithConfig(doc, "zs:\n  operator_id: 9\n")
	if err != nil {
		t.Fatal(err)
	}
	twice, err := WithConfig(once, testConfig)
	if err != nil {
		t.Fatal(err)
	}
	direct, err := WithConfig(doc, testConfig)
	if err != nil {
		t.Fatal(err)
	}
	if twice != direct {
		t.Error("a second config does not replace the first")
	}
}

// The two checks after the splice, which a config alone cannot trip, since
// every line it adds lands inside the block.
func TestSameSkeletonAndConfigValue(t *testing.T) {
	doc, err := ShapeCPU.WithImage(testRef)
	if err != nil {
		t.Fatal(err)
	}
	if err := sameSkeleton(doc, doc); err != nil {
		t.Errorf("same document: %v", err)
	}
	if err := sameSkeleton(doc, strings.Replace(doc, "restart: always", "restart: no", 1)); err == nil ||
		!strings.Contains(err.Error(), "skeleton digest") {
		t.Errorf("an edit outside the block: %v, want a refusal", err)
	}
	other := ImageRepository + "@sha256:" + strings.Repeat("cd", 32)
	if err := sameSkeleton(doc, strings.Replace(doc, testRef, other, 1)); err == nil ||
		!strings.Contains(err.Error(), "image reference") {
		t.Errorf("another image: %v, want a refusal", err)
	}
	twice := strings.Replace(doc, "    restart: always",
		"    restart: always\n  other:\n    environment:\n      NODE_CONFIG_YAML: x", 1)
	if _, err := configValue(twice); err == nil || !strings.Contains(err.Error(), "2 services") {
		t.Errorf("two services setting it: %v, want a refusal", err)
	}
}

func TestWithConfig_Refuses(t *testing.T) {
	doc, err := ShapeCPU.WithImage(testRef)
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		doc, config, want string
	}{
		"a variable":          {doc, "zs:\n  operator_id: ${OP}\n", "line 2"},
		"a dollar in comment": {doc, "zs:\n  # costs $5\n  operator_id: 7\n", "line 2"},
		"crlf":                {doc, "zs:\r\n  operator_id: 7\r\n", "CRLF"},
		"a tab indent":        {doc, "zs:\n  operator_id: 7\n\tnode_id: 1\n", "line 3 of the config is indented with a tab"},
		"an indented first":   {doc, "  zs:\n    operator_id: 7\n", "first line"},
		"empty":               {doc, "\n\n", "empty"},
		"no config block":     {strings.Replace(doc, configKeyLine, "NODE_CONFIG: |", 1), "zs: {}\n", "has no"},
		"two config blocks":   {doc + "\n      " + configKeyLine + "\n        zs: {}\n", "zs: {}\n", "twice"},
	} {
		t.Run(name, func(t *testing.T) {
			if out, err := WithConfig(tc.doc, tc.config); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("WithConfig = %v (%d bytes), want a refusal mentioning %q", err, len(out), tc.want)
			}
		})
	}
}
