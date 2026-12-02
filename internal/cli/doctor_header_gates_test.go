/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package cli

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/probe"
)

const (
	zdrGateRow       = "xAI confirms zero data retention for every model"
	watermarkGateRow = "xAI output watermarking is off for every model"
)

func headerGateCfg(base string) *config.Config {
	c := &config.Config{}
	c.LLM.Provider = "openai_passthrough"
	c.LLM.OpenAI.BaseURL = base
	c.Zs.Models = map[string]config.ModelConfig{
		"a":   {},
		"b":   {},
		"pic": {Image: &config.ImageConfig{Backend: config.ImageBackendOpenAIPassthrough}},
	}
	return c
}

// clean is what a team with ZDR on and watermarking off sends.
func clean() http.Header {
	return http.Header{"X-Zero-Data-Retention": []string{"true"}}
}

func watermarked() http.Header {
	h := clean()
	h.Set("X-Watermark", "true")
	return h
}

func backendRow(t *testing.T, rep *doctorReport, label string) (check, bool) {
	t.Helper()
	return findRowIn(rep, secBackend, label)
}

func TestCheckUpstreamHeaderGates(t *testing.T) {
	const xai = "https://api.x.ai/v1"
	report := func(a, b http.Header) *probe.Report {
		return &probe.Report{Models: []probe.Model{
			{ID: "a", ChatResponseHeader: a},
			{ID: "b", ChatResponseHeader: b},
		}}
	}
	type want struct {
		status status
		detail string // "" = not asserted
	}
	cases := []struct {
		name           string
		a, b           http.Header
		zdr, watermark want
	}{
		{"both clean", clean(), clean(), want{statusOK, ""}, want{statusOK, ""}},
		{"one watermarked model fails the row", clean(), watermarked(),
			want{statusOK, ""}, want{statusFail, "refused: b"}},
		{"missing ZDR fails the ZDR row", http.Header{}, clean(),
			want{statusFail, "refused: a"}, want{statusOK, ""}},
		// The image model is never listed: the boot check probes text models.
		{"an unprobed model warns", nil, clean(),
			want{statusWarn, "not checked: a"}, want{statusWarn, "not checked: a"}},
		{"a refusal outranks an unprobed model", nil, watermarked(),
			want{statusWarn, "not checked: a"}, want{statusFail, "refused: b"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rep := &doctorReport{}
			checkUpstreamHeaderGates(rep, headerGateCfg(xai), xai, report(tc.a, tc.b))
			for _, row := range []struct {
				label string
				want  want
			}{{zdrGateRow, tc.zdr}, {watermarkGateRow, tc.watermark}} {
				c, ok := backendRow(t, rep, row.label)
				if !ok {
					t.Fatalf("no %q row", row.label)
				}
				if c.Status != row.want.status {
					t.Errorf("%q = %s (%s), want %s", row.label, c.Status, c.Detail, row.want.status)
				}
				if !strings.Contains(c.Detail, row.want.detail) {
					t.Errorf("%q detail = %q, want it to contain %q", row.label, c.Detail, row.want.detail)
				}
				if strings.Contains(c.Detail, "pic") {
					t.Errorf("%q detail = %q names the image model", row.label, c.Detail)
				}
			}
		})
	}

	// A probe of another backend says nothing about xAI's headers, and its
	// silence would read as a missing ZDR confirmation.
	t.Run("no rows off xAI", func(t *testing.T) {
		for _, base := range []string{"https://api.openai.com/v1", "http://127.0.0.1:8080/v1"} {
			rep := &doctorReport{}
			checkUpstreamHeaderGates(rep, headerGateCfg(xai), base, report(http.Header{}, watermarked()))
			if len(rep.Sections) != 0 {
				t.Errorf("%s: rows %+v, want none", base, rep.Sections)
			}
		}
	})
	// The reverse: a config whose upstream is a gateway in front of xAI, probed
	// at xAI directly. Boot applies neither gate there, so doctor must not
	// fail a team without ZDR.
	t.Run("no rows when the config's upstream is not xAI", func(t *testing.T) {
		rep := &doctorReport{}
		checkUpstreamHeaderGates(rep, headerGateCfg("https://litellm.internal/v1"), xai, report(http.Header{}, watermarked()))
		if len(rep.Sections) != 0 {
			t.Errorf("rows %+v, want none", rep.Sections)
		}
	})
}

// checkBackend must judge the backend it PROBED: with --base-url at a local
// mock, the mock's headers say nothing about xAI's settings.
func TestCheckBackend_HeaderGatesFollowTheProbedBase(t *testing.T) {
	cfg := headerGateCfg("https://api.x.ai/v1")
	stub := func(context.Context, probe.Target, probe.Options, *slog.Logger) (*probe.Report, error) {
		return &probe.Report{Models: []probe.Model{
			{ID: "a", ChatResponseHeader: http.Header{}},
			{ID: "b", ChatResponseHeader: http.Header{}},
		}}, nil
	}
	rep := &doctorReport{}
	checkBackendWith(context.Background(), rep, cfg,
		doctorFlags{baseURL: "http://127.0.0.1:8080/v1", offline: true, assumeYes: true},
		probe.ModeFull, nil,
		newPrompter(strings.NewReader(""), io.Discard, false, true),
		nil, stub)
	for _, label := range []string{zdrGateRow, watermarkGateRow} {
		if c, ok := backendRow(t, rep, label); ok {
			t.Errorf("%q = %s %q on a non-xAI --base-url, want no row", label, c.Status, c.Detail)
		}
	}
}

// The JOIN: checkBackend must hand the probe's report to the gate check, or
// doctor stays green while the daemon refuses to start.
func TestCheckBackend_ReportsTheHeaderGates(t *testing.T) {
	cfg := headerGateCfg("https://api.x.ai/v1")
	stub := func(context.Context, probe.Target, probe.Options, *slog.Logger) (*probe.Report, error) {
		return &probe.Report{Models: []probe.Model{
			{ID: "a", ChatResponseHeader: clean()},
			{ID: "b", ChatResponseHeader: watermarked()},
		}}, nil
	}
	rep := &doctorReport{}
	checkBackendWith(context.Background(), rep, cfg,
		doctorFlags{offline: true, assumeYes: true},
		probe.ModeFull, nil,
		newPrompter(strings.NewReader(""), io.Discard, false, true),
		nil, stub)

	c, ok := backendRow(t, rep, watermarkGateRow)
	if !ok {
		t.Fatal("checkBackend never reported the watermark gate")
	}
	if c.Status != statusFail || !strings.Contains(c.Detail, "refused: b") {
		t.Errorf("watermark row = %s %q, want fail naming b", c.Status, c.Detail)
	}
}
