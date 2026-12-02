/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package cli

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/llm"
	"github.com/TxnLab/zs-node/internal/probe"
)

// routeAnswers scripts the per-model probe and records what it was asked.
type routeAnswers struct {
	missing, inconclusive, unchecked map[string]bool
	asked                            []string
	deadline                         time.Duration
	called                           bool
}

func (a *routeAnswers) ask(ctx context.Context, models []string) probe.RouteCheck {
	a.called = true
	a.asked = models
	if d, ok := ctx.Deadline(); ok {
		a.deadline = time.Until(d)
	}
	var out probe.RouteCheck
	for _, id := range models {
		switch {
		case a.missing[id]:
			out.Missing = append(out.Missing, id)
		case a.inconclusive[id]:
			out.Inconclusive = append(out.Inconclusive, id)
		case a.unchecked[id]:
			out.Unchecked = append(out.Unchecked, id)
		}
	}
	return out
}

func set(ids ...string) map[string]bool {
	m := map[string]bool{}
	for _, id := range ids {
		m[id] = true
	}
	return m
}

// The row must fail exactly where llm.VerifyResponsesRoutes refuses to start
// the daemon (a declared text model answering 404/405/501 on a node that does
// not translate), and nowhere else.
func TestCheckResponsesRoutes(t *testing.T) {
	const label = "/v1/responses for every chat model"
	declared := func(ids ...string) *config.Config {
		cfg := &config.Config{}
		cfg.LLM.Provider = "openai_passthrough"
		cfg.Zs.Models = map[string]config.ModelConfig{}
		for _, id := range ids {
			cfg.Zs.Models[id] = config.ModelConfig{}
		}
		return cfg
	}
	translated := declared("a", "b")
	on := true
	translated.LLM.OpenAI.TranslateResponsesToChat = &on
	// local translates by provider, with the knob unset: reading the knob
	// instead of the predicate would fail a node that boots.
	local := declared("a", "b")
	local.LLM.Provider = "local"
	// The backend lists only "a": a declared model it does not list is still
	// one boot asks, and a gateway 404s it.
	listsA := &probe.Report{Models: []probe.Model{{ID: "a"}}}
	discovered := &probe.Report{Models: []probe.Model{{ID: "zeta"}, {ID: "alpha"}, {ID: "mid"}}}

	for name, tc := range map[string]struct {
		cfg       *config.Config
		mode      probe.Mode
		r         *probe.Report
		answers   routeAnswers
		want      status // of the main row; "" = no main row
		mention   string
		hint      string
		wantAsked []string // nil = not asked
		warn      string   // a further row's label suffix
	}{
		"one declared model without the route": {
			cfg: declared("a", "b"), r: listsA, answers: routeAnswers{missing: set("b")},
			want: statusFail, mention: "b", hint: "remove these from zs.models", wantAsked: []string{"a", "b"},
		},
		"no model has the route": {
			cfg: declared("a", "b"), r: listsA, answers: routeAnswers{missing: set("a", "b")},
			want: statusFail, mention: "a, b", hint: "point llm at a backend", wantAsked: []string{"a", "b"},
		},
		"every model serves it": {
			cfg: declared("a", "b"), r: listsA, want: statusOK, wantAsked: []string{"a", "b"},
		},
		// Zero tokens, so passive asks too: a CI run downgraded to passive
		// must not pass a node the next restart refuses.
		"passive asks": {
			cfg: declared("a", "b"), mode: probe.ModePassive, r: listsA, answers: routeAnswers{missing: set("b")},
			want: statusFail, mention: "b", wantAsked: []string{"a", "b"},
		},
		"--probe=none sends nothing and says so": {
			cfg: declared("a"), mode: probe.ModeNone, r: listsA, want: statusWarn,
		},
		"translated by the knob":     {cfg: translated, r: listsA},
		"translated by the provider": {cfg: local, r: listsA},
		// Nothing declared: boot asks one model, the first the backend lists.
		"nothing declared asks one discovered model": {
			cfg: declared(), r: discovered, answers: routeAnswers{missing: set("mid")},
			want: statusOK, wantAsked: []string{"alpha"},
		},
		"inconclusive is a warning, not a refusal": {
			cfg: declared("a", "b"), r: listsA, answers: routeAnswers{inconclusive: set("b")},
			wantAsked: []string{"a", "b"}, warn: ": inconclusive",
		},
		"unchecked is a warning, not a refusal": {
			cfg: declared("a", "b"), r: listsA, answers: routeAnswers{unchecked: set("b")},
			wantAsked: []string{"a", "b"}, warn: ": unchecked",
		},
	} {
		t.Run(name, func(t *testing.T) {
			mode := tc.mode
			if mode == "" {
				mode = probe.ModeFull
			}
			rep := &doctorReport{}
			a := tc.answers
			checkResponsesRoutes(t.Context(), rep, tc.cfg, mode, tc.r, a.ask)

			if tc.wantAsked == nil {
				if a.called {
					t.Fatalf("asked %v; boot sends no probe here", a.asked)
				}
			} else {
				if !slices.Equal(a.asked, tc.wantAsked) {
					t.Fatalf("asked %v, want boot's set %v", a.asked, tc.wantAsked)
				}
				// Boot gives the whole check one budget; doctor must not give
				// it more (a pass boot would time out on) or less.
				if a.deadline <= 0 || a.deadline > llm.ResponsesRouteTimeout || a.deadline < llm.ResponsesRouteTimeout-5*time.Second {
					t.Errorf("deadline %s, want boot's %s", a.deadline, llm.ResponsesRouteTimeout)
				}
			}

			var main *check
			for _, s := range rep.Sections {
				for i, c := range s.Checks {
					if c.Label == label {
						main = &s.Checks[i]
					}
					if c.Status == statusFail && tc.want != statusFail {
						t.Errorf("unexpected fail row %+v", c)
					}
				}
			}
			if tc.want == "" {
				if main != nil {
					t.Errorf("want no main row, got %+v", *main)
				}
			} else {
				if main == nil {
					t.Fatal("no main row")
				}
				if main.Status != tc.want {
					t.Errorf("status = %s, want %s (%+v)", main.Status, tc.want, *main)
				}
				if tc.mention != "" && main.Detail != tc.mention {
					t.Errorf("detail %q, want %q", main.Detail, tc.mention)
				}
				if tc.hint != "" && !strings.Contains(main.Hint, tc.hint) {
					t.Errorf("hint %q lacks %q", main.Hint, tc.hint)
				}
			}
			if tc.warn != "" {
				row, ok := findRowIn(rep, secBackend, label+tc.warn)
				if !ok || row.Status != statusWarn || row.Detail != "b" {
					t.Errorf("want a warn row %q naming b, got %+v (found %v)", label+tc.warn, row, ok)
				}
			}
		})
	}
}

// With a model lacking the route, native is not on offer, so the A/B's
// config-agreement verdict (run on one model) must not contradict that row,
// whether it recommended native or reached no verdict.
func TestCheckResponsesPaths_DefersToAMissingRoute(t *testing.T) {
	native := false
	for name, recommend := range map[string]*bool{"recommends native": &native, "no verdict": nil} {
		t.Run(name, func(t *testing.T) {
			r := &probe.Report{ResponsesPaths: &probe.ResponsesPathComparison{Recommend: recommend}}
			cfg := &config.Config{}
			cfg.LLM.Provider = "openai_passthrough"
			cfg.LLM.OpenAI.TranslateResponsesToChat = &native

			rep := &doctorReport{Routes: &probe.RouteCheck{Missing: []string{"llama3-3-70b"}}}
			checkResponsesPaths(rep, cfg, r)
			if row, ok := findRowIn(rep, secBackend, "translate_responses_to_chat"); ok && !strings.HasPrefix(row.Label, " ") {
				t.Errorf("the A/B still judged the setting: %+v", row)
			}
			if len(rep.Mismatches) != 0 {
				t.Errorf("mismatches = %+v", rep.Mismatches)
			}
		})
	}
}
