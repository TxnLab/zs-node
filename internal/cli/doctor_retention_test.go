/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/TxnLab/zerosignal/go/inject"

	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/llm"
	"github.com/TxnLab/zs-node/internal/probe"
)

// Every existing doctor fixture builds its config against an httptest server —
// i.e. 127.0.0.1, which infers the generic dialect — so the whole
// upstream-privacy section is structurally unreachable from them. These drive
// the checks directly with an upstream that actually enforces.

func retentionRows(t *testing.T, mutate func(*config.Config)) *doctorReport {
	t.Helper()
	cfg := &config.Config{}
	cfg.LLM.Provider = "openai_passthrough"
	cfg.LLM.OpenAI.BaseURL = "https://api.openai.com/v1"
	// One model on EACH route. The check resolves each route through
	// config.RetentionForModel, which needs a model on that route to resolve
	// against — with a text-only catalog every image case silently answered for
	// a route that advertises nothing.
	cfg.Zs.Models = map[string]config.ModelConfig{
		"m":   {},
		"pic": {Image: &config.ImageConfig{Backend: config.ImageBackendOpenAIPassthrough}},
	}
	mutate(cfg)

	rep := &doctorReport{}
	checkDeclaredRetention(rep, cfg)
	return rep
}

// configChecks flattens the rows the config section accumulated.
func configChecks(rep *doctorReport) []check {
	for _, s := range rep.Sections {
		if s.Name == secConfig {
			return s.Checks
		}
	}
	return nil
}

func findRow(rep *doctorReport, substr string) (check, bool) {
	for _, c := range configChecks(rep) {
		if strings.Contains(c.Label, substr) {
			return c, true
		}
	}
	return check{}, false
}

// findRowPrefix is findRow for the two YAML-key rows, where Contains is
// actively wrong: "llm.upstream_zdr_declared" is a SUBSTRING of
// "image_llm.upstream_zdr_declared", so a Contains match for the text row is
// satisfied by the image row. That made every route-identity assertion here
// weaker than it read, and let the text row be relabelled with the image key —
// telling an operator to remove a knob from the wrong config section.
func findRowPrefix(rep *doctorReport, prefix string) (check, bool) {
	for _, c := range configChecks(rep) {
		if strings.HasPrefix(c.Label, prefix) {
			return c, true
		}
	}
	return check{}, false
}

func TestCheckDeclaredRetention(t *testing.T) {
	t.Run("silent when nothing is declared", func(t *testing.T) {
		rep := retentionRows(t, func(*config.Config) {})
		if len(configChecks(rep)) != 0 {
			t.Errorf("want no rows, got %+v", configChecks(rep))
		}
	})

	// The row an operator acts on: an unverifiable claim, reported as one.
	t.Run("reports a declaration that has an effect", func(t *testing.T) {
		rep := retentionRows(t, func(c *config.Config) { c.LLM.UpstreamZDRDeclared = true })
		row, ok := findRow(rep, "llm.upstream_zdr_declared")
		if !ok {
			t.Fatalf("no row for the declaration: %+v", configChecks(rep))
		}
		if row.Status != statusOK {
			t.Errorf("status = %v, want ok", row.Status)
		}
	})

	// Releasing the OpenRouter pin flips this verdict, and the flip is silent.
	//
	// The same declaration that was correctly reported inert yesterday — the node
	// derived upstream_enforced and ignored it — becomes LIVE the moment the pin
	// is released, because there is no longer a derived tier to displace. That is
	// the right answer (an operator who opts out but holds a real agreement can
	// still say so, on the weakest rung) but nothing about the declaration
	// changed, so an operator re-reading their doctor output has no way to know
	// which of the two rows applies to them unless it moves. It is also the one
	// place the opt-out reaches a check that is not about the opt-out at all —
	// derivesWithoutDeclaration asks the resolver, so it inherits the change for
	// free and could just as easily have inherited a wrong one.
	t.Run("the OpenRouter opt-out makes a declaration live", func(t *testing.T) {
		openRouterDeclaring := func(allow bool) func(*config.Config) {
			return func(c *config.Config) {
				c.LLM.OpenAI.BaseURL = "https://openrouter.ai/api/v1"
				c.LLM.UpstreamZDRDeclared = true
				c.LLM.AllowUpstreamRetention = allow
			}
		}

		inert, ok := findRow(retentionRows(t, openRouterDeclaring(false)), "llm.upstream_zdr_declared")
		if !ok {
			t.Fatal("no declaration row while the pin is in force")
		}
		if inert.Status != statusWarn {
			t.Errorf("pin in force: status = %v, want warn (the declaration is displaced by the derived tier)", inert.Status)
		}

		live, ok := findRow(retentionRows(t, openRouterDeclaring(true)), "llm.upstream_zdr_declared")
		if !ok {
			t.Fatal("no declaration row after the opt-out")
		}
		if live.Status != statusOK {
			t.Errorf("pin released: status = %v, want ok — with no derived tier left, the declaration is what the node advertises", live.Status)
		}
	})

	// The row that catches a leftover: the node derives a stronger tier anyway,
	// so the declaration is inert — usually because the base_url moved and the
	// knob did not.
	t.Run("warns when a declaration is inert", func(t *testing.T) {
		for name, mutate := range map[string]func(*config.Config){
			"OpenRouter text": func(c *config.Config) {
				c.LLM.OpenAI.BaseURL = "https://openrouter.ai/api/v1"
				c.LLM.UpstreamZDRDeclared = true
			},
			"xAI text": func(c *config.Config) {
				c.LLM.OpenAI.BaseURL = "https://api.x.ai/v1"
				c.LLM.UpstreamZDRDeclared = true
			},
			"local text": func(c *config.Config) {
				c.LLM.Provider = "local"
				c.LLM.UpstreamZDRDeclared = true
			},
			"OpenRouter image": func(c *config.Config) {
				c.ImageLLM.Provider = "openai_passthrough"
				c.ImageLLM.OpenAI.BaseURL = "https://openrouter.ai/api/v1"
				c.ImageLLM.UpstreamZDRDeclared = true
			},
			// The image route derives a tier from EITHER mechanism, and with only
			// the OpenRouter case here the xAI half of that expression could be
			// dropped — the doctor would then say "advertised as operator_declared"
			// while config.RetentionForModel resolves upstream_confirmed. A silent
			// doctor-vs-resolver disagreement is the worst outcome this check has.
			"xAI image": func(c *config.Config) {
				c.ImageLLM.Provider = "openai_passthrough"
				c.ImageLLM.OpenAI.BaseURL = "https://api.x.ai/v1"
				c.ImageLLM.UpstreamZDRDeclared = true
			},
			// The three the hand-written predicate got WRONG, unmutated: it
			// listed three of the resolver's arms and omitted TEE.Enabled() and
			// isLoopbackBackend, so each of these was reported as a live
			// declaration while RetentionForModel already resolved a stronger
			// tier — the doctor and the node asserting different things about
			// one config.
			"loopback runtime text": func(c *config.Config) {
				c.LLM.Provider = "llamacpp"
				c.LLM.OpenAI.BaseURL = "http://127.0.0.1:8080/v1"
				c.LLM.UpstreamZDRDeclared = true
			},
			"loopback ComfyUI image": func(c *config.Config) {
				c.ImageLLM.Provider = "comfyui"
				c.ImageLLM.ComfyUI.BaseURL = "http://127.0.0.1:8188"
				c.Zs.Models["pic"] = config.ModelConfig{
					Image: &config.ImageConfig{Backend: config.ImageBackendComfyUI},
				}
				c.ImageLLM.UpstreamZDRDeclared = true
			},
			// LOOPBACK comfyui, deliberately: TEE attests the node, so it covers
			// an image backend on this box and the declaration there is inert. A
			// REMOTE comfyui on the same TEE node is the opposite case — the
			// prompt leaves the enclave, nothing derives a tier, and the
			// declaration is live — which is why that shape belongs in the
			// resolver's own table, not here.
			"TEE image on loopback": func(c *config.Config) {
				c.TEE.Mode = "stub"
				c.LLM.Provider = "local"
				c.ImageLLM.Provider = "comfyui"
				c.ImageLLM.ComfyUI.BaseURL = "http://127.0.0.1:8188"
				c.Zs.Models["pic"] = config.ModelConfig{
					Image: &config.ImageConfig{Backend: config.ImageBackendComfyUI},
				}
				c.ImageLLM.UpstreamZDRDeclared = true
			},
		} {
			t.Run(name, func(t *testing.T) {
				rep := retentionRows(t, mutate)
				if len(configChecks(rep)) != 1 {
					t.Fatalf("want exactly one row, got %+v", configChecks(rep))
				}
				if configChecks(rep)[0].Status != statusWarn {
					t.Errorf("status = %v, want warn — an inert declaration is usually a leftover", configChecks(rep)[0].Status)
				}
			})
		}
	})

	// The row and the resolver must AGREE, on every shape, and this is what stops
	// the hand-copied ladder coming back: a predicate that lists some of the
	// resolver's arms passes every fixture above that happens to exercise a
	// listed arm, and silently disagrees on the rest.
	t.Run("agrees with the resolver on every shape", func(t *testing.T) {
		for name, mutate := range map[string]func(*config.Config){
			"hosted text, nothing derived": func(c *config.Config) { c.LLM.UpstreamZDRDeclared = true },
			"openrouter text": func(c *config.Config) {
				c.LLM.OpenAI.BaseURL = "https://openrouter.ai/api/v1"
				c.LLM.UpstreamZDRDeclared = true
			},
			"xai text": func(c *config.Config) {
				c.LLM.OpenAI.BaseURL = "https://api.x.ai/v1"
				c.LLM.UpstreamZDRDeclared = true
			},
			"local text": func(c *config.Config) {
				c.LLM.Provider = "local"
				c.LLM.UpstreamZDRDeclared = true
			},
			"loopback runtime text": func(c *config.Config) {
				c.LLM.Provider = "llamacpp"
				c.LLM.OpenAI.BaseURL = "http://127.0.0.1:8080/v1"
				c.LLM.UpstreamZDRDeclared = true
			},
			"tee text": func(c *config.Config) {
				c.TEE.Mode = "stub"
				c.LLM.Provider = "local"
				c.LLM.UpstreamZDRDeclared = true
			},
		} {
			t.Run(name, func(t *testing.T) {
				cfg := &config.Config{}
				cfg.LLM.Provider = "openai_passthrough"
				cfg.LLM.OpenAI.BaseURL = "https://api.openai.com/v1"
				cfg.Zs.Models = map[string]config.ModelConfig{"m": {}}
				mutate(cfg)

				rep := &doctorReport{}
				checkDeclaredRetention(rep, cfg)
				rows := configChecks(rep)
				if len(rows) != 1 {
					t.Fatalf("want one row, got %+v", rows)
				}

				// The resolver's own answer for this exact config.
				tier := cfg.RetentionForModel("m")
				declarationWon := tier == inject.RetentionOperatorDeclared

				// "is set" means the declaration is what gets advertised; the
				// warn row means something stronger displaced it. Either claim
				// must match what the node will actually advertise.
				if declarationWon && rows[0].Status != statusOK {
					t.Errorf("resolver advertises %q but the doctor calls the declaration inert", tier)
				}
				if !declarationWon && rows[0].Status != statusWarn {
					t.Errorf("resolver advertises %q but the doctor reports the declaration as live", tier)
				}
			})
		}
	})

	// The IMAGE twin of the cross-check above. Without it the whole image half is
	// unpinned: `reports a declaration that has an effect` sets only the text
	// flag, `agrees with the resolver on every shape` is six text cases, and
	// `reports each route separately` asserts the two labels differ but never
	// their Status. Deleting `probe.ImageLLM.UpstreamZDRDeclared = false` from
	// derivesWithoutDeclaration was therefore free — and it makes the doctor tell
	// an operator to remove a declaration the node will actually advertise.
	t.Run("agrees with the resolver on every image shape", func(t *testing.T) {
		for name, mutate := range map[string]func(*config.Config){
			"hosted image, nothing derived": func(c *config.Config) {
				c.ImageLLM.Provider = "openai_passthrough"
				c.ImageLLM.OpenAI.BaseURL = "https://api.openai.com/v1"
				c.ImageLLM.UpstreamZDRDeclared = true
			},
			"openrouter image": func(c *config.Config) {
				c.ImageLLM.Provider = "openai_passthrough"
				c.ImageLLM.OpenAI.BaseURL = "https://openrouter.ai/api/v1"
				c.ImageLLM.UpstreamZDRDeclared = true
			},
			"xai image": func(c *config.Config) {
				c.ImageLLM.Provider = "openai_passthrough"
				c.ImageLLM.OpenAI.BaseURL = "https://api.x.ai/v1"
				c.ImageLLM.UpstreamZDRDeclared = true
			},
			"loopback comfyui image": func(c *config.Config) {
				c.ImageLLM.Provider = "comfyui"
				c.ImageLLM.ComfyUI.BaseURL = "http://127.0.0.1:8188"
				c.ImageLLM.UpstreamZDRDeclared = true
			},
		} {
			t.Run(name, func(t *testing.T) {
				cfg := &config.Config{}
				cfg.LLM.Provider = "openai_passthrough"
				cfg.LLM.OpenAI.BaseURL = "https://api.openai.com/v1"
				cfg.Zs.Models = map[string]config.ModelConfig{
					"pic": {Image: &config.ImageConfig{Backend: config.ImageBackendOpenAIPassthrough}},
				}
				mutate(cfg)
				if cfg.ImageLLM.Provider == "comfyui" {
					cfg.Zs.Models["pic"] = config.ModelConfig{
						Image: &config.ImageConfig{Backend: config.ImageBackendComfyUI},
					}
				}

				rep := &doctorReport{}
				checkDeclaredRetention(rep, cfg)
				rows := configChecks(rep)
				if len(rows) != 1 {
					t.Fatalf("want one row, got %+v", rows)
				}

				tier := cfg.RetentionForModel("pic")
				declarationWon := tier == inject.RetentionOperatorDeclared
				if declarationWon && rows[0].Status != statusOK {
					t.Errorf("resolver advertises %q but the doctor calls the declaration inert", tier)
				}
				if !declarationWon && rows[0].Status != statusWarn {
					t.Errorf("resolver advertises %q but the doctor reports the declaration as live", tier)
				}
			})
		}
	})

	// A declaration on a route with NO declared models: nothing advertises a
	// tier either way, so nothing displaced it and the row stays "is set". The
	// branch runs today (the text-only fixtures reach it via the eagerly
	// evaluated image arm) but its return value was never observed, so flipping
	// it turned this row into "remove it" on a config where nothing was
	// displaced.
	t.Run("a declaration on a route with no models is reported as live", func(t *testing.T) {
		cfg := &config.Config{}
		cfg.LLM.Provider = "openai_passthrough"
		cfg.LLM.OpenAI.BaseURL = "https://api.openai.com/v1"
		cfg.Zs.Models = map[string]config.ModelConfig{"m": {}} // text only
		cfg.ImageLLM.Provider = "openai_passthrough"
		cfg.ImageLLM.OpenAI.BaseURL = "https://openrouter.ai/api/v1"
		cfg.ImageLLM.UpstreamZDRDeclared = true

		rep := &doctorReport{}
		checkDeclaredRetention(rep, cfg)
		rows := configChecks(rep)
		if len(rows) != 1 {
			t.Fatalf("want one row, got %+v", rows)
		}
		if rows[0].Status != statusOK {
			t.Errorf("status = %v, want ok — no image model means nothing displaced the declaration", rows[0].Status)
		}
	})

	// The two routes are independent: a text declaration must not be reported
	// against the image route or vice versa.
	t.Run("reports each route separately", func(t *testing.T) {
		rep := retentionRows(t, func(c *config.Config) {
			c.ImageLLM.Provider = "openai_passthrough"
			c.ImageLLM.OpenAI.BaseURL = "https://api.openai.com/v1"
			c.LLM.UpstreamZDRDeclared = true
			c.ImageLLM.UpstreamZDRDeclared = true
		})
		// Prefix-matched: `llm.` is a substring of `image_llm.`, so a Contains
		// search for the text row is satisfied by the image row and this test
		// passes with both rows carrying the image key.
		text, ok := findRowPrefix(rep, "llm.upstream_zdr_declared")
		if !ok {
			t.Error("no text row")
		}
		image, ok := findRowPrefix(rep, "image_llm.upstream_zdr_declared")
		if !ok {
			t.Error("no image row")
		}
		if text.Label == image.Label {
			t.Errorf("both routes rendered the same label %q", text.Label)
		}
	})
}

// The enforcement rows in the config section, which are equally unreachable from
// the httptest-based fixtures.
func TestCheckUpstreamPrivacyRows(t *testing.T) {
	// Drives the REAL checkRuntimePosture. It used to re-implement the three
	// if/rep.ok pairs inside this file and assert on its own output — a test of a
	// copy of the code, green no matter what production did, which let all three
	// rows be deleted outright.
	rowsFor := func(textBase, imageBase string) *doctorReport {
		cfg := &config.Config{}
		cfg.LLM.Provider = "openai_passthrough"
		cfg.LLM.OpenAI.BaseURL = textBase
		if imageBase != "" {
			cfg.ImageLLM.Provider = "openai_passthrough"
			cfg.ImageLLM.OpenAI.BaseURL = imageBase
		}
		rep := &doctorReport{}
		checkRuntimePosture(rep, cfg)
		return rep
	}

	// checkRuntimePosture emits unrelated rows too (debug_dump_errors, the
	// reserve budget), so "no rows" here means no PRIVACY rows.
	t.Run("no rows for an upstream with no mechanism", func(t *testing.T) {
		rep := rowsFor("https://api.openai.com/v1", "")
		for _, want := range []string{"xAI zero-data-retention", "OpenRouter zero-data-retention"} {
			if _, ok := findRow(rep, want); ok {
				t.Errorf("unexpected %q row for an upstream with no mechanism", want)
			}
		}
	})
	t.Run("xAI row", func(t *testing.T) {
		if _, ok := findRow(rowsFor("https://api.x.ai/v1", ""), "xAI zero-data-retention"); !ok {
			t.Error("no xAI row")
		}
	})
	t.Run("xAI watermark row", func(t *testing.T) {
		if _, ok := findRow(rowsFor("https://api.x.ai/v1", ""), "xAI output watermarking refused"); !ok {
			t.Error("no xAI watermark row")
		}
		if _, ok := findRow(rowsFor("https://api.openai.com/v1", ""), "xAI output watermarking refused"); ok {
			t.Error("watermark row on a non-xAI upstream")
		}
	})

	// Matched EXACTLY, not by substring. The text label used to be a strict
	// prefix of the image one, so a Contains search for the text row was
	// satisfied by the image row — the same trap findRowPrefix was written for on
	// the YAML-key pair, left in place on the adjacent pair. Both labels now name
	// their route, and both are pinned literally.
	t.Run("each route's posture row names its own route", func(t *testing.T) {
		text := rowsFor("https://openrouter.ai/api/v1", "")
		if _, ok := findExactRow(text, "OpenRouter zero-data-retention enforced on the text route"); !ok {
			t.Errorf("no OpenRouter text row: %+v", configChecks(text))
		}
		if _, ok := findRow(text, "on the image route"); ok {
			t.Error("an image row appeared for a text-only OpenRouter config")
		}

		img := rowsFor("https://api.openai.com/v1", "https://openrouter.ai/api/v1")
		if _, ok := findExactRow(img, "OpenRouter zero-data-retention enforced on the image route"); !ok {
			t.Errorf("no OpenRouter image row: %+v", configChecks(img))
		}
		if _, ok := findRow(img, "on the text route"); ok {
			t.Error("a text row appeared for an image-only OpenRouter config")
		}
	})

	// A provider that never uses its openai block must produce no posture row:
	// the "every request pins provider.zdr" claim describes requests that are
	// never sent.
	t.Run("no posture row for a provider that never uses the openai block", func(t *testing.T) {
		cfg := &config.Config{}
		cfg.LLM.Provider = "local"
		cfg.LLM.OpenAI.BaseURL = "https://openrouter.ai/api/v1"
		rep := &doctorReport{}
		checkRuntimePosture(rep, cfg)
		if _, ok := findRow(rep, "OpenRouter zero-data-retention"); ok {
			t.Errorf("posture row claimed a pin on a local node: %+v", configChecks(rep))
		}
	})
}

// The opt-out replaces the "enforced" ok row with a warn — it must not simply
// remove it.
//
// Removal is what happens for free: the two rep.ok rows are guarded by
// EnforcesUpstreamPrivacy, which the opt-out flips, so without an added warn the
// section goes SILENT about a knob that is on. An operator running doctor after
// releasing the pin would see a config section with nothing at all to say about
// upstream privacy — indistinguishable from a node that never had a pin to
// release, which is the one reading that must not be available.
func TestCheckAllowedUpstreamRetention(t *testing.T) {
	rowsFor := func(mutate func(*config.Config)) *doctorReport {
		cfg := &config.Config{}
		cfg.LLM.Provider = "openai_passthrough"
		cfg.LLM.OpenAI.BaseURL = "https://openrouter.ai/api/v1"
		mutate(cfg)
		rep := &doctorReport{}
		checkRuntimePosture(rep, cfg)
		return rep
	}

	t.Run("text route: ok becomes warn", func(t *testing.T) {
		rep := rowsFor(func(c *config.Config) { c.LLM.AllowUpstreamRetention = true })

		if _, ok := findRow(rep, "OpenRouter zero-data-retention enforced"); ok {
			t.Error("the enforced row survived the opt-out — doctor claims a pin the node no longer sends")
		}
		row, ok := findRow(rep, "llm.allow_upstream_retention releases the OpenRouter privacy pin")
		if !ok {
			t.Fatalf("no opt-out row: %+v", configChecks(rep))
		}
		if row.Status != statusWarn {
			t.Errorf("status = %v, want warn", row.Status)
		}
		// The TRAINING half, pinned literally. `allow_upstream_retention` reads
		// as "ZDR off", and an operator who stops there misses that
		// data_collection: deny went with it — re-enabling OpenRouter's free
		// endpoints that train on request data, a separate control that ships
		// permissive. That sentence is one copy-edit from vanishing and nothing
		// else in the suite would notice.
		if !strings.Contains(row.Hint, "TRAIN") {
			t.Errorf("hint does not mention training, so the second half of what this knob does is unstated: %q", row.Hint)
		}
	})

	t.Run("image route is reported independently", func(t *testing.T) {
		rep := rowsFor(func(c *config.Config) {
			c.ImageLLM.Provider = "openai_passthrough"
			c.ImageLLM.OpenAI.BaseURL = "https://openrouter.ai/api/v1"
			c.ImageLLM.AllowUpstreamRetention = true
		})
		// The text route did NOT opt out, so its enforced row must survive.
		if _, ok := findExactRow(rep, "OpenRouter zero-data-retention enforced on the text route"); !ok {
			t.Errorf("the image route's opt-out silenced the text route's row: %+v", configChecks(rep))
		}
		if _, ok := findRow(rep, "image_llm.allow_upstream_retention releases"); !ok {
			t.Errorf("no image opt-out row: %+v", configChecks(rep))
		}
		if _, ok := findRow(rep, "llm.allow_upstream_retention releases the OpenRouter privacy pin on the text"); ok {
			t.Error("a text opt-out row appeared for an image-only opt-out")
		}
	})

	// A flag with nothing to release gets the other warning. Same shape as
	// checkDeclaredRetention's "has no effect here", and the same cause: a
	// base_url the config no longer points at. Silence would read as "it worked".
	t.Run("set but inert", func(t *testing.T) {
		for name, mutate := range map[string]func(*config.Config){
			"non-OpenRouter base_url": func(c *config.Config) {
				c.LLM.OpenAI.BaseURL = "https://api.openai.com/v1"
				c.LLM.AllowUpstreamRetention = true
			},
			"provider never uses the openai block": func(c *config.Config) {
				c.LLM.Provider = "local"
				c.LLM.AllowUpstreamRetention = true
			},
		} {
			t.Run(name, func(t *testing.T) {
				rep := rowsFor(mutate)
				row, ok := findRow(rep, "llm.allow_upstream_retention has no effect here")
				if !ok {
					t.Fatalf("no inert row: %+v", configChecks(rep))
				}
				if row.Status != statusWarn {
					t.Errorf("status = %v, want warn", row.Status)
				}
				if _, ok := findRow(rep, "releases the OpenRouter privacy pin"); ok {
					t.Error("an inert flag was reported as a live weakening")
				}
			})
		}
	})

	// Unset means no rows at all, in either direction. Without this the two
	// warnings above are satisfied by an implementation that emits them
	// unconditionally, which would tell every operator their pin was released.
	t.Run("unset produces neither row", func(t *testing.T) {
		rep := rowsFor(func(*config.Config) {})
		for _, unwanted := range []string{"allow_upstream_retention has no effect", "releases the OpenRouter privacy pin"} {
			if _, ok := findRow(rep, unwanted); ok {
				t.Errorf("unexpected %q row on a config that never set the flag", unwanted)
			}
		}
		if _, ok := findExactRow(rep, "OpenRouter zero-data-retention enforced on the text route"); !ok {
			t.Error("the enforced row is missing from a config that did not opt out")
		}
	})
}

// findExactRow matches the whole label. `findRow` is Contains, and these two
// labels sit in a prefix relationship where that cannot tell them apart.
func findExactRow(rep *doctorReport, label string) (check, bool) {
	for _, c := range configChecks(rep) {
		if c.Label == label {
			return c, true
		}
	}
	return check{}, false
}

// What doctor's probe carries about the privacy pin.
//
// Asserted on the Target rather than on an outbound body because checkBackend
// builds its own probe client — nothing outside can install a transport — and
// every checkBackend fixture in this file points at 127.0.0.1 or a closed port,
// where no request leaves and the dialect infers generic regardless. This is the
// closest observable point to the wire, and without it the flag is deletable and
// hardcodable in both directions with the module green.
//
// The base_url has to be a REAL OpenRouter URL: PermitsUpstreamRetention ANDs in
// the dialect, so on any httptest address every row would read false and the
// table would pass against a Target that carried nothing.
func TestDoctorProbeTarget_CarriesTheOperatorsPrivacyPosture(t *testing.T) {
	build := func(mutate func(*config.Config)) *config.Config {
		c := &config.Config{}
		c.LLM.Provider = "openai_passthrough"
		c.LLM.OpenAI.BaseURL = "https://openrouter.ai/api/v1"
		mutate(c)
		return c
	}

	t.Run("enforcing by default", func(t *testing.T) {
		tg := doctorProbeTarget(build(func(*config.Config) {}), "https://openrouter.ai/api/v1", "k")
		if tg.AllowUpstreamRetention {
			t.Error("doctor would probe an enforcing node's upstream with no constraint — an unconstrained prompt-shaped body to the third party the operator pinned")
		}
	})

	t.Run("released when the operator released it", func(t *testing.T) {
		cfg := build(func(c *config.Config) { c.LLM.AllowUpstreamRetention = true })
		tg := doctorProbeTarget(cfg, "https://openrouter.ai/api/v1", "k")
		if !tg.AllowUpstreamRetention {
			t.Error("doctor would probe under a pin this node no longer sends, reporting models unroutable that the opt-out exists to serve")
		}
	})

	// The predicate, not the raw field. A stale flag on a route that never posts
	// to llm.openai is inert for the daemon, so it must be inert here too.
	t.Run("a stale flag off the openai block is inert", func(t *testing.T) {
		cfg := build(func(c *config.Config) {
			c.LLM.Provider = "local"
			c.LLM.AllowUpstreamRetention = true
		})
		if doctorProbeTarget(cfg, "https://openrouter.ai/api/v1", "k").AllowUpstreamRetention {
			t.Error("doctor read the raw field where the daemon reads the predicate")
		}
	})

	// The other two fields, so a rewrite of this helper cannot quietly drop them
	// — a Target with no base_url probes nothing and a missing key draws a 401
	// that means nothing, and both would surface as unrelated doctor failures.
	t.Run("carries the base_url and key it was given", func(t *testing.T) {
		tg := doctorProbeTarget(build(func(*config.Config) {}), "https://example.test/v1", "sk-x")
		if tg.BaseURL != "https://example.test/v1" || tg.APIKey != "sk-x" {
			t.Errorf("Target = %+v, want the base_url and api_key passed in", tg)
		}
	})
}

// The two probe CALL SITES must actually use the helpers above.
//
// A helper nothing is proven to call is dead code with a test attached. Both of
// these were exactly that: `doctorProbeTarget` and `priorAllowsUpstreamRetention`
// each had their own passing test while the line that invokes them could be
// replaced by a bare `probe.Target{BaseURL: base, APIKey: apiKey}` — dropping the
// operator's posture entirely, with the whole module green. That is a real
// outcome in both directions, and the direction that bites is the same one:
// probing an OpenRouter upstream WITH a pin the operator released reports every
// `:free` model unroutable in precisely the configuration the opt-out exists to
// serve, so doctor tells them to remove models that work and `init --from`
// silently drops them from the regenerated catalog.
//
// Asserted on the Target handed to the injected probe, which is the last point
// before it leaves this package.
func TestProbeCallSites_CarryTheOperatorsPrivacyPosture(t *testing.T) {
	openRouterCfg := func(allow bool) *config.Config {
		c := &config.Config{}
		c.LLM.Provider = "openai_passthrough"
		c.LLM.OpenAI.BaseURL = "https://openrouter.ai/api/v1"
		c.LLM.AllowUpstreamRetention = allow
		c.Zs.Models = map[string]config.ModelConfig{"m": {}}
		return c
	}

	// capture returns a probe stub that records the Target and then fails the
	// interrogation, so neither caller proceeds into the rest of its work.
	capture := func(got *probe.Target) interrogateFn {
		return func(_ context.Context, tg probe.Target, _ probe.Options, _ *slog.Logger) (*probe.Report, error) {
			*got = tg
			return nil, errors.New("stubbed probe")
		}
	}

	for _, allow := range []bool{false, true} {
		t.Run("doctor/allow="+describeBoolStr(allow), func(t *testing.T) {
			cfg := openRouterCfg(allow)
			var got probe.Target
			checkBackendWith(context.Background(), &doctorReport{}, cfg,
				doctorFlags{baseURL: "https://openrouter.ai/api/v1", offline: true, assumeYes: true},
				probe.ModePassive, nil,
				newPrompter(strings.NewReader(""), io.Discard, false, true),
				corpusClient(`{"data":[]}`), capture(&got))

			if got.BaseURL == "" {
				t.Fatal("the probe was never called; this test observed nothing")
			}
			if want := cfg.LLM.PermitsUpstreamRetention(); got.AllowUpstreamRetention != want {
				t.Errorf("doctor probed with AllowUpstreamRetention = %v, want %v — checkBackend is not using doctorProbeTarget", got.AllowUpstreamRetention, want)
			}
		})

		t.Run("init/allow="+describeBoolStr(allow), func(t *testing.T) {
			prior := openRouterCfg(allow)
			var got probe.Target
			_, _ = interrogateWith(context.Background(),
				initFlags{baseURL: "https://openrouter.ai/api/v1", offline: true, assumeYes: true},
				newPrompter(strings.NewReader(""), io.Discard, false, true),
				&configPlan{}, probe.ModePassive, prior, nil, capture(&got))

			if got.BaseURL == "" {
				t.Fatal("the probe was never called; this test observed nothing")
			}
			if want := priorAllowsUpstreamRetention(prior); got.AllowUpstreamRetention != want {
				t.Errorf("init probed with AllowUpstreamRetention = %v, want %v — interrogate is not threading priorAllowsUpstreamRetention", got.AllowUpstreamRetention, want)
			}
		})
	}

	// A fresh init (nil prior) enforces. This is the case with no config to
	// speak for the operator, and it is also the one the zero value would
	// satisfy by accident — so it is asserted through the real call site rather
	// than left to the helper's own test.
	t.Run("init/no --from enforces", func(t *testing.T) {
		var got probe.Target
		_, _ = interrogateWith(context.Background(),
			initFlags{baseURL: "https://openrouter.ai/api/v1", offline: true, assumeYes: true},
			newPrompter(strings.NewReader(""), io.Discard, false, true),
			&configPlan{}, probe.ModePassive, nil, nil, capture(&got))

		if got.BaseURL == "" {
			t.Fatal("the probe was never called; this test observed nothing")
		}
		if got.AllowUpstreamRetention {
			t.Error("a fresh init probed OpenRouter with the privacy pin released")
		}
	})
}

func describeBoolStr(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

// What the init wizard's probe does about the privacy pin.
//
// The nil case is the one that needs stating, because it is the answer this
// function exists to give rather than a consequence of the zero value: a fresh
// `zs-node init` has no config, so nobody has authorised releasing the pin, and
// the probe must send its prompt-shaped bodies to OpenRouter under it. A
// `return true` here interrogates a third party unconstrained on a run that by
// definition has no operator config behind it.
//
// Both non-nil cases matter too: `return false` is equally invisible without
// them, and it makes `--from` re-probe an opted-out operator's backend under a
// constraint their node has stopped sending — reporting models unroutable that
// the opt-out exists to serve.
func TestPriorAllowsUpstreamRetention(t *testing.T) {
	openRouter := func(allow bool) *config.Config {
		c := &config.Config{}
		c.LLM.Provider = "openai_passthrough"
		c.LLM.OpenAI.BaseURL = "https://openrouter.ai/api/v1"
		c.LLM.AllowUpstreamRetention = allow
		return c
	}

	if priorAllowsUpstreamRetention(nil) {
		t.Error("a fresh init with no --from probes with the pin released; nothing in a nil config authorises that")
	}
	if priorAllowsUpstreamRetention(openRouter(false)) {
		t.Error("an enforcing config was read as opted out")
	}
	if !priorAllowsUpstreamRetention(openRouter(true)) {
		t.Error("an opted-out config was probed under a pin its node no longer sends")
	}

	// A flag on a route that never reaches the openai block is inert, and the
	// probe must agree with the daemon about that rather than reading the raw
	// field. Without this row, `prior.LLM.AllowUpstreamRetention` satisfies
	// every case above while diverging from what the node actually does.
	inert := openRouter(true)
	inert.LLM.Provider = "local"
	if priorAllowsUpstreamRetention(inert) {
		t.Error("a stale flag on a provider that never posts to llm.openai was treated as live")
	}
}

// The doctor's verdicts must mirror the daemon's exactly. A doctor that passed
// where the daemon fails is worse than no check: an operator reads it as
// clearance and meets an exit code on the next restart.
func TestCheckZDRCoverage_MirrorsTheDaemonVerdicts(t *testing.T) {
	cfg := &config.Config{}
	cfg.LLM.Provider = "openai_passthrough"
	cfg.LLM.OpenAI.BaseURL = "https://openrouter.ai/api/v1"
	cfg.Zs.Models = map[string]config.ModelConfig{"m": {}}

	run := func(check func(context.Context, []string) error) *doctorReport {
		rep := &doctorReport{}
		checkZDRCoverageWith(context.Background(), rep, cfg, check)
		return rep
	}

	t.Run("covered is ok", func(t *testing.T) {
		rep := run(func(context.Context, []string) error { return nil })
		row, ok := findRowIn(rep, secBackend, "every text model has an OpenRouter ZDR endpoint")
		if !ok {
			t.Fatalf("no row: %+v", rep.Sections)
		}
		if row.Status != statusOK {
			t.Errorf("status = %v, want ok", row.Status)
		}
	})

	// The opt-out removes the check entirely, and the mirror obligation is what
	// makes that mandatory rather than merely tidy: the daemon stops running
	// this check (zdrCoverageRoutes drops the route), so a doctor that kept
	// FAILING would tell an operator their node will refuse to start when it
	// starts fine. Doctor must not be stricter than the daemon any more than it
	// may be laxer.
	//
	// The check function fails the test if called — the row is not merely
	// absent from the output, the network call never happens, which is the
	// difference between "not reported" and "not performed".
	// BOTH routes, because the two rows are separate entries in the same table
	// and the guard on each is its own expression. With the text row alone
	// pinned, the image row could go on reading the URL-level predicate — and
	// doctor would then FAIL "the node will REFUSE TO START" on an image route
	// that zdrCoverageRoutes correctly drops and the daemon starts fine on,
	// sending the operator to remove a model that works. That is the same
	// doctor-vs-daemon divergence in the opposite direction from the one this
	// test function is named for, and just as wrong.
	//
	// The check function fails the test if called: the row being absent from the
	// output is a weaker claim than the network call never happening.
	t.Run("the opt-out removes the check, matching the daemon", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			mutate func(*config.Config)
		}{
			{"text", func(c *config.Config) { c.LLM.AllowUpstreamRetention = true }},
			{"image", func(c *config.Config) {
				c.ImageLLM.Provider = config.ImageBackendOpenAIPassthrough
				c.ImageLLM.OpenAI.BaseURL = "https://openrouter.ai/api/v1"
				c.ImageLLM.AllowUpstreamRetention = true
				c.Zs.Models["pic"] = config.ModelConfig{
					Image: &config.ImageConfig{Backend: config.ImageBackendOpenAIPassthrough},
				}
			}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				optedOut := &config.Config{}
				optedOut.LLM.Provider = "openai_passthrough"
				optedOut.LLM.OpenAI.BaseURL = "https://openrouter.ai/api/v1"
				optedOut.Zs.Models = map[string]config.ModelConfig{"m": {}}
				tc.mutate(optedOut)

				// Precondition: the route under test really is opted out, and
				// really would have produced a row otherwise. Without it a typo
				// in the fixture turns the assertion into a test of nothing.
				enforced := optedOut.LLM.EnforcesUpstreamPrivacy() || optedOut.ImageLLM.EnforcesUpstreamPrivacy()
				if tc.name == "image" && optedOut.ImageLLM.PermitsUpstreamRetention() == false {
					t.Fatal("precondition: the image route was supposed to be opted out")
				}
				if tc.name == "text" && enforced {
					t.Fatal("precondition: the text route was supposed to be opted out")
				}

				rep := &doctorReport{}
				checkZDRCoverageWith(context.Background(), rep, optedOut, func(_ context.Context, models []string) error {
					// Only the OPTED-OUT route must be skipped. On the image
					// case the text route is still enforcing and legitimately
					// runs, so this fails only on the route under test.
					for _, m := range models {
						if (tc.name == "image" && m == "pic") || (tc.name == "text" && m == "m") {
							t.Errorf("doctor ran the ZDR coverage check on the %s route, whose pin the operator released", tc.name)
						}
					}
					return fmt.Errorf("%w: meta/llama-guard", llm.ErrNoZDREndpoint)
				})

				label := "every " + tc.name + " model has an OpenRouter ZDR endpoint"
				if _, ok := findRowIn(rep, secBackend, label); ok {
					t.Errorf("%s coverage row survived the opt-out: %+v", tc.name, rep.Sections)
				}
			})
		}
	})

	t.Run("a definite absence FAILS, matching the daemon's exit", func(t *testing.T) {
		rep := run(func(context.Context, []string) error {
			return fmt.Errorf("%w: meta/llama-guard", llm.ErrNoZDREndpoint)
		})
		row, _ := findRowIn(rep, secBackend, "every text model has an OpenRouter ZDR endpoint")
		if row.Status != statusFail {
			t.Errorf("status = %v, want fail — the daemon refuses to start on this", row.Status)
		}
		// ASSERT THE MESSAGE, not just the verdict. The detail is err.Error(),
		// the only place the offending model id appears, and the hint is the only
		// place the operator is told the node will not start — both could be
		// blanked leaving a bare `fail` with no name and no remedy, which is the
		// failure node/AGENTS.md wrote that rule down for.
		if !strings.Contains(row.Detail, "meta/llama-guard") {
			t.Errorf("detail does not name the offending model: %q", row.Detail)
		}
		if !strings.Contains(row.Hint, "REFUSE TO START") {
			t.Errorf("hint does not tell the operator the node will not start: %q", row.Hint)
		}
	})

	t.Run("an advisory verdict only WARNS, matching the daemon's proceed", func(t *testing.T) {
		rep := run(func(context.Context, []string) error {
			return errors.New("fetch ZDR corpus: connection refused")
		})
		row, _ := findRowIn(rep, secBackend, "every text model has an OpenRouter ZDR endpoint")
		if row.Status != statusWarn {
			t.Errorf("status = %v, want warn — the daemon warns and starts on this", row.Status)
		}
		if !strings.Contains(row.Detail, "connection refused") {
			t.Errorf("detail does not carry the cause: %q", row.Detail)
		}
		if row.Hint == "" {
			t.Error("warn row has no hint; the operator is told nothing about what to do")
		}
	})

	// The doctor keeps its OWN copy of the declared-models split, and only the
	// daemon's copy is pinned as sorted. Its FAIL detail names the offending
	// models, so an unsorted list reads differently on every run and two
	// operators comparing the same failure see two different messages.
	t.Run("declared models reach the check sorted", func(t *testing.T) {
		many := &config.Config{}
		many.LLM.Provider = "openai_passthrough"
		many.LLM.OpenAI.BaseURL = "https://openrouter.ai/api/v1"
		many.Zs.Models = map[string]config.ModelConfig{"zeta": {}, "alpha": {}, "mu": {}}

		var seen []string
		checkZDRCoverageWith(context.Background(), &doctorReport{}, many,
			func(_ context.Context, models []string) error {
				seen = models
				return nil
			})
		if !sort.StringsAreSorted(seen) {
			t.Errorf("models = %v, want sorted", seen)
		}
	})

	// The doctor builds its own context.WithTimeout, and every case above drives
	// it through a closure that ignores the context — so swapping the budget for
	// a literal nanosecond is invisible here and, in production, turns every
	// operator's ZDR row into a permanent "coverage is unknown" WARN while this
	// suite stays green. The twin of TestCheckZDRRoutes_HandsTheCheckTheSharedBudget.
	t.Run("the check is handed the shared budget", func(t *testing.T) {
		var budget time.Duration
		rep := &doctorReport{}
		checkZDRCoverageWith(context.Background(), rep, cfg, func(ctx context.Context, _ []string) error {
			// A cancelled context keeps its deadline, so the deadline check
			// alone cannot see a `cancel()` hoisted above the call — which makes
			// every fetch fail instantly and the row permanently "unknown".
			if err := ctx.Err(); err != nil {
				t.Fatalf("the check was handed an already-cancelled context: %v", err)
			}
			dl, ok := ctx.Deadline()
			if !ok {
				t.Fatal("the check was handed a context with no deadline")
			}
			budget = time.Until(dl)
			return nil
		})
		if budget < llm.ZDRCoverageTimeout-time.Second || budget > llm.ZDRCoverageTimeout {
			t.Errorf("check budget = %s, want ~%s (llm.ZDRCoverageTimeout)", budget, llm.ZDRCoverageTimeout)
		}
	})

	t.Run("no row for a non-enforcing upstream", func(t *testing.T) {
		other := &config.Config{}
		other.LLM.Provider = "openai_passthrough"
		other.LLM.OpenAI.BaseURL = "https://api.openai.com/v1"
		other.Zs.Models = map[string]config.ModelConfig{"m": {}}
		rep := &doctorReport{}
		called := false
		checkZDRCoverageWith(context.Background(), rep, other, func(context.Context, []string) error {
			called = true
			return nil
		})
		if called {
			t.Error("the coverage check ran against an upstream that does not enforce")
		}
	})

	// The image row shares the loop body with the text row, so statement
	// coverage reports it as exercised while it never actually runs — and its
	// gate and its model list could both be swapped for the text route's with
	// every case above still green. The daemon's twin
	// (TestZDRCoverageRoutes_OnlyEnforcedUpstreams) has this; the doctor did not.
	t.Run("the image row checks the image upstream against the image catalog", func(t *testing.T) {
		split := &config.Config{}
		split.LLM.Provider = "openai_passthrough"
		split.LLM.OpenAI.BaseURL = "https://api.openai.com/v1"
		split.ImageLLM.Provider = "openai_passthrough"
		split.ImageLLM.OpenAI.BaseURL = "https://openrouter.ai/api/v1"
		split.Zs.Models = map[string]config.ModelConfig{
			"chat": {},
			"pic":  {Image: &config.ImageConfig{Backend: config.ImageBackendOpenAIPassthrough}},
		}

		var seen [][]string
		rep := &doctorReport{}
		checkZDRCoverageWith(context.Background(), rep, split, func(_ context.Context, models []string) error {
			seen = append(seen, models)
			return nil
		})

		if len(seen) != 1 {
			t.Fatalf("check ran %d times, want 1 (the image route alone)", len(seen))
		}
		if len(seen[0]) != 1 || seen[0][0] != "pic" {
			t.Errorf("checked models = %v, want [pic] — the text catalog must not reach an upstream that never sees it", seen[0])
		}
		// The doctor keeps its OWN copy of the text filter (declaredTextModelIDs),
		// and only the daemon's copy is pinned against dropping the image guard.
		// With both routes enforcing, an unguarded text filter sends an image id
		// to the text corpus and FAILs a model that is fine.
		var both [][]string
		bothCfg := &config.Config{}
		bothCfg.LLM.Provider = "openai_passthrough"
		bothCfg.LLM.OpenAI.BaseURL = "https://openrouter.ai/api/v1"
		bothCfg.ImageLLM.Provider = config.ImageBackendOpenAIPassthrough
		bothCfg.ImageLLM.OpenAI.BaseURL = "https://openrouter.ai/api/v1"
		bothCfg.Zs.Models = split.Zs.Models
		checkZDRCoverageWith(context.Background(), &doctorReport{}, bothCfg,
			func(_ context.Context, models []string) error {
				both = append(both, models)
				return nil
			})
		if len(both) != 2 {
			t.Fatalf("want both routes checked, got %v", both)
		}
		if len(both[0]) != 1 || both[0][0] != "chat" {
			t.Errorf("text route models = %v, want [chat]", both[0])
		}
		if len(both[1]) != 1 || both[1][0] != "pic" {
			t.Errorf("image route models = %v, want [pic]", both[1])
		}
		if _, ok := findRowIn(rep, secBackend, "every image model has an OpenRouter ZDR endpoint"); !ok {
			t.Errorf("no image row: %+v", rep.Sections)
		}
		if _, ok := findRowIn(rep, secBackend, "every text model has an OpenRouter ZDR endpoint"); ok {
			t.Error("a text row appeared for a non-enforcing text upstream")
		}
	})

	// An enforcing upstream with nothing declared has nothing to vouch for, so
	// an "ok — every model is covered" row there is vacuously true. Dropping the
	// length guard makes exactly that row appear.
	t.Run("no row when the enforcing upstream has no declared models", func(t *testing.T) {
		empty := &config.Config{}
		empty.LLM.Provider = "openai_passthrough"
		empty.LLM.OpenAI.BaseURL = "https://openrouter.ai/api/v1"

		rep := &doctorReport{}
		called := false
		checkZDRCoverageWith(context.Background(), rep, empty, func(context.Context, []string) error {
			called = true
			return nil
		})
		if called {
			t.Error("the coverage check ran with no declared models")
		}
		if _, ok := findRowIn(rep, secBackend, "OpenRouter ZDR endpoint"); ok {
			t.Errorf("a vacuous coverage row was emitted: %+v", rep.Sections)
		}
	})
}

// checkZDRCoverage is the seam checkBackend calls, and its closure — the one
// line that reaches llm.VerifyOpenRouterZDRCoverage — is invisible to the
// injected-check suite above, which supplies its own.
//
// Hermetic, against a canned corpus, and asserting the FATAL verdict
// specifically. An earlier version of this ran against the live public URL and
// accepted fail-or-warn, which every stubbed closure satisfies: a gutted
// `return errors.New(...)` lands on warn, and offline the real check does too.
func TestCheckZDRCoverage_JoinsTheRealCheck(t *testing.T) {
	cfg := &config.Config{}
	cfg.LLM.Provider = "openai_passthrough"
	cfg.LLM.OpenAI.BaseURL = "https://api.openai.com/v1"
	cfg.Zs.Models = map[string]config.ModelConfig{"m": {}}

	rep := &doctorReport{}
	checkZDRCoverage(context.Background(), rep, cfg, corpusClient(`{"data":[]}`))
	if _, ok := findRowIn(rep, secBackend, "OpenRouter ZDR endpoint"); ok {
		t.Errorf("row emitted for a non-enforcing upstream: %+v", rep.Sections)
	}

	// An enforcing upstream whose model is absent from a cleanly-read corpus is
	// the FATAL verdict, and only the real check can produce it — a closure that
	// returns nil lands on ok, and one that returns any other error lands on warn.
	live := &config.Config{}
	live.LLM.Provider = "openai_passthrough"
	live.LLM.OpenAI.BaseURL = "https://openrouter.ai/api/v1"
	live.Zs.Models = map[string]config.ModelConfig{"zs-not-a-real-model": {}}

	liveRep := &doctorReport{}
	client, served := countingCorpusClient(`{"data":[{"model_id":"openai/gpt-5"}]}`)
	checkZDRCoverage(context.Background(), liveRep, live, client)
	row, ok := findRowIn(liveRep, secBackend, "every text model has an OpenRouter ZDR endpoint")
	if !ok {
		t.Fatalf("no row: %+v", liveRep.Sections)
	}
	if row.Status != statusFail {
		t.Errorf("status = %v, want fail — a model absent from a cleanly-read corpus is the daemon's exit-1 verdict, and nothing but the real check produces it", row.Status)
	}
	// The injected client must be the one that answered. Dropping it for the
	// production nil produces the SAME verdict off the live corpus, because an
	// invented model id is absent there too — the status assertion alone cannot
	// tell this test from a network test.
	if *served == 0 {
		t.Error("the canned corpus was never fetched; this test went to the network")
	}
}

// The ZDR check needs no backend — it is one unauthenticated GET of a public
// document — so it must survive checkBackend's early returns. It used to sit
// after them, and an operator whose backend was unreachable silently got no ZDR
// row at all. The `defer` is what keeps that true for the next early return
// somebody adds, and nothing observed that checkBackend called it on ANY path.
func TestCheckBackend_ZDRRowSurvivesAnUnreachableBackend(t *testing.T) {
	cfg := &config.Config{}
	cfg.LLM.Provider = "openai_passthrough"
	cfg.LLM.OpenAI.BaseURL = "https://openrouter.ai/api/v1"
	cfg.Zs.Models = map[string]config.ModelConfig{"zs-not-a-real-model": {}}

	rep := &doctorReport{}
	// A base_url that cannot be probed: checkBackend takes its `err != nil`
	// early return long before it would otherwise reach the coverage check.
	f := doctorFlags{baseURL: "http://127.0.0.1:1/v1", offline: true, assumeYes: true}
	client, served := countingCorpusClient(`{"data":[{"model_id":"openai/gpt-5"}]}`)
	checkBackend(context.Background(), rep, cfg, f, probe.ModePassive, nil,
		newPrompter(strings.NewReader(""), io.Discard, false, true), client)
	if *served == 0 {
		t.Fatal("the canned corpus was never fetched; this test went to the network")
	}

	// The precondition has to assert the early return was actually TAKEN, not
	// merely that a row exists — a passing probe emits an `ok` row with the same
	// label and this test would then prove nothing about the early-return path.
	reach, ok := findRowIn(rep, secBackend, "backend reachable")
	if !ok || reach.Status != statusFail {
		t.Fatalf("precondition: the probe was expected to fail and report it: %+v", rep.Sections)
	}
	row, ok := findRowIn(rep, secBackend, "every text model has an OpenRouter ZDR endpoint")
	if !ok {
		t.Fatalf("no ZDR row after an unreachable backend: %+v", rep.Sections)
	}
	if row.Status != statusFail {
		t.Errorf("status = %v, want fail", row.Status)
	}
	// Deferred, not called in place: the godoc claims it lands at the end of the
	// section either way, and a substring search cannot tell the two apart.
	if last := lastRowIn(rep, secBackend); last.Label != row.Label {
		t.Errorf("ZDR row is not last in the section (last = %q); the check ran in place rather than deferred", last.Label)
	}
}

// An image-only node has no chat backend, so backendTarget skips the whole
// section — but it can still have an OpenRouter IMAGE route, which
// verifyZDRCoverage will refuse to boot on. The doctor must say so rather than
// passing where the daemon fails.
func TestCheckBackend_ZDRRowSurvivesAnImageOnlyNode(t *testing.T) {
	cfg := &config.Config{}
	// No llm.provider at all — this is what makes backendTarget skip.
	cfg.ImageLLM.Provider = config.ImageBackendOpenAIPassthrough
	cfg.ImageLLM.OpenAI.BaseURL = "https://openrouter.ai/api/v1"
	cfg.Zs.Models = map[string]config.ModelConfig{
		"pic": {Image: &config.ImageConfig{Backend: config.ImageBackendOpenAIPassthrough}},
	}

	rep := &doctorReport{}
	checkBackend(context.Background(), rep, cfg, doctorFlags{offline: true, assumeYes: true},
		probe.ModePassive, nil, newPrompter(strings.NewReader(""), io.Discard, false, true),
		corpusClient(`{"data":[{"model_id":"openai/gpt-5"}]}`))

	row, ok := findRowIn(rep, secBackend, "every image model has an OpenRouter ZDR endpoint")
	if !ok {
		t.Fatalf("no ZDR row for an image-only node: %+v", rep.Sections)
	}
	if row.Status != statusFail {
		t.Errorf("status = %v, want fail — the daemon refuses to boot on this config", row.Status)
	}

	// …and it has to reach the OPERATOR, not just the struct. `render` skips a
	// section marked Skipped, so this row was counted by exitCode and carried in
	// the JSON while the human saw "skipped — no llm.provider configured",
	// "1 failed", and exit 1 with no failing row on screen.
	var buf bytes.Buffer
	rep.render(&buf)
	if !strings.Contains(buf.String(), "every image model has an OpenRouter ZDR endpoint") {
		t.Errorf("the ZDR row never reached the rendered output:\n%s", buf.String())
	}
}

func lastRowIn(rep *doctorReport, sec string) check {
	for _, s := range rep.Sections {
		if s.Name != sec || len(s.Checks) == 0 {
			continue
		}
		return s.Checks[len(s.Checks)-1]
	}
	return check{}
}

// corpusClient answers the ZDR corpus GET from a canned document, so the tests
// above need no network.
func corpusClient(body string) *http.Client {
	c, _ := countingCorpusClient(body)
	return c
}

// countingCorpusClient is corpusClient plus a hit counter, and the counter is
// what makes "hermetic" checkable.
//
// Without it, dropping the injected client for the production `nil` left these
// tests PASSING while fetching openrouter.ai live: the fatal verdict they assert
// needs only a 200 corpus that lacks the model, and the real corpus genuinely
// lacks an invented model id. The assertion could not tell a canned document
// from the internet.
func countingCorpusClient(body string) (*http.Client, *int) {
	served := 0
	return &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		served++
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(strings.NewReader(body)),
		}, nil
	})}, &served
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func findRowIn(rep *doctorReport, sec, substr string) (check, bool) {
	for _, s := range rep.Sections {
		if s.Name != sec {
			continue
		}
		for _, c := range s.Checks {
			if strings.Contains(c.Label, substr) {
				return c, true
			}
		}
	}
	return check{}, false
}
