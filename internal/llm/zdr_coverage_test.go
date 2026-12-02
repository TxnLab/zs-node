/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package llm

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// corpusServer serves a canned ZDR corpus. The check fetches an absolute URL,
// so the client is redirected here by transport rather than by base URL.
func corpusClient(t *testing.T, status int, body string, hdr http.Header) *http.Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The PATH is part of the contract and nothing else pins it: the
		// transport below rewrites scheme and host, so a wrong constant would
		// still reach this handler. In production it would 404 → advisory →
		// every node boots with coverage silently unknown, forever.
		if r.URL.Path != "/api/v1/endpoints/zdr" {
			t.Errorf("corpus fetched %q, want /api/v1/endpoints/zdr", r.URL.Path)
		}
		for k, vs := range hdr {
			for _, v := range vs {
				w.Header().Add(k, v)
			}
		}
		// The corpus is public: the check must not attach the operator's key.
		if r.Header.Get("Authorization") != "" {
			t.Errorf("ZDR corpus fetch carried an Authorization header; it is an unauthenticated public document")
		}
		// The response is parsed as JSON, so asking for anything else invites a
		// content-negotiating edge to answer with something that will not parse.
		if got := r.Header.Get("Accept"); got != "application/json" {
			t.Errorf("Accept = %q, want application/json", got)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return &http.Client{Transport: rewriteTo(t, srv.URL)}
}

type rewriteTransport struct {
	t    *testing.T
	host string
}

func rewriteTo(t *testing.T, base string) http.RoundTripper {
	return &rewriteTransport{t: t, host: strings.TrimPrefix(base, "http://")}
}

func (rt *rewriteTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	// Assert the HOST the check asked for before redirecting it. Same reason as
	// the path check: rewriting is what makes the URL constant invisible, so the
	// rewriter is the only place that can still see it.
	if rt.t != nil {
		rt.t.Helper()
		if r.URL.Scheme != "https" || r.URL.Host != "openrouter.ai" {
			rt.t.Errorf("corpus fetch targeted %s://%s, want https://openrouter.ai", r.URL.Scheme, r.URL.Host)
		}
	}
	r = r.Clone(r.Context())
	r.URL.Scheme = "http"
	r.URL.Host = rt.host
	return http.DefaultTransport.RoundTrip(r)
}

const twoModelCorpus = `{"data":[
  {"model_id":"x-ai/grok-4.6","provider_name":"xAI","tag":"xai/zdr"},
  {"model_id":"openai/gpt-oss-120b","provider_name":"Groq","tag":"groq/zdr"}
]}`

func TestVerifyOpenRouterZDRCoverage(t *testing.T) {
	t.Run("every model covered", func(t *testing.T) {
		err := VerifyOpenRouterZDRCoverage(context.Background(),
			corpusClient(t, 200, twoModelCorpus, nil),
			[]string{"x-ai/grok-4.6", "openai/gpt-oss-120b"})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	// The one fatal verdict, and the message must NAME the model — the
	// operator's next action is to drop or move that specific one.
	t.Run("a missing model is fatal and named", func(t *testing.T) {
		err := VerifyOpenRouterZDRCoverage(context.Background(),
			corpusClient(t, 200, twoModelCorpus, nil),
			[]string{"x-ai/grok-4.6", "meta/llama-guard"})
		if !errors.Is(err, ErrNoZDREndpoint) {
			t.Fatalf("want ErrNoZDREndpoint, got %v", err)
		}
		if !strings.Contains(err.Error(), "meta/llama-guard") {
			t.Errorf("error does not name the uncovered model: %v", err)
		}
		if strings.Contains(err.Error(), "x-ai/grok-4.6") {
			t.Errorf("error names a model that IS covered: %v", err)
		}
	})

	// A variant suffix names the same model through a different routing
	// preference. Without the strip this reads as absent and fails a boot that
	// should succeed.
	t.Run("variant suffixes resolve to the base model", func(t *testing.T) {
		for _, id := range []string{
			"x-ai/grok-4.6:nitro",
			"x-ai/grok-4.6:floor",
			"x-ai/grok-4.6:online",
		} {
			if err := VerifyOpenRouterZDRCoverage(context.Background(),
				corpusClient(t, 200, twoModelCorpus, nil), []string{id}); err != nil {
				t.Errorf("%s: unexpected error: %v", id, err)
			}
		}
	})

	// Every advisory case. The assertion that matters in each is NOT that an
	// error came back — it is that the error is not the fatal one, because the
	// caller's branch is errors.Is(err, ErrNoZDREndpoint) and an advisory
	// verdict misclassified there takes a healthy node down.
	t.Run("an unreadable corpus is advisory, never fatal", func(t *testing.T) {
		cases := map[string]*http.Client{
			"500 from the corpus":  corpusClient(t, 500, `{"error":"nope"}`, nil),
			"corpus is not JSON":   corpusClient(t, 200, `<html>maintenance</html>`, nil),
			"corpus data is empty": corpusClient(t, 200, `{"data":[]}`, nil),
			"corpus is paginated": corpusClient(t, 200, twoModelCorpus,
				http.Header{"Link": []string{`<https://openrouter.ai/api/v1/endpoints/zdr?page=2>; rel="next"`}}),

			// RFC 8288 `rel` is case-insensitive. The lowercase case above
			// passes with or without the ToLower, so only this one can see it —
			// and it fails in the dangerous direction: a partial listing
			// mistaken for complete yields the FATAL verdict for every model
			// past the cut.
			"corpus is paginated, mixed case": corpusClient(t, 200, twoModelCorpus,
				http.Header{"Link": []string{`<https://openrouter.ai/api/v1/endpoints/zdr?page=2>; Rel="Next"`}}),

			// A non-2xx whose body DOES decode with a populated data array — a
			// gateway error page, a challenge interstitial. The 500 case above
			// serves `{"error":"nope"}`, which the empty-data guard catches
			// anyway, so it exercises the status gate only by coincidence. This
			// is the shape where the status gate is the sole thing standing
			// between a bogus document and the fatal verdict.
			"non-2xx with a plausible body": corpusClient(t, 403, twoModelCorpus, nil),

			// The gate's BOUNDARY. The cases here are 200 / 403 / 500, so
			// `>= 300` and `> 300` agree on every one of them, and 300 is the
			// single status where they differ — in the dangerous direction: a
			// `300 Multiple Choices` whose body decodes with a populated data
			// array would be trusted as a complete corpus, making every declared
			// model absent from it fatal and refusing to boot a correct node.
			"300 with a plausible body": corpusClient(t, 300, twoModelCorpus, nil),
		}
		for name, c := range cases {
			t.Run(name, func(t *testing.T) {
				// Ask about a model the corpus does NOT list, so a check that
				// wrongly trusted the partial view would return the fatal
				// verdict and this would catch it.
				err := VerifyOpenRouterZDRCoverage(context.Background(), c, []string{"meta/llama-guard"})
				if err == nil {
					t.Fatal("want an advisory error, got nil")
				}
				if errors.Is(err, ErrNoZDREndpoint) {
					t.Errorf("advisory condition returned the FATAL verdict; this would kill a healthy node: %v", err)
				}
			})
		}
	})

	// The normalizer must run on the CORPUS side too. Every fixture entry is
	// already in base form, so applying it to both sides of the membership test
	// makes the two halves agree on every tested input whether or not the corpus
	// half normalizes — and if OpenRouter ever lists a variant slug, a covered
	// model reads as uncovered and the node refuses to boot.
	t.Run("a variant slug in the corpus still covers the base model", func(t *testing.T) {
		corpus := `{"data":[{"model_id":"x-ai/grok-4.6:free","provider_name":"xAI","tag":"xai/zdr"}]}`
		if err := VerifyOpenRouterZDRCoverage(context.Background(),
			corpusClient(t, 200, corpus, nil), []string{"x-ai/grok-4.6"}); err != nil {
			t.Errorf("a variant slug in the corpus failed to cover its base model: %v", err)
		}
	})

	// The relation, not the bare word. Loosening the match to `next` would make a
	// `rel="prev"` link pointing at a page whose URL contains "next" read as a
	// continuation, and every complete corpus behind such a header degrade to
	// advisory forever — the same silent-inertness shape as a too-short timeout.
	t.Run("a Link header without rel=next is not pagination", func(t *testing.T) {
		c := corpusClient(t, 200, twoModelCorpus, http.Header{
			"Link": []string{`<https://openrouter.ai/api/v1/endpoints/next-page>; rel="prev"`},
		})
		err := VerifyOpenRouterZDRCoverage(context.Background(), c, []string{"meta/llama-guard"})
		if !errors.Is(err, ErrNoZDREndpoint) {
			t.Errorf("a complete corpus was treated as partial: %v", err)
		}
	})

	// EVERY Link header, not just the first. Multiple Link headers are ordinary
	// in RFC 8288, and every other fixture here sends exactly one — so Values and
	// Get agree on all of them. Reading only the first turns a truncated listing
	// into a "complete" one and returns the FATAL verdict for every model past
	// the cut: an exit-1 boot failure for a correctly-configured node, which is
	// the exact outcome this guard exists to prevent.
	t.Run("rel=next in a second Link header is still pagination", func(t *testing.T) {
		c := corpusClient(t, 200, twoModelCorpus, http.Header{"Link": []string{
			`<https://openrouter.ai/api/v1/endpoints/zdr?page=1>; rel="prev"`,
			`<https://openrouter.ai/api/v1/endpoints/zdr?page=3>; rel="next"`,
		}})
		err := VerifyOpenRouterZDRCoverage(context.Background(), c, []string{"meta/llama-guard"})
		if err == nil {
			t.Fatal("want an advisory error, got nil")
		}
		if errors.Is(err, ErrNoZDREndpoint) {
			t.Errorf("a paginated corpus returned the FATAL verdict; this refuses to boot a healthy node: %v", err)
		}
	})

	// A corpus entry with a blank model_id must not enter the covered set — it
	// would make a declared id that normalizes to "" read as covered, which is
	// fail-OPEN on the one verdict that is supposed to be definite.
	t.Run("a blank model_id in the corpus covers nothing", func(t *testing.T) {
		c := corpusClient(t, 200, `{"data":[{"model_id":""},{"model_id":"openai/gpt-5"}]}`, nil)
		if err := VerifyOpenRouterZDRCoverage(context.Background(), c, []string{":free"}); !errors.Is(err, ErrNoZDREndpoint) {
			t.Errorf("a blank corpus entry covered a blank model id: %v", err)
		}
	})

	// The fatal message names the offending models, and without the sort a map
	// walk upstream would order them differently on every boot.
	t.Run("the fatal verdict lists missing models in a stable order", func(t *testing.T) {
		c := corpusClient(t, 200, twoModelCorpus, nil)
		err := VerifyOpenRouterZDRCoverage(context.Background(), c, []string{"zeta/z", "alpha/a", "mu/m"})
		if !errors.Is(err, ErrNoZDREndpoint) {
			t.Fatalf("want the fatal verdict, got %v", err)
		}
		if !strings.Contains(err.Error(), "alpha/a, mu/m, zeta/z") {
			t.Errorf("missing models are not sorted: %v", err)
		}
	})

	t.Run("a transport failure is advisory", func(t *testing.T) {
		err := VerifyOpenRouterZDRCoverage(context.Background(),
			&http.Client{Transport: rewriteTo(nil, "127.0.0.1:1")}, []string{"meta/llama-guard"})
		if err == nil {
			t.Fatal("want an advisory error, got nil")
		}
		if errors.Is(err, ErrNoZDREndpoint) {
			t.Errorf("a transport failure returned the FATAL verdict: %v", err)
		}
	})

	t.Run("no declared models is a no-op", func(t *testing.T) {
		// A transport that FAILS the test if it is used, rather than a nil
		// client. With nil, deleting the short-circuit made this test build a
		// real client and perform a live GET of openrouter.ai — and pass,
		// BECAUSE that fetch succeeded. The stated invariant ("must not reach
		// the network at all") was not merely unasserted; the test satisfied
		// itself by violating it.
		client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			t.Errorf("fetched %s with nothing to check", r.URL)
			return nil, errors.New("must not reach the network")
		})}
		if err := VerifyOpenRouterZDRCoverage(context.Background(), client, nil); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})
}

// roundTripFunc adapts a func to http.RoundTripper.
type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestBaseModelID(t *testing.T) {
	for in, want := range map[string]string{
		"x-ai/grok-4.6":       "x-ai/grok-4.6",
		"x-ai/grok-4.6:free":  "x-ai/grok-4.6",
		"x-ai/grok-4.6:nitro": "x-ai/grok-4.6",
		" x-ai/grok-4.6 ":     "x-ai/grok-4.6",
		"":                    "",
		// TWO suffixes — the only input on which cutting at the first colon and
		// cutting at the last disagree. Without it the godoc's "cut at the FIRST
		// colon" is an unverified claim, and the next rewrite of this two-liner
		// silently makes every stacked variant read as absent, failing a boot
		// that should have succeeded.
		"x-ai/grok-4.6:free:nitro": "x-ai/grok-4.6",
	} {
		if got := baseModelID(in); got != want {
			t.Errorf("baseModelID(%q) = %q, want %q", in, got, want)
		}
	}
}
