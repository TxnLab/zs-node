//go:build tinfoillive

/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package upstreamattest

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestLive_TinfoilEnclaves runs AppraiseTinfoil, with the production vendor
// verifiers, over every model replica in the router's map that answers from
// here. The router is SEV-SNP today, so this is where the node's Intel path
// runs on a real Tinfoil quote. It is also a survey: the node appraises only
// the router, and the router decides which replicas see prompts, so a replica
// this policy would refuse is a fact about the hop the node cannot see.
// Keyless.
//
//	go test -tags tinfoillive -run TestLive_TinfoilEnclaves -v ./internal/upstreamattest
func TestLive_TinfoilEnclaves(t *testing.T) {
	ctx := t.Context()
	var m struct {
		Models map[string]struct {
			Repo     string              `json:"repo"`
			Project  string              `json:"project"`
			Enclaves map[string]struct{} `json:"enclaves"`
		} `json:"models"`
	}
	resp, err := http.Get("https://inference.tinfoil.sh" + TinfoilRouterMapPath)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("router map: %s", resp.Status)
	}
	if err := json.NewDecoder(resp.Body).Decode(&m); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if len(m.Models) == 0 {
		t.Fatal("router map lists no models")
	}

	// A registry-backed replica's document is endorsed by Tinfoil's config
	// registry, which AppraiseTinfoil does not read, so only the replicas
	// still released from a GitHub repository are appraised; the rest are
	// counted.
	type replica struct{ model, repo, host string }
	var all []replica
	tally := map[string]int{}
	for _, name := range slices.Sorted(maps.Keys(m.Models)) {
		e := m.Models[name]
		if e.Project != "" {
			tally["registry-backed, not appraised"] += len(e.Enclaves)
			continue
		}
		for _, host := range slices.Sorted(maps.Keys(e.Enclaves)) {
			all = append(all, replica{name, e.Repo, host})
		}
	}

	// Many replicas do not answer from outside Tinfoil's network; find the
	// ones that do in parallel rather than wait out each timeout in turn.
	up := make([]bool, len(all))
	var wg sync.WaitGroup
	for i, r := range all {
		wg.Go(func() {
			hctx, cancel := context.WithTimeout(ctx, 6*time.Second)
			defer cancel()
			req, _ := http.NewRequestWithContext(hctx, http.MethodHead, "https://"+r.host+TinfoilAttestationPath, nil)
			if resp, err := http.DefaultClient.Do(req); err == nil {
				resp.Body.Close()
				up[i] = true
			}
		})
	}
	wg.Wait()

	verifySNP, verifyTDX := NewSNPVerifier(), NewChainVerifier()
	for i, r := range all {
		if !up[i] {
			tally["unreachable"]++
			continue
		}
		t.Run(r.model+"/"+r.host, func(t *testing.T) {
			c, err := NewClient("https://"+r.host+"/v1", "")
			if err != nil {
				t.Fatal(err)
			}
			raw := make([]byte, 32)
			_, _ = rand.Read(raw)
			nonce := hex.EncodeToString(raw)
			doc, err := c.FetchTinfoilAttestation(ctx, nonce)
			if err != nil {
				t.Fatal(err)
			}
			v, err := AppraiseTinfoil(ctx, doc, nonce, TinfoilPolicy{
				ModelRepos: []string{r.repo},
				VerifySNP:  verifySNP,
				VerifyTDX:  verifyTDX,
				codeRepo:   r.repo,
			}, time.Now())
			msg := ""
			if err != nil {
				msg = err.Error()
			}
			switch {
			case err == nil:
				tally["admitted"]++
				t.Logf("admitted %s", v.RepoCommit)
			case errors.Is(err, ErrSNPCollateralUnavailable) || errors.Is(err, ErrChainUnavailable):
				tally["vendor unreachable"]++
				t.Logf("no verdict: %v", err)
			case strings.Contains(msg, "Turin"):
				tally["refused: Turin"]++
			// The reported and the launch floor read "policy minimum TCB" and
			// "policy minimum launch TCB".
			case strings.Contains(msg, "lower than the policy minimum"):
				tally["refused: below the SNP floor"]++
				t.Logf("BELOW FLOOR: %v", err)
			default:
				tally["refused: other"]++
				t.Errorf("refused: %v", err)
			}
		})
	}
	t.Logf("%d replicas: %v", len(all), tally)
	// A survey that admitted nothing measured nothing: every replica
	// unreachable, or this verifier broken.
	if tally["admitted"] == 0 {
		t.Errorf("no replica admitted, so the survey says nothing about the hop")
	}
}
