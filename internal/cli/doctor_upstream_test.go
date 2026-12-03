/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/upstreamattest"
	"github.com/TxnLab/zs-node/internal/upstreamgate"
)

type fakeAppraiser struct {
	v   *upstreamattest.Verdict
	err error
}

func (f fakeAppraiser) Run(context.Context, time.Time) (*upstreamattest.Verdict, error) {
	return f.v, f.err
}

func tinfoilDoctorCfg() *config.Config {
	cfg := &config.Config{}
	cfg.LLM.OpenAI.BaseURL = "https://inference.tinfoil.sh/v1"
	cfg.TEE.UpstreamAttestation = config.TEEUpstreamAttestationConfig{
		Protocol:          config.TEEUpstreamProtocolTinfoilV3,
		RequireModelRepos: []string{"tinfoilsh/confidential-gpt-oss-120b"},
	}
	return cfg
}

func TestCheckUpstreamAttestation(t *testing.T) {
	gateOf := func(a upstreamattest.Appraiser, err error) newUpstreamGate {
		return func(*config.Config, string) (upstreamattest.Appraiser, *upstreamattest.Client, error) {
			return a, nil, err
		}
	}
	pass := &upstreamattest.Verdict{KeysetDigest: "abc", NotAfter: time.Now().Add(time.Hour), RepoCommit: "v0.0.179"}

	t.Run("no section without the block", func(t *testing.T) {
		rep := &doctorReport{}
		checkUpstreamAttestationWith(t.Context(), rep, &config.Config{}, gateOf(fakeAppraiser{v: pass}, nil))
		if len(rep.Sections) != 0 {
			t.Errorf("sections = %+v", rep.Sections)
		}
	})
	for name, tc := range map[string]struct {
		gate    newUpstreamGate
		want    status
		mention string
	}{
		"a refusal fails, as boot does":  {gate: gateOf(fakeAppraiser{err: errors.New("tinfoil repo not allowed")}, nil), want: statusFail, mention: "repo not allowed"},
		"an outage fails, as boot does":  {gate: gateOf(fakeAppraiser{err: upstreamattest.ErrUpstreamUnreachable}, nil), want: statusFail},
		"a gate that cannot be built":    {gate: gateOf(nil, errors.New("no verifier")), want: statusFail, mention: "no verifier"},
		"a pass names what it appraised": {gate: gateOf(fakeAppraiser{v: pass}, nil), want: statusOK, mention: "v0.0.179"},
	} {
		t.Run(name, func(t *testing.T) {
			rep := &doctorReport{}
			checkUpstreamAttestationWith(t.Context(), rep, tinfoilDoctorCfg(), tc.gate)
			row, ok := findRowIn(rep, secUpstream, "upstream appraisal")
			if !ok {
				t.Fatal("no row")
			}
			if row.Status != tc.want {
				t.Errorf("status = %s, want %s (%+v)", row.Status, tc.want, row)
			}
			if !strings.Contains(row.Detail, tc.mention) {
				t.Errorf("detail %q does not mention %q", row.Detail, tc.mention)
			}
		})
	}
	t.Run("a concession warns", func(t *testing.T) {
		conceded := *pass
		conceded.CarveOuts = []string{"DSTACK_ROOT_PASSWORD"}
		rep := &doctorReport{}
		checkUpstreamAttestationWith(t.Context(), rep, tinfoilDoctorCfg(), gateOf(fakeAppraiser{v: &conceded}, nil))
		row, ok := findRowIn(rep, secUpstream, "policy concession")
		if !ok || row.Status != statusWarn || row.Detail != "DSTACK_ROOT_PASSWORD" {
			t.Errorf("row = %+v, %v", row, ok)
		}
	})
	t.Run("a legacy repo label warns", func(t *testing.T) {
		legacy := *pass
		legacy.LegacyModelRepos = []string{"m: tinfoilsh/confidential-m (verified as tinfoil-inference/m)"}
		rep := &doctorReport{}
		checkUpstreamAttestationWith(t.Context(), rep, tinfoilDoctorCfg(), gateOf(fakeAppraiser{v: &legacy}, nil))
		row, ok := findRowIn(rep, secUpstream, "model enclave pin")
		if !ok || row.Status != statusWarn || row.Detail != legacy.LegacyModelRepos[0] {
			t.Errorf("row = %+v, %v", row, ok)
		}
		if row, ok := findRowIn(rep, secUpstream, "upstream appraisal"); !ok || row.Status != statusOK {
			t.Errorf("appraisal row = %+v, %v; a legacy admission still passes", row, ok)
		}
	})
	t.Run("the daemon's key, not a placeholder", func(t *testing.T) {
		cfg := tinfoilDoctorCfg()
		cfg.LLM.OpenAI.APIKey = apiKeyPlaceholder
		var got string
		checkUpstreamAttestationWith(t.Context(), &doctorReport{}, cfg, func(_ *config.Config, key string) (upstreamattest.Appraiser, *upstreamattest.Client, error) {
			got = key
			return fakeAppraiser{v: pass}, nil, nil
		})
		if got != "" {
			t.Errorf("sent the placeholder key %q", got)
		}
	})
}

// deadlineAppraiser records the deadline it was run under.
type deadlineAppraiser struct{ left *time.Duration }

func (a deadlineAppraiser) Run(ctx context.Context, _ time.Time) (*upstreamattest.Verdict, error) {
	if d, ok := ctx.Deadline(); ok {
		*a.left = time.Until(d)
	}
	return &upstreamattest.Verdict{KeysetDigest: "sha256:aa", NotAfter: time.Now().Add(time.Hour)}, nil
}

// The appraisal runs under boot's budget. runDoctor hands this section a
// context with no deadline of its own, so without one here a stalled upstream
// would hang doctor; with a longer one doctor would pass an appraisal boot
// gives up on.
func TestCheckUpstreamAttestation_RunsUnderTheBootBudget(t *testing.T) {
	var left time.Duration
	checkUpstreamAttestationWith(context.Background(), &doctorReport{}, tinfoilDoctorCfg(),
		func(*config.Config, string) (upstreamattest.Appraiser, *upstreamattest.Client, error) {
			return deadlineAppraiser{left: &left}, nil, nil
		})
	if left <= 0 || left > upstreamgate.BootBudget || left < upstreamgate.BootBudget-5*time.Second {
		t.Errorf("appraised with %s left, want boot's %s", left, upstreamgate.BootBudget)
	}
}

// runDoctor reaches the real appraisal: a router that cannot be reached is a
// failed Upstream section, as it is a refused boot. And the appraisal runs on
// boot's own budget, not on what is left of --timeout: with that spent, the
// row must still report the router, not doctor's deadline.
func TestRunDoctor_AppraisesTheUpstream(t *testing.T) {
	path := writeDoctorConfig(t, doctorFixture{
		backend: "https://127.0.0.1:1/v1",
		model:   "openai/gpt-oss-120b",
		extra: `tee:
  upstream_attestation:
    protocol: tinfoil/v3
    require_model_repos: [tinfoilsh/confidential-gpt-oss-120b]
`,
	})
	f := doctorFlagsFor(path)
	f.probeMode = "none"
	f.jsonOut = true
	f.timeout = time.Nanosecond
	r := runDoctorT(t, f)
	if r.err != nil {
		t.Fatal(r.err)
	}
	var got struct {
		Sections []struct {
			Name   string `json:"name"`
			Checks []struct {
				Label  string `json:"label"`
				Status string `json:"status"`
				Detail string `json:"detail"`
			} `json:"checks"`
		} `json:"sections"`
	}
	if err := json.Unmarshal([]byte(r.stdout), &got); err != nil {
		t.Fatalf("%v\n%s", err, r.stdout)
	}
	for _, s := range got.Sections {
		if s.Name != secUpstream {
			continue
		}
		for _, c := range s.Checks {
			if c.Label == "upstream appraisal" && c.Status == string(statusFail) {
				// An https refusal would mean NewClient refused the URL and
				// the appraisal never ran.
				if strings.Contains(c.Detail, "deadline") || strings.Contains(c.Detail, "must be https") || !strings.Contains(c.Detail, "refused") {
					t.Errorf("the row reports %q, want the router's connection refusal", c.Detail)
				}
				return
			}
		}
	}
	t.Errorf("no failed upstream appraisal row:\n%s", r.stdout)
}
