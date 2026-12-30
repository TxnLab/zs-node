/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package cli

import (
	"bytes"
	"cmp"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/TxnLab/zerosignal/go/attest"

	"github.com/TxnLab/zs-node/deploy/dstack"
	"github.com/TxnLab/zs-node/internal/releaserecord/releaserecordtest"
)

func TestWarnWithoutReleaseRecord(t *testing.T) {
	f := releaserecordtest.Load(t)
	listed := attest.TrustedNodeImages()[0]
	for _, tc := range []struct {
		name    string
		tag     string // "" for a release
		image   string
		status  int64
		records []string
		want    string // "" for silence
	}{
		{name: "a record payers accept", image: f.Image, records: []string{f.Record}},
		{name: "not approved yet", image: f.Image, want: "no signed record yet"},
		{name: "a record payers refuse", image: f.Image, records: []string{f.Unapproved}, want: "signer_mismatch"},
		{name: "GitHub is down", image: f.Image, status: 502},
		{name: "a release payers already list", image: listed},
		{name: "a prerelease", tag: "v1.2.3-rc.1", image: f.Image, want: "is a prerelease"},
		{name: "a prerelease payers already list", tag: "v1.2.3-rc.1", image: listed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var gh releaserecordtest.GitHub
			gh.Status.Store(tc.status)
			gh.Serve(tc.records...)
			var out bytes.Buffer
			warnWithoutReleaseRecord(&out, gh.Start(t, f.Policy), cmp.Or(tc.tag, "v1.2.3"), tc.image)
			if tc.want == "" && out.Len() != 0 {
				t.Errorf("printed:\n%s", out.String())
			}
			if !strings.Contains(out.String(), tc.want) {
				t.Errorf("printed %q, want %q", out.String(), tc.want)
			}
		})
	}
}

// The release an operator resolves by tag is the one whose record is missing
// just after it is published, so that path must be the one that warns.
func TestResolveComposeImage_WarnsWithoutARecord(t *testing.T) {
	const index = `{"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[]}`
	prev := http.DefaultClient
	t.Cleanup(func() { http.DefaultClient = prev })
	http.DefaultClient = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		// The client has no timeout of its own, so a host that never answers
		// would hang the command.
		if _, bounded := r.Context().Deadline(); !bounded {
			t.Errorf("the request to %s has no deadline", r.URL.Host)
		}
		w := httptest.NewRecorder()
		switch {
		case r.URL.Host == "ghcr.io" && strings.HasPrefix(r.URL.Path, "/token"):
			_, _ = w.WriteString(`{"token":"t"}`)
		case r.URL.Host == "ghcr.io":
			w.Header().Set("Content-Type", "application/vnd.oci.image.index.v1+json")
			_, _ = w.WriteString(index)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
		return w.Result(), nil
	})}
	var ref string
	var err error
	out := captureStderr(t, func() { ref, err = resolveComposeImage("", "v99.0.0") })
	if want := dstack.ImageRepository + "@" + bodyDigest(index); err != nil || ref != want {
		t.Fatalf("got %q, %v; want %q", ref, err, want)
	}
	if !strings.Contains(out, "no signed record yet") {
		t.Errorf("no warning:\n%s", out)
	}
}

const testImageRef = dstack.ImageRepository +
	"@sha256:e9b6c927265197ce8bcd9234d852ab2d4ad8f2166434487835260cc7a519baaf"

// writeCompose puts an emitted compose in a temp dir and returns its path.
func writeCompose(t *testing.T, transform func(string) string) string {
	t.Helper()
	doc, err := dstack.WithImage(testImageRef)
	if err != nil {
		t.Fatalf("WithImage: %v", err)
	}
	if transform != nil {
		doc = transform(doc)
	}
	path := filepath.Join(t.TempDir(), defaultComposePath)
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	return path
}

// mutateLeadingComment changes one character in the compose's leading comment
// block — the plainest edit outside both lifted spans.
//
// DERIVED from the file, never matched against a literal. The three tests that
// needed this edit each substituted one specific comment (`# Never a tag.`),
// and when that line was edited out of docker-compose.yaml.example they went
// red together. The loud failure was correct — a silent pass would have left
// the skeleton check unverified — but keying on a sentence is a standing tax
// on editing the operator documentation, for no coverage.
//
// The FIRST comment line is deliberately the one taken: it sits above
// `services:`, so it cannot fall inside the image or NODE_CONFIG_YAML spans,
// which are lifted before hashing and would make the mutation invisible.
//
// Twin of the helper in internal/tee. Two copies rather than an exported one,
// because the alternative is shipping test scaffolding from deploy/dstack —
// and neither copy can rot silently, since each fails loudly when it finds
// nothing to mutate.
func mutateLeadingComment(t *testing.T, compose string) string {
	t.Helper()
	lines := strings.Split(compose, "\n")
	for i, line := range lines {
		if !strings.HasPrefix(line, "#") || strings.TrimSpace(line) == "#" {
			continue
		}
		lines[i] = line + " ."
		return strings.Join(lines, "\n")
	}
	t.Fatal("the compose carries no leading comment to mutate")
	return ""
}

// The deploy command tee compose prints is the one operators run, so the image
// it names must be one payers accept: listed AND measured, since a listed row
// without registers is refused at the boot-chain check. The Tinfoil and xAI
// recipes depend on the CPU image. The GPU image has no measured row today, so
// its command must carry the warning, and must stop carrying it once measured.
func TestDeployStep_NamesAnImagePayersAccept(t *testing.T) {
	cpuImage, cpuInstance := deployOSImage(dstack.ShapeCPU)
	if !bootChainMeasured(cpuImage) || cpuInstance == "" {
		t.Errorf("CPU deploy command names %s on %q, which payers refuse", cpuImage, cpuInstance)
	}
	gpuImage, _ := deployOSImage(dstack.ShapeGPU)
	if !slices.ContainsFunc(attest.TrustedDstackBootChains(), func(b attest.BootChain) bool { return b.Name == gpuImage }) {
		t.Errorf("GPU deploy command names %s, which has no trusted boot-chain row", gpuImage)
	}
	for _, shape := range []dstack.Shape{dstack.ShapeCPU, dstack.ShapeGPU} {
		image, _ := deployOSImage(shape)
		step := deployStep(shape, "docker-compose.yaml")
		if !strings.Contains(step, "--image "+image) {
			t.Errorf("%s: deploy step does not carry %s:\n%s", shape.Name, image, step)
		}
		if warned := strings.Contains(step, "WARNING"); warned == bootChainMeasured(image) {
			t.Errorf("%s: warning = %v for %s, measured = %v", shape.Name, warned, image, bootChainMeasured(image))
		}
	}
	if bootChainMeasured("dstack-0.5.9") || bootChainMeasured("") {
		t.Error("an image with no trusted row reads as measured")
	}
	// The instance types are the measured shapes: RTMR0 differs by size, so
	// another size is refused like another image.
	for shape, want := range map[string]string{dstack.ShapeCPU.Name: "tdx.small", dstack.ShapeGPU.Name: "h200.small"} {
		s := dstack.ShapeCPU
		if shape == dstack.ShapeGPU.Name {
			s = dstack.ShapeGPU
		}
		if step := deployStep(s, "docker-compose.yaml"); !strings.Contains(step, "--instance-type "+want+" ") {
			t.Errorf("%s: deploy step does not name %s:\n%s", shape, want, step)
		}
	}
	// Step 2 is the deploy step, indented under its number, with step 3
	// straight after it.
	var out bytes.Buffer
	reportEmitted(&out, "docker-compose.yaml", "ghcr.io/txnlab/zs-node@sha256:00", dstack.ShapeCPU, "config.yaml")
	want := "  2. Deploy with this command, not the copy in the file's header:\n" +
		"       phala deploy --name <name> --compose docker-compose.yaml --image " + cpuImage + " \\\n" +
		"         --no-dev-os --listed --instance-type tdx.small -e <secrets file>\n" +
		"     Payers refuse other OS images"
	if !strings.Contains(out.String(), want) || !strings.Contains(out.String(), "Phala's current KMS.\n  3. Register") {
		t.Errorf("next steps do not carry the deploy step as step 2:\n%s", out.String())
	}
}

// A blank line stays blank, so the printed guidance carries no trailing
// whitespace, and the final newline is not indented.
func TestIndentLines(t *testing.T) {
	if got := indentLines("a\n\nb\n", "  "); got != "  a\n\n  b\n" {
		t.Errorf("indentLines = %q", got)
	}
}

// Each register a payer compares must be present for an image to count as
// measured: a row missing any of them is refused at the boot-chain check.
func TestMeasuredIn_NeedsEveryRegister(t *testing.T) {
	full := attest.BootChain{Name: "img", MRTD: "aa", RTMR0: []string{"bb"}, RTMR1: "cc", RTMR2: "dd"}
	if !measuredIn([]attest.BootChain{full}, "img") {
		t.Fatal("a row with every register reads as unmeasured")
	}
	for name, edit := range map[string]func(*attest.BootChain){
		"no MRTD":  func(b *attest.BootChain) { b.MRTD = "" },
		"no RTMR0": func(b *attest.BootChain) { b.RTMR0 = nil },
		"no RTMR1": func(b *attest.BootChain) { b.RTMR1 = "" },
		"no RTMR2": func(b *attest.BootChain) { b.RTMR2 = "" },
	} {
		row := full
		edit(&row)
		if measuredIn([]attest.BootChain{row}, "img") {
			t.Errorf("%s reads as measured", name)
		}
	}
	if measuredIn([]attest.BootChain{full}, "other") {
		t.Error("an image with no row reads as measured")
	}
}

// A re-run over a finished file is the path the docs send operators down
// after each config change, so it must print the deploy step too.
func TestVerifyComposeFile_PrintsTheDeployStep(t *testing.T) {
	path := writeCompose(t, nil)
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout := os.Stdout
	os.Stdout = w
	rc := verifyComposeFile(path)
	os.Stdout = stdout
	_ = w.Close()
	out, _ := io.ReadAll(r)
	if rc != 0 {
		t.Fatalf("verify = %d:\n%s", rc, out)
	}
	cpuImage, _ := deployOSImage(dstack.ShapeCPU)
	if !strings.Contains(string(out), "phala deploy --name <name> --compose "+path+" --image "+cpuImage) ||
		!strings.Contains(string(out), "--no-dev-os") {
		t.Errorf("verify does not print the deploy step:\n%s", out)
	}
}

// TestVerifyComposeFile_DiscriminatesEditedSpans is the pair that makes this
// check worth having. Asserting only that a mutated file FAILS would pass for
// an implementation that rejects everything, and the operator's own edit — the
// four identifiers inside NODE_CONFIG_YAML — is precisely what must survive.
func TestVerifyComposeFile_DiscriminatesEditedSpans(t *testing.T) {
	t.Run("untouched passes", func(t *testing.T) {
		if got := verifyComposeFile(writeCompose(t, nil)); got != 0 {
			t.Errorf("exit = %d, want 0 for an unedited emitted compose", got)
		}
	})

	t.Run("operator config edit passes", func(t *testing.T) {
		path := writeCompose(t, func(s string) string {
			s = strings.Replace(s, "operator_id: 0", "operator_id: 7", 1)
			return strings.Replace(s, "node_id: 0", "node_id: 3", 1)
		})
		if got := verifyComposeFile(path); got != 0 {
			t.Errorf("exit = %d, want 0 — filling the identifiers is the edit the "+
				"operator is INSTRUCTED to make, and it is inside the lifted span", got)
		}
	})

	t.Run("one comment character fails", func(t *testing.T) {
		path := writeCompose(t, func(s string) string {
			return mutateLeadingComment(t, s)
		})
		if got := verifyComposeFile(path); got != 1 {
			t.Errorf("exit = %d, want 1 — a comment is inside the hashed skeleton", got)
		}
	})

	t.Run("image swap passes", func(t *testing.T) {
		// The image span is lifted, so re-pinning it is legal and must not be
		// reported as tampering. Without this case the check could be keyed on
		// the whole file and still look correct.
		path := writeCompose(t, func(s string) string {
			return strings.Replace(s, testImageRef,
				dstack.ImageRepository+"@sha256:"+strings.Repeat("ab", 32), 1)
		})
		if got := verifyComposeFile(path); got != 0 {
			t.Errorf("exit = %d, want 0 — the image reference is a lifted span", got)
		}
	})
}

// TestVerifyComposeFile_UnfilledPlaceholderIsNotAPass. The zeros ref hashes to
// the right skeleton, so the digest check alone reports success on a compose
// that can never start a CVM.
func TestVerifyComposeFile_UnfilledPlaceholderIsNotAPass(t *testing.T) {
	path := filepath.Join(t.TempDir(), defaultComposePath)
	if err := os.WriteFile(path, []byte(dstack.ComposeExample), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	if got := verifyComposeFile(path); got != 1 {
		t.Errorf("exit = %d, want 1 — the all-zeros image pulls nothing", got)
	}
}

func TestVerifyComposeFile_UnreadableAndUnparseable(t *testing.T) {
	if got := verifyComposeFile(filepath.Join(t.TempDir(), "absent.yaml")); got != 1 {
		t.Errorf("exit = %d, want 1 for a missing file", got)
	}

	path := filepath.Join(t.TempDir(), defaultComposePath)
	if err := os.WriteFile(path, []byte("services:\n  zs-node:\n    ports: []\n"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	if got := verifyComposeFile(path); got != 1 {
		t.Errorf("exit = %d, want 1 for a document with no image span", got)
	}
}

func TestResolveComposeImage_ExplicitImageWins(t *testing.T) {
	// --image must resolve nothing: it is the offline path, so reaching the
	// network here would defeat the only escape from a blocked registry.
	got, err := resolveComposeImage(testImageRef, "v9.9.9")
	if err != nil {
		t.Fatalf("resolveComposeImage: %v", err)
	}
	if got != testImageRef {
		t.Errorf("ref = %q, want the --image value verbatim", got)
	}
}

// TestResolveComposeImage_RefusesAnUnpinnedImage. --image is the one path that
// bypasses registry resolution, so it is also the one that can smuggle in a
// tag — which lets the image change under an unchanged measurement, the single
// thing the whole scheme exists to prevent.
func TestResolveComposeImage_RefusesAnUnpinnedImage(t *testing.T) {
	for _, ref := range []string{
		dstack.ImageRepository + ":v0.19.0",
		dstack.ImageRepository + ":latest",
		dstack.ImageRepository,
		dstack.ImageRepository + "@sha256:notevenhex",
	} {
		_, err := resolveComposeImage(ref, "")
		if err == nil {
			t.Errorf("resolveComposeImage(%q) succeeded, want refusal", ref)
			continue
		}
		if !strings.Contains(err.Error(), "sha256") {
			t.Errorf("refusal of %q does not name the required shape: %v", ref, err)
		}
	}
}

// A foreign repository is allowed — an operator who also controls the verifier
// is a supported configuration — but it must not be silent.
func TestResolveComposeImage_ForeignRepositoryIsAllowedButWarned(t *testing.T) {
	ref := "registry.example.com/mine@sha256:" + strings.Repeat("ab", 32)
	got, err := resolveComposeImage(ref, "")
	if err != nil {
		t.Fatalf("a digest-pinned foreign image was refused: %v", err)
	}
	if got != ref {
		t.Errorf("ref = %q, want %q", got, ref)
	}
}

// TestVerifyComposeFile_ReportsAnUnpublishedImage. The skeleton is invariant
// under the image span, so the digest check PASSES on a compose pinning any
// image at all. Without a separate arm this command would print "matches the
// published release skeleton" over a node no payer will route to.
func TestVerifyComposeFile_ReportsAnUnpublishedImage(t *testing.T) {
	for _, ref := range []string{
		"registry.example.com/mine@sha256:" + strings.Repeat("ab", 32),
		dstack.ImageRepository + ":v0.19.0",
	} {
		path := writeCompose(t, func(s string) string {
			out := strings.Replace(s, testImageRef, ref, 1)
			if out == s {
				t.Fatal("fixture did not vary")
			}
			return out
		})
		if got := verifyComposeFile(path); got != 1 {
			t.Errorf("exit = %d for image %q, want 1", got, ref)
		}
	}
}

// TestResolveComposeImage_UnstampedBuildNamesTheRemedy. A source build has no
// version, and the message is the whole value of the case: an operator who
// gets a bare failure here has no way to know --version exists.
func TestResolveComposeImage_UnstampedBuildNamesTheRemedy(t *testing.T) {
	_, err := resolveComposeImage("", "")
	if err == nil {
		t.Fatal("an unstamped build resolved an image")
	}
	for _, want := range []string{"--version", "--image", "source build"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("message does not mention %q: %v", want, err)
		}
	}
}
