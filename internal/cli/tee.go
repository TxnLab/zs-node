/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package cli

import (
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"

	"github.com/TxnLab/zerosignal/go/attest"

	"github.com/TxnLab/zs-node/deploy/dstack"
	"github.com/TxnLab/zs-node/internal/build"
	"github.com/TxnLab/zs-node/internal/releaserecord"
)

// defaultComposePath is the name the deploy recipe and Phala's CLI both expect.
const defaultComposePath = "docker-compose.yaml"

// RunTEE dispatches the `zs-node tee <subcommand>` CLI.
// Returns a process exit code so the caller can pass it to os.Exit().
func RunTEE(args []string) int {
	if len(args) == 0 {
		printTEEUsage(os.Stderr)
		return 2
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "compose":
		return runTEECompose(rest)
	case "-h", "--help", "help":
		printTEEUsage(os.Stdout)
		return 0
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q\n\n", sub)
		printTEEUsage(os.Stderr)
		return 2
	}
}

func printTEEUsage(w io.Writer) {
	fmt.Fprint(w, `Usage: zs-node tee <subcommand> [flags]

Subcommands:
  compose    write the measured docker-compose for a confidential-mode deploy,
             or verify one you have already edited

Run "zs-node tee compose --help" for its flags.
`)
}

// runTEECompose emits the measured compose, or verifies an existing one.
//
// WHICH OF THE TWO IT DOES IS KEYED ON WHETHER THE TARGET EXISTS, not on a
// flag. The failure this guards against is an operator editing the four
// identifiers and, in passing, reflowing a comment — every byte of this file
// outside the two lifted spans is hashed, so that deploys cleanly, quotes
// cleanly, and is refused by every payer with nothing logged on the operator's
// side. A --check flag would be the obvious design and would be run by exactly
// the operators who did not need it. Re-running the same command before
// `phala deploy` is a gesture people already make.
func runTEECompose(args []string) int {
	fs := flag.NewFlagSet("tee compose", flag.ContinueOnError)
	var (
		out     = fs.String("o", defaultComposePath, "where to write the compose")
		image   = fs.String("image", "", "use this image reference verbatim, resolving nothing")
		version = fs.String("version", "", "resolve the digest for this release tag instead of this binary's own")
		stdout  = fs.Bool("stdout", false, "write the compose to stdout; guidance goes to stderr")
		force   = fs.Bool("force", false, "overwrite an existing file instead of verifying it")
		gpu     = fs.Bool("gpu", false, "emit the sealed_local shape: node + digest-pinned engine in one measurement")
		cfgFile = fs.String("config", "", "embed this node config (e.g. from `zs-node init --tee`) in the NODE_CONFIG_YAML block")
	)
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), `Usage: zs-node tee compose [flags]

Writes the measured docker-compose for a confidential-mode (dstack/Phala)
deploy, with the release image digest resolved for this binary's version.

Two shapes are published. The default runs inference as a supervised child
process inside the node's own image. --gpu emits the `+"`sealed_local`"+` shape:
the node, a digest-pinned inference engine, and an inert container holding
the network namespace they share — three services in one measurement, so a
payer verifies WHICH engine serves them.

If the target file already EXISTS, nothing is written: the existing file is
verified against the published release skeletons instead — it reports which
shape it matched, so --gpu is not needed to verify one. Use --force to
overwrite.

--config embeds a node config in the NODE_CONFIG_YAML block, after checking
that it loads, holds no API key, and fits the compose (port 9090 on 0.0.0.0,
the ledger on /data, a drain inside the stop grace). Into an existing file it
replaces only that block, keeping the file's image, and saves the previous
file beside it.

The file is emitted byte-for-byte except the node's image reference. Every
other byte — comments included — is inside the hashed measurement, so editing
anything outside the `+"`image:`"+` line and the `+"`NODE_CONFIG_YAML:`"+` block makes
the node unroutable. On --gpu that includes the ENGINE's image: changing it is
a release change, which is what makes the engine part of the measurement
rather than something you choose.

Flags:
`)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}

	// Verify-not-overwrite. Skipped for --stdout, which writes no file and so
	// has nothing to protect.
	if !*stdout && !*force {
		if _, err := os.Stat(*out); err == nil {
			// ...but not when the caller named an image. Re-pinning to a new
			// release is the REPEAT use of this command, and verifying instead
			// would exit 0 reporting the OLD reference "matches the published
			// release" — an answer to a question that was not asked, in the
			// one case where the caller has said explicitly which image they
			// want. Refuse rather than guess: --force overwrites, and dropping
			// the flag verifies.
			if *image != "" || *version != "" {
				instead := "To verify:  drop --image/--version"
				if *cfgFile != "" {
					instead = "To embed the config and keep the file's image:  drop --image/--version"
				}
				fmt.Fprintf(os.Stderr, "zs-node tee compose: %s already exists, so this run "+
					"would not write it — but --image/--version says you want to "+
					"change the image.\n"+
					"  To re-pin:  add --force (the current file is backed up beside it)\n"+
					"  %s\n", *out, instead)
				return 1
			}
			if *cfgFile != "" {
				return embedInComposeFile(*out, *cfgFile)
			}
			return verifyComposeFile(*out)
		}
	}

	shape := dstack.ShapeCPU
	if *gpu {
		shape = dstack.ShapeGPU
	}
	// Before the image, which may be a registry round trip.
	nodeConfig := ""
	if *cfgFile != "" {
		var err error
		if nodeConfig, err = readComposeConfig(*cfgFile, shape); err != nil {
			fmt.Fprintf(os.Stderr, "zs-node tee compose: %v\n", err)
			return 1
		}
	}

	ref, err := resolveComposeImage(*image, *version)
	if err != nil {
		fmt.Fprintf(os.Stderr, "zs-node tee compose: %v\n", err)
		return 1
	}

	// WithImage self-verifies: it re-extracts from the substituted document
	// and refuses to return anything whose skeleton digest is not the release
	// value, so nothing reaches disk that a payer would refuse. On the GPU
	// shape it substitutes the NODE's reference only — the engine's and the
	// namespace holder's are inside the hashed text, which is what makes the
	// engine part of the measurement rather than an operator's choice.
	doc, err := shape.WithImage(ref)
	if err == nil && nodeConfig != "" {
		doc, err = dstack.WithConfig(doc, nodeConfig)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "zs-node tee compose: %v\n", err)
		return 1
	}

	if *stdout {
		fmt.Print(doc)
		reportEmitted(os.Stderr, "", ref, shape, *cfgFile)
		return 0
	}

	backup, err := writeConfig(*out, []byte(doc))
	if err != nil {
		fmt.Fprintf(os.Stderr, "zs-node tee compose: %v\n", err)
		return 1
	}
	if backup != "" {
		fmt.Printf("Saved the previous file to %s\n", backup)
	}
	reportEmitted(os.Stdout, *out, ref, shape, *cfgFile)
	return 0
}

// embedInComposeFile puts nodeConfig into the NODE_CONFIG_YAML block of the
// compose at path, keeping its image. It refuses a file that matches no
// published release, since a node deployed from it would be refused whatever
// its config says.
func embedInComposeFile(path, cfgFile string) int {
	raw, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "zs-node tee compose: read %s: %v\n", path, err)
		return 1
	}
	shape, _, ok := matchReleaseShape(string(raw))
	if !ok {
		fmt.Fprintf(os.Stderr, "zs-node tee compose: %s matches no published release, so a config in it "+
			"would not make the node routable.\n"+
			"  Run `zs-node tee compose -o %s` without --config to see why, or re-emit with\n"+
			"  zs-node tee compose --force --config %s\n", path, path, cfgFile)
		return 1
	}
	nodeConfig, err := readComposeConfig(cfgFile, shape)
	if err != nil {
		fmt.Fprintf(os.Stderr, "zs-node tee compose: %v\n", err)
		return 1
	}
	doc, err := dstack.WithConfig(string(raw), nodeConfig)
	if err != nil {
		fmt.Fprintf(os.Stderr, "zs-node tee compose: %v\n", err)
		return 1
	}
	if doc == string(raw) {
		fmt.Printf("%s already carries %s.\n\n", path, cfgFile)
		return verifyComposeFile(path)
	}
	backup, err := writeConfig(path, []byte(doc))
	if err != nil {
		fmt.Fprintf(os.Stderr, "zs-node tee compose: %v\n", err)
		return 1
	}
	fmt.Printf("Put %s in the NODE_CONFIG_YAML block of %s", cfgFile, path)
	if backup != "" {
		fmt.Printf(" (the previous file is %s)", backup)
	}
	fmt.Print(".\n\n")
	return verifyComposeFile(path)
}

// matchReleaseShape is the published shape doc's skeleton matches.
func matchReleaseShape(doc string) (shape dstack.Shape, digest string, ok bool) {
	skeleton, _, err := attest.ExtractComposeSkeleton(doc)
	if err != nil {
		return dstack.Shape{}, "", false
	}
	digest = attest.ComposeSkeletonDigest(skeleton)
	for _, s := range dstack.Shapes() {
		if digest == s.ReleaseSkeletonDigest {
			return s, digest, true
		}
	}
	return dstack.Shape{}, digest, false
}

// resolveComposeImage decides which image reference the emitted compose pins.
func resolveComposeImage(image, version string) (string, error) {
	if image != "" {
		// A TAG here is the failure worth refusing outright: it lets the image
		// change under a compose_hash that did not move, which is the single
		// thing the measurement exists to prevent.
		if !dstack.IsDigestPinnedRef(image) {
			return "", fmt.Errorf("--image %q is not pinned by a full sha256 digest.\n"+
				"  A tag would let the image change under an unchanged measurement, so it is refused.\n"+
				"  Use: %s@sha256:<64 hex>", image, dstack.ImageRepository)
		}
		// The all-zeros placeholder is digest-pinned and carries the right
		// repository, so every shape check above passes it. It is also the one
		// reference guaranteed not to exist — see dstack.ZeroDigest for why it
		// is the only value the committed compose can carry. Emitting it is
		// legitimate (a template to fill in later) but is never a deployable
		// document, and the CVM's failure comes minutes later from the outside.
		if dstack.IsPlaceholderRef(image) {
			fmt.Fprintf(os.Stderr, "WARNING: --image is the unfilled all-zeros placeholder.\n"+
				"The registry has no such image, so a CVM created from this file never starts.\n"+
				"Re-run without --image to resolve the real release digest.\n\n")
		} else if !strings.HasPrefix(image, dstack.ImageRepository+"@") {
			fmt.Fprintf(os.Stderr, "WARNING: %s is not a %s reference, so it is on no payer's\n"+
				"published release list. Only do this if you also control the verifier.\n\n",
				image, dstack.ImageRepository)
		}
		return image, nil
	}

	v := version
	if v == "" {
		v = build.Version
	} else if bv := build.Version; bv != "" &&
		strings.TrimPrefix(v, "v") != strings.TrimPrefix(bv, "v") {
		// TrimPrefix on both sides because goreleaser stamps build.Version
		// v-stripped while a tag keeps the v — comparing them raw makes this
		// warn on every release build.
		// ONLY THE DIGEST COMES FROM --version; the compose bytes always come
		// from this binary's embed. So naming another release pairs THIS
		// build's skeleton with THAT build's image — two values that are each
		// individually allowlisted only if both releases share the compose
		// text, which is usual but not guaranteed. When they don't, the node
		// boots and warns that its measured compose is not the published one.
		fmt.Fprintf(os.Stderr, "WARNING: --version %s, but this binary is %s.\n"+
			"The compose text is this binary's; only the image digest comes from %s.\n"+
			"If the two releases differ outside the image line, the emitted file matches\n"+
			"neither release's skeleton. Use the %s binary to emit its own compose.\n\n",
			v, build.Version, v, v)
	}
	tag, err := releaseTag(v)
	if err != nil {
		if errors.Is(err, errUnstampedBuild) {
			return "", fmt.Errorf("this is a source build with no stamped release version, so " +
				"there is no release to resolve.\n" +
				"  Pass --version vX.Y.Z for a published release, or --image <ref> to pin one directly.")
		}
		return "", err
	}

	ctx, cancel := context.WithTimeout(context.Background(), registryTimeout)
	defer cancel()

	digest, err := resolveImageDigest(ctx, http.DefaultClient, dstack.ImageRepository, tag)
	if err != nil {
		return "", fmt.Errorf("%w\n"+
			"  To pin a digest directly instead — from any machine that can reach the registry:\n"+
			"    docker buildx imagetools inspect %s:%s --format '{{.Manifest.Digest}}'\n"+
			"  then re-run with --image %s@<that digest>",
			err, dstack.ImageRepository, tag, dstack.ImageRepository)
	}
	ref := dstack.ImageRepository + "@" + digest
	warnWithoutReleaseRecord(os.Stderr, releaserecord.GitHub(), tag, ref)
	return ref, nil
}

// warnWithoutReleaseRecord tells an operator, before they deploy ref, that
// payers may not recognize it yet. A release is published before a maintainer
// approves its record, so there is a window where the image exists and the
// record does not.
//
// Quiet when payers' own lists already name the image, and when GitHub can't be
// asked: that says nothing about the release, and the node looks again itself.
func warnWithoutReleaseRecord(w io.Writer, source releaserecord.Source, tag, ref string) {
	if slices.Contains(attest.TrustedNodeImages(), ref) {
		return
	}
	if strings.Contains(tag, "-") {
		fmt.Fprintf(w, "WARNING: %s is a prerelease, and only a release gets a signed record.\n"+
			"Payers whose software doesn't list it won't count a node running it as\n"+
			"TEE-attested. Pass --version vX.Y.Z to deploy a release.\n\n", tag)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), registryTimeout)
	defer cancel()
	_, err := source.Fetch(ctx, ref)
	var refused *attest.ReleaseRecordError
	switch {
	case errors.Is(err, releaserecord.ErrNotFound):
		fmt.Fprintf(w, "WARNING: this release has no signed record yet:\n  %s\n"+
			"Until it does, payers may not count a node running it as TEE-attested. A new\n"+
			"release gets its record when a maintainer approves it; the node finds it by\n"+
			"itself, so you can deploy now or wait and re-run this command.\n\n", ref)
	case errors.As(err, &refused):
		fmt.Fprintf(w, "WARNING: payers will refuse this release's signed record:\n  %v\n"+
			"Report this to the zs-node maintainers before deploying it.\n\n", refused)
	}
}

// verifyComposeFile reports whether an operator's edited compose still matches
// the published release skeleton.
func verifyComposeFile(path string) int {
	raw, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "zs-node tee compose: read %s: %v\n", path, err)
		return 1
	}

	_, ref, err := attest.ExtractComposeSkeleton(string(raw))
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s does not yield a compose skeleton: %v\n\n"+
			"Every payer will refuse this node. Re-emit with:\n"+
			"  zs-node tee compose --force\n", path, err)
		return 1
	}

	// The file on disk decides WHICH shape this is; the caller is not asked.
	// An operator who emitted the sealed_local shape and later re-runs the
	// command without `--gpu` is making a verification gesture, not changing
	// their mind — being told their correct compose matches nothing would send
	// them to re-emit and lose their identifiers.
	matched, got, ok := matchReleaseShape(string(raw))
	if !ok {
		fmt.Fprintf(os.Stderr, "%s does NOT match any published release.\n\n"+
			"  skeleton digest: %s\n"+
			"  published:       %s\n\n"+
			"The file was edited outside the two spans an operator may vary — the\n"+
			"`image:` line and the `NODE_CONFIG_YAML:` block body. A reflowed or\n"+
			"added COMMENT counts: every other byte is hashed into the measurement.\n"+
			"On the sealed_local shape the ENGINE's image is outside those spans\n"+
			"too — changing it is a release change, not a local edit.\n\n"+
			"A node deployed from this file starts cleanly and its quote verifies,\n"+
			"and every payer refuses it with nothing logged on your side.\n\n"+
			"See what moved (pinning this file's own image, so the only\n"+
			"difference shown is the edit rather than the image line):\n"+
			"  zs-node tee compose --stdout --image %s | diff - %s\n",
			path, got, strings.Join(dstack.ReleaseSkeletonDigests(), "\n                   "),
			ref, path)
		return 1
	}

	// Deliberately narrow wording: the skeleton is one of the TWO things a
	// payer checks, and this command cannot speak for the other. Reporting an
	// unqualified "matches the published release" here is what would let a
	// compose pinning an unpublished image read as fully verified.
	fmt.Printf("%s matches the published %s release skeleton.\n\n", path, matched.Name)
	fmt.Printf("  skeleton digest: %s\n", got)
	fmt.Printf("  image:           %s\n", ref)

	if dstack.IsPlaceholderRef(ref) {
		fmt.Printf("\nWARNING: the image is still the all-zeros placeholder. The registry has\n" +
			"no such image, so the CVM will never start. Re-emit with:\n" +
			"  zs-node tee compose --force\n")
		return 1
	}
	if !dstack.IsReleaseImageRef(ref) {
		fmt.Printf("\nWARNING: %s is not a digest-pinned %s reference, so it is on\n"+
			"no payer's published release list and this node will not be routed to.\n"+
			"Re-emit with: zs-node tee compose --force\n", ref, dstack.ImageRepository)
		return 1
	}
	fmt.Printf("\nNote: the image reference is well-formed, but only the registry can say\n" +
		"whether it is the multi-arch INDEX digest a compose must pin. A per-architecture\n" +
		"digest (what `docker inspect` reports) looks identical here and is refused by\n" +
		"every payer. `zs-node tee compose` without --image resolves the right one.\n")
	fmt.Print("\n" + deployStep(matched, path))
	return 0
}

// deployOSImage names the dstack OS image and instance type to deploy a shape
// on. The compose header carries its own copy, but that copy is inside the
// skeleton and moves only with a release, so it can name an image payers no
// longer trust; this one tracks attest.TrustedDstackBootChains.
func deployOSImage(shape dstack.Shape) (osImage, instanceType string) {
	if shape.Name == dstack.ShapeGPU.Name {
		return "dstack-nvidia-0.5.12", "h200.small"
	}
	return "dstack-0.6.5", "tdx.small"
}

// bootChainMeasured reports whether payers hold measured boot registers for
// osImage. A listed image without them is refused at the boot-chain check
// like an unlisted one, so a deploy command naming it needs a warning.
func bootChainMeasured(osImage string) bool {
	return measuredIn(attest.TrustedDstackBootChains(), osImage)
}

func measuredIn(chains []attest.BootChain, osImage string) bool {
	for _, b := range chains {
		if b.Name == osImage {
			return b.MRTD != "" && len(b.RTMR0) > 0 && b.RTMR1 != "" && b.RTMR2 != ""
		}
	}
	return false
}

// deployStep is the deploy guidance for shape, printed on every path that
// ends with a file ready to deploy: an operator who never reads it is left
// with the header's copy.
func deployStep(shape dstack.Shape, composeFile string) string {
	osImage, instance := deployOSImage(shape)
	s := fmt.Sprintf(`Deploy with this command, not the copy in the file's header:
  phala deploy --name <name> --compose %s --image %s \
    --no-dev-os --listed --instance-type %s -e <secrets file>
Payers refuse other OS images, and a root SSH key, which the CLI adds without
--no-dev-os. --listed and --name cannot change later without a new CVM and a
new URL to register. Leave out --kms: payers accept only Phala's current KMS.
`, composeFile, osImage, instance)
	if !bootChainMeasured(osImage) {
		s += fmt.Sprintf("WARNING: %s's boot registers are not yet measured, so payers refuse\nevery node on it.\n", osImage)
	}
	return s
}

// indentLines prefixes every non-empty line of s.
func indentLines(s, prefix string) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	for i, l := range lines {
		if l != "" {
			lines[i] = prefix + l
		}
	}
	return strings.Join(lines, "\n") + "\n"
}

// reportEmitted prints the post-emit guidance. It goes to the terminal and
// NEVER into the file: every byte of the compose is hashed, so a "generated
// by" banner would move the skeleton digest and de-route the operator.
func reportEmitted(w io.Writer, path, ref string, shape dstack.Shape, cfgFile string) {
	if path != "" {
		fmt.Fprintf(w, "Wrote %s\n\n", path)
	}
	fmt.Fprintf(w, "  shape:           %s\n", shape.Name)
	fmt.Fprintf(w, "  image:           %s\n", ref)
	if digest, err := shape.SkeletonDigest(); err == nil {
		fmt.Fprintf(w, "  skeleton digest: %s\n", digest)
	}
	if cfgFile != "" {
		fmt.Fprintf(w, "  config:          %s\n", cfgFile)
		fmt.Fprint(w, `
The config is in the NODE_CONFIG_YAML block, and this document is published to
every payer verbatim. Next:

  1. Put the secrets in a file for `+"`phala deploy -e`"+`, never in the compose:
       NODE_LLM_OPENAI_API_KEY=<the upstream key>
       OPERATOR_SIGNING_MNEMONIC=<the node's signing mnemonic>
  2. `+strings.TrimPrefix(indentLines(deployStep(shape, cmp.Or(path, "docker-compose.yaml")), "     "), "     ")+
			`  3. Register the node at operator.zerosignal.ai with the URL the header's
     REGISTRATION ORDER section describes. Until then the container restarts
     in a loop, which is expected.

To change the config later, edit it and re-run with --config: the block is
replaced and the image kept.
`)
		return
	}
	fmt.Fprint(w, `
Two things to fill in, both inside the `+"`NODE_CONFIG_YAML:`"+` block and both
marked EDIT ME:

  1. operator_id / node_id  from your registration at operator.zerosignal.ai
  2. models                 what this node serves, and your rates

`+"`zs-node init`"+` probes your upstream and writes that models block for you.
Both ship as placeholders that refuse to start, so neither can be missed.

Your API key and signing mnemonic are NOT edited here — they ride ${VAR}
references supplied through the deploy's -e file. This document is published
to every payer verbatim, so a key written into it is a published key.

Everything OUTSIDE that block, comments included, is hashed into the attested
measurement: change one byte of it and every payer refuses the node, silently.

Re-run this command when you are done. It verifies rather than overwrites,
and will tell you if an edit moved the digest.
`)
}
