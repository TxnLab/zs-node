/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"slices"
	"time"

	"github.com/TxnLab/zerosignal/go/attest"

	"github.com/TxnLab/zs-node/deploy/dstack"
	"github.com/TxnLab/zs-node/internal/releaserecord"
)

// runPredicate prints what release-docker.yml signs beside the image digest:
// the skeleton of every shape this tag embeds, computed the way `print` does.
func runPredicate(w io.Writer) error {
	var p struct {
		ComposeSkeletons []string `json:"compose_skeletons"`
	}
	for _, shape := range dstack.Shapes() {
		digest, err := shape.SkeletonDigest()
		if err != nil {
			return err
		}
		p.ComposeSkeletons = append(p.ComposeSkeletons, digest)
	}
	b, err := json.Marshal(p)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, "type=%s\npredicate=%s\n", attest.ReleaseRecordPredicateType, b)
	return err
}

// checkAttempts bounds how often runCheck asks. GitHub can take a moment to
// list a record it has just stored.
const checkAttempts = 6

// runCheck fetches the record the release just signed the way a node does, and
// runs a payer's check on it. A record payers refuse looks fine on GitHub, and
// the first sign of it would otherwise be every new node reading as unattested.
//
// shipped is the skeletons this release embeds. The record must name exactly
// those: without one, payers refuse the nodes on that shape, and one too many
// is a compose payers would accept that no release shipped.
func runCheck(args []string, source releaserecord.Source, shipped []string, pause time.Duration) error {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	image := fs.String("image", "", "the published image reference (ghcr.io/...@sha256:...)")
	tag := fs.String("tag", "", "the release tag, vX.Y.Z")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *tag == "" {
		return errors.New("-tag is required")
	}
	record, err := fetchSigned(source, *image, pause)
	if err != nil {
		return err
	}
	release, err := attest.VerifyReleaseRecord(record, *image, source.Policy)
	if err != nil {
		return err
	}
	if release.Tag != *tag {
		return fmt.Errorf("the record is for %s, not %s", release.Tag, *tag)
	}
	if !slices.Equal(slices.Sorted(slices.Values(release.ComposeSkeletons)), slices.Sorted(slices.Values(shipped))) {
		return fmt.Errorf("the record names compose skeletons %q, and this release ships %q", release.ComposeSkeletons, shipped)
	}
	fmt.Printf("payers accept %s (%s) on this record\n", release.Image, release.Tag)
	return nil
}

func fetchSigned(source releaserecord.Source, image string, pause time.Duration) (string, error) {
	for attempt := 1; ; attempt++ {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		record, err := source.Fetch(ctx, image)
		cancel()
		var refused *attest.ReleaseRecordError
		if err == nil || errors.As(err, &refused) || attempt == checkAttempts {
			return record, err
		}
		time.Sleep(pause)
	}
}
