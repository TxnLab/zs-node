/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package imagecommon

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"image"
	"strings"

	// Decoders for the raster formats an image backend can emit. Registered for
	// image.DecodeConfig only — we never decode pixel data, just the header.
	_ "image/gif"
	_ "image/jpeg"
	_ "image/png"

	_ "golang.org/x/image/webp"

	"github.com/TxnLab/zerosignal/go/imageprice"
	prototools "github.com/TxnLab/zerosignal/go/tools"
)

// ImageDimensions peeks an encoded image's pixel dimensions via
// image.DecodeConfig — header-only, no pixel decode, so it is cheap enough for
// the billing path. PNG / JPEG / GIF / WebP are covered by the decoders blank-
// imported above; anything else (BMP, AVIF) returns the registered-format error
// and callers fall back to the resolved size.
//
// This is the single dimension-peek in the node: the ComfyUI backend's
// inferEditSize delegates here so the two can't drift on which formats they
// understand.
func ImageDimensions(b []byte) (w, h int, err error) {
	if len(b) == 0 {
		return 0, 0, fmt.Errorf("image is empty")
	}
	cfg, _, err := image.DecodeConfig(bytes.NewReader(b))
	if err != nil {
		return 0, 0, err
	}
	if cfg.Width <= 0 || cfg.Height <= 0 {
		return 0, 0, fmt.Errorf("decoded zero dimensions (%dx%d)", cfg.Width, cfg.Height)
	}
	return cfg.Width, cfg.Height, nil
}

// MeasuredSizes returns the billing size for each attachment: the DELIVERED
// "WxH" measured off the returned bytes, clamped to maxSize, with fallback to
// the resolved size when the bytes can't be decoded.
//
// Measuring rather than trusting the requested size is what keeps the price
// honest when a backend renders something other than what it was asked for.
// xAI is the worked example: its edit endpoint ignored size entirely until the
// aspect_ratio/resolution translation landed, and even now its tiers are not
// area-preserving across aspects — 16:9 at "2k" is 2816×1584 (4.46 MP), above a
// 2048² (4.19 MP) cap. So the measurement is clamped to the operator's cap
// here, explicitly, rather than being left to clip against BaseMax deep inside
// buildReceipt where it would be invisible.
//
// One entry per image, never fewer. A decode failure falls back to the resolved
// size — itself already clamped — so an unreadable-but-served image is still
// billed rather than slipping through free. maxSize == "" disables the clamp.
func MeasuredSizes(imgs []prototools.ImageAttachment, resolved, maxSize string) []string {
	out := make([]string, 0, len(imgs))
	for _, img := range imgs {
		out = append(out, measuredSize(img.B64, resolved, maxSize))
	}
	return out
}

// measuredSize is MeasuredSizes for one image. The image is never logged
// (privacy invariant): on failure the caller learns only that a fallback was
// used, via the returned value being the resolved size.
//
// Decoding streams rather than materializing the image: DecodeConfig reads only
// the header, so a 2048² PNG costs a few hundred bytes here instead of the ~4 MB
// base64.DecodeString would allocate — per image, per request, on the billing
// hot path, against the node's GOMEMLIMIT. Streaming also means trailing
// padding is never reached, so an unpadded-base64 provider still measures.
func measuredSize(b64, resolved, maxSize string) string {
	dec := base64.NewDecoder(base64.StdEncoding, strings.NewReader(StripDataURL(b64)))
	cfg, _, err := image.DecodeConfig(dec)
	if err != nil || cfg.Width <= 0 || cfg.Height <= 0 {
		return resolved
	}
	size := fmt.Sprintf("%dx%d", cfg.Width, cfg.Height)
	if maxSize != "" {
		return ClampSize(size, maxSize)
	}
	return size
}

// SumImageMicroUSDC is the charge for a set of produced images at the given
// per-1024²-standard rate: Σ over sizes of ceil(rate × Factor(size, quality)).
// Per-image ceiling then sum — the same unit imageprice.CostMicroUSDC uses for
// the n-identical-images case, so the two agree when the sizes are identical.
func SumImageMicroUSDC(rate uint64, sizes []string, quality string) uint64 {
	var total uint64
	for _, s := range sizes {
		total += imageprice.PerImageMicroUSDC(rate, s, quality)
	}
	return total
}
