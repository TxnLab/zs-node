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
	"image/color"
	"image/gif"
	"image/jpeg"
	"image/png"
	"testing"

	prototools "github.com/TxnLab/zerosignal/go/tools"
)

// webpFixture24x13 is a 24×13 lossless WebP (cwebp -lossless). Go has no WebP
// encoder, so the bytes are pinned here; the same fixture backs the ComfyUI
// provider's inferEditSize test.
const webpFixture24x13 = "UklGRh4AAABXRUJQVlA4TBEAAAAvFwADAAfQoAY1qP+BiOh/AAA="

// encodePNG/JPEG/GIF build a solid image at the requested dimensions.
func encodeImage(t *testing.T, format string, w, h int) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	for y := range h {
		for x := range w {
			img.Set(x, y, color.RGBA{R: 10, G: 200, B: 90, A: 255})
		}
	}
	var buf bytes.Buffer
	var err error
	switch format {
	case "png":
		err = png.Encode(&buf, img)
	case "jpeg":
		err = jpeg.Encode(&buf, img, nil)
	case "gif":
		err = gif.Encode(&buf, img, nil)
	default:
		t.Fatalf("unknown format %q", format)
	}
	if err != nil {
		t.Fatalf("encode %s: %v", format, err)
	}
	return buf.Bytes()
}

// TestImageDimensions covers every format the billing path must be able to
// measure. A format the backend can emit but the pricer can't read would bill
// at the fallback size forever, so the allow-sets have to match.
func TestImageDimensions(t *testing.T) {
	for _, format := range []string{"png", "jpeg", "gif"} {
		t.Run(format, func(t *testing.T) {
			w, h, err := ImageDimensions(encodeImage(t, format, 640, 360))
			if err != nil {
				t.Fatalf("ImageDimensions: %v", err)
			}
			if w != 640 || h != 360 {
				t.Errorf("got %dx%d, want 640x360", w, h)
			}
		})
	}

	t.Run("webp", func(t *testing.T) {
		raw, err := base64.StdEncoding.DecodeString(webpFixture24x13)
		if err != nil {
			t.Fatalf("decode fixture: %v", err)
		}
		w, h, err := ImageDimensions(raw)
		if err != nil {
			t.Fatalf("ImageDimensions: %v", err)
		}
		if w != 24 || h != 13 {
			t.Errorf("got %dx%d, want 24x13", w, h)
		}
	})

	t.Run("empty", func(t *testing.T) {
		if _, _, err := ImageDimensions(nil); err == nil {
			t.Error("want an error for empty input")
		}
	})

	t.Run("undecodable", func(t *testing.T) {
		if _, _, err := ImageDimensions([]byte("not an image at all")); err == nil {
			t.Error("want an error for unrecognized bytes")
		}
	})
}

// TestMeasuredSizes pins the billing basis: the DELIVERED dimensions, clamped
// to the operator cap, with the resolved size as the only fallback.
func TestMeasuredSizes(t *testing.T) {
	b64 := func(b []byte) string { return base64.StdEncoding.EncodeToString(b) }
	att := func(s string) prototools.ImageAttachment { return prototools.ImageAttachment{B64: s} }

	t.Run("measures what arrived, not what was asked for", func(t *testing.T) {
		// The classic xAI failure: node resolved 2048², backend rendered 1024².
		got := MeasuredSizes([]prototools.ImageAttachment{
			att(b64(encodeImage(t, "png", 1024, 1024))),
		}, "2048x2048", "2048x2048")
		if len(got) != 1 || got[0] != "1024x1024" {
			t.Errorf("got %v, want [1024x1024]", got)
		}
	})

	t.Run("clamps an over-cap delivery to the cap area, keeping its shape", func(t *testing.T) {
		// xAI's 16:9 "2k" is 2816×1584 = 4.46 MP, above a 2048² (4.19 MP) cap.
		// Billing must not exceed what the reserve was sized for — but it also
		// must not price a widescreen image as though it were the square cap.
		// 2688×1536 = 4.13 MP: under the cap, still 16:9.
		got := MeasuredSizes([]prototools.ImageAttachment{
			att(b64(encodeImage(t, "png", 2816, 1584))),
		}, "2048x2048", "2048x2048")
		if len(got) != 1 || got[0] != "2688x1536" {
			t.Errorf("got %v, want [2688x1536] (shrunk to the cap's area, aspect kept)", got)
		}
		// Whatever the shape, the charge must stay within the cap.
		if got := SumImageMicroUSDC(15_000, got, ""); got > 60_000 {
			t.Errorf("charge %d exceeds the 2048²-cap charge of 60000", got)
		}
	})

	t.Run("no cap leaves the measurement alone", func(t *testing.T) {
		got := MeasuredSizes([]prototools.ImageAttachment{
			att(b64(encodeImage(t, "png", 2816, 1584))),
		}, "1024x1024", "")
		if len(got) != 1 || got[0] != "2816x1584" {
			t.Errorf("got %v, want [2816x1584]", got)
		}
	})

	t.Run("undecodable falls back to resolved, never empty", func(t *testing.T) {
		got := MeasuredSizes([]prototools.ImageAttachment{
			att("!!!not base64!!!"),
			att(b64([]byte("decodable base64, undecodable image"))),
		}, "1024x1024", "2048x2048")
		want := []string{"1024x1024", "1024x1024"}
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("got %v, want %v", got, want)
		}
	})

	t.Run("per-image, not one size for the batch", func(t *testing.T) {
		got := MeasuredSizes([]prototools.ImageAttachment{
			att(b64(encodeImage(t, "png", 512, 512))),
			att(b64(encodeImage(t, "png", 1024, 1024))),
		}, "2048x2048", "2048x2048")
		want := []string{"512x512", "1024x1024"}
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("got %v, want %v", got, want)
		}
	})

	t.Run("strips a data URL prefix", func(t *testing.T) {
		got := MeasuredSizes([]prototools.ImageAttachment{
			att("data:image/png;base64," + b64(encodeImage(t, "png", 800, 600))),
		}, "1024x1024", "")
		if len(got) != 1 || got[0] != "800x600" {
			t.Errorf("got %v, want [800x600]", got)
		}
	})
}

// TestSumImageMicroUSDC is the arithmetic that would have caught the observed
// mischarge: at image_rate $0.015 (15_000 microUSDC per 1024²-standard image),
// a 2k square is 4× and a 16:9 2k tier is not the same price as a square one.
func TestSumImageMicroUSDC(t *testing.T) {
	const rate = 15_000 // $0.015 per 1024²-standard image

	cases := []struct {
		name    string
		sizes   []string
		quality string
		want    uint64
	}{
		{"one 1024² reference image", []string{"1024x1024"}, "", 15_000},
		{"one 2048² image is 4x", []string{"2048x2048"}, "", 60_000},
		{"xAI 16:9 2k tier (2816x1584)", []string{"2816x1584"}, "", 63_809},
		{"xAI 16:9 1k tier (1280x720)", []string{"1280x720"}, "", 13_184},
		{"two 2048² images", []string{"2048x2048", "2048x2048"}, "", 120_000},
		{"mixed sizes sum per image", []string{"1024x1024", "2048x2048"}, "", 75_000},
		{"no images is free", nil, "", 0},
		{"high quality multiplies 4x", []string{"1024x1024"}, "high", 60_000},
		{"low quality is a quarter", []string{"1024x1024"}, "low", 3_750},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := SumImageMicroUSDC(rate, tc.sizes, tc.quality); got != tc.want {
				t.Errorf("SumImageMicroUSDC = %d, want %d", got, tc.want)
			}
		})
	}
}
