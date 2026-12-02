/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

// Package imageedit implements the zs_image_edit built-in tool.
// The model calls it on /v1/responses with a base64 source image
// (typically the one a prior zs_image_generation round attached) and a
// prompt; the node dispatches into its llm.ImageProvider's ImageEdit seam
// (the same one /v1/images/edits uses), feeds the edited image back as an
// input_image content part, and surfaces it via a zs_image_edit_call
// marker.
package imageedit

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"log/slog"

	prototools "github.com/TxnLab/zerosignal/go/tools"
	"github.com/TxnLab/zs-node/internal/llm"
	"github.com/TxnLab/zs-node/internal/tools"
	"github.com/TxnLab/zs-node/internal/tools/imagecommon"
)

// Type is the hayai wire type this tool advertises.
const Type = prototools.ToolTypeImageEdit

// Config is the per-instance knob surface. Logger is the operator-side
// structured logger; nil falls back to slog.Default().
type Config struct {
	Logger *slog.Logger
}

// Tool implements tools.ImageTool for image editing.
type Tool struct {
	log *slog.Logger
}

// New returns a Tool wired with cfg, filling in defaults.
func New(cfg Config) *Tool {
	log := cfg.Logger
	if log == nil {
		log = slog.Default()
	}
	return &Tool{log: log}
}

func (t *Tool) Type() prototools.BuiltinToolType { return Type }

func (t *Tool) Definition() prototools.BuiltinToolDef {
	return prototools.BuiltinToolDef{
		Type: Type,
		Name: string(Type),
		Description: "Edit an image with a text prompt (image-to-image / inpainting). " +
			"To edit the image already in the conversation (e.g. one you just generated, or one " +
			"the user shared), just give the `prompt` and OMIT `image` — the most recent image is " +
			"used automatically. You cannot reconstruct a previous image's base64, so do not try; " +
			"omit `image` to edit it. The edited image is shown to the user automatically — you " +
			"don't need to re-share it, just respond briefly. The image model is chosen by the operator.",
		Parameters: json.RawMessage(`{
			"type":"object",
			"properties":{
				"prompt":{"type":"string","description":"How to change the image."},
				"image":{"type":"string","description":"Optional. Base64 (raw or data: URL) of the source image. OMIT this to edit the most recent image already in the conversation — that is the normal case."},
				"mask":{"type":"string","description":"Optional base64 mask marking the region to edit."},
				"n":{"type":"integer","minimum":1,"description":"How many edited variants to produce. Defaults to 1."},
				"size":{"type":"string","description":"Optional. An aspect ratio like \"16:9\", \"9:16\", \"4:3\" or \"1:1\" to reshape the result, rendered at the operator's resolution. An explicit \"WxH\" also works but is bounded by the operator's minimum and maximum, so asking for a small size will not make the image cheaper. Omit unless you specifically need a different shape."},
				"output_format":{"type":"string","enum":["png","webp","jpeg"],"description":"Optional image encoding for the result. Defaults to png. Use webp for a smaller file at similar quality."}
			},
			"required":["prompt"],
			"additionalProperties":false
		}`),
	}
}

// editArgs is the shape ExecuteImage parses from the model's arguments.
type editArgs struct {
	Prompt       string `json:"prompt"`
	Image        string `json:"image"`
	Mask         string `json:"mask,omitempty"`
	N            int    `json:"n,omitempty"`
	Size         string `json:"size,omitempty"`
	OutputFormat string `json:"output_format,omitempty"`
}

// Execute satisfies tools.Tool but is never the live path — see imagegen.
func (t *Tool) Execute(ctx context.Context, args json.RawMessage) (string, error) {
	return imagecommon.EncodeError("image editing is unavailable in this context"), nil
}

// ExecuteImage runs the edit against deps.Provider. Same contract as
// imagegen.ExecuteImage. The base64 image is never logged.
func (t *Tool) ExecuteImage(ctx context.Context, rawArgs json.RawMessage, deps tools.ImageToolDeps) (string, prototools.ToolEffect, []prototools.ImageAttachment, tools.ImageToolUsage, error) {
	var args editArgs
	if err := json.Unmarshal(rawArgs, &args); err != nil {
		s, eff := imagecommon.FailedResult(prototools.MarkerTypeImageEditCall, "invalid JSON arguments: "+err.Error())
		return s, eff, nil, tools.ImageToolUsage{}, nil
	}
	if args.Prompt == "" {
		s, eff := imagecommon.FailedResult(prototools.MarkerTypeImageEditCall, "prompt must be a non-empty string")
		return s, eff, nil, tools.ImageToolUsage{}, nil
	}
	// Resolve the source image: an explicit `image` arg wins, otherwise
	// fall back to the most recent image in the conversation (deps.SourceImage),
	// which is the normal path — the model can't reproduce a prior image's
	// base64, so it omits `image` and we edit what's already there.
	source := args.Image
	if source == "" {
		source = deps.SourceImage
	}
	if source == "" {
		s, eff := imagecommon.FailedResult(prototools.MarkerTypeImageEditCall,
			"no image to edit — generate an image first, or have the user share one, then ask for the change")
		return s, eff, nil, tools.ImageToolUsage{}, nil
	}
	n := imagecommon.ClampN(args.N, deps.MaxN)
	if n > deps.BudgetRemaining {
		s, eff := imagecommon.BudgetExhaustedResult(prototools.MarkerTypeImageEditCall, n, deps.BudgetRemaining)
		return s, eff, nil, tools.ImageToolUsage{}, nil
	}
	if deps.Provider == nil {
		s, eff := imagecommon.FailedResult(prototools.MarkerTypeImageEditCall, "image editing backend is not configured")
		return s, eff, nil, tools.ImageToolUsage{}, nil
	}

	imgBytes, err := base64.StdEncoding.DecodeString(imagecommon.StripDataURL(source))
	if err != nil {
		s, eff := imagecommon.FailedResult(prototools.MarkerTypeImageEditCall, "image is not valid base64")
		return s, eff, nil, tools.ImageToolUsage{}, nil
	}
	// Resolve the output size through the shared resolver the dedicated route
	// and the reserve also use (default-fill → ratio → floor → cap), so a
	// ticket's reserved ceiling and its rendered size can't drift. The edit tool
	// has no quality knob (always the standard tier).
	size, _ := imagecommon.EffectiveSizeQuality(args.Size, "", deps.DefaultSize, deps.MaxSize, "", "")
	editReq := llm.ImageEditRequest{
		Model:         deps.ImageModel,
		Prompt:        args.Prompt,
		N:             &n,
		Size:          size,
		Image:         imgBytes,
		ImageFilename: "image.png",
		OutputFormat:  args.OutputFormat,
	}
	if args.Mask != "" {
		maskBytes, err := base64.StdEncoding.DecodeString(imagecommon.StripDataURL(args.Mask))
		if err != nil {
			s, eff := imagecommon.FailedResult(prototools.MarkerTypeImageEditCall, "mask is not valid base64")
			return s, eff, nil, tools.ImageToolUsage{}, nil
		}
		editReq.Mask = maskBytes
		editReq.MaskFilename = "mask.png"
	}

	// Operator-side visibility (no prompt text — length only). explicit_image
	// distinguishes the model passing its own base64 from the normal
	// fallback to the latest conversation image.
	t.log.LogAttrs(ctx, slog.LevelInfo, "zs_image_edit dispatch",
		slog.String("image_model", deps.ImageModel),
		slog.Int("n", n),
		slog.String("size_requested", args.Size),
		slog.String("size", size),
		slog.Bool("explicit_image", args.Image != ""),
		slog.Bool("has_mask", args.Mask != ""),
		slog.Int("prompt_chars", len(args.Prompt)),
	)
	respBytes, err := deps.Provider.ImageEdit(ctx, editReq)
	if err != nil {
		t.log.LogAttrs(ctx, slog.LevelWarn, "zs_image_edit dispatch failed",
			slog.String("image_model", deps.ImageModel),
			slog.Int("n", n),
			slog.Any("err", err),
		)
		s, eff := imagecommon.FailedResult(prototools.MarkerTypeImageEditCall, "image edit failed")
		return s, eff, nil, tools.ImageToolUsage{}, nil
	}

	imgs, errMsg := imagecommon.DecodeImages(respBytes)
	if errMsg != "" {
		t.log.LogAttrs(ctx, slog.LevelWarn, "zs_image_edit response decode failed",
			slog.String("image_model", deps.ImageModel),
			slog.String("reason", errMsg),
		)
		s, eff := imagecommon.FailedResult(prototools.MarkerTypeImageEditCall, errMsg)
		return s, eff, nil, tools.ImageToolUsage{}, nil
	}
	// Bill the pixels actually delivered, not the ones requested. The backend
	// may render something else entirely (xAI's edit endpoint ignored size
	// outright before the aspect_ratio/resolution translation landed), so the
	// measured dimensions — clamped to the operator cap — are the billing
	// basis. ClampNote still reports the RESOLVED size: it answers "what did
	// you do with what I asked for", which is the useful signal for the model.
	sizeNote := imagecommon.ClampNote(args.Size, size, "", "")
	status, eff := imagecommon.SuccessResult(prototools.MarkerTypeImageEditCall, imgs, sizeNote)
	used := tools.ImageToolUsage{Sizes: imagecommon.MeasuredSizes(imgs, size, deps.MaxSize)}
	return status, eff, imgs, used, nil
}
