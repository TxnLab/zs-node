/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

// Package imagegen implements the zs_image_generation built-in tool.
// The model calls it mid-conversation on /v1/responses; the node
// dispatches the request into its configured llm.ImageProvider (the same
// seam the dedicated /v1/images/generations route uses), feeds the
// produced image(s) back to the model as input_image content parts, and
// surfaces them to the client as a zs_image_generation_call marker.
package imagegen

import (
	"context"
	"encoding/json"
	"log/slog"

	prototools "github.com/TxnLab/zerosignal/go/tools"
	"github.com/TxnLab/zs-node/internal/tools"
	"github.com/TxnLab/zs-node/internal/tools/imagecommon"
)

// Type is the hayai wire type this tool advertises.
const Type = prototools.ToolTypeImageGeneration

// Config is the per-instance knob surface. Logger is the operator-side
// structured logger; nil falls back to slog.Default().
type Config struct {
	Logger *slog.Logger
}

// Tool implements tools.ImageTool for image generation.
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
		Description: "Generate a high-quality image from a text prompt. Call this when the user asks to " +
			"create, draw, or illustrate. Construct a detailed visual description including subject, " +
			"artistic style, lighting, camera angle, and color palette to ensure excellent results. " +
			"The generated image is shown to the user automatically. The image model and backend are " +
			"chosen by the operator — do not specify a model.",
		Parameters: json.RawMessage(`{
			"type":"object",
			"properties":{
				"prompt":{
					"type":"string",
					"description":"A highly detailed visual description. Include subject, style, lighting, composition, and color. Example: \"A cyberpunk street vendor in neon-lit Tokyo, cinematic lighting, 8k, photorealistic\"."
				},
				"n":{
					"type":"integer",
					"minimum":1,
					"description":"How many images to generate. Defaults to 1; keep small."
				},
				"size":{
					"type":"string",
					"description":"Requested image size as WxH, e.g. \"1024x1024\". \"W/H\", a single number (square), or \"NK\" (e.g. \"2K\"→2048x2048, \"4K\"→4096x4096) also work. Aspect ratios \"16:9\", \"9:16\", \"4:3\", \"3:4\", \"3:2\", \"2:3\", \"21:9\", and \"1:1\" are rendered at the operator's resolution. Optional; the operator's default is used when omitted or unrecognized, and any request is bounded by the operator's minimum and maximum — so asking for a small size will not make the image cheaper."
				},
				"quality":{
					"type":"string",
					"description":"Optional rendering-quality hint passed to the backend."
				},
				"output_format":{
					"type":"string",
					"enum":["png","webp","jpeg"],
					"description":"Optional image encoding for the result. Defaults to png. Use webp for a smaller file at similar quality."
				}
			},
			"required":["prompt"],
			"additionalProperties":false
		}`),
	}
}

// genArgs is the shape ExecuteImage parses from the model's arguments.
type genArgs struct {
	Prompt       string `json:"prompt"`
	N            int    `json:"n,omitempty"`
	Size         string `json:"size,omitempty"`
	Quality      string `json:"quality,omitempty"`
	OutputFormat string `json:"output_format,omitempty"`
}

// Execute satisfies tools.Tool but is never the live path — the tool loop
// type-asserts ImageTool and calls ExecuteImage with the per-request
// dispatch deps. If it is ever reached, surface a clear error the model
// can observe rather than panicking.
func (t *Tool) Execute(ctx context.Context, args json.RawMessage) (string, error) {
	return imagecommon.EncodeError("image generation is unavailable in this context"), nil
}

// ExecuteImage runs the generation against deps.Provider and returns the
// model-facing status string, the client-facing marker, and the produced
// images for feed-back. Recoverable failures return an error string + a
// failed marker + nil images + nil err (the websearch idiom). The base64
// image is never logged.
func (t *Tool) ExecuteImage(ctx context.Context, rawArgs json.RawMessage, deps tools.ImageToolDeps) (string, prototools.ToolEffect, []prototools.ImageAttachment, tools.ImageToolUsage, error) {
	var args genArgs
	if err := json.Unmarshal(rawArgs, &args); err != nil {
		s, eff := imagecommon.FailedResult(prototools.MarkerTypeImageGenerationCall, "invalid JSON arguments: "+err.Error())
		return s, eff, nil, tools.ImageToolUsage{}, nil
	}
	if args.Prompt == "" {
		s, eff := imagecommon.FailedResult(prototools.MarkerTypeImageGenerationCall, "prompt must be a non-empty string")
		return s, eff, nil, tools.ImageToolUsage{}, nil
	}
	n := imagecommon.ClampN(args.N, deps.MaxN)
	if n > deps.BudgetRemaining {
		s, eff := imagecommon.BudgetExhaustedResult(prototools.MarkerTypeImageGenerationCall, n, deps.BudgetRemaining)
		return s, eff, nil, tools.ImageToolUsage{}, nil
	}
	if deps.Provider == nil {
		s, eff := imagecommon.FailedResult(prototools.MarkerTypeImageGenerationCall, "image generation backend is not configured")
		return s, eff, nil, tools.ImageToolUsage{}, nil
	}

	// Resolve the size/quality to render at (and bill on the rate basis) through
	// the shared resolver the dedicated route and the reserve also use:
	// default-fill → ratio-to-pixels → floor to default → clamp to cap. Routing
	// every path through one function is what keeps a ticket's reserved ceiling
	// and its rendered size from drifting. An empty result size ⇒ the operator's
	// per-model default.
	size, quality := imagecommon.EffectiveSizeQuality(
		args.Size, args.Quality, deps.DefaultSize, deps.MaxSize, deps.DefaultQuality, deps.MaxQuality)
	// Operator-side visibility: size_requested is what the model asked for, size
	// the (clamped/normalized) value we forward. Logs the prompt LENGTH only,
	// never the prompt text (privacy invariant).
	t.log.LogAttrs(ctx, slog.LevelInfo, "zs_image_generation dispatch",
		slog.String("image_model", deps.ImageModel),
		slog.Int("n", n),
		slog.String("size_requested", args.Size),
		slog.String("size", size),
		slog.String("quality", quality),
		slog.Int("prompt_chars", len(args.Prompt)),
	)

	// Build the OpenAI /v1/images/generations body. The model id is the
	// operator-bound one (deps.ImageModel), NOT anything the LLM chose, and
	// response_format is pinned to b64_json (the only shape the node hosts).
	reqBody := map[string]any{
		"model":           deps.ImageModel,
		"prompt":          args.Prompt,
		"n":               n,
		"response_format": "b64_json",
	}
	if size != "" {
		reqBody["size"] = size
	}
	if quality != "" {
		reqBody["quality"] = quality
	}
	if args.OutputFormat != "" {
		reqBody["output_format"] = args.OutputFormat
	}
	body, err := json.Marshal(reqBody)
	if err != nil {
		s, eff := imagecommon.FailedResult(prototools.MarkerTypeImageGenerationCall, "internal error building image request")
		return s, eff, nil, tools.ImageToolUsage{}, nil
	}

	respBytes, err := deps.Provider.ImageGeneration(ctx, body)
	if err != nil {
		// Operator-side visibility WITHOUT the image bytes; the model sees a
		// sanitized message so backend URLs / internals don't leak into the
		// conversation (mirrors websearch's posture).
		t.log.LogAttrs(ctx, slog.LevelWarn, "zs_image_generation dispatch failed",
			slog.String("image_model", deps.ImageModel),
			slog.Int("n", n),
			slog.Any("err", err),
		)
		s, eff := imagecommon.FailedResult(prototools.MarkerTypeImageGenerationCall, "image generation failed")
		return s, eff, nil, tools.ImageToolUsage{}, nil
	}

	imgs, errMsg := imagecommon.DecodeImages(respBytes)
	if errMsg != "" {
		t.log.LogAttrs(ctx, slog.LevelWarn, "zs_image_generation response decode failed",
			slog.String("image_model", deps.ImageModel),
			slog.String("reason", errMsg),
		)
		s, eff := imagecommon.FailedResult(prototools.MarkerTypeImageGenerationCall, errMsg)
		return s, eff, nil, tools.ImageToolUsage{}, nil
	}
	// Bill the delivered pixels — see the ImageToolUsage docblock. ClampNote
	// keeps reporting the RESOLVED size, which is what the model asked about.
	sizeNote := imagecommon.ClampNote(args.Size, size, args.Quality, quality)
	status, eff := imagecommon.SuccessResult(prototools.MarkerTypeImageGenerationCall, imgs, sizeNote)
	used := tools.ImageToolUsage{
		Sizes:   imagecommon.MeasuredSizes(imgs, size, deps.MaxSize),
		Quality: quality,
	}
	return status, eff, imgs, used, nil
}
