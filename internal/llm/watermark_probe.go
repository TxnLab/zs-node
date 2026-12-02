package llm

import (
	"context"
	"encoding/json"
	"fmt"
)

// VerifyNoWatermark runs one minimal non-streaming chat completion against
// modelID and returns the provider's error as is. Against a provider built with
// WithRefuseWatermark, a watermarked model therefore comes back as a
// *ProviderRefusalError with WatermarkedOutputCode; the caller decides what
// each outcome costs.
//
// It exists because xAI's watermark setting is per model. The usage probe runs
// one model through the same guard, so it only shows that one model is not
// watermarked. The body follows the usage probe's rule and for the same reason:
// no max_tokens and no temperature, which reasoning models reject. The caller
// bounds it with a deadline.
func VerifyNoWatermark(ctx context.Context, p Provider, modelID string) error {
	body, err := json.Marshal(map[string]any{
		"model":    modelID,
		"messages": []any{map[string]any{"role": "user", "content": usageProbePrompt}},
	})
	if err != nil {
		return fmt.Errorf("build watermark-probe request: %w", err)
	}
	_, err = p.ChatCompletion(ctx, body)
	return err
}
