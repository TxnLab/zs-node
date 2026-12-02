/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

// Package builtin holds the ComfyUI workflow templates compiled into the
// node binary. Operators reference these via the per-model config field
// `image.comfyui.template_internal` (or `image.comfyui_cloud.template_internal`)
// using the bare name — e.g. `template_internal: zimage` resolves to
// zimage.json in this directory. Drop a *.json file in here to add a new
// built-in; no other registration is required.
package builtin

import (
	"embed"
	"io/fs"
	"sort"
	"strings"
)

// FS exposes the embedded workflow JSON files. Consumers typically pair
// it with comfyui.LoadTemplateFS(builtin.FS, name+".json").
//
//go:embed *.json
var FS embed.FS

// Has reports whether a built-in workflow with the given bare name
// (no .json suffix) is embedded.
func Has(name string) bool {
	if name == "" {
		return false
	}
	_, err := FS.ReadFile(name + ".json")
	return err == nil
}

// Names returns the sorted list of built-in workflow names (without the
// .json suffix). Useful for surfacing valid options in config-validation
// errors.
func Names() []string {
	entries, err := fs.ReadDir(FS, ".")
	if err != nil {
		return nil
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		n := e.Name()
		if !strings.HasSuffix(n, ".json") {
			continue
		}
		names = append(names, strings.TrimSuffix(n, ".json"))
	}
	sort.Strings(names)
	return names
}
