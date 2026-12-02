/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package tools

import (
	"context"
	"encoding/json"
	"testing"

	prototools "github.com/TxnLab/zerosignal/go/tools"
)

type fakeTool struct {
	typ  prototools.BuiltinToolType
	def  prototools.BuiltinToolDef
	last json.RawMessage
}

func (f *fakeTool) Type() prototools.BuiltinToolType      { return f.typ }
func (f *fakeTool) Definition() prototools.BuiltinToolDef { return f.def }
func (f *fakeTool) Execute(_ context.Context, a json.RawMessage) (string, error) {
	f.last = a
	return `{"ok":true}`, nil
}

func makeFake(typ prototools.BuiltinToolType) *fakeTool {
	return &fakeTool{
		typ: typ,
		def: prototools.BuiltinToolDef{Type: typ, Name: string(typ), Description: "x", Parameters: json.RawMessage(`{}`)},
	}
}

func TestRegistry_RegisterAndGet(t *testing.T) {
	r := NewRegistry()
	r.Register(makeFake("zs_web_search"))
	r.Register(makeFake("zs_web_read"))

	if r.Len() != 2 {
		t.Fatalf("expected 2, got %d", r.Len())
	}

	tool, ok := r.Get("zs_web_search")
	if !ok {
		t.Fatalf("expected get ok")
	}
	if _, err := tool.Execute(context.Background(), json.RawMessage(`{}`)); err != nil {
		t.Fatalf("execute: %v", err)
	}

	_, ok = r.Get("zs_bogus")
	if ok {
		t.Fatalf("expected get !ok for bogus type")
	}
}

func TestRegistry_ListAlphabetical(t *testing.T) {
	r := NewRegistry()
	r.Register(makeFake("zs_web_search"))
	r.Register(makeFake("zs_image_search"))
	r.Register(makeFake("zs_web_read"))

	list := r.List()
	if len(list) != 3 {
		t.Fatalf("expected 3, got %d", len(list))
	}
	want := []string{"zs_image_search", "zs_web_read", "zs_web_search"}
	for i, w := range want {
		if string(list[i].Type) != w {
			t.Fatalf("list[%d] = %q, want %q", i, list[i].Type, w)
		}
	}
}

func TestRegistry_DefsForRewriter(t *testing.T) {
	r := NewRegistry()
	r.Register(makeFake("zs_web_search"))
	defs := r.Defs()
	if len(defs) != 1 {
		t.Fatalf("expected 1 def, got %d", len(defs))
	}
	if _, ok := defs["zs_web_search"]; !ok {
		t.Fatalf("missing zs_web_search in defs")
	}
}

func TestRegistry_NilSafe(t *testing.T) {
	var r *Registry
	if got := r.Len(); got != 0 {
		t.Fatalf("nil Len = %d", got)
	}
	if got := r.List(); got != nil {
		t.Fatalf("nil List = %v", got)
	}
	if got := r.Defs(); got != nil {
		t.Fatalf("nil Defs = %v", got)
	}
	if _, ok := r.Get("x"); ok {
		t.Fatalf("nil Get should return false")
	}
}
