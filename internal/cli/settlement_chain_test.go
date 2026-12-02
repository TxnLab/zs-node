/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package cli

import (
	"go/ast"
	"go/parser"
	"go/token"
	"testing"
)

// The settlement commands must load the operator without the daemon's
// signing_addr refusal: they sign nothing or call permissionless methods, and
// settleKeyWarning reports a key the contract would refuse per ticket. No
// algod fake in this package serves the operator and node boxes, so the
// choice is pinned at the call site.
func TestLoadEscrowForSettlement_SkipsTheSigningAddrRefusal(t *testing.T) {
	f, err := parser.ParseFile(token.NewFileSet(), "settlement.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var fill, load int
	for _, d := range f.Decls {
		fn, ok := d.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "loadEscrowForSettlement" {
			continue
		}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			if sel, ok := n.(*ast.SelectorExpr); ok {
				switch sel.Sel.Name {
				case "FillOperatorFromChain":
					fill++
				case "LoadOperatorFromChain":
					load++
				}
			}
			return true
		})
	}
	if fill != 1 || load != 0 {
		t.Errorf("loadEscrowForSettlement calls FillOperatorFromChain %d times and LoadOperatorFromChain %d times; want 1 and 0", fill, load)
	}
}
