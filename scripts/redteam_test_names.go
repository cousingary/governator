//go:build ignore

// redteam_test_names prints top-level Test* declarations from the source
// files supplied as arguments. It deliberately uses Go's parser so strings
// and comments that resemble test declarations cannot poison the inventory.
package main

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strings"
)

func main() {
	fset := token.NewFileSet()
	paths := os.Args[1:]
	if len(paths) > 0 && paths[0] == "--" {
		paths = paths[1:]
	}
	for _, path := range paths {
		file, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		for _, declaration := range file.Decls {
			function, ok := declaration.(*ast.FuncDecl)
			if !ok || function.Recv != nil || !strings.HasPrefix(function.Name.Name, "Test") || isTestMain(function) {
				continue
			}
			fmt.Println(function.Name.Name)
		}
	}
}

// isTestMain reports whether fn is package setup, TestMain(*testing.M), which is
// not a test. TestMain(*testing.T) is an ordinary test and must stay listed.
func isTestMain(fn *ast.FuncDecl) bool {
	if fn.Name.Name != "TestMain" || len(fn.Type.Params.List) != 1 {
		return false
	}
	star, ok := fn.Type.Params.List[0].Type.(*ast.StarExpr)
	if !ok {
		return false
	}
	sel, ok := star.X.(*ast.SelectorExpr)
	return ok && sel.Sel.Name == "M"
}
