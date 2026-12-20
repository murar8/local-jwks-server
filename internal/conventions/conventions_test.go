package conventions_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// testFiles returns the paths of all test files under internal, except this one.
func testFiles(t *testing.T) []string {
	t.Helper()

	var paths []string

	err := filepath.WalkDir("..", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}

		if strings.HasSuffix(path, "_test.go") && d.Name() != "conventions_test.go" {
			paths = append(paths, path)
		}

		return nil
	})
	require.NoError(t, err)
	require.NotEmpty(t, paths, "no test files found; is the walk root still right?")

	return paths
}

// parse parses the Go file at path.
func parse(t *testing.T, path string) *ast.File {
	t.Helper()

	f, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
	require.NoError(t, err)

	return f
}

// testFuncs returns the top-level test functions declared in f, excluding TestMain.
func testFuncs(f *ast.File) []*ast.FuncDecl {
	var funcs []*ast.FuncDecl

	for _, decl := range f.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok && fn.Recv == nil && strings.HasPrefix(fn.Name.Name, "Test") &&
			fn.Name.Name != "TestMain" {
			funcs = append(funcs, fn)
		}
	}

	return funcs
}

// funcName returns the name of fn, as Type_Method for methods.
func funcName(fn *ast.FuncDecl) string {
	if fn.Recv == nil {
		return fn.Name.Name
	}

	recv := fn.Recv.List[0].Type
	if star, ok := recv.(*ast.StarExpr); ok {
		recv = star.X
	}

	// Strip type parameters: T[K] or T[K, V].
	switch r := recv.(type) {
	case *ast.IndexExpr:
		recv = r.X
	case *ast.IndexListExpr:
		recv = r.X
	}

	return recv.(*ast.Ident).Name + "_" + fn.Name.Name
}

// declared returns the functions and Type_Method names declared in the file at path.
func declared(t *testing.T, path string) map[string]bool {
	t.Helper()

	names := map[string]bool{}

	for _, decl := range parse(t, path).Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok {
			names[funcName(fn)] = true
		}
	}

	return names
}

// isRun reports whether call looks like t.Run(name, func(*testing.T) {...}), whatever the receiver is named.
func isRun(call *ast.CallExpr) bool {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "Run" || len(call.Args) != 2 {
		return false
	}

	fn, ok := call.Args[1].(*ast.FuncLit)
	if !ok || fn.Type.Params.NumFields() != 1 {
		return false
	}

	return types.ExprString(fn.Type.Params.List[0].Type) == "*testing.T"
}

// runCalls returns the t.Run calls inside n, descending into function literals if nested.
func runCalls(n ast.Node, nested bool) []*ast.CallExpr {
	var calls []*ast.CallExpr

	ast.Inspect(n, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok && isRun(call) {
			calls = append(calls, call)
		}

		_, lit := n.(*ast.FuncLit)

		return nested || !lit
	})

	return calls
}

// strayRuns counts the t.Run calls in f outside the top level of a test body, i.e. in helpers or subtests.
func strayRuns(f *ast.File) int {
	stray := len(runCalls(f, true))

	for _, fn := range testFuncs(f) {
		stray -= len(runCalls(fn.Body, false))
	}

	return stray
}

func TestConventions(t *testing.T) {
	t.Parallel()

	for _, path := range testFiles(t) {
		t.Run(path, func(t *testing.T) {
			t.Parallel()

			// Every test file must mirror a source file; shared helpers go in an existing <mod>_test.go.
			src := strings.TrimSuffix(path, "_test.go") + ".go"
			require.FileExists(t, src)

			f := parse(t, path)
			names := declared(t, src)

			assert.Zero(t, strayRuns(f), "t.Run calls not directly in a test body")

			for _, fn := range testFuncs(f) {
				t.Run(fn.Name.Name, func(t *testing.T) {
					t.Parallel()

					target := strings.TrimPrefix(fn.Name.Name, "Test")
					assert.True(t, names[target], "%s is not declared in %s", target, src)
					assert.NotEmpty(t, runCalls(fn.Body, false), "%s has no subtests", fn.Name.Name)
				})
			}
		})
	}
}
