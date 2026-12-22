package docs

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var (
	fuzzMatrixTarget  = regexp.MustCompile(`(?m)^\s*-?\s*target:\s*(\w+)\s*$`)
	fuzzMatrixPackage = regexp.MustCompile(`(?m)^\s*-?\s*package:\s*(\S+)\s*$`)
)

// fuzzTargets returns each Fuzz function in the repository with its package path.
func fuzzTargets(t *testing.T) map[string]string {
	t.Helper()
	root := repoRoot(t)
	found := map[string]string{} // target -> ./package/path

	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if name := d.Name(); name == ".git" || name == "site" || name == "testdata" {
				return fs.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, "_test.go") {
			return nil
		}
		f, perr := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if perr != nil {
			return nil // the compiler reports this
		}
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Recv != nil || !strings.HasPrefix(fn.Name.Name, "Fuzz") {
				continue
			}
			if !isFuzzTarget(fn) {
				continue
			}
			rel, rerr := filepath.Rel(root, filepath.Dir(path))
			if rerr != nil {
				return rerr
			}
			found[fn.Name.Name] = "./" + filepath.ToSlash(rel)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walking the repository: %v", err)
	}
	if len(found) == 0 {
		t.Fatal("found no Fuzz targets in the repository, which cannot be right; " +
			"the walk or the signature check above stopped working, and every test " +
			"built on this list would now pass on anything")
	}
	return found
}

// nightly.yml lists its targets by hand. One missing from the matrix is never
// fuzzed, and nightly stays green.
func TestEveryFuzzTargetIsFuzzedNightly(t *testing.T) {
	found := fuzzTargets(t)

	wf := readRepoFile(t, filepath.Join(".github", "workflows", "nightly.yml"))
	targets := captured(fuzzMatrixTarget, wf)
	packages := captured(fuzzMatrixPackage, wf)
	if len(targets) == 0 {
		t.Fatal("nightly.yml lists no fuzz targets; either the matrix moved or " +
			"its markup changed, and this pin is testing nothing")
	}
	if len(targets) != len(packages) {
		t.Fatalf("nightly.yml pairs %d targets with %d packages; the matrix rows "+
			"no longer line up", len(targets), len(packages))
	}

	listed := map[string]string{}
	for i, name := range targets {
		listed[name] = packages[i]
	}

	for name, pkg := range found {
		got, ok := listed[name]
		if !ok {
			t.Errorf("%s is a fuzz target in %s and nightly.yml does not fuzz it; "+
				"add it to the matrix in .github/workflows/nightly.yml", name, pkg)
			continue
		}
		if got != pkg {
			t.Errorf("nightly.yml fuzzes %s in %s, but it is declared in %s",
				name, got, pkg)
		}
	}
	for name := range listed {
		if _, ok := found[name]; !ok {
			t.Errorf("nightly.yml fuzzes %s, which no longer exists; "+
				"`go test -fuzz` would fail the nightly run", name)
		}
	}
}

// isFuzzTarget reports whether fn has the signature `go test -fuzz` accepts: one
// *testing.F parameter and no results.
func isFuzzTarget(fn *ast.FuncDecl) bool {
	if fn.Type.Results != nil || fn.Type.Params == nil || len(fn.Type.Params.List) != 1 {
		return false
	}
	star, ok := fn.Type.Params.List[0].Type.(*ast.StarExpr)
	if !ok {
		return false
	}
	sel, ok := star.X.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	return ok && pkg.Name == "testing" && sel.Sel.Name == "F"
}

func captured(re *regexp.Regexp, s string) []string {
	var out []string
	for _, m := range re.FindAllStringSubmatch(s, -1) {
		out = append(out, m[1])
	}
	return out
}

// fail-fast defaults to true, which would cancel the other targets and lose their
// crash corpora.
func TestOneFailingFuzzTargetDoesNotCancelTheOthers(t *testing.T) {
	wf := readRepoFile(t, filepath.Join(".github", "workflows", "nightly.yml"))
	if !strings.Contains(wf, "fail-fast: false") {
		t.Error("nightly.yml's fuzz matrix no longer sets fail-fast: false, so the " +
			"first target to crash cancels the rest and their corpora are never uploaded")
	}
}
