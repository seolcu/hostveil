package docs

import (
	"go/ast"
	"go/token"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

var hostveilVar = regexp.MustCompile(`<code>(HOSTVEIL_[A-Z0-9_]+)</code>`)

// This covers Hostveil's own reads. The page also lists variables the terminal
// libraries read, and a missing one of those is not caught here.
func TestEveryVariableHostveilReadsIsDocumented(t *testing.T) {
	page := readRepoFile(t, filepath.Join("cmd", "sitegen", "content", "en", "docs", "environment.html"))
	ko := readRepoFile(t, filepath.Join("cmd", "sitegen", "content", "ko", "docs", "environment.html"))

	for _, name := range readEnvNames(t) {
		if !strings.Contains(page, "<code>"+name+"</code>") {
			t.Errorf("Hostveil reads %s and the environment reference does not list it; "+
				"a reference page that is missing a row looks exactly like a complete one", name)
		}
		if !strings.Contains(ko, "<code>"+name+"</code>") {
			t.Errorf("the Korean environment reference does not list %s", name)
		}
	}
}

func TestEveryVariableHostveilReadsIsInTheBuiltInHelp(t *testing.T) {
	help := readRepoFile(t, filepath.Join("cmd", "hostveil", "main.go"))
	// Only the ones a person sets. The elevation guards and the debug switch are
	// documented on the site.
	for _, name := range []string{"HOSTVEIL_THEME", "HOSTVEIL_GLYPHS", "HOSTVEIL_NO_SUDO"} {
		if !strings.Contains(help, name) {
			t.Errorf("`hostveil help` does not mention %s", name)
		}
	}
	for _, flag := range []string{"--theme", "--glyphs", "--addr"} {
		if !strings.Contains(help, flag+" ") {
			t.Errorf("`hostveil help` does not document %s", flag)
		}
	}
}

// Only HOSTVEIL_ names are checked in this direction, because the page also lists
// variables a dependency reads or nothing reads (DOCKER_HOST, LANGUAGE).
func TestNoHostveilVariableIsDocumentedButUnread(t *testing.T) {
	page := readRepoFile(t, filepath.Join("cmd", "sitegen", "content", "en", "docs", "environment.html"))
	read := readEnvNames(t)

	documented := map[string]bool{}
	for _, m := range hostveilVar.FindAllStringSubmatch(page, -1) {
		documented[m[1]] = true
	}
	if len(documented) < 4 {
		t.Fatalf("only %d HOSTVEIL_ variables parsed from the reference (%v); the extraction "+
			"is broken", len(documented), documented)
	}
	for name := range documented {
		if !slices.Contains(read, name) {
			t.Errorf("the environment reference documents %s but nothing in Hostveil reads it; "+
				"a reader who sets it gets nothing, and the page is why they tried", name)
		}
	}
}

// readEnvNames harvests the variable names Hostveil's own code reads. It resolves
// constants, and follows a helper whose first parameter is the key.
func readEnvNames(t *testing.T) []string {
	t.Helper()
	consts := map[string]string{}
	var files []*ast.File
	for _, dir := range []string{"cmd/hostveil", "internal"} {
		walkGoFiles(t, filepath.Join(repoRoot(t), dir), func(_ string, _ *token.FileSet, f *ast.File) {
			files = append(files, f)
		})
	}

	for _, f := range files {
		for _, decl := range f.Decls {
			gd, ok := decl.(*ast.GenDecl)
			if !ok || gd.Tok != token.CONST {
				continue
			}
			for _, spec := range gd.Specs {
				vs, ok := spec.(*ast.ValueSpec)
				if !ok || len(vs.Names) != 1 || len(vs.Values) != 1 {
					continue
				}
				if s, ok := stringLit(vs.Values[0]); ok {
					consts[vs.Names[0].Name] = s
				}
			}
		}
	}

	var names []string
	add := func(n ast.Expr) {
		switch arg := n.(type) {
		case *ast.BasicLit:
			if s, ok := stringLit(arg); ok {
				names = append(names, s)
			}
		case *ast.Ident:
			if s, ok := consts[arg.Name]; ok {
				names = append(names, s)
			}
		case *ast.SelectorExpr:
			// A constant another package exports, such as
			// os.Getenv(tui.LayoutEnv). consts is keyed by bare name, so two
			// packages exporting one name would collide.
			if s, ok := consts[arg.Sel.Name]; ok {
				names = append(names, s)
			}
		}
	}

	for _, f := range files {
		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || len(call.Args) == 0 {
				return true
			}
			switch fn := call.Fun.(type) {
			case *ast.SelectorExpr:
				if pkg, ok := fn.X.(*ast.Ident); ok && pkg.Name == "os" &&
					(fn.Sel.Name == "Getenv" || fn.Sel.Name == "LookupEnv") {
					add(call.Args[0])
				}
			case *ast.Ident:
				// envOr(key, default) in internal/ai.
				if fn.Name == "envOr" {
					add(call.Args[0])
				}
				// An injected func(string) string, such as the one sshHint takes.
				if strings.EqualFold(fn.Name, "getenv") || strings.EqualFold(fn.Name, "lookupenv") {
					add(call.Args[0])
				}
			}
			return true
		})
	}
	slices.Sort(names)
	names = slices.Compact(names)

	if len(names) < 6 {
		t.Fatalf("only %d environment reads harvested (%v): the harvest is broken",
			len(names), names)
	}
	return names
}
