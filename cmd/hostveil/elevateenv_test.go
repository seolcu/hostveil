package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// The re-exec discards every variable a user set, and always has.
//
// sudo's env_reset keeps only what env_keep names (TERM, LANG, LC_* and a
// short list) never an application's own. alreadyElevated's comment says so,
// and drew the conclusion about exactly one variable: the marker this code
// used to pass itself. It applies identically to every variable a user sets
// on Hostveil's own command line.
//
// So the line Hostveil documents most loudly did nothing.
// `HOSTVEIL_DEBUG=1 hostveil scan` appears in `hostveil help`, in the README
// and on both troubleshooting pages as the thing to attach to a bug report,
// and on the ordinary non-root host it produced no trace, no error, and no
// hint that the variable had been dropped. HOSTVEIL_THEME and HOSTVEIL_GLYPHS
// were ignored the same way.
//
// The end-to-end job never caught it because it runs as root with
// HOSTVEIL_NO_SUDO=1: both of the branches that skip the re-exec.
func TestElevationCarriesTheVariablesTheUserSet(t *testing.T) {
	set := map[string]string{
		"HOSTVEIL_DEBUG":  "1",
		"HOSTVEIL_THEME":  "nord",
		"HOSTVEIL_GLYPHS": "nerd",
	}
	argv := append(elevatedArgv("/usr/local/bin/hostveil", nil, func(k string) string { return set[k] }),
		"scan", "--json")

	if argv[0] != "sudo" {
		t.Fatalf("argv does not start with sudo: %v", argv)
	}
	// Order matters to sudo: flags come before the command, and the command's
	// own arguments after it. Getting this wrong turns a flag into an argument
	// Hostveil then rejects as an unknown flag.
	exe := slices.Index(argv, "/usr/local/bin/hostveil")
	if exe < 0 {
		t.Fatalf("the executable is missing from argv: %v", argv)
	}
	if exe != 2 || !strings.HasPrefix(argv[1], "--preserve-env=") {
		t.Fatalf("expected --preserve-env=... right before executable, got %v", argv)
	}
	preserved := strings.Split(strings.TrimPrefix(argv[1], "--preserve-env="), ",")
	for name := range set {
		if !slices.Contains(preserved, name) {
			t.Errorf("%s is not preserved across the re-exec; the child will not see it:\n  %v",
				name, argv)
		}
	}
	if got := argv[exe+1:]; !slices.Equal(got, []string{"scan", "--json"}) {
		t.Errorf("the command's arguments were disturbed: %v", got)
	}
}

func TestElevationDoesNotLeakSecretsInArgv(t *testing.T) {
	const anthropicSecret = "sk-ant-secret-token-value"
	const openaiSecret = "sk-openai-secret-token-value"
	set := map[string]string{
		"ANTHROPIC_API_KEY":       anthropicSecret,
		"HOSTVEIL_OPENAI_API_KEY": openaiSecret,
	}
	argv := elevatedArgv("/usr/local/bin/hostveil", nil, func(k string) string { return set[k] })
	if len(argv) != 3 || !strings.HasPrefix(argv[1], "--preserve-env=") {
		t.Fatalf("unexpected argv: %v", argv)
	}
	preserved := strings.Split(strings.TrimPrefix(argv[1], "--preserve-env="), ",")
	for name := range set {
		if !slices.Contains(preserved, name) {
			t.Errorf("secret env name %s missing from --preserve-env: %v", name, argv)
		}
	}
	for _, arg := range argv {
		if strings.Contains(arg, anthropicSecret) || strings.Contains(arg, openaiSecret) {
			t.Errorf("secret value leaked into sudo argv: %q", arg)
		}
	}
}

// A host with none of them set must build exactly the argv it built before
// this existed. The re-exec is on the path every non-root user takes, and a
// change there that is not opt-in is a change to how Hostveil starts.
func TestElevationIsUnchangedWhenNothingIsSet(t *testing.T) {
	argv := elevatedArgv("/usr/local/bin/hostveil", nil, func(string) string { return "" })
	if !slices.Equal(argv, []string{"sudo", "/usr/local/bin/hostveil"}) {
		t.Errorf("argv = %v, want just sudo and the binary", argv)
	}
}

// TestEveryReadVariableIsCarriedOrExcusedOnPurpose closes the loop from the
// other end.
//
// The list above is hand-written, and a hand-written list of variables is the
// shape of thing that falls behind the code reading them, which here is
// silent by construction: the variable simply stops working under sudo, on
// the path most users take, with nothing to report.
//
// So this harvests what the binary reads and requires each name to
// be either carried or excused with a reason. Excusing one is a sentence, not
// a deletion.
func TestEveryReadVariableIsCarriedOrExcusedOnPurpose(t *testing.T) {
	for _, name := range readEnvNames(t) {
		if slices.Contains(carriedThroughSudo, name) {
			continue
		}
		if _, ok := notCarried[name]; ok {
			continue
		}
		t.Errorf("cmd/hostveil reads %s but the re-exec does not carry it; under sudo it is "+
			"silently empty. Add it to carriedThroughSudo, or to notCarried with the reason.", name)
	}
	for _, name := range carriedThroughSudo {
		if _, ok := notCarried[name]; ok {
			t.Errorf("%s is both carried and excused", name)
		}
	}
}

// notCarried are the variables read in cmd/hostveil that do not
// cross the re-exec, each with the reason it must not.
var notCarried = map[string]string{
	"HOSTVEIL_NO_SUDO": "reaching the re-exec at all means this was unset",
	"HOSTVEIL_ELEVATED": "the marker whose non-arrival through sudo is the entire reason " +
		"SUDO_USER is the loop guard; carrying it would re-create the loop it replaced",
	"SUDO_USER": "sudo sets it in the child itself, which is what makes it the guard",
	"SUDO_UID":  "sudo sets it in the child to the invoking account; preserving a caller value would let it forge report ownership",
	"SUDO_GID":  "sudo sets it in the child to the invoking account; preserving a caller value would let it forge report ownership",
	"USER": "sudo sets it to the target user, and that is the value to ignore; " +
		" sshHint reads SUDO_USER first for exactly that reason, and falls back to " +
		"this one only where no elevation happened and it is already correct",
	"LOGNAME":           "the same as USER, and read for the same fallback",
	"HOSTVEIL_SNAPSHOT": "test-only, and it gates a test that never elevates",
}

// readEnvNames harvests the variable names cmd/hostveil reads.
//
// It walks the package's own source, and it
// resolves single-assignment consts, because two of the names are held that
// way (themeEnv, glyphsEnv): a harvest that only looked at call arguments
// would miss exactly the two variables a user is most likely to set.
func readEnvNames(t *testing.T) []string {
	t.Helper()
	fset := token.NewFileSet()
	consts := map[string]string{}
	var files []*ast.File

	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		f, perr := parser.ParseFile(fset, path, nil, 0)
		if perr != nil {
			t.Fatalf("parse %s: %v", path, perr)
		}
		files = append(files, f)
		return nil
	})
	if err != nil {
		t.Fatalf("walk: %v", err)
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
	for _, f := range files {
		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || len(call.Args) == 0 {
				return true
			}
			// os.Getenv("X"), and also getenv("X") where getenv is an
			// injected func(string) string. The second shape is how this
			// package tests anything that reads the environment, and it was
			// invisible here: sshHint takes os.Getenv as a parameter, so the
			// name it reads appeared in no os.Getenv call anywhere and the
			// harvest below found nothing to check. A variable read through
			// one indirection is exactly as silently empty under sudo as one
			// read directly.
			switch fn := call.Fun.(type) {
			case *ast.SelectorExpr:
				if fn.Sel.Name != "Getenv" && fn.Sel.Name != "LookupEnv" {
					return true
				}
				if pkg, ok := fn.X.(*ast.Ident); !ok || pkg.Name != "os" {
					return true
				}
			case *ast.Ident:
				if !strings.EqualFold(fn.Name, "getenv") && !strings.EqualFold(fn.Name, "lookupenv") {
					return true
				}
				// Literals only for the injected shape. The one non-literal
				// read in this package is elevatedArgv's own loop over
				// carriedThroughSudo, whose names are on the list by
				// construction: erroring on it would make the list fail the
				// test that exists to keep the list accurate.
				if lit, ok := call.Args[0].(*ast.BasicLit); ok {
					if str, ok := stringLit(lit); ok {
						names = append(names, str)
					}
				}
				return true
			default:
				return true
			}
			sel := &ast.SelectorExpr{Sel: ast.NewIdent("Getenv")}
			switch arg := call.Args[0].(type) {
			case *ast.BasicLit:
				if s, ok := stringLit(arg); ok {
					names = append(names, s)
				}
			case *ast.Ident:
				if s, ok := consts[arg.Name]; ok {
					names = append(names, s)
				} else {
					t.Errorf("os.%s is called with %s, which this harvest cannot resolve; "+
						"a variable it cannot see is one nothing checks", sel.Sel.Name, arg.Name)
				}
			default:
				// Anything else (os.Getenv(pkg.Const), os.Getenv(name)) is a
				// read this harvest cannot resolve, and the arm above already
				// says why that must be loud. It used to fall out of the
				// switch instead, so a qualified constant was invisible: the
				// variable would be undocumented and uncarried with every test
				// here still green, which is the failure this whole file is a
				// written to prevent, arriving through the test.
				t.Errorf("os.%s is called with a %T this harvest cannot resolve. Give the name a "+
					"const in this package, or teach the harvest to see it: do not leave it "+
					"unreadable, because an unread variable is silently empty under sudo",
					sel.Sel.Name, arg)
			}
			return true
		})
	}
	slices.Sort(names)
	names = slices.Compact(names)

	// Nothing-extracted guard. cmd/hostveil reads several; a harvest that
	// stopped matching would pass this test vacuously while the list it
	// checks silently stopped being checked.
	if len(names) < 5 {
		t.Fatalf("only %d environment reads harvested from cmd/hostveil (%v): the harvest is "+
			"broken", len(names), names)
	}
	return names
}

func stringLit(n ast.Node) (string, bool) {
	lit, ok := n.(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return "", false
	}
	s, err := strconv.Unquote(lit.Value)
	return s, err == nil
}
