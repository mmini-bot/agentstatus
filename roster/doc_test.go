package roster_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestExportedIdentifiersHaveDocComments(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	checked := 0
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, filepath.Join(".", name), nil, parser.ParseComments)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		for _, decl := range file.Decls {
			switch d := decl.(type) {
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					switch s := spec.(type) {
					case *ast.TypeSpec:
						if !s.Name.IsExported() {
							continue
						}
						checked++
						if s.Doc == nil && d.Doc == nil {
							t.Errorf("%s: exported type %s lacks a doc comment", name, s.Name.Name)
						}
						if st, ok := s.Type.(*ast.StructType); ok {
							for _, field := range st.Fields.List {
								for _, id := range field.Names {
									if !id.IsExported() {
										continue
									}
									checked++
									if field.Doc == nil && field.Comment == nil {
										t.Errorf("%s: exported field %s.%s lacks a doc comment", name, s.Name.Name, id.Name)
									}
								}
							}
						}
					case *ast.ValueSpec:
						for _, id := range s.Names {
							if !id.IsExported() {
								continue
							}
							checked++
							if s.Doc == nil && s.Comment == nil && d.Doc == nil {
								t.Errorf("%s: exported const or var %s lacks a doc comment", name, id.Name)
							}
						}
					}
				}
			case *ast.FuncDecl:
				if !d.Name.IsExported() {
					continue
				}
				checked++
				if d.Doc == nil {
					t.Errorf("%s: exported function or method %s lacks a doc comment", name, d.Name.Name)
				}
			}
		}
	}
	if checked == 0 {
		t.Fatal("no exported identifiers found")
	}
}

func TestImportGraphIsStdlibOnly(t *testing.T) {
	assertStdlibOnly(t, "github.com/mmini-bot/agentstatus/roster")
}

func assertStdlibOnly(t *testing.T, own string) {
	t.Helper()
	cmd := exec.Command("go", "list", "-deps", "-f", "{{if not .Standard}}{{.ImportPath}}{{end}}", ".")
	cmd.Env = append(os.Environ(), "GOPROXY=off")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go list -deps: %v\n%s", err, out)
	}
	for _, line := range strings.Split(string(out), "\n") {
		dep := strings.TrimSpace(line)
		if dep == "" || dep == own {
			continue
		}
		t.Errorf("non-stdlib dependency %q", dep)
	}
}
