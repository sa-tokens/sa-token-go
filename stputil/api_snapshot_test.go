package stputil

import (
	"bytes"
	"flag"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// updateAPI rewrites the snapshot instead of comparing against it:
//
//	go test -run TestExportedAPISnapshot -update-api
//
// updateAPI 为 true 时重写快照而不是与之比较，用法见上。
var updateAPI = flag.Bool("update-api", false, "rewrite testdata/exported_api.golden")

const apiSnapshotFile = "testdata/exported_api.golden"

// TestExportedAPISnapshot compares the exported surface of this package with a
// checked-in snapshot. It exists so that a change to the public API is always a
// visible, reviewed line in a diff and never a side effect: every removed or
// altered line must have a matching entry in the migration guide.
//
// TestExportedAPISnapshot 把本包的导出面与已提交的快照做比较。
// 它保证公共 API 的任何变化都会作为 diff 中的一行被看到和评审，而不是某次改动的副作用：
// 每一行被删除或修改的签名，都必须在迁移文档里有对应的说明。
func TestExportedAPISnapshot(t *testing.T) {
	got := exportedAPI(t, ".")

	if *updateAPI {
		if err := os.MkdirAll(filepath.Dir(apiSnapshotFile), 0o755); err != nil {
			t.Fatalf("MkdirAll() = %v, want nil", err)
		}
		if err := os.WriteFile(apiSnapshotFile, []byte(got), 0o644); err != nil {
			t.Fatalf("WriteFile(%s) = %v, want nil", apiSnapshotFile, err)
		}
		return
	}

	wantBytes, err := os.ReadFile(apiSnapshotFile)
	if err != nil {
		t.Fatalf("ReadFile(%s) = %v; run the test with -update-api to create it", apiSnapshotFile, err)
	}
	want := string(wantBytes)
	if got == want {
		return
	}

	gotLines := strings.Split(strings.TrimSpace(got), "\n")
	wantLines := strings.Split(strings.TrimSpace(want), "\n")
	for _, line := range wantLines {
		if !slices.Contains(gotLines, line) {
			t.Errorf("removed or changed: %s", line)
		}
	}
	for _, line := range gotLines {
		if !slices.Contains(wantLines, line) {
			t.Errorf("added: %s", line)
		}
	}
	t.Errorf("exported API differs from %s; if the change is intended, document it in the migration guide and rerun with -update-api", apiSnapshotFile)
}

// exportedAPI returns one line per exported function, method, type, constant
// and variable declared in the non-test files of dir, sorted.
// exportedAPI 为 dir 下非测试文件中的每个导出函数、方法、类型、常量和变量生成一行描述，并排序。
func exportedAPI(t *testing.T, dir string) string {
	t.Helper()

	fset := token.NewFileSet()
	pkgs, err := parser.ParseDir(fset, dir, func(fi os.FileInfo) bool {
		return !strings.HasSuffix(fi.Name(), "_test.go")
	}, 0)
	if err != nil {
		t.Fatalf("ParseDir(%q) = %v, want nil", dir, err)
	}

	var lines []string
	for _, pkg := range pkgs {
		for _, file := range pkg.Files {
			for _, decl := range file.Decls {
				lines = append(lines, declLines(t, fset, decl)...)
			}
		}
	}
	slices.Sort(lines)
	return strings.Join(lines, "\n") + "\n"
}

// declLines describes the exported names introduced by one declaration.
// declLines 描述一条声明引入的导出名字。
func declLines(t *testing.T, fset *token.FileSet, decl ast.Decl) []string {
	t.Helper()

	switch d := decl.(type) {
	case *ast.FuncDecl:
		if !d.Name.IsExported() {
			return nil
		}
		recv := ""
		if d.Recv != nil && len(d.Recv.List) > 0 {
			typ := nodeString(t, fset, d.Recv.List[0].Type)
			if !ast.IsExported(strings.TrimPrefix(typ, "*")) {
				return nil
			}
			recv = "(" + typ + ") "
		}
		// Print the signature without the leading "func" keyword of the type.
		// 打印签名时去掉函数类型自带的 "func" 关键字。
		sig := strings.TrimPrefix(nodeString(t, fset, d.Type), "func")
		return []string{"func " + recv + d.Name.Name + sig}

	case *ast.GenDecl:
		var lines []string
		for _, spec := range d.Specs {
			switch s := spec.(type) {
			case *ast.TypeSpec:
				if s.Name.IsExported() {
					lines = append(lines, "type "+s.Name.Name+" "+typeKind(s.Type))
				}
			case *ast.ValueSpec:
				for _, name := range s.Names {
					if name.IsExported() {
						lines = append(lines, d.Tok.String()+" "+name.Name)
					}
				}
			}
		}
		return lines
	}
	return nil
}

// typeKind names the kind of a type declaration without its body, so that
// adding an unexported field does not count as an API change.
// typeKind 返回类型声明的种类而不包含其内容，这样新增未导出字段不会被算作 API 变化。
func typeKind(expr ast.Expr) string {
	switch expr.(type) {
	case *ast.StructType:
		return "struct"
	case *ast.InterfaceType:
		return "interface"
	case *ast.FuncType:
		return "func"
	default:
		return "alias-or-named"
	}
}

// nodeString renders an AST node as a single line of source.
// nodeString 把一个 AST 节点渲染成单行源码。
func nodeString(t *testing.T, fset *token.FileSet, node ast.Node) string {
	t.Helper()

	var buf bytes.Buffer
	if err := printer.Fprint(&buf, fset, node); err != nil {
		t.Fatalf("printer.Fprint() = %v, want nil", err)
	}
	return strings.Join(strings.Fields(buf.String()), " ")
}
