package mcpcore

import (
	"go/build"
	"path/filepath"
	"strings"
	"testing"
)

// Ядро — одно на любую систему: ни оно, ни его договор с адаптером
// (coretest), ни то, что они тянут за собой, не знает PostgreSQL (DECISIONS,
// п. 72). Иначе адаптер другой системы потянул бы
// за собой разбор протокола базы, а правка ядра ради PostgreSQL ломала бы
// всех.
func TestCoreKnowsNoPostgreSQL(t *testing.T) {
	const module = "github.com/Nikolay1994Kaz/evidencestore/"
	forbidden := []string{"internal/pgwire", "internal/pgundo", "internal/pgrole", "internal/pginput", "internal/mcpserver"}
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	via := map[string]string{} // пакет модуля → кто его импортировал
	var walk func(pkg, from string)
	walk = func(pkg, from string) {
		if _, seen := via[pkg]; seen {
			return
		}
		via[pkg] = from
		p, err := build.ImportDir(filepath.Join(root, filepath.FromSlash(pkg)), 0)
		if err != nil {
			t.Fatalf("%s: %v", pkg, err)
		}
		for _, imp := range p.Imports {
			if rest, ok := strings.CutPrefix(imp, module); ok {
				walk(rest, pkg)
			}
		}
	}
	walk("internal/mcpcore", "")
	walk("internal/mcpcore/coretest", "")
	for _, f := range forbidden {
		if from, ok := via[f]; ok {
			t.Errorf("internal/mcpcore depends on %s (imported by %s)", f, from)
		}
	}
	if len(via) < 2 {
		t.Fatalf("the walk found %d packages: it did not read the imports", len(via))
	}
}
