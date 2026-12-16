package pginput

import (
	"testing"

	"github.com/Nikolay1994Kaz/evidencestore/internal/alert"
)

// Отказ по правилам (п. 118) — ни одно правило не пускает, правило только
// читать, правило без отката — не тревога: так решил тот, кто пишет
// правила, и отказ виден в квитанциях и на странице. Отказ по пределу строк
// того же агента — тревога, как прежде.
func TestPolicyRefusalsRaiseNoAlert(t *testing.T) {
	g := newRig(t, "esmcp.jsonl")
	for id, body := range map[string]string{
		"p-1": `{"outcome":"refused","cause":"no-rule","tool":"query","policy":{"version":"ab12"}}`,
		"p-2": `{"outcome":"refused","cause":"read-only","tool":"execute","policy":{"version":"ab12","rule":3}}`,
		"p-3": `{"outcome":"refused","cause":"no-undo","tool":"undo_apply","undoes":"a-1","policy":{"version":"ab12","rule":2}}`,
	} {
		g.sign("esmcp.jsonl", outcome(id, body))
	}
	g.r.poll()
	if kinds := g.kinds(); kinds != "" {
		t.Fatalf("alerts on refusals by the rules: %s", kinds)
	}
	g.sign("esmcp.jsonl", outcome("p-4", `{"outcome":"refused","cause":"row-limit","rows":9,"limit":1,"policy":{"version":"ab12","rule":2}}`))
	g.r.poll()
	if g.count(alert.KindRefused) != 1 {
		t.Fatalf("a refusal by the row limit: %s", g.kinds())
	}
}
