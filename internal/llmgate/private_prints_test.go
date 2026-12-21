package llmgate

import (
	"strings"
	"testing"

	"github.com/Nikolay1994Kaz/evidencestore/internal/fingerprint"
)

func prints(t *testing.T, values []string, templates ...string) *fingerprint.Set {
	t.Helper()
	b, err := fingerprint.NewBuilder()
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range values {
		if why := b.AddValue(v); why != "" {
			t.Fatal(v, why)
		}
	}
	for i, text := range templates {
		if _, _, err := b.AddDocument(string(rune('a'+i)), text); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := b.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	s, err := fingerprint.Read(raw)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// ⭐ Отпечатки компании в проверке личного: клиент из списка и БИН — находки
// listed, в квитанции скрыты; текст шаблона — template; без вида в finds —
// не ищутся.
func TestPrivateFingerprints(t *testing.T) {
	tkp := "Коммерческое предложение. Настоящим предлагаем поставку оборудования на следующих условиях: цена включает доставку до склада покупателя, монтаж и пусконаладочные работы; срок поставки тридцать календарных дней с момента оплаты; гарантия на оборудование составляет двадцать четыре месяца; оплата производится в тенге по курсу Национального банка на день платежа; предложение действительно в течение четырнадцати дней."
	set := prints(t, []string{"ТОО «Ромашка»", "040340005678"}, tkp)
	sc, err := newScanner(Private{Prints: set})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := sc.redact("ТКП для ТОО Ромашка на 12 млн, БИН 040340005678"), "ТКП для [listed] на 12 млн, БИН [listed]"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	body := `{"model":"claude-sonnet-4-5","messages":[{"role":"user","content":"Подготовь ТКП для ТОО \u00abРомашка\u00bb на 12 млн"}]}`
	found, ok, err := ScanFindings(Private{Prints: set}, []byte(body))
	if err != nil || !ok || len(found) != 1 || found[0] != (FindCount{FindListed, 1}) {
		t.Fatalf("found %v, ok %v, err %v", found, ok, err)
	}
	filled := `{"messages":[{"role":"user","content":"Перепиши вежливее:\n` + strings.Replace(tkp, "оборудования", "насосов", 1) + `"}]}`
	found, _, _ = ScanFindings(Private{Prints: set}, []byte(filled))
	if len(found) != 1 || found[0].Kind != FindTemplate {
		t.Fatalf("the template: %v", found)
	}
	// Вид, выключенный в finds, не ищется.
	found, _, _ = ScanFindings(Private{Prints: set, Finds: []string{FindIIN, FindTemplate}}, []byte(body))
	if len(found) != 0 {
		t.Fatalf("listed off: %v", found)
	}
	// Без отпечатков — как раньше.
	if found, _, _ := ScanFindings(Private{}, []byte(body)); len(found) != 0 {
		t.Fatalf("no fingerprints: %v", found)
	}
}
