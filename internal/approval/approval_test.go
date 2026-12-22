package approval_test

import (
	"crypto/ed25519"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/approval"
	"github.com/Nikolay1994Kaz/evidencestore/internal/approval/approvaltest"
	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
)

// Отпечаток — о том, что выполнится: инструмент, команды по порядку, операции
// 1С, откатываемое действие. Причина, номер транзакции и исход его не меняют;
// любое другое слово в SQL — меняет.
func TestSum(t *testing.T) {
	sum := func(body string) string {
		t.Helper()
		s, err := approval.Sum(json.RawMessage(body))
		if err != nil {
			t.Fatalf("%s: %v", body, err)
		}
		return s
	}
	base := sum(`{"tool":"execute","sql":"UPDATE t SET a = 1"}`)
	if len(base) != 64 {
		t.Fatalf("sum %q", base)
	}
	for _, same := range []string{
		`{"tool":"execute","sql":"UPDATE t SET a = 1","reason":"why","outcome":"pending","xid":"7","agent":"dev"}`,
		`{"tool":"execute","statements":["UPDATE t SET a = 1"]}`,
		`{"sql":"UPDATE t SET a = 1", "tool" : "execute" }`,
	} {
		if sum(same) != base {
			t.Errorf("another sum for the same change: %s", same)
		}
	}
	seen := map[string]string{base: "base"}
	for _, other := range []string{
		`{"tool":"execute","sql":"UPDATE t SET a = 2"}`,
		`{"tool":"execute","sql":"UPDATE t SET a = 1 "}`,
		`{"tool":"execute","sql":"update t SET a = 1"}`,
		`{"tool":"undo_apply","sql":"UPDATE t SET a = 1"}`,
		`{"tool":"execute","sql":"UPDATE t SET a = 1;\nDELETE FROM u","statements":["UPDATE t SET a = 1","DELETE FROM u"]}`,
		`{"tool":"execute","statements":["DELETE FROM u","UPDATE t SET a = 1"]}`,
		`{"tool":"execute","statements":["UPDATE t SET a = 1;\nDELETE FROM u"]}`,
		`{"tool":"undo_apply","undoes":"20261222T100000-aabbccddeeff"}`,
		`{"tool":"undo_apply","undoes":"20261222T100000-aabbccddee00"}`,
		`{"tool":"execute","ops":[{"op":"mark","ref":"1"}]}`,
		`{"tool":"execute","ops":[{"op":"mark","ref":"2"}]}`,
		// Порядок и повтор ключа — часть операции: 1С прочла бы их по-своему.
		`{"tool":"execute","ops":[{"ref":"1","op":"mark"}]}`,
		`{"tool":"execute","ops":[{"op":"mark","ref":"2","ref":"1"}]}`,
		// 0.1 и 0.10, как и большие числа, не проходят через float64.
		`{"tool":"execute","ops":[{"n":9007199254740993}]}`,
		`{"tool":"execute","ops":[{"n":9007199254740992}]}`,
		// Изменение записи: система, её описание, запись, было и станет.
		`{"tool":"update_deal","change":{"system":"crm","description":"a","record":{"id":410},"before":{"S":"NEW"},"after":{"S":"WON"}}}`,
		`{"tool":"update_deal","change":{"system":"crm","description":"a","record":{"id":410},"before":{"S":"OLD"},"after":{"S":"WON"}}}`,
		`{"tool":"update_deal","change":{"system":"crm","description":"a","record":{"id":410},"before":{"S":"NEW"},"after":{"S":"LOSE"}}}`,
		`{"tool":"update_deal","change":{"system":"crm","description":"a","record":{"id":411},"before":{"S":"NEW"},"after":{"S":"WON"}}}`,
		`{"tool":"update_deal","change":{"system":"crm","description":"b","record":{"id":410},"before":{"S":"NEW"},"after":{"S":"WON"}}}`,
		`{"tool":"update_deal","change":{"system":"shop","description":"a","record":{"id":410},"before":{"S":"NEW"},"after":{"S":"WON"}}}`,
		`{"tool":"update_lead","change":{"system":"crm","description":"a","record":{"id":410},"before":{"S":"NEW"},"after":{"S":"WON"}}}`,
	} {
		s := sum(other)
		if was, ok := seen[s]; ok {
			t.Errorf("one sum for two changes: %s and %s", other, was)
		}
		seen[s] = other
	}
	if a, b := sum(`{"tool":"execute","ops":[{"op":"mark","ref":"1"}]}`), sum(`{"tool":"execute","ops":[ {"op": "mark",`+"\n"+` "ref":"1"} ]}`); a != b {
		t.Error("spaces between the operations change the sum")
	}
	// Квитанция не говорит, что меняется, — отпечатка нет: одобрять нечего.
	for _, empty := range []string{`{}`, `{"tool":"execute"}`, `{"sql":"UPDATE t SET a = 1"}`, `{"tool":"execute","sql":""}`, `{"tool":"execute","ops":null}`, `{"tool":"update_deal","change":null}`, `[]`, `{"tool":1}`} {
		if s, err := approval.Sum(json.RawMessage(empty)); err == nil {
			t.Errorf("%s: a sum %s of nothing", empty, s)
		}
	}
}

// ⭐ Отпечаток у тела, как его отдаёт сервер, и у тела из подписанной строки
// квитанции — один: строку квитанции кодирует json.Marshal ещё раз (знаки
// < > & и U+2028 он пишет как \u003c), и одобрение иначе никогда бы не подошло.
func TestSumOfAReceipt(t *testing.T) {
	for _, v := range []any{
		map[string]any{"tool": "execute", "sql": "UPDATE t SET a = '<b>&\u2028\"Ж' WHERE x <> 1 AND y >= 2"},
		map[string]any{"tool": "execute", "ops": json.RawMessage(`[ {"op":"update", "fields":{"Имя":"A&B <c>","Число":9007199254740993,"u":"\u0416\u2028"}} ]`)},
		map[string]any{"tool": "update_deal", "change": gateway.Change{System: "crm", Record: map[string]any{"id": json.Number("9007199254740993")},
			Before: map[string]any{"TITLE": "A&B <c>\u2028", "SUM": "1000.00"}, After: map[string]any{"TITLE": "Ж > 1", "SUM": json.Number("0.10")}}},
	} {
		body, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		own, err := approval.Sum(body)
		if err != nil {
			t.Fatal(err)
		}
		desk := approvaltest.New(t)
		c := gateway.Chain{Path: desk.Path, Head: desk.Path + ".head", Key: desk.Key, Name: "esmcp"}
		if _, err := c.Append(gateway.Draft{Action: "a-1", Step: "intent", Body: body}); err != nil {
			t.Fatal(err)
		}
		line, _ := os.ReadFile(desk.Path)
		r, err := gateway.ParseReceipt([]byte(strings.TrimSpace(string(line))))
		if err != nil {
			t.Fatal(err)
		}
		if got, err := approval.Sum(r.Body); err != nil || got != own {
			t.Errorf("the sum by the receipt %s (%v), by the body %s: %s", got, err, own, r.Body)
		}
	}
}

// Решение — последнее об этом действии, подписанное этой службой. Чужой
// ключ, чужая цепочка, другой шаг и строка без подписи — не решения.
func TestFind(t *testing.T) {
	desk := approvaltest.New(t)
	src := desk.Source()
	const x, y = "20261222T100000-aabbccddeeff", "20261222T100001-aabbccddeeff"
	if d, err := src.Find(x); d != nil || err != nil {
		t.Fatalf("no file yet: %v, %v", d, err)
	}
	at := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	want := approval.Decision{Server: "esmcp", Agent: "dev", Tool: "execute", Sum: "s", Rows: 120, By: "petrova", TokenID: "t1"}
	desk.Decide(t, x, want, true, at)
	d, err := src.Find(x)
	if err != nil || d == nil || !d.Allow || !d.Time.Equal(at) || d.By != "petrova" || d.Rows != 120 || d.Server != "esmcp" || d.Agent != "dev" || d.Sum != "s" || d.TokenID != "t1" {
		t.Fatalf("the decision: %+v, %v", d, err)
	}
	// Строка — квитанция как есть: её проверит любой, у кого есть ключ.
	r, err := gateway.ParseReceipt([]byte(d.Line))
	if err != nil || r.Action != x || r.Verify(desk.Key.Public().(ed25519.PublicKey)) != nil {
		t.Fatalf("the line of the decision: %q, %v", d.Line, err)
	}
	if d, err := src.Find(y); d != nil || err != nil {
		t.Fatalf("a decision on another action: %+v, %v", d, err)
	}

	// Чужие строки после него ничего не меняют.
	forged := want
	forged.By = "mallory"
	forge := func(key ed25519.PrivateKey, name, step string) {
		t.Helper()
		tmp := approvaltest.New(t)
		c := gateway.Chain{Path: tmp.Path, Head: tmp.Path + ".head", Key: key, Name: name}
		dr := forged.Draft(x, true, at.Add(time.Minute))
		dr.Step = step
		if _, err := c.Append(dr); err != nil {
			t.Fatal(err)
		}
		line, _ := os.ReadFile(tmp.Path)
		f, err := os.OpenFile(desk.Path, os.O_APPEND|os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		f.Write(line)
	}
	forge(approvaltest.New(t).Key, approval.DefaultGateway, approval.StepAllow)
	forge(desk.Key, "esmcp", approval.StepAllow)
	forge(desk.Key, approval.DefaultGateway, "outcome")
	if f, err := os.OpenFile(desk.Path, os.O_APPEND|os.O_WRONLY, 0); err == nil {
		f.WriteString(`{"action":"` + x + `","step":"allow","body":{"by":"mallory"}}` + "\n" + strings.Repeat("z", 100) + "\n")
		f.Close()
	}
	if d, err := src.Find(x); err != nil || d == nil || d.By != "petrova" {
		t.Fatalf("after lines that are not its decisions: %+v, %v", d, err)
	}

	// Последнее решение: разрешённое можно отозвать.
	desk.Decide(t, y, want, true, at.Add(2*time.Minute))
	no := want
	no.By, no.Comment = "sidorova", "сначала копия"
	desk.Decide(t, x, no, false, at.Add(3*time.Minute))
	if d, err := src.Find(x); err != nil || d == nil || d.Allow || d.By != "sidorova" || d.Comment != "сначала копия" {
		t.Fatalf("the last decision: %+v, %v", d, err)
	}
	if d, err := src.Find(y); err != nil || d == nil || !d.Allow {
		t.Fatalf("another action's decision: %+v, %v", d, err)
	}
	// Номер в словах к другому решению — не решение о нём.
	also := want
	also.Comment = "можно, в отличие от " + x
	desk.Decide(t, y, also, true, at.Add(4*time.Minute))
	if d, err := src.Find(x); err != nil || d == nil || d.Allow || d.By != "sidorova" {
		t.Fatalf("after a decision that mentions the number: %+v, %v", d, err)
	}
}

// Ключ, чей срок кончился (или не начался) к мигу решения, — не ключ: им
// подписал бы тот, у кого остался отозванный.
func TestFindKeyPeriod(t *testing.T) {
	desk := approvaltest.New(t)
	at := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	const x = "20261222T100000-aabbccddeeff"
	desk.Decide(t, x, approval.Decision{By: "petrova"}, true, at)
	pub := desk.Key.Public().(ed25519.PublicKey)
	for _, c := range []struct {
		name          string
		before, after time.Time
		want          bool
	}{
		{"in its period", at.Add(-time.Hour), at.Add(time.Hour), true},
		{"after it ended", time.Time{}, at.Add(-time.Second), false},
		{"before it began", at.Add(time.Second), time.Time{}, false},
	} {
		keys, err := gateway.NewKeySet(gateway.Key{Pub: pub, NotBefore: c.before, NotAfter: c.after})
		if err != nil {
			t.Fatal(err)
		}
		src := approval.Source{Path: desk.Path, Keys: keys, Gateway: approval.DefaultGateway}
		if d, err := src.Find(x); err != nil || (d != nil) != c.want {
			t.Errorf("%s: %+v, %v", c.name, d, err)
		}
	}
}

// Файл решений не читается — ошибка, а не «никто не решал».
func TestFindUnreadable(t *testing.T) {
	src := approvaltest.New(t).Source()
	src.Path = t.TempDir()
	if d, err := src.Find("20261222T100000-aabbccddeeff"); err == nil || d != nil {
		t.Fatalf("a directory for the decisions: %+v, %v", d, err)
	}
}
