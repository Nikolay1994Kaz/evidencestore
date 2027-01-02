package main

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/alert"
	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
	"github.com/Nikolay1994Kaz/evidencestore/internal/mcpcore"
	"github.com/Nikolay1994Kaz/evidencestore/internal/mcphttp"
)

// О чём сервер зовёт людей сам и о чём молчит: случаи те же, что у сборщика, а
// слова — о своей системе. Значений записи в тексте нет.
func TestAlertOf(t *testing.T) {
	d, err := mcphttp.Parse([]byte(crmDescription))
	if err != nil {
		t.Fatal(err)
	}
	crm := &Config{System: "http", Service: "crm", HTTP: &HTTPSystem{description: d}}
	onec := &Config{System: "1c", Service: "1c-trade"}
	const change = `{"change":{"system":"crm","record":{"id":410},"before":{"stage":"NEW"},"after":{"stage":"Секрет"}}}`
	ask := &gateway.Ask{Sum: "x", Rows: 1}
	for _, tc := range []struct {
		name string
		cfg  *Config
		a    gateway.Action
		kind string // "" — тревоги нет
		want []string
	}{
		{"made", crm, gateway.Action{Outcome: "committed", Rows: 1}, "", nil},
		{"refused by the system", crm, gateway.Action{Outcome: "failed", Error: "403"}, "", nil},
		{"unknown", crm, gateway.Action{Outcome: "unknown", Cause: mcpcore.CauseUnknown, Error: "the answer was lost. Do not repeat it: ask a person"}, alert.KindUnknown,
			[]string{"the outcome of an action is not known (crm, id 410): check it there, it may have been made. The agent was told not to repeat it. What the server saw: the answer was lost\n"}},
		{"cut off", crm, gateway.Action{Outcome: "unknown", Cause: mcpcore.CauseCannotTell, Error: "no trace"}, alert.KindUnknown,
			[]string{"cut off in the middle of an action (crm, id 410), and its outcome cannot be told", "no trace"}},
		{"waits for a person", crm, gateway.Action{Outcome: "refused", Cause: mcpcore.CauseNeedsApproval, Ask: ask, Info: map[string]any{"url": "https://approve.example/#1"}}, alert.KindNeedsApproval,
			[]string{`an action of agent "bot" waits for a person's decision at https://approve.example/#1 (crm, id 410): it would change 1 record, and every change needs an approval; it was not sent, nothing changed`}},
		{"waits for a person, from the chat", crm, gateway.Action{Via: "webui", Outcome: "refused", Cause: mcpcore.CauseNeedsApproval, Ask: ask}, alert.KindNeedsApproval,
			[]string{`an action of agent "bot" through webui waits for a person's decision (crm, id 410)`, "agent bot through webui (receipt 7"}},
		{"unknown, from the chat", crm, gateway.Action{Via: "webui\n[31m", Outcome: "unknown", Cause: mcpcore.CauseUnknown, Error: "no answer"}, alert.KindUnknown,
			[]string{`agent bot through webui\u000a[31m (receipt 7`}},
		{"waits already", crm, gateway.Action{Outcome: "refused", Cause: mcpcore.CauseNeedsApproval, Ask: &gateway.Ask{Sum: "x", Rows: 1, Same: "a"}}, "", nil},
		{"too many wait", crm, gateway.Action{Outcome: "refused", Cause: mcpcore.CauseNeedsApproval}, "", nil},
		{"denied by a person", crm, gateway.Action{Outcome: "refused", Cause: mcpcore.CauseDenied}, "", nil},
		{"with another approval", crm, gateway.Action{Outcome: "refused", Cause: mcpcore.CauseNotApproved}, "", nil},
		{"sent already", crm, gateway.Action{Outcome: "refused", Cause: mcpcore.CauseRepeated, Repeats: "a"}, "", nil},
		{"the person asked for the answer again", onec, gateway.Action{Via: "webui", Outcome: "refused", Cause: mcpcore.CauseAskedAgain, Repeats: "a"}, "", nil},
		{"the agents are stopped by a person", crm, gateway.Action{Outcome: "refused", Cause: mcpcore.CauseStopped}, "", nil},
		{"no rule", crm, gateway.Action{Outcome: "refused", Cause: "no-rule"}, "", nil},
		{"read only", crm, gateway.Action{Outcome: "refused", Cause: "read-only"}, "", nil},
		{"the window", crm, gateway.Action{Outcome: "refused", Cause: mcpcore.CauseWindowRows, Info: map[string]any{"limit": 50, "window": "1h0m0s"}}, alert.KindRefused,
			[]string{"with it the agent would have changed more than 50 records in 1h0m0s, and that is the limit; it was not sent, nothing changed"}},
		{"the window, held by an action that was cut off", crm, gateway.Action{Outcome: "refused", Cause: mcpcore.CauseWindowRows,
			Info: map[string]any{"limit": 50, "window": "1h0m0s", "unsettled": "a-9", "unsettled_rows": 50}}, alert.KindRefused,
			[]string{"action a-9 was cut off in the middle and has no outcome yet, so it counts as the most that could have changed (50 records), and nothing more fits into the limit of 50 in 1h0m0s; it was not sent, nothing changed. The limit is not used up"}},
		{"the rate, told of", crm, gateway.Action{Outcome: "refused", Cause: mcpcore.CauseRate, Alerted: true, Info: map[string]any{"limit": 10, "actions": 11}}, alert.KindRefused,
			[]string{"refuses the agent's actions: 11 in the last minute (the limit is 10)"}},
		{"the rate again", crm, gateway.Action{Outcome: "refused", Cause: mcpcore.CauseRate}, "", nil},
		{"a read", crm, gateway.Action{Outcome: "read", Tool: "get_deal", Read: &gateway.ReadSize{Rows: 1, Bytes: 90}}, "", nil},
		{"the limit of reads, told of", crm, gateway.Action{Outcome: "refused", Cause: mcpcore.CauseReadLimit, Alerted: true, Error: "the reads gave 2000 rows"}, alert.KindRefused,
			[]string{`stopped the reads of agent "bot" (crm, id 410): the reads gave 2000 rows. This is reported once a window at most`}},
		{"the limit of reads again", crm, gateway.Action{Outcome: "refused", Cause: mcpcore.CauseReadLimit}, "", nil},
		{"1C: waits for a person", onec, gateway.Action{Outcome: "refused", Cause: mcpcore.CauseNeedsApproval, Ask: &gateway.Ask{Sum: "x", Rows: 21, More: true, Over: 20}}, alert.KindNeedsApproval,
			[]string{"waits for a person's decision (1C): it would change at least 21 rows, and a change of more than 20 needs an approval; it was rolled back, nothing changed"}},
		{"1C: unknown", onec, gateway.Action{Outcome: "unknown", Cause: mcpcore.CauseUnknown, Error: "no answer\nof 1C"}, alert.KindUnknown, []string{"not known (1C)", `no answer\u000aof 1C`}},
		{"1C: the user is not the server's", onec, gateway.Action{Outcome: "failed", Cause: mcpcore.CauseRole, Alerted: true, Error: "it has administrative rights"}, alert.KindRoleNotOwn,
			[]string{"refuses every call of agent \"bot\", reads too: it has administrative rights"}},
		{"1C: the same, told of", onec, gateway.Action{Outcome: "failed", Cause: mcpcore.CauseRole}, "", nil},
		{"1C: too many rows", onec, gateway.Action{Outcome: "refused", Cause: mcpcore.CauseRowLimit, Info: map[string]any{"limit": 100, "rows": 101}}, alert.KindRefused, []string{"would change more than 100 rows, the limit for one action (1C): it was rolled back"}},
	} {
		tc.a.ActionID, tc.a.Agent, tc.a.Reason = "20261222T100000Z-aabbccddeeff", "bot", "the client asked"
		e := mcpcore.Entry{Action: tc.a, Body: json.RawMessage(change)}
		ev, ok := alertOf(tc.cfg, e, gateway.Receipt{Gateway: "esmcp", Seq: 7, Step: "outcome"})
		if ok != (tc.kind != "") {
			t.Errorf("%s: an alert %v: %+v", tc.name, ok, ev)
			continue
		}
		if !ok {
			continue
		}
		text := alert.Text(ev, alert.TextOptions{Title: tc.cfg.title()})
		if len(ev.Signals) != 1 || ev.Signals[0].Kind != tc.kind || !strings.Contains(text, "evidencestore, MCP server "+tc.cfg.Service) || !strings.Contains(text, "agent bot") || strings.Contains(text, "through") != (tc.a.Via != "") || !strings.Contains(text, " (receipt 7 of gateway esmcp)") || strings.Contains(text, "Секрет") {
			t.Errorf("%s: %s", tc.name, text)
		}
		for _, want := range tc.want {
			if !strings.Contains(text, want) {
				t.Errorf("%s: no %q in\n%s", tc.name, want, text)
			}
		}
	}
	// Запись называется, пока название короткое: длинное — текст, который агент
	// написал в аргумент, и чужому мессенджеру он ни к чему. Название из исхода,
	// выясненного позже, — так же.
	long := strings.Repeat("9", 97)
	for body, want := range map[string]string{
		`{"change":{"system":"crm","record":{"id":"` + long + `"},"after":{"a":1}}}`:  "id " + long,
		`{"change":{"system":"crm","record":{"id":"` + long + `9"},"after":{"a":1}}}`: "",
		`{"record":"id 410"}`:            "id 410",
		`{"record":"id ` + long + `9"}`:  "",
		`{"record":"id 410\n<a>"}`:       `id 410\u000a<a>`,
		`{"change":5,"record":"id 410"}`: "", // изменение не прочесть — и записи за ним не видно
		`{`:                              "",
	} {
		if got := recordOf(json.RawMessage(body)); got != want {
			t.Errorf("%s: %q, not %q", body, got, want)
		}
	}
}

// notifying — настройки с одним получателем url и очередью в каталоге dir.
func notifying(dir, url string) *Config {
	return &Config{System: "http", Service: "crm", Notify: &Notify{To: []alert.Target{{Name: "json", Type: "json", URL: url}}, File: filepath.Join(dir, "alerts.jsonl")}}
}

// По stdio у агента по процессу esmcp на сеанс. Тревогу каждого сеанса
// получатель получает один раз — доставляет один из них, — а когда он
// кончился, доставку берёт другой.
func TestSessionsDeliverOnce(t *testing.T) {
	people := newTarget(t)
	dir, log := t.TempDir(), slog.New(slog.NewTextHandler(io.Discard, nil))
	open := func() *alerts {
		t.Helper()
		a, err := openAlerts(notifying(dir, people.srv.URL), log)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(a.Close)
		return a
	}
	raise := func(a *alerts, what string) {
		t.Helper()
		ev := alert.Event{}
		ev.Add(alert.KindUnknown, what)
		if err := a.queue.Append(ev); err != nil {
			t.Fatal(err)
		}
	}
	first, second := open(), open()
	raise(second, "from the second session")
	raise(first, "from the first session")
	if got := people.wait(t, 2); len(got) != 2 || !strings.Contains(strings.Join(got, "\n"), "the second session") || !strings.Contains(strings.Join(got, "\n"), "the first session") {
		t.Fatalf("the target got %q", got)
	}
	first.Close()
	raise(second, "after the first has ended")
	if got := people.wait(t, 3); len(got) != 3 || !strings.Contains(got[2], "after the first has ended") {
		t.Fatalf("the target got %q", got)
	}
	time.Sleep(200 * time.Millisecond) // лишнее успело бы прийти
	if got := people.wait(t, 0); len(got) != 3 {
		t.Fatalf("the target got more than was raised: %q", got)
	}
	first.Close() // второй раз — ничего
	var none *alerts
	none.Close()
	if none.kept(&Config{}) != nil {
		t.Error("without notify the core is told to call somebody")
	}
}

// Доставлявший сеанс кончился, а другой сразу после него поднял тревогу и тоже
// кончился: на выходе он доставляет её сам — следующего запуска могло бы и не
// быть.
func TestTheLastSessionDelivers(t *testing.T) {
	t.Run("stdin is closed", func(t *testing.T) { lastSessionDelivers(t, (*alerts).Close) })
	t.Run("a signal", func(t *testing.T) {
		left := -1
		defer func(was func(int)) { osExit = was }(osExit)
		osExit = func(code int) { left = code }
		lastSessionDelivers(t, func(a *alerts) { a.exit(3) })
		if left != 3 {
			t.Errorf("the server left with %d", left)
		}
	})
}

func lastSessionDelivers(t *testing.T, leave func(*alerts)) {
	people := newTarget(t)
	dir, log := t.TempDir(), slog.New(slog.DiscardHandler)
	open := func() *alerts {
		t.Helper()
		a, err := openAlerts(notifying(dir, people.srv.URL), log)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	first, second := open(), open()
	first.Close()
	ev := alert.Event{}
	ev.Add(alert.KindNeedsApproval, "waits for a decision")
	if err := second.queue.Append(ev); err != nil {
		t.Fatal(err)
	}
	leave(second)
	if got := people.wait(t, 0); len(got) != 1 || !strings.Contains(got[0], "waits for a decision") {
		t.Errorf("both sessions have ended, and the target got %q", got)
	}
}

// ⭐ Агент в цикле у предела: людям об этом — раз в десять минут, а не на каждый
// отказ, иначе тревога о неизвестном исходе утонула бы в них. Остальные тревоги
// идут все.
func TestALimitIsToldOnce(t *testing.T) {
	now := time.Now()
	path := filepath.Join(t.TempDir(), "alerts.jsonl")
	queue, err := alert.OpenShared(path)
	if err != nil {
		t.Fatal(err)
	}
	defer queue.Close()
	a := &alerts{queue: queue, now: func() time.Time { return now }, told: map[string]time.Time{}}
	told := a.kept(&Config{System: "1c", Service: "1c"})
	lines := func() int { data, _ := os.ReadFile(path); return bytes.Count(data, []byte("\n")) }
	refuse := func(agent, cause string) {
		told(mcpcore.Entry{Action: gateway.Action{ActionID: "x", Agent: agent, Outcome: "refused", Cause: cause, Info: map[string]any{"limit": 5, "window": "1h"}}}, gateway.Receipt{Step: "outcome"})
	}
	for i, step := range []struct {
		do   func()
		want int
	}{
		{func() { refuse("bot", mcpcore.CauseWindowRows) }, 1},
		{func() { refuse("bot", mcpcore.CauseWindowRows) }, 1},
		{func() { now = now.Add(limitQuiet - time.Second); refuse("bot", mcpcore.CauseWindowRows) }, 1},
		{func() { refuse("bot", mcpcore.CauseRowLimit) }, 2},     // другой предел
		{func() { refuse("other", mcpcore.CauseWindowRows) }, 3}, // другой агент
		{func() {
			for range 2 { // исход неизвестен — каждый раз
				told(mcpcore.Entry{Action: gateway.Action{ActionID: "y", Agent: "bot", Outcome: "unknown", Cause: mcpcore.CauseUnknown}}, gateway.Receipt{})
			}
		}, 5},
		{func() { now = now.Add(2 * time.Second); refuse("bot", mcpcore.CauseWindowRows) }, 6},
		{func() { // решать некому: раздела approvals нет
			for range 2 {
				told(mcpcore.Entry{Action: gateway.Action{ActionID: "z", Agent: "bot", Outcome: "refused", Cause: mcpcore.CauseNeedsApproval, Info: map[string]any{"nobody": true}}}, gateway.Receipt{Step: "outcome"})
			}
		}, 7},
	} {
		if step.do(); lines() != step.want {
			t.Errorf("step %d: %d alerts in the queue, want %d", i, lines(), step.want)
		}
	}
	if data, _ := os.ReadFile(path); !strings.Contains(string(data), "This is reported once in ten minutes at most; every refusal is in the receipts") || !strings.Contains(string(data), "its config has no section approvals") {
		t.Errorf("it does not say how often, or why nobody can decide: %s", data)
	}
}

// esmcp -notify-test: каждому получателю — сообщение, и сказано, кто его не
// принял и почему. Очереди настоящих тревог проверка не трогает.
func TestNotifyTest(t *testing.T) {
	good := newTarget(t)
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(403) }))
	defer bad.Close()
	dir := t.TempDir()
	cfg := notifying(dir, good.srv.URL)
	var out, errs bytes.Buffer
	if code := notifyTest(cfg, &out, &errs); code != 0 || !strings.Contains(out.String(), "json: the target took the message") {
		t.Errorf("code %d: %s%s", code, out.String(), errs.String())
	}
	if got := good.wait(t, 1); len(got) != 1 || !strings.Contains(got[0], "evidencestore, MCP server crm") || !strings.Contains(got[0], "nothing has happened") {
		t.Errorf("the message: %q", got)
	}
	cfg.Notify.To = append(cfg.Notify.To, alert.Target{Name: "wrong", Type: "slack", URL: bad.URL + "/secret-hook"})
	out.Reset()
	if code := notifyTest(cfg, &out, &errs); code != 1 || !strings.Contains(errs.String(), "wrong: not delivered: the target answered 403") || !strings.Contains(out.String(), "json: the target took") || strings.Contains(errs.String(), "secret-hook") {
		t.Errorf("code %d: %s%s", code, out.String(), errs.String())
	}
	if files, _ := filepath.Glob(filepath.Join(dir, "*")); len(files) != 0 {
		t.Errorf("the test left files in the place of the queue: %v", files)
	}
	if code := notifyTest(&Config{}, &out, &errs); code != 1 || !strings.Contains(errs.String(), "there is nobody to tell") {
		t.Errorf("without notify: %d %s", code, errs.String())
	}
}

// Очередь по умолчанию — своя у каждого сервера, и когда квитанции двух лежат
// в одной папке: с общей очередью, замком и курсорами один доставлял бы тревоги
// другого своим получателям.
func TestAlertsPlace(t *testing.T) {
	dir := t.TempDir()
	at := func(receipts, file string) string {
		c := &Config{System: "http", Receipts: receipts, Notify: &Notify{File: file, To: []alert.Target{{Name: "json", Type: "json", URL: "https://x.example/"}}}}
		if errs := c.notify(dir); len(errs) > 0 {
			t.Fatal(errs)
		}
		return c.Notify.File
	}
	for _, tc := range [][3]string{
		{filepath.Join(dir, "crm.jsonl"), "", filepath.Join(dir, "crm.alerts", "alerts.jsonl")},
		{filepath.Join(dir, "1c.jsonl"), "", filepath.Join(dir, "1c.alerts", "alerts.jsonl")},
		{"receipts/receipts.jsonl", "", filepath.Join(dir, "receipts", "receipts.alerts", "alerts.jsonl")},
		{filepath.Join(dir, "crm.jsonl"), "mine.jsonl", filepath.Join(dir, "mine.jsonl")},
	} {
		if got := at(tc[0], tc[1]); got != tc[2] {
			t.Errorf("receipts %s, file %q: %s, want %s", tc[0], tc[1], got, tc[2])
		}
	}
}
