package mcpcore

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/alert"
	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
)

// fateAdapter — подставной адаптер, система которого знает исходы
// оборвавшихся действий (Settler): fates — исход по номеру действия; номера
// нет — система не ответила; "other" — действие не этой системы; "cannot" —
// система не скажет и потом (ErrCannotTell); "panic" — адаптер паникует;
// "refused" — адаптер отдаёт исход, которого у выясненного действия быть не
// может. Ключ выяснения — текст действия из намерения (SettleKey).
type fateAdapter struct {
	fakeAdapter
	core *Core

	fmu   sync.Mutex
	fates map[string]string
	asked []string
}

// SettleKey — ключ выяснения подставной системы: текст действия. Fate без
// него не отвечает: ключ доходит до вопроса через состояние шлюза.
func (a *fateAdapter) SettleKey(intent Entry) json.RawMessage {
	var b sqlBody
	if json.Unmarshal(intent.Body, &b) != nil || b.SQL == "" {
		return nil
	}
	key, _ := json.Marshal(map[string]string{"sql": b.SQL})
	return key
}

func (a *fateAdapter) OutcomeOf(c Cut) Body { return &sqlBody{Action: c.Common()} }

func (a *fateAdapter) Fate(_ context.Context, c Cut) (Body, error) {
	a.fmu.Lock()
	defer a.fmu.Unlock()
	a.asked = append(a.asked, c.ActionID)
	fate, ok := a.fates[c.ActionID]
	switch {
	case !ok:
		return nil, errors.New("the system did not answer")
	case fate == "other":
		return nil, nil
	case fate == "cannot":
		return nil, fmt.Errorf("the system forgot it; %w", ErrCannotTell)
	case fate == "panic":
		panic("a bug in the reading of the answer") // замок отпустит отложенный Unlock
	}
	var key struct {
		SQL string `json:"sql"`
	}
	if json.Unmarshal(c.Key, &key) != nil || key.SQL == "" {
		return nil, fmt.Errorf("no settle key in the state: %q", c.Key)
	}
	b := a.OutcomeOf(c).(*sqlBody)
	switch b.Outcome = fate; fate {
	case "committed":
		b.Rows = 4
	case "uncounted": // зафиксировано, а сколько строк — система не знает
		b.Outcome, b.RowsUnknown = "committed", true
	}
	return b, nil
}

func (a *fateAdapter) set(id, fate string) {
	a.fmu.Lock()
	defer a.fmu.Unlock()
	a.fates[id] = fate
}

func (a *fateAdapter) questions() []string {
	a.fmu.Lock()
	defer a.fmu.Unlock()
	return slices.Clone(a.asked)
}

// Call — execute идёт через Act: намерение, «изменение» и фиксация; boom —
// паника посреди действия, после намерения.
func (a *fateAdapter) Call(ctx context.Context, name string, args json.RawMessage) (string, error) {
	if name != "execute" && name != "boom" {
		return a.fakeAdapter.Call(ctx, name, args)
	}
	b := &sqlBody{SQL: "UPDATE t SET x = 1"}
	err := a.core.Act(ctx, "execute", b, func(st *Step) error {
		if err := st.Intent(); err != nil {
			return err
		}
		if name == "boom" {
			panic("the server stops in the middle of the action")
		}
		st.Changed(1)
		st.Committed()
		return nil
	})
	return `{"done":true}`, err
}

func fateCore(t *testing.T, log *slog.Logger) (*fateAdapter, *Core, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	a := &fateAdapter{fakeAdapter: fakeAdapter{settings: Settings{Agent: "support-bot",
		Receipts: Receipts{Path: path, Head: path + ".head", Key: testKey, Gateway: "esmcp"}, Limits: Limits{RowLimit: 10, WindowRows: 100, Window: time.Hour}}},
		fates: map[string]string{}}
	n := 0
	a.core = New(Config{Log: log, NewID: func() string { n++; return "n-" + string(rune('0'+n)) }}, a)
	return a, a.core, path
}

// cutIntent — намерение действия id агента ядра c без исхода: так его
// оставляет сервер, убитый посреди действия.
func cutIntent(t *testing.T, c *Core, id, tool, step string) {
	t.Helper()
	b := &sqlBody{Action: gateway.Action{ActionID: id, Time: time.Now().UTC().Format(time.RFC3339Nano), Agent: c.adapter.Settings().Agent, Tool: tool, Reason: "r"}, SQL: "UPDATE t"}
	if err := c.Intent(b, step); err != nil {
		t.Fatal(err)
	}
}

// steps — шаги и номера квитанций файла path по порядку.
func steps(t *testing.T, path string) []string {
	t.Helper()
	data, _ := os.ReadFile(path)
	var out []string
	for _, line := range bytes.Split(bytes.TrimSpace(data), []byte("\n")) {
		if len(line) == 0 {
			continue
		}
		r, err := gateway.ParseReceipt(line)
		if err != nil {
			t.Fatal(err)
		}
		var b sqlBody
		json.Unmarshal(r.Body, &b)
		s := r.Step + " " + r.Action
		if r.Step == alert.StepOutcome {
			s += " " + b.Outcome
		}
		out = append(out, s)
	}
	return out
}

// TestSettleWritesWhatTheSystemSays — намерения действий агента без исхода:
// ядро спрашивает о каждом систему (Settler.Fate) по порядку и пишет исход,
// который она дала, с пометкой settled. Не спрашивает о действиях с исходом,
// о вызовах-не-действиях и о чужих агентах; действие не этой системы (nil)
// не трогает. Откат (шаг undo) — тоже действие.
func TestSettleWritesWhatTheSystemSays(t *testing.T) {
	var logs bytes.Buffer
	a, c, path := fateCore(t, slog.New(slog.NewTextHandler(&logs, nil)))
	cutIntent(t, c, "a-1", "execute", alert.StepIntent)
	cutIntent(t, c, "a-2", "execute", alert.StepIntent)
	cutIntent(t, c, "a-3", "execute", alert.StepIntent)
	cutIntent(t, c, "a-4", "execute", alert.StepIntent)
	if err := c.Keep(&sqlBody{Action: gateway.Action{ActionID: "a-4", Time: time.Now().UTC().Format(time.RFC3339Nano), Agent: "support-bot", Tool: "execute", Outcome: "committed"}}); err != nil {
		t.Fatal(err)
	}
	cutIntent(t, c, "a-5", "undo_apply", alert.StepUndo)
	cutIntent(t, c, "a-6", "query", alert.StepIntent)
	other := New(Config{}, &fakeAdapter{settings: Settings{Agent: "other-bot", Receipts: a.settings.Receipts}})
	cutIntent(t, other, "a-7", "execute", alert.StepIntent)
	for id, fate := range map[string]string{"a-1": "committed", "a-2": "failed", "a-3": "other", "a-5": "committed"} {
		a.set(id, fate)
	}
	n, err := c.Settle(context.Background())
	if err != nil || n != 3 {
		t.Fatalf("settled %d: %v", n, err)
	}
	if q := a.questions(); !slices.Equal(q, []string{"a-1", "a-2", "a-3", "a-5"}) {
		t.Fatalf("asked about %v", q)
	}
	got := steps(t, path)
	want := []string{"intent a-1", "intent a-2", "intent a-3", "intent a-4", "outcome a-4 committed", "undo a-5", "intent a-6", "intent a-7",
		"outcome a-1 committed", "outcome a-2 failed", "outcome a-5 committed"}
	if !slices.Equal(got, want) {
		t.Fatalf("receipts:\n%s", strings.Join(got, "\n"))
	}
	outs := outcomesIn(t, path)
	if o := outs[1]; o["settled"] != Settled || o["rows"] != float64(4) {
		t.Fatalf("the settled outcome: %v", o)
	}
	if !strings.Contains(logs.String(), "level=WARN") || !strings.Contains(logs.String(), "its outcome is settled by the system") {
		t.Fatalf("the server's log: %s", logs.String())
	}
	// Второй раз писать нечего: у действий исход есть, чужое не трогается.
	if n, err := c.Settle(context.Background()); err != nil || n != 0 || len(outcomesIn(t, path)) != 4 {
		t.Fatalf("settled again: %d %v", n, err)
	}
}

// TestSettleAsksAgainUntilTheSystemAnswers — система не ответила: исхода
// нет, ошибка, и следующее действие спрашивает снова — раньше своего
// намерения; ответила — исход, и дальше не спрашивается. Исход не того
// действия или не committed/failed адаптеру не прощается.
func TestSettleAsksAgainUntilTheSystemAnswers(t *testing.T) {
	var logs bytes.Buffer
	a, c, path := fateCore(t, slog.New(slog.NewTextHandler(&logs, nil)))
	cutIntent(t, c, "a-1", "execute", alert.StepIntent)
	if n, err := c.Settle(context.Background()); err == nil || n != 0 || !strings.Contains(err.Error(), "the action a-1: the system did not answer") {
		t.Fatalf("settled %d: %v", n, err)
	}
	a.set("a-1", "refused")
	if _, err := c.Settle(context.Background()); err == nil || !strings.Contains(err.Error(), `the adapter gave the outcome "refused"`) {
		t.Fatalf("an outcome refused for a settled action: %v", err)
	}
	delete(a.fates, "a-1")
	if _, err := a.Call(context.Background(), "execute", nil); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(logs.String(), "could not be settled") {
		t.Fatalf("the server's log: %s", logs.String())
	}
	a.set("a-1", "failed")
	if _, err := a.Call(context.Background(), "execute", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Call(context.Background(), "execute", nil); err != nil {
		t.Fatal(err)
	}
	if q := a.questions(); len(q) != 4 {
		t.Fatalf("asked %v, want four times: two Settle, two actions", q)
	}
	got := steps(t, path)
	want := []string{"intent a-1", "intent n-1", "outcome n-1 committed", "outcome a-1 failed", "intent n-2", "outcome n-2 committed", "intent n-3", "outcome n-3 committed"}
	if !slices.Equal(got, want) {
		t.Fatalf("receipts:\n%s", strings.Join(got, "\n"))
	}
}

// TestSettleWritesUnknownWhenTheSystemCannotTell — исхода система не скажет
// и потом (ErrCannotTell): ядро пишет исход unknown с причиной cannot-tell и
// rows_unknown (P-631) — по нему сборщик поднимает тревогу людям, в счёте
// окна худший случай, — и о действии больше не спрашивает ни перед
// следующими действиями, ни при запуске. Это не ошибка выяснения: исходы
// остальных пишутся.
func TestSettleWritesUnknownWhenTheSystemCannotTell(t *testing.T) {
	var logs bytes.Buffer
	a, c, path := fateCore(t, slog.New(slog.NewTextHandler(&logs, nil)))
	cutIntent(t, c, "a-1", "execute", alert.StepIntent)
	cutIntent(t, c, "a-2", "execute", alert.StepIntent)
	a.set("a-1", "cannot")
	a.set("a-2", "committed")
	for range 2 {
		if _, err := a.Call(context.Background(), "execute", nil); err != nil {
			t.Fatal(err)
		}
	}
	if q := a.questions(); !slices.Equal(q, []string{"a-1", "a-2"}) {
		t.Fatalf("asked about %v; want a-1 and a-2 once, before the first action", q)
	}
	if l := logs.String(); !strings.Contains(l, "level=ERROR") || !strings.Contains(l, "the system cannot tell its outcome") || !strings.Contains(l, "action=a-1") || strings.Contains(l, "could not be settled") {
		t.Fatalf("the server's log: %s", l)
	}
	got := steps(t, path)
	want := []string{"intent a-1", "intent a-2", "outcome a-1 unknown", "outcome a-2 committed", "intent n-1", "outcome n-1 committed", "intent n-2", "outcome n-2 committed"}
	if !slices.Equal(got, want) {
		t.Fatalf("receipts:\n%s", strings.Join(got, "\n"))
	}
	o := outcomesIn(t, path)[0]
	if o["cause"] != CauseCannotTell || o["rows_unknown"] != true || o["settled"] != Settled || !strings.Contains(fmt.Sprint(o["error"]), "the system forgot it") {
		t.Fatalf("the outcome the system cannot tell: %v", o)
	}
	// В счёте окна — предел действия (10) за a-1, 4 за a-2 и по строке за
	// n-1 и n-2.
	if _, rows, _, err := c.Usage(time.Now(), ""); err != nil || rows != 16 {
		t.Fatalf("rows in the window: %d, want 16 (%v)", rows, err)
	}
	if n, err := New(Config{}, &fateAdapter{fakeAdapter: fakeAdapter{settings: a.settings}, fates: map[string]string{}}).Settle(context.Background()); err != nil || n != 0 {
		t.Fatalf("settled at the next start %d: %v", n, err)
	}
	if q := a.questions(); len(q) != 2 {
		t.Fatalf("asked about %v", q)
	}
}

// TestSettleGivesACopiedIntentNoSecondOutcome — копия строки намерения,
// дописанная после исхода того же действия (без ключа файл дописать можно,
// P-351), — не оборванное действие: систему о нём не спрашивают, второго
// исхода шлюз не подписывает (P-628).
func TestSettleGivesACopiedIntentNoSecondOutcome(t *testing.T) {
	a, c, path := fateCore(t, nil)
	if _, err := a.Call(context.Background(), "execute", nil); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	f.Write(data[:bytes.IndexByte(data, '\n')+1]) // намерение n-1
	f.Close()
	a.set("n-1", "committed")
	if n, err := c.Settle(context.Background()); err != nil || n != 0 {
		t.Fatalf("settled %d: %v", n, err)
	}
	if q := a.questions(); len(q) != 0 {
		t.Fatalf("asked about %v", q)
	}
	if got := steps(t, path); !slices.Equal(got, []string{"intent n-1", "outcome n-1 committed", "intent n-1"}) {
		t.Fatalf("receipts:\n%s", strings.Join(got, "\n"))
	}
	// Головы нет (её писала версия без состояния): состояние собирается по
	// файлу заново, и копия намерения после исхода в него не идёт.
	if err := os.Remove(a.settings.Receipts.Head); err != nil {
		t.Fatal(err)
	}
	if n, err := c.Settle(context.Background()); err != nil || n != 0 || len(a.questions()) != 0 {
		t.Fatalf("settled after the state was rebuilt %d: %v, asked about %v", n, err, a.questions())
	}
}

// TestSettleAfterARotation — действие оборвалось, и файл квитанций повернули
// (mv, copytruncate, сжатие) до выяснения: оно в состоянии шлюза, и
// выясняется так же, а исход ложится в текущий файл (P-639: прежде выяснение
// читало только текущий файл, и такое действие не выяснялось никогда).
func TestSettleAfterARotation(t *testing.T) {
	for _, kind := range []string{"mv", "copytruncate", "gzip"} {
		t.Run(kind, func(t *testing.T) {
			a, c, path := fateCore(t, nil)
			cutIntent(t, c, "a-1", "execute", alert.StepIntent)
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "mv":
				err = os.Rename(path, path+".1")
			case "copytruncate":
				if err = os.WriteFile(path+".1", data, 0o600); err == nil {
					err = os.Truncate(path, 0)
				}
			case "gzip":
				if err = os.WriteFile(path+".1.gz", data, 0o600); err == nil {
					err = os.Remove(path)
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			a.set("a-1", "committed")
			if n, err := c.Settle(context.Background()); err != nil || n != 1 {
				t.Fatalf("settled %d: %v", n, err)
			}
			if got := steps(t, path); !slices.Equal(got, []string{"outcome a-1 committed"}) {
				t.Fatalf("the current file:\n%s", strings.Join(got, "\n"))
			}
			if _, rows, _, err := c.Usage(time.Now(), ""); err != nil || rows != 4 {
				t.Fatalf("rows in the window: %d (%v)", rows, err)
			}
		})
	}
}

// TestSettleIgnoresATornOrRemovedOutcome — у действия есть исход, а в файле
// его строки нет целиком: последняя строка оборвана (нет перевода строки) или
// её вынул писатель без ключа. Оборванным действие не становится: второго
// исхода шлюз не подписывает, и систему о нём не спрашивают (P-640: прежде
// «оборвано» решалось по отсутствию строки исхода в файле).
func TestSettleIgnoresATornOrRemovedOutcome(t *testing.T) {
	for _, how := range []string{"torn", "removed"} {
		t.Run(how, func(t *testing.T) {
			a, _, path := fateCore(t, nil)
			if _, err := a.Call(context.Background(), "execute", nil); err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			last := bytes.LastIndexByte(data[:len(data)-1], '\n') + 1
			switch how {
			case "torn":
				data = data[:len(data)-10]
			case "removed":
				data = data[:last]
			}
			if err := os.WriteFile(path, data, 0o600); err != nil {
				t.Fatal(err)
			}
			// Новый сервер с тем же файлом: система ответила бы, но спрашивать
			// не о чем — исход есть в состоянии шлюза.
			b := &fateAdapter{fakeAdapter: fakeAdapter{settings: a.settings}, fates: map[string]string{"n-1": "committed"}}
			if n, err := New(Config{}, b).Settle(context.Background()); err != nil || n != 0 {
				t.Fatalf("settled %d: %v", n, err)
			}
			if q := b.questions(); len(q) != 0 {
				t.Fatalf("asked about %v", q)
			}
		})
	}
}

// TestSettleDoesNotReadTheReceiptsFile — выяснение и CutOff берут оборванные
// из состояния шлюза, а не обходом файла квитанций: при запуске на большом
// файле агенты не стоят, пока он читается и проверяются подписи (P-641), и
// в памяти — не тела намерений, а ключи выяснения (P-642).
func TestSettleDoesNotReadTheReceiptsFile(t *testing.T) {
	a, c, _ := fateCore(t, nil)
	cutIntent(t, c, "a-1", "execute", alert.StepIntent)
	cutIntent(t, c, "a-2", "execute", alert.StepIntent)
	a.set("a-1", "committed")
	a.set("a-2", "failed")
	defer func(f func(*os.File, int64, int64, func([]byte, int64, bool)) (int64, error)) { readLines = f }(readLines)
	readLines = func(*os.File, int64, int64, func([]byte, int64, bool)) (int64, error) {
		t.Error("the receipts file is read")
		return 0, errors.New("not to be read")
	}
	if names, err := c.CutOff(); err != nil || !slices.Equal(names, []string{"support-bot"}) {
		t.Fatalf("cut off: %v %v", names, err)
	}
	if n, err := c.Settle(context.Background()); err != nil || n != 2 {
		t.Fatalf("settled %d: %v", n, err)
	}
}

// TestSettleStopsAtTheFirstUnansweredQuestion — система не ответила о первом
// оборванном действии: об остальных в этот раз не спрашивают — каждый вопрос
// ждал бы её срока под замком агента (P-629); ответила — следующее действие
// выясняет все по порядку.
func TestSettleStopsAtTheFirstUnansweredQuestion(t *testing.T) {
	a, c, path := fateCore(t, nil)
	for _, id := range []string{"a-1", "a-2", "a-3"} {
		cutIntent(t, c, id, "execute", alert.StepIntent)
	}
	a.set("a-2", "committed")
	a.set("a-3", "failed")
	n, err := c.Settle(context.Background())
	if err == nil || n != 0 || !strings.Contains(err.Error(), "the action a-1: the system did not answer") ||
		!strings.Contains(err.Error(), "2 more actions cut off in the middle are not asked about this time") {
		t.Fatalf("settled %d: %v", n, err)
	}
	if q := a.questions(); !slices.Equal(q, []string{"a-1"}) {
		t.Fatalf("asked about %v", q)
	}
	a.set("a-1", "failed")
	if _, err := a.Call(context.Background(), "execute", nil); err != nil {
		t.Fatal(err)
	}
	if q := a.questions(); !slices.Equal(q, []string{"a-1", "a-1", "a-2", "a-3"}) {
		t.Fatalf("asked about %v", q)
	}
	got := steps(t, path)
	want := []string{"intent a-1", "intent a-2", "intent a-3", "outcome a-1 failed", "outcome a-2 committed", "outcome a-3 failed", "intent n-1", "outcome n-1 committed"}
	if !slices.Equal(got, want) {
		t.Fatalf("receipts:\n%s", strings.Join(got, "\n"))
	}
}

// TestAPanicInFateIsContained — паника адаптера в вопросе о действии: сервер
// не падает и не паникует так перед каждым действием — ERROR со стеком,
// соединение адаптера закрыто, остальные выясняются (P-630). Исхода у
// действия нет: паника — ошибка сервера, а не ответ системы, и unknown
// навсегда закрыл бы то, что скажет исправленный сервер, — его спросит
// следующий запуск.
func TestAPanicInFateIsContained(t *testing.T) {
	var logs bytes.Buffer
	a, c, path := fateCore(t, slog.New(slog.NewTextHandler(&logs, nil)))
	cutIntent(t, c, "a-1", "execute", alert.StepIntent)
	cutIntent(t, c, "a-2", "execute", alert.StepIntent)
	a.set("a-1", "panic")
	a.set("a-2", "committed")
	a.mu.Lock()
	a.open = true
	a.mu.Unlock()
	if n, err := c.Settle(context.Background()); err != nil || n != 1 {
		t.Fatalf("settled %d: %v", n, err)
	}
	a.mu.Lock()
	open := a.open
	a.mu.Unlock()
	if open {
		t.Fatal("the connection of the adapter is kept after the panic")
	}
	if l := logs.String(); !strings.Contains(l, "level=ERROR") || !strings.Contains(l, "failed inside the server") || !strings.Contains(l, "a bug in the reading of the answer") ||
		!strings.Contains(l, "goroutine") {
		t.Fatalf("the server's log: %s", l)
	}
	for range 2 {
		if _, err := a.Call(context.Background(), "execute", nil); err != nil {
			t.Fatal(err)
		}
	}
	if q := a.questions(); !slices.Equal(q, []string{"a-1", "a-2"}) {
		t.Fatalf("asked about %v; want a-1 and a-2 once", q)
	}
	if got := steps(t, path); !slices.Equal(got, []string{"intent a-1", "intent a-2", "outcome a-2 committed", "intent n-1", "outcome n-1 committed", "intent n-2", "outcome n-2 committed"}) {
		t.Fatalf("receipts:\n%s", strings.Join(got, "\n"))
	}
	a.set("a-1", "failed")
	next := &fateAdapter{fakeAdapter: fakeAdapter{settings: a.settings}, fates: map[string]string{"a-1": "failed"}}
	if n, err := New(Config{}, next).Settle(context.Background()); err != nil || n != 1 {
		t.Fatalf("settled at the next start %d: %v", n, err)
	}
}

// TestAPanicOrALostReceiptIsSettledByTheNextAction — паника посреди действия
// и незаписанная квитанция исхода оставляют намерение без исхода: следующее
// действие сначала спрашивает систему о нём (P-610).
func TestAPanicOrALostReceiptIsSettledByTheNextAction(t *testing.T) {
	a, c, path := fateCore(t, nil)
	if _, err := a.Call(context.Background(), "execute", nil); err != nil {
		t.Fatal(err)
	}
	// Паника: ядро отвечает ошибкой, а следующее действие выясняет оборванное.
	out := c.Handle([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"boom","arguments":{}}}`))
	if !bytes.Contains(out, []byte("-32603")) {
		t.Fatalf("%s", out)
	}
	a.set("n-2", "failed")
	if _, err := a.Call(context.Background(), "execute", nil); err != nil {
		t.Fatal(err)
	}
	// Квитанция исхода не записалась: голова цепочки — каталог, пока идёт
	// действие; потом файл на месте, и следующее действие выясняет.
	head := a.settings.Receipts.Head
	b := &sqlBody{SQL: "UPDATE t SET x = 2"}
	err := c.Act(context.Background(), "execute", b, func(st *Step) error {
		if err := st.Intent(); err != nil {
			return err
		}
		if err := os.Rename(head, head+".kept"); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(head, 0o700); err != nil {
			t.Fatal(err)
		}
		st.Committed()
		return nil
	})
	var e *Ended
	if !errors.As(err, &e) || e.Lost == nil {
		t.Fatalf("the receipt was not lost: %v", err)
	}
	if err := os.Remove(head); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(head+".kept", head); err != nil {
		t.Fatal(err)
	}
	a.set("n-4", "committed")
	if _, err := a.Call(context.Background(), "execute", nil); err != nil {
		t.Fatal(err)
	}
	got := steps(t, path)
	want := []string{"intent n-1", "outcome n-1 committed", "intent n-2", "outcome n-2 failed", "intent n-3", "outcome n-3 committed",
		"intent n-4", "outcome n-4 committed", "intent n-5", "outcome n-5 committed"}
	if !slices.Equal(got, want) {
		t.Fatalf("receipts:\n%s", strings.Join(got, "\n"))
	}
	if q := a.questions(); !slices.Equal(q, []string{"n-2", "n-4"}) {
		t.Fatalf("asked about %v", q)
	}
}

// TestRowsUnknownCountsAsTheWorstCase — исход выяснен, а счёт строк потерян
// (rows_unknown): в счёте окна — предел действия, без него — предел окна, как
// у намерения без исхода; больше известного — известное.
func TestRowsUnknownCountsAsTheWorstCase(t *testing.T) {
	for _, c := range []struct {
		lim  Limits
		rows int
		want int
	}{
		{Limits{RowLimit: 10, WindowRows: 100, Window: time.Hour}, 0, 10},
		{Limits{WindowRows: 30, Window: time.Hour}, 0, 30},
		{Limits{RowLimit: 10, WindowRows: 100, Window: time.Hour}, 25, 25},
	} {
		path := filepath.Join(t.TempDir(), "receipts.jsonl")
		core := coreOn(t, path, c.lim)
		b := &sqlBody{Action: gateway.Action{ActionID: "a-1", Time: time.Now().UTC().Format(time.RFC3339Nano), Agent: "support-bot", Tool: "execute",
			Outcome: "committed", Rows: c.rows, RowsUnknown: true}}
		if err := core.Keep(b); err != nil {
			t.Fatal(err)
		}
		if _, rows, _, err := coreOn(t, path, c.lim).Usage(time.Now(), ""); err != nil || rows != c.want {
			t.Fatalf("%+v: %d rows in the window, want %d (%v)", c, rows, c.want, err)
		}
	}
}

// TestActionsSettleACutOffAction — список actions с намерением без исхода:
// под свободным замком агента оборванное выясняется у системы, и список уже
// с исходом settled (P-644: агент, которому велено не повторять действие с
// неизвестным исходом, ждал исхода, а сервер — его следующего действия).
// Второй список систему не спрашивает: спрашивать не о чем.
func TestActionsSettleACutOffAction(t *testing.T) {
	a, c, path := fateCore(t, nil)
	cutIntent(t, c, "a-1", "execute", alert.StepIntent)
	a.set("a-1", "failed")
	for range 2 {
		list, err := c.LatestSettled(context.Background(), 10)
		if err != nil || len(list) != 1 || list[0].Step != alert.StepOutcome || list[0].Outcome != "failed" {
			t.Fatalf("the list: %+v %v", list, err)
		}
		var b map[string]any
		json.Unmarshal(list[0].Body, &b)
		if b["settled"] != Settled {
			t.Fatalf("the listed outcome: %v", b)
		}
	}
	if q := a.questions(); !slices.Equal(q, []string{"a-1"}) {
		t.Fatalf("asked about %v", q)
	}
	if got := steps(t, path); !slices.Equal(got, []string{"intent a-1", "outcome a-1 failed"}) {
		t.Fatalf("receipts:\n%s", strings.Join(got, "\n"))
	}
}

// TestActionsDoNotWaitForARunningAction — замок агента держит идущее
// действие (здесь — другой экземпляр того же агента): список не ждёт его
// дольше readLockWait и отдаёт намерение как есть, систему не спрашивая.
// Список без намерений без исхода замка не ждёт вовсе.
func TestActionsDoNotWaitForARunningAction(t *testing.T) {
	defer func(w time.Duration) { readLockWait = w }(readLockWait)
	readLockWait = 200 * time.Millisecond
	a, c, _ := fateCore(t, nil)
	cutIntent(t, c, "a-1", "execute", alert.StepIntent)
	a.set("a-1", "failed")
	unlock, err := New(Config{}, &fakeAdapter{settings: a.settings}).ActionLock(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	list, err := c.LatestSettled(context.Background(), 10)
	if d := time.Since(start); err != nil || d > 2*time.Second || len(list) != 1 || list[0].Step != alert.StepIntent {
		t.Fatalf("the list after %s: %+v %v", d, list, err)
	}
	if q := a.questions(); len(q) != 0 {
		t.Fatalf("asked about %v while the action ran", q)
	}
	unlock()
	if err := c.Keep(&sqlBody{Action: gateway.Action{ActionID: "a-1", Time: time.Now().UTC().Format(time.RFC3339Nano), Agent: "support-bot", Tool: "execute", Outcome: "committed"}}); err != nil {
		t.Fatal(err)
	}
	readLockWait = 3 * time.Second
	unlock, err = New(Config{}, &fakeAdapter{settings: a.settings}).ActionLock(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	start = time.Now()
	if list, err := c.LatestSettled(context.Background(), 10); err != nil || time.Since(start) > 2*time.Second || len(list) != 1 || list[0].Outcome != "committed" {
		t.Fatalf("the list after %s: %+v %v", time.Since(start), list, err)
	}
}

// TestActionsShowPendingWhenTheSystemIsSilent — система не ответила: список
// с намерением как есть, без ошибки агенту, WARN в журнал сервера; ответила
// потом — следующий список уже с исходом.
func TestActionsShowPendingWhenTheSystemIsSilent(t *testing.T) {
	var logs bytes.Buffer
	a, c, _ := fateCore(t, slog.New(slog.NewTextHandler(&logs, nil)))
	cutIntent(t, c, "a-1", "execute", alert.StepIntent)
	list, err := c.LatestSettled(context.Background(), 10)
	if err != nil || len(list) != 1 || list[0].Step != alert.StepIntent {
		t.Fatalf("the list: %+v %v", list, err)
	}
	if !strings.Contains(logs.String(), "level=WARN") || !strings.Contains(logs.String(), "the system did not answer") {
		t.Fatalf("the server's log: %s", logs.String())
	}
	a.set("a-1", "committed")
	if list, err := c.LatestSettled(context.Background(), 10); err != nil || len(list) != 1 || list[0].Outcome != "committed" {
		t.Fatalf("the list: %+v %v", list, err)
	}
}

// TestActionsShowAnOutcomeSettledByAnother — оборванное действие выяснил
// другой (выяснение при запуске в фоне или другой сеанс того же агента),
// пока actions ждал замка действий агента: сам вызов ничего не выясняет, а
// список — с исходом, а не прочитанный до замка: прежде он показывал
// действие без исхода, а после поворота файла — пустой список (P-673).
// Подмена readLines отмечает первое чтение файла, и другой выясняет после
// него; теперь до замка список не читается, и ждать нечего, кроме срока.
func TestActionsShowAnOutcomeSettledByAnother(t *testing.T) {
	defer func(w time.Duration) { readLockWait = w }(readLockWait)
	readLockWait = 10 * time.Second
	for _, rotated := range []bool{false, true} {
		name := "the same file"
		if rotated {
			name = "after a rotation"
		}
		t.Run(name, func(t *testing.T) {
			a, c, path := fateCore(t, nil)
			cutIntent(t, c, "a-1", "execute", alert.StepIntent)
			want := []string{"intent a-1", "outcome a-1 failed"}
			if rotated {
				if err := os.Rename(path, path+".1"); err != nil {
					t.Fatal(err)
				}
				want = want[1:]
			}
			other := &fateAdapter{fakeAdapter: fakeAdapter{settings: a.settings}, fates: map[string]string{"a-1": "failed"}}
			oc := New(Config{}, other)
			unlock, err := oc.ActionLock(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			read := readLines
			defer func() { readLines = read }()
			listed := make(chan struct{})
			var once sync.Once
			readLines = func(f *os.File, from, size int64, each func([]byte, int64, bool)) (int64, error) {
				n, err := read(f, from, size, each)
				once.Do(func() { close(listed) })
				return n, err
			}
			type result struct {
				list []Entry
				err  error
			}
			got := make(chan result, 1)
			go func() {
				list, err := c.LatestSettled(context.Background(), 10)
				got <- result{list, err}
			}()
			select {
			case <-listed:
			case <-time.After(300 * time.Millisecond):
			}
			n, err := oc.settle(context.Background())
			unlock()
			if err != nil || n != 1 {
				t.Fatalf("the other session settled %d: %v", n, err)
			}
			var r result
			select {
			case r = <-got:
			case <-time.After(20 * time.Second):
				t.Fatal("no list after the lock was free")
			}
			if r.err != nil || len(r.list) != 1 || r.list[0].Step != alert.StepOutcome || r.list[0].Outcome != "failed" {
				t.Fatalf("the list: %+v %v", r.list, r.err)
			}
			if q := a.questions(); len(q) != 0 {
				t.Fatalf("this session asked about %v, settled by the other", q)
			}
			if got := steps(t, path); !slices.Equal(got, want) {
				t.Fatalf("receipts:\n%s", strings.Join(got, "\n"))
			}
		})
	}
}

// TestCutOffNamesEveryAgentWithAnOpenIntent — имена агентов шлюза с
// действием без исхода в состоянии шлюза (P-644): действие с исходом, копия
// намерения после исхода, вызов-не-действие и квитанции другого шлюза в том
// же файле имени не дают; откат (undo) — действие.
func TestCutOffNamesEveryAgentWithAnOpenIntent(t *testing.T) {
	a, c, path := fateCore(t, nil)
	as := func(agent string) *Core {
		s := a.settings
		s.Agent = agent
		return New(Config{}, &fakeAdapter{settings: s})
	}
	cutIntent(t, as("petrov"), "a-1", "execute", alert.StepIntent)
	cutIntent(t, c, "a-2", "execute", alert.StepIntent)
	cutIntent(t, as("ivanov"), "a-3", "execute", alert.StepIntent)
	if err := as("ivanov").Keep(&sqlBody{Action: gateway.Action{ActionID: "a-3", Time: time.Now().UTC().Format(time.RFC3339Nano), Agent: "ivanov", Tool: "execute", Outcome: "failed"}}); err != nil {
		t.Fatal(err)
	}
	// Копия намерения после исхода — не обрыв (P-351).
	data, _ := os.ReadFile(path)
	lines := bytes.SplitAfter(data, []byte("\n"))
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	f.Write(lines[2])
	f.Close()
	cutIntent(t, as("sidorov"), "a-4", "undo_apply", alert.StepUndo)
	cutIntent(t, as("kuznetsov"), "a-5", "query", alert.StepIntent)
	s := a.settings
	s.Agent, s.Receipts.Gateway, s.Receipts.Head = "smirnov", "another-gateway", path+".another.head"
	cutIntent(t, New(Config{}, &fakeAdapter{settings: s}), "a-6", "execute", alert.StepIntent)
	names, err := c.CutOff()
	if err != nil || !slices.Equal(names, []string{"petrov", "sidorov", "support-bot"}) {
		t.Fatalf("cut off: %v %v", names, err)
	}
	// Состояние, собранное по файлу заново (головы нет), — те же имена.
	if err := os.Remove(a.settings.Receipts.Head); err != nil {
		t.Fatal(err)
	}
	if names, err := c.CutOff(); err != nil || !slices.Equal(names, []string{"petrov", "sidorov", "support-bot"}) {
		t.Fatalf("cut off by the rebuilt state: %v %v", names, err)
	}
	if names, err := New(Config{}, &fakeAdapter{settings: Settings{Agent: "x"}}).CutOff(); err != nil || len(names) != 0 {
		t.Fatalf("without a receipts file: %v %v", names, err)
	}
}

// TestCutOffActionInTheWindowIsNamed — окно занято прерванным действием без
// исхода: отказ называет его, а не «поднимите предел» (P-1061). Не прошло бы
// действие и без него — слова прежние; исход выяснен — действие проходит.
func TestCutOffActionInTheWindowIsNamed(t *testing.T) {
	a, c, _ := fateCore(t, nil)
	a.settings.Limits = Limits{RowLimit: 100, WindowRows: 100, Window: time.Hour}
	usual := errors.New("the agent would have changed too much")
	try := func(rows int, info map[string]any) (string, gateway.Action) {
		t.Helper()
		b := &sqlBody{SQL: "UPDATE t"}
		err := c.Act(context.Background(), "execute", b, func(st *Step) error {
			_, used, _, err := c.Usage(time.Now(), st.ActionID())
			if err != nil {
				return err
			}
			if used+rows > 100 {
				return st.Refuse(CauseWindowRows, info, usual)
			}
			st.Changed(rows)
			st.Committed()
			return nil
		})
		if err == nil {
			return "", b.Action
		}
		return err.Error(), b.Action
	}
	if text, _ := try(7, nil); text != "" {
		t.Fatal(text)
	}
	cutIntent(t, c, "cut-1", "execute", alert.StepIntent)
	info := map[string]any{"rows": 1, "limit": 100}
	text, b := try(1, info)
	if !strings.Contains(text, "action cut-1 was cut off in the middle, and the outcome is not known yet") || !strings.Contains(text, "could have changed, 100,") ||
		!strings.Contains(text, "limit of 100 in 1h0m0s") || strings.Contains(text, usual.Error()) {
		t.Fatalf("the refusal does not name the action: %s", text)
	}
	if b.Outcome != "refused" || b.Cause != CauseWindowRows || b.Info["unsettled"] != "cut-1" || b.Info["unsettled_rows"] != 100 || b.Info["limit"] != 100 || len(info) != 2 {
		t.Fatalf("%+v, the caller's info %v", b, info)
	}
	// Без числа строк (система с HTTP API) — одна запись.
	if text, _ := try(1, nil); !strings.Contains(text, "action cut-1 was cut off") {
		t.Fatal(text)
	}
	// 7 уже изменено: 93 строки прошли бы без прерванного, 94 — нет.
	if text, _ := try(93, map[string]any{"rows": 93}); !strings.Contains(text, "action cut-1 was cut off") {
		t.Fatal(text)
	}
	if text, b := try(94, map[string]any{"rows": 94}); !strings.Contains(text, usual.Error()) || b.Info["unsettled"] != nil {
		t.Fatalf("an action over the limit by itself: %s %v", text, b.Info)
	}
	cutIntent(t, c, "cut-2", "execute", alert.StepIntent)
	if text, _ := try(1, nil); !strings.Contains(text, "action cut-1 and 1 more were cut off") || !strings.Contains(text, "could have changed, 200,") {
		t.Fatal(text)
	}
	// Другой предел — слова его.
	err := c.Act(context.Background(), "execute", &sqlBody{SQL: "UPDATE t"}, func(st *Step) error { return st.Refuse(CauseRowLimit, nil, usual) })
	if err == nil || !strings.Contains(err.Error(), usual.Error()) {
		t.Fatal(err)
	}
	a.set("cut-1", "failed")
	a.set("cut-2", "failed")
	if text, _ := try(93, nil); text != "" {
		t.Fatalf("after the outcomes are known: %s", text)
	}
}
