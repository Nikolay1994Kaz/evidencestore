package mcp1c

import (
	"context"
	"encoding/json"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/alert"
	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
	"github.com/Nikolay1994Kaz/evidencestore/internal/mcpcore"
)

// logs — журнал сервера в тесте.
type logs struct {
	mu   sync.Mutex
	recs []slog.Record
}

func (l *logs) Enabled(context.Context, slog.Level) bool { return true }
func (l *logs) Handle(_ context.Context, r slog.Record) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.recs = append(l.recs, r)
	return nil
}
func (l *logs) WithAttrs([]slog.Attr) slog.Handler { return l }
func (l *logs) WithGroup(string) slog.Handler      { return l }

// count — сколько записей уровня level.
func (l *logs) count(level slog.Level) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for _, r := range l.recs {
		if r.Level == level {
			n++
		}
	}
	return n
}

// TestLogLevel — журнал регистрации базы не пишет событий уровня
// «Информация», или расширение старое и не говорит, какие пишет: действия не
// идут — без событий «Улики.Действие» у транзакций агента нет номера
// действия, и сборщик не свяжет их с квитанциями (P-609). Чтения идут. В
// журнал сервера — ERROR один раз. Уровень вернули — действия идут снова.
func TestLogLevel(t *testing.T) {
	for _, c := range []struct {
		name   string
		levels []string
		want   string
	}{
		{"errors and warnings", []string{"warning", "error"}, "it records only warning, error"},
		{"nothing", []string{}, "it records nothing"},
		{"an old extension", nil, "update the extension"},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t, Config{})
			h := &logs{}
			e.s.log = slog.New(h)
			e.f.levels = c.levels
			for range 2 {
				text, isErr, _ := e.call(t, context.Background(), "execute", ops)
				if !isErr || !strings.Contains(text, c.want) || !strings.Contains(text, "nothing was sent to 1C") {
					t.Fatalf("%v %s", isErr, text)
				}
			}
			if len(e.f.sent()) != 0 {
				t.Fatal("the action went to 1C")
			}
			if text, isErr, _ := e.call(t, context.Background(), "query", `{"text":"ВЫБРАТЬ 1"}`); isErr {
				t.Fatalf("a read was refused: %s", text)
			}
			rs := e.receipts(t)
			if len(rs) != 2 || rs[0].Step != alert.StepOutcome || rs[0].body.Outcome != "failed" || rs[0].body.Cause != "" ||
				!strings.Contains(rs[0].body.Error, c.want) {
				t.Fatalf("receipts: %s", bodies(rs))
			}
			if n := h.count(slog.LevelError); n != 1 {
				t.Fatalf("%d errors in the log of the server, want 1", n)
			}
			e.f.mu.Lock()
			e.f.levels = []string{"note", "information", "warning", "error"}
			e.f.mu.Unlock()
			if text, isErr, _ := e.call(t, context.Background(), "execute", ops); isErr {
				t.Fatalf("the level is back, and the action is refused: %s", text)
			}
		})
	}
}

// intent — намерение действия id агента сервера s без исхода: так его
// оставляет сервер, убитый посреди действия (kill -9). ref — на что оно
// ссылается.
func intent(t *testing.T, s *Server, id string, ref gateway.Ref) {
	t.Helper()
	rc := Receipt{Action: gateway.Action{ActionID: id, Time: s.now().UTC().Format(time.RFC3339Nano), Agent: s.cfg.Agent, Tool: "execute", Reason: "a new product"},
		Ops: json.RawMessage(`[{"op":"create","type":"Справочник.Товары","fields":{"Наименование":"Хлеб"}}]`), User: "esmcp"}
	if err := s.core.Intent(&rc, alert.StepIntent, ref); err != nil {
		t.Fatal(err)
	}
}

// fences — номера, которые сервер закрывал в 1С.
func (f *fake1C) fences() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, c := range f.calls {
		if id, ok := strings.CutPrefix(c, "POST /hs/es/fence/"); ok {
			out = append(out, id)
		}
	}
	return out
}

// outcomes — квитанции исхода по номерам действий.
func outcomes(rs []rec) map[string]Receipt {
	out := map[string]Receipt{}
	for _, r := range rs {
		if r.Step == alert.StepOutcome {
			out[r.body.ActionID] = r.body
		}
	}
	return out
}

// TestSettle — сервер убит посреди действий (kill -9): в квитанциях их
// намерения без исхода, и в счёте окна они идут худшим случаем. Новый
// запуск закрывает их номера в 1С (fence) и дописывает исходы: то, что 1С
// зафиксировала, — committed со строками от 1С; то, до чего она не дошла, —
// failed (P-604). Действие с исходом, намерение другого агента и намерение,
// которое ссылается не на эту 1С (действие PostgreSQL в том же файле), не
// трогаются.
func TestSettle(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, Config{RowLimit: 5, WindowRows: 12, Window: time.Hour})
	if text, isErr, _ := e.call(t, ctx, "execute", ops); isErr {
		t.Fatal(text)
	}
	done := e.receipts(t)[0].body.ActionID
	in1C := func(id string) gateway.Ref { return gateway.Ref{Source: "1c", Subject: id} }
	intent(t, e.s, "cut-committed", in1C("cut-committed"))
	intent(t, e.s, "cut-never", in1C("cut-never"))
	intent(t, e.s, "pg-action", gateway.Ref{Source: "pg", Subject: "1234"})
	other := New(Config{Agent: "other-bot", URL: e.s.cfg.URL, User: "esmcp", ReceiptsPath: e.rp, HeadPath: e.rp + ".head", Key: e.key, Gateway: "esmcp-1c"}, nil)
	intent(t, other, "other-agent", in1C("other-agent"))
	e.f.mu.Lock()
	e.f.done["cut-committed"] = answer{ActionID: "cut-committed", Outcome: "committed", Rows: 3}
	e.f.mu.Unlock()

	b := New(e.s.cfg, nil) // новый запуск
	n, err := b.Settle(ctx)
	if err != nil || n != 2 {
		t.Fatalf("settled %d: %v", n, err)
	}
	if f := e.f.fences(); !slices.Equal(f, []string{"cut-committed", "cut-never"}) {
		t.Fatalf("fenced %v", f)
	}
	rs := e.receipts(t)
	got := outcomes(rs)
	if o := got["cut-committed"]; o.Outcome != "committed" || o.Rows != 3 || o.Error != "" || o.Agent != "support-bot" || o.Reason != "a new product" {
		t.Fatalf("receipts: %s", bodies(rs))
	}
	if o := got["cut-never"]; o.Outcome != "failed" || o.Rows != 0 || !strings.Contains(o.Error, "did not run and will not") {
		t.Fatalf("receipts: %s", bodies(rs))
	}
	if _, ok := got[done]; !ok || len(got) != 3 {
		t.Fatalf("receipts: %s", bodies(rs))
	}
	if !strings.Contains(string(rs[len(rs)-1].Body), `"settled"`) {
		t.Fatalf("the outcome does not say it was settled later: %s", rs[len(rs)-1].Body)
	}
	if a := e.f.done["cut-never"]; a.Outcome != "fenced" {
		t.Fatalf("the action id was not fenced: %+v", a)
	}
	// Второй раз выяснять нечего.
	if n, err := b.Settle(ctx); err != nil || n != 0 || len(e.f.fences()) != 2 {
		t.Fatalf("settled again: %d %v %v", n, err, e.f.fences())
	}
	// Окно: 12 строк; в счёте — 1 (первое действие), 3 (выясненное), 0 (не
	// было) и 5 за действие PostgreSQL без исхода (худший случай). Остаток —
	// 3; без исходов было бы 0.
	be := env{f: e.f, s: b, key: e.key, rp: e.rp}
	if text, isErr, _ := be.call(t, ctx, "execute", ops); isErr {
		t.Fatal(text)
	}
	sent := e.f.sent()
	if got := sent[len(sent)-1]["budget"]; got != float64(3) {
		t.Fatalf("the budget of the next action is %v, want 3", got)
	}
}

// TestSettleLater — при запуске 1С не ответила на fence: намерение остаётся
// без исхода, и его исход выясняет первое действие сервера — раньше своего
// намерения.
func TestSettleLater(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, Config{})
	intent(t, e.s, "cut", gateway.Ref{Source: "1c", Subject: "cut"})
	b := New(e.s.cfg, nil)
	e.f.mu.Lock()
	e.f.down = true
	e.f.mu.Unlock()
	if n, err := b.Settle(ctx); err == nil || n != 0 {
		t.Fatalf("settled %d without 1C: %v", n, err)
	}
	if rs := e.receipts(t); len(rs) != 1 {
		t.Fatalf("receipts: %s", bodies(rs))
	}
	e.f.mu.Lock()
	e.f.down = false
	e.f.mu.Unlock()
	be := env{f: e.f, s: b, key: e.key, rp: e.rp}
	if text, isErr, _ := be.call(t, ctx, "execute", ops); isErr {
		t.Fatal(text)
	}
	rs := e.receipts(t)
	if len(rs) != 4 || rs[1].Step != alert.StepOutcome || rs[1].body.ActionID != "cut" || rs[1].body.Outcome != "failed" ||
		rs[2].Step != alert.StepIntent || rs[3].body.Outcome != "committed" {
		t.Fatalf("receipts: %s", bodies(rs))
	}
	// Выяснено — следующее действие не выясняет снова.
	fenced := len(e.f.fences())
	if text, isErr, _ := be.call(t, ctx, "execute", ops); isErr || len(e.f.fences()) != fenced {
		t.Fatalf("%v %s, fenced %v", isErr, text, e.f.fences())
	}
}

// TestSettleBusy — замок действий агента держит идущее действие другого
// запуска: его намерение — ещё не оборванное действие. Settle его не ждёт
// дольше ctx, номеров не закрывает и исходов не пишет.
func TestSettleBusy(t *testing.T) {
	e := newEnv(t, Config{})
	intent(t, e.s, "running", gateway.Ref{Source: "1c", Subject: "running"})
	unlock, err := e.s.core.ActionLock(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	if n, err := New(e.s.cfg, nil).Settle(ctx); err == nil || n != 0 {
		t.Fatalf("settled %d while another action held the lock: %v", n, err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("waited %s for the lock", d)
	}
	if f := e.f.fences(); len(f) != 0 {
		t.Fatalf("fenced %v", f)
	}
	if rs := e.receipts(t); len(rs) != 1 {
		t.Fatalf("receipts: %s", bodies(rs))
	}
}

// TestSettleWaitsForTheServersUser — пользователь 1С сервера не только его
// (администратор) или журнал базы не годен: исходы оборванных действий не
// выясняются — fence с ним не идёт, как и действия; годен снова — выясняются.
func TestSettleWaitsForTheServersUser(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, Config{})
	intent(t, e.s, "cut", gateway.Ref{Source: "1c", Subject: "cut"})
	e.f.mu.Lock()
	e.f.admin = true
	e.f.mu.Unlock()
	if n, err := New(e.s.cfg, nil).Settle(ctx); err == nil || n != 0 || !strings.Contains(err.Error(), "administrative rights") {
		t.Fatalf("settled %d with a shared user: %v", n, err)
	}
	if f := e.f.fences(); len(f) != 0 {
		t.Fatalf("fenced %v with a shared user", f)
	}
	e.f.mu.Lock()
	e.f.admin = false
	e.f.mu.Unlock()
	if n, err := New(e.s.cfg, nil).Settle(ctx); err != nil || n != 1 {
		t.Fatalf("settled %d: %v", n, err)
	}
}

// TestSettleWritesUnknownWhenTheFenceCannotTell — исхода не знает и сама
// 1С: транзакцию действия закончил чужой код, и fence отвечает unknown. Это
// «не скажет и потом», а не неответ: проход выяснения не останавливается на
// нём (P-632), исход — unknown с причиной cannot-tell и rows_unknown: людям
// тревога сборщика, в счёте окна — худший случай (P-631); оборванное после
// него выясняется, а о нём больше не спрашивают.
func TestSettleWritesUnknownWhenTheFenceCannotTell(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, Config{})
	in1C := func(id string) gateway.Ref { return gateway.Ref{Source: "1c", Subject: id} }
	intent(t, e.s, "cut-unknown", in1C("cut-unknown"))
	intent(t, e.s, "cut-later", in1C("cut-later"))
	e.f.mu.Lock()
	e.f.done["cut-unknown"] = answer{ActionID: "cut-unknown", Outcome: "unknown"}
	e.f.mu.Unlock()
	b := New(e.s.cfg, nil) // новый запуск
	if n, err := b.Settle(ctx); err != nil || n != 2 {
		t.Fatalf("settled %d: %v", n, err)
	}
	rs := e.receipts(t)
	got := outcomes(rs)
	if o := got["cut-later"]; o.Outcome != "failed" {
		t.Fatalf("the action after the one 1C cannot tell: %+v", o)
	}
	if o := got["cut-unknown"]; o.Outcome != "unknown" || o.Cause != mcpcore.CauseCannotTell || !o.RowsUnknown || o.Reason != "a new product" ||
		!strings.Contains(o.Error, `the fence of cut-unknown with the outcome "unknown"`) {
		t.Fatalf("the outcome of the action 1C cannot tell: %+v", o)
	}
	for _, r := range rs {
		if r.Step == alert.StepOutcome && r.body.ActionID == "cut-unknown" && !strings.Contains(string(r.Body), `"settled"`) {
			t.Fatalf("the outcome is not marked settled: %s", r.Body)
		}
	}
	be := env{f: e.f, s: b, key: e.key, rp: e.rp}
	for range 2 {
		if text, isErr, _ := be.call(t, ctx, "execute", ops); isErr {
			t.Fatal(text)
		}
	}
	if f := e.f.fences(); !slices.Equal(f, []string{"cut-unknown", "cut-later"}) {
		t.Fatalf("fenced %v: the actions ask 1C again", f)
	}
}

// TestSettleWhenTheFenceIsNotAnswered — пользователь 1С сверен, а fence не
// ответил (обрыв): исхода нет — ни committed, ни failed по догадке, ошибка,
// и выяснение повторится; ответил — failed.
func TestSettleWhenTheFenceIsNotAnswered(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, Config{})
	intent(t, e.s, "cut", gateway.Ref{Source: "1c", Subject: "cut"})
	b := New(e.s.cfg, nil)
	e.f.mu.Lock()
	e.f.fenceDown = true
	e.f.mu.Unlock()
	if n, err := b.Settle(ctx); err == nil || n != 0 {
		t.Fatalf("settled %d without the fence: %v", n, err)
	}
	if rs := e.receipts(t); len(rs) != 1 {
		t.Fatalf("an outcome was written without the fence: %s", bodies(rs))
	}
	e.f.mu.Lock()
	e.f.fenceDown = false
	e.f.mu.Unlock()
	if n, err := b.Settle(ctx); err != nil || n != 1 {
		t.Fatalf("settled %d: %v", n, err)
	}
	if o := outcomes(e.receipts(t))["cut"]; o.Outcome != "failed" {
		t.Fatalf("the outcome: %+v", o)
	}
}

// TestActionsSettleTheCutOffAction — живой прогон 08.12 (P-644): действие
// сотрудника оборвано kill -9, новый запуск его не выяснил (человек из списка
// сотрудников, не из agents), и агент, которому велено не повторять действие
// с неизвестным исходом, спрашивает actions. Теперь actions сам закрывает
// номер в 1С и показывает выясненный исход; 1С не ответила — показывает
// pending, без ошибки, и спросит снова при следующем actions.
func TestActionsSettleTheCutOffAction(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, Config{})
	intent(t, e.s, "cut", gateway.Ref{Source: "1c", Subject: "cut"})
	b := New(e.s.cfg, nil) // новый запуск; агента при запуске не выясняли
	be := env{f: e.f, s: b, key: e.key, rp: e.rp}
	e.f.mu.Lock()
	e.f.down = true
	e.f.mu.Unlock()
	text, isErr, _ := be.call(t, ctx, "actions", `{}`)
	if isErr || !strings.Contains(text, `"outcome":"pending"`) {
		t.Fatalf("1C is down: %v %s", isErr, text)
	}
	e.f.mu.Lock()
	e.f.down = false
	e.f.mu.Unlock()
	text, isErr, _ = be.call(t, ctx, "actions", `{}`)
	if isErr || !strings.Contains(text, `"outcome":"failed"`) || !strings.Contains(text, "the action ended without its outcome receipt") || strings.Contains(text, `"pending"`) {
		t.Fatalf("%v %s", isErr, text)
	}
	if f := e.f.fences(); !slices.Equal(f, []string{"cut"}) {
		t.Fatalf("fenced %v", f)
	}
	rs := e.receipts(t)
	if len(rs) != 2 || rs[1].Step != alert.StepOutcome || rs[1].body.ActionID != "cut" || rs[1].body.Outcome != "failed" {
		t.Fatalf("receipts: %s", bodies(rs))
	}
	// Описание actions так и говорит: ждать следующего действия не надо.
	raw, _ := json.Marshal(b.Tools())
	if !strings.Contains(string(raw), "settled with 1C first") {
		t.Fatalf("%s", raw)
	}
}
