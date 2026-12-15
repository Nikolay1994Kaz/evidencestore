package mcpcore

// Учёт расхода агента и замок его действий (ledger.go) изнутри: откуда
// берётся счёт (состояние шлюза, state.go), и куда ведёт путь замка.
// Насквозь — пределы действий PostgreSQL, ротация файла квитанций, отмена в
// очереди за замком — в тестах internal/mcpserver.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/alert"
	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
)

// testKey — ключ шлюза в тестах: один на все ядра над одним файлом, как у
// сеансов одного esmcp.
var testKey = func() ed25519.PrivateKey {
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	return k
}()

// coreOn — ядро агента support-bot над подставным адаптером: квитанции шлюза
// esmcp в файл path, пределы lim.
func coreOn(t *testing.T, path string, lim Limits) *Core {
	t.Helper()
	return New(Config{}, &fakeAdapter{settings: Settings{Agent: "support-bot",
		Receipts: Receipts{Path: path, Head: path + ".head", Key: testKey, Gateway: "esmcp"}, Limits: lim}})
}

// sqlBody — тело квитанции с полем системы рядом с общими (как у
// PostgreSQL — текст SQL).
type sqlBody struct {
	gateway.Action
	SQL string `json:"sql"`
}

func (b *sqlBody) JSON(bool) json.RawMessage { return BodyOf(b, b.Info) }

// signedLine — исход b подписанной строкой цепочки s (с переводом строки),
// не записанной в файл.
func signedLine(t *testing.T, s *gateway.Signer, b sqlBody) []byte {
	t.Helper()
	at, _ := time.Parse(time.RFC3339Nano, b.Time)
	line, err := s.Sign(gateway.Draft{Time: at, Action: b.ActionID, Step: alert.StepOutcome, Body: BodyOf(b, b.Info)})
	if err != nil {
		t.Fatal(err)
	}
	return append(line, '\n')
}

// Действия старше минуты лежат в состоянии корзинами — со временем
// последнего действия корзины: на краю окна корзина ещё в счёте, пока в нём
// её последнее действие (раннее считается чуть дольше, чем надо, — расход не
// занижен). Со временем первого действия корзина уходила бы из окна вместе со
// строками действий, которые ещё в нём.
func TestBucketsKeepTheTimeOfTheirLastAction(t *testing.T) {
	lim := Limits{RowLimit: 10, WindowRows: 1000, Window: 10 * time.Minute}
	keep := keepOf(lim).Milliseconds()
	width := max(time.Minute.Milliseconds(), keep/bucketsPerKeep)
	t0 := time.UnixMilli(time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC).UnixMilli() / width * width)
	s := state{Agents: map[string]*usage{"support-bot": {Keep: keep, Spent: []spend{
		{At: t0.UnixMilli(), Rows: 1}, {At: t0.Add(30 * time.Second).UnixMilli(), Rows: 2}}}}}
	s.prune(t0.Add(2 * time.Minute))
	if got := s.Agents["support-bot"].Spent; len(got) != 1 || got[0].N != 2 || got[0].Rows != 3 {
		t.Fatalf("the spending after two minutes: %+v, want one bucket of 2 actions and 3 rows", got)
	}
	st := Settings{Agent: "support-bot", Limits: lim}
	for _, c := range []struct {
		after time.Duration
		rows  int
	}{{lim.Window + 10*time.Second, 3}, {lim.Window + 40*time.Second, 0}} {
		if _, rows, _, err := s.usage(st, t0.Add(c.after), ""); err != nil || rows != c.rows {
			t.Fatalf("%s after the first action: %d rows in the window, want %d (%v)", c.after, rows, c.rows, err)
		}
	}
}

// Состояния шлюза нет (файл писала версия без него): оно собирается заново
// по своим квитанциям текущего файла — с WARN, — и в голове только то, что
// нужно окну, а не тысячи старых действий. Дальше его меняет только запись
// через цепочку: строки в файле мимо неё (обрывок, копия, подпись тем же
// ключом, но не через голову) счёта не трогают, а поворот файла
// (copytruncate) его не обнуляет (R2-9 второго захода, P-648).
//
// Часы — свои (clock): счёт и записи исходов идут по ним. По настоящим
// тест зависел от того, сколько сам шёл: под детектором гонок три тысячи
// подписей — десятки секунд, и на занятой машине действие «10 секунд назад»
// успевало уйти из минуты, а строки «9 минут назад» — из окна (P-812).
func TestUsageComesFromTheStateOfTheGateway(t *testing.T) {
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	now := time.Now().UTC()
	var buf bytes.Buffer
	signer, _ := gateway.NewSigner(testKey, "esmcp", nil)
	line := func(at time.Time, agent, outcome, cause string, rows int) {
		buf.Write(signedLine(t, signer, sqlBody{Action: gateway.Action{ActionID: "x", Time: at.Format(time.RFC3339Nano), Agent: agent, Tool: "execute", Outcome: outcome, Cause: cause, Rows: rows},
			SQL: strings.Repeat("update t set v = 1; ", 20)}))
	}
	for i := 0; i < 3000; i++ { // больше мегабайта старых квитанций
		line(now.Add(-48*time.Hour).Add(time.Duration(i)*time.Second), "support-bot", "committed", "", 1000)
	}
	line(now.Add(-9*time.Minute), "support-bot", "committed", "", 70)
	line(now.Add(-8*time.Minute), "support-bot", "failed", "", 50)         // не зафиксировано: строк нет
	line(now.Add(-30*time.Second), "support-bot", "refused", CauseRate, 0) // отказ за частоту — не действие
	line(now.Add(-20*time.Second), "other-bot", "committed", "", 500)
	line(now.Add(-10*time.Second), "support-bot", "committed", "", 30)
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	lim := Limits{ActionsPerMinute: 10, WindowRows: 1000, Window: 10 * time.Minute}
	var logs bytes.Buffer
	settings := Settings{Agent: "support-bot", Receipts: Receipts{Path: path, Head: path + ".head", Key: testKey, Gateway: "esmcp"}, Limits: lim}
	clock := now.Add(time.Second)
	s := New(Config{Log: slog.New(slog.NewTextHandler(&logs, nil)), Now: func() time.Time { return clock }}, &fakeAdapter{settings: settings})
	usage := func(what string, wantActions, wantRows int) {
		t.Helper()
		if actions, rows, _, err := s.Usage(clock, ""); err != nil || actions != wantActions || rows != wantRows {
			t.Fatalf("%s: %d actions, %d rows, want %d and %d (%v)", what, actions, rows, wantActions, wantRows, err)
		}
	}
	usage("rebuilt", 1, 100)
	if !strings.Contains(logs.String(), "rebuilt from the current receipts file") {
		t.Fatalf("the server's log: %s", logs.String())
	}
	head, err := os.ReadFile(path + ".head")
	if err != nil || len(head) > 2048 {
		t.Fatalf("the head keeps %d bytes (%v): %s", len(head), err, head)
	}
	// Исход пишет другой сеанс — своё ядро над тем же файлом, секундой позже.
	keep := func(rows int) {
		t.Helper()
		clock = clock.Add(time.Second)
		b := &sqlBody{Action: gateway.Action{ActionID: "k", Time: clock.Format(time.RFC3339Nano), Agent: "support-bot", Tool: "execute", Outcome: "committed", Rows: rows}}
		other := New(Config{Now: func() time.Time { return clock }}, &fakeAdapter{settings: settings})
		if err := other.Keep(b); err != nil {
			t.Fatal(err)
		}
	}
	// Другой сеанс записал исход; мимо цепочки — строка той же подписью,
	// копия и обрывок.
	keep(5)
	buf.Reset()
	line(now, "support-bot", "committed", "", 900)
	data, _ := os.ReadFile(path)
	f, _ := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	f.Write(buf.Bytes())
	f.Write(data[bytes.LastIndexByte(data[:len(data)-1], '\n')+1:])
	f.WriteString(`{"action_id":"torn","time":"` + now.Format(time.RFC3339Nano) + `","agent":"support-bot","tool":"exe`)
	f.Close()
	usage("after the lines past the chain", 2, 105)
	// Поворот copytruncate: файл пуст, счёт окна тот же, и запись после него
	// идёт в счёт.
	if err := os.Truncate(path, 0); err != nil {
		t.Fatal(err)
	}
	usage("after copytruncate", 2, 105)
	keep(7)
	usage("after copytruncate and a receipt", 3, 112)
	if strings.Count(logs.String(), "rebuilt from the current receipts file") != 1 {
		t.Fatalf("the state was rebuilt again: %s", logs.String())
	}
}

// Замок действий агента — файл в каталоге квитанций, а его пишет и тот, у
// кого ключа нет. Ссылка на месте файла — отказ, а не замок на чужом файле.
// Файл подменили, пока сеанс ждал замка: отпущенный прежний файл сеанс не
// берёт, пока другой держит новый, — иначе они шли бы разом мимо счёта
// пределов (P-382).
func TestActionLockFollowsTheFileAtItsPath(t *testing.T) {
	old := lockWait
	lockWait = 5 * time.Second
	t.Cleanup(func() { lockWait = old })
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	first := coreOn(t, path, Limits{})
	unlock, err := first.ActionLock(nil)
	if err != nil {
		t.Fatal(err)
	}
	locks, _ := filepath.Glob(path + ".*.lock")
	if len(locks) != 1 {
		t.Fatalf("lock files %v", locks)
	}
	lock := locks[0]
	unlock()

	// Ссылка на месте файла замка.
	elsewhere := filepath.Join(t.TempDir(), "elsewhere.lock")
	os.Remove(lock)
	if err := os.Symlink(elsewhere, lock); err != nil {
		t.Fatal(err)
	}
	if _, err := first.ActionLock(nil); err == nil || !strings.Contains(err.Error(), "could not be opened") {
		t.Fatalf("a link in place of the lock: %v", err)
	}
	if _, err := os.Lstat(elsewhere); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the lock followed the link: %v", err)
	}
	os.Remove(lock)

	// Подмена файла, пока второй сеанс ждёт.
	if unlock, err = first.ActionLock(nil); err != nil {
		t.Fatal(err)
	}
	waiting := coreOn(t, path, Limits{})
	got := make(chan func(), 1)
	go func() {
		u, err := waiting.ActionLock(nil)
		if err != nil {
			t.Error(err)
			u = func() {}
		}
		got <- u
	}()
	time.Sleep(100 * time.Millisecond) // второй открыл прежний файл и ждёт
	if err := os.WriteFile(lock+".new", nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(lock+".new", lock); err != nil {
		// Под Windows файл, который держат открытым, переименованием не
		// заменить (Access is denied); удалить и положить новый — можно: замок
		// открыт с FILE_SHARE_DELETE (ledger_windows.go).
		if runtime.GOOS != "windows" {
			t.Fatal(err)
		}
		if err := os.Remove(lock); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(lock+".new", lock); err != nil {
			t.Fatal(err)
		}
	}
	third := coreOn(t, path, Limits{})
	unlockThird, err := third.ActionLock(nil) // новый файл свободен
	if err != nil {
		t.Fatal(err)
	}
	unlock()
	select {
	case u := <-got:
		u()
		t.Fatal("the waiting session took the lock of the replaced file while another one held the new file")
	case <-time.After(300 * time.Millisecond):
	}
	unlockThird()
	select {
	case u := <-got:
		u()
	case <-time.After(2 * time.Second):
		t.Fatal("the waiting session did not take the lock once it was free")
	}
}

// Замок занят дольше, чем может идти действие, — отказ с объяснением, а не
// ожидание без конца. Одновременные сеансы под пределом частоты — в тесте
// того же имени у internal/mcpserver.
func TestParallelSessionsKeepTheRateLimit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	old := lockWait
	lockWait = 100 * time.Millisecond
	t.Cleanup(func() { lockWait = old })
	holder := coreOn(t, path, Limits{})
	unlock, err := holder.ActionLock(nil)
	if err != nil {
		t.Fatal(err)
	}
	s := coreOn(t, path, Limits{})
	if _, err := s.ActionLock(nil); err == nil || !strings.Contains(err.Error(), "another action of this agent has been running") {
		t.Fatalf("%v", err)
	}
	unlock()
	u, err := s.ActionLock(nil)
	if err != nil {
		t.Fatalf("after the lock is free: %v", err)
	}
	u()
}

// TestALateOutcomeDoesNotCutTheWindowShort — исход, выясненный позже
// (Settle), несёт время действия — его намерения, а лёг в конец файла.
// Состояние, собранное заново по файлу, считает все действия окна: поздний
// исход не обрывает счёт (P-627). Копия старой строки, дописанная в конец без
// ключа, — не по порядку цепочки: её сборка не берёт.
func TestALateOutcomeDoesNotCutTheWindowShort(t *testing.T) {
	now := time.Now().UTC()
	lim := Limits{RowLimit: 10, WindowRows: 1_000_000, Window: time.Hour}
	for _, tail := range []string{"a late outcome", "a copied old line"} {
		t.Run(tail, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "receipts.jsonl")
			signer, _ := gateway.NewSigner(testKey, "esmcp", nil)
			var buf bytes.Buffer
			old := signedLine(t, signer, sqlBody{Action: gateway.Action{ActionID: "old-1", Time: now.Add(-3 * time.Hour).Format(time.RFC3339Nano),
				Agent: "support-bot", Tool: "execute", Outcome: "committed", Rows: 1}, SQL: "UPDATE t"})
			buf.Write(old)
			big := strings.Repeat("x", 2000)
			for i := range 200 { // квитанций окна — больше 256 КиБ: хвост читается не весь
				buf.Write(signedLine(t, signer, sqlBody{Action: gateway.Action{ActionID: fmt.Sprintf("w-%03d", i),
					Time:  now.Add(-50 * time.Minute).Add(time.Duration(i) * 10 * time.Second).Format(time.RFC3339Nano),
					Agent: "support-bot", Tool: "execute", Outcome: "committed", Rows: 1}, SQL: big}))
			}
			switch tail {
			case "a late outcome":
				// Исход действия, оборванного три часа назад: время в теле — его, записан сейчас.
				line, err := signer.Sign(gateway.Draft{Time: now, Action: "late-1", Step: alert.StepOutcome, Body: BodyOf(sqlBody{Action: gateway.Action{ActionID: "late-1",
					Time: now.Add(-3 * time.Hour).Format(time.RFC3339Nano), Agent: "support-bot", Tool: "execute", Outcome: "failed"}, SQL: "UPDATE t"}, nil)})
				if err != nil {
					t.Fatal(err)
				}
				buf.Write(append(line, '\n'))
			case "a copied old line":
				buf.Write(old)
			}
			if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, rows, _, err := coreOn(t, path, lim).Usage(now, ""); err != nil || rows != 200 {
				t.Fatalf("rows in the window seen by a new session: %d, want 200 (%v)", rows, err)
			}
		})
	}
}

// TestALateOutcomeFirstInTheTail — поздний исход (время действия — его
// намерения) посреди квитанций окна, там, где прежний счёт начинал читать
// хвост файла (P-627): состояние, собранное заново, считает и то, что до
// него, и то, что после.
func TestALateOutcomeFirstInTheTail(t *testing.T) {
	now := time.Now().UTC()
	lim := Limits{RowLimit: 10, WindowRows: 1_000_000, Window: time.Hour}
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	signer, _ := gateway.NewSigner(testKey, "esmcp", nil)
	n := 0
	window := func() []byte {
		n++
		return signedLine(t, signer, sqlBody{Action: gateway.Action{ActionID: fmt.Sprintf("w-%03d", n),
			Time:  now.Add(-50 * time.Minute).Add(time.Duration(n) * 5 * time.Second).Format(time.RFC3339Nano),
			Agent: "support-bot", Tool: "execute", Outcome: "committed", Rows: 1}, SQL: strings.Repeat("x", 2000)})
	}
	var head, tail bytes.Buffer
	for range 150 {
		head.Write(window())
	}
	// Записан сразу после 150-го действия окна; время в теле — намерения,
	// три часа назад.
	late, err := signer.Sign(gateway.Draft{Time: now.Add(-50*time.Minute + 150*5*time.Second + 2*time.Second), Action: "late-1", Step: alert.StepOutcome, Body: BodyOf(sqlBody{Action: gateway.Action{ActionID: "late-1",
		Time: now.Add(-3 * time.Hour).Format(time.RFC3339Nano), Agent: "support-bot", Tool: "execute", Outcome: "failed"}, SQL: "UPDATE t"}, nil)})
	if err != nil {
		t.Fatal(err)
	}
	late = append(late, '\n')
	// После позднего исхода — строки окна, пока хвост в 256 КиБ начинается
	// посреди строки перед ним.
	const chunk = 256 << 10
	for {
		next := window()
		if len(late)+tail.Len()+len(next) >= chunk {
			break
		}
		tail.Write(next)
	}
	if gap := chunk - len(late) - tail.Len(); gap <= 0 || gap >= len(window()) {
		t.Fatalf("the tail of %d bytes does not start inside the line before the late outcome (gap %d)", chunk, gap)
	}
	data := append(append(head.Bytes(), late...), tail.Bytes()...)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	want := 150 + bytes.Count(tail.Bytes(), []byte("\n"))
	if _, rows, _, err := coreOn(t, path, lim).Usage(now, ""); err != nil || rows != want {
		t.Fatalf("rows in the window seen by a new session: %d, want %d (%v)", rows, want, err)
	}
}

// Откат, повторённый в порядке внешних ключей, пишет намерение на каждую
// попытку (у первой транзакция откатилась): действие одно, и в счёте окна оно
// одно — со строками своего исхода, а не первое намерение худшим случаем до
// конца окна (R1-1 захода 08.12: новый сеанс считал 3 действия и 16 строк
// вместо 2 и 6 и отказывал следующему). Копия второго намерения после исхода
// — тоже не новое действие: ни в сеансе, который уже считал, ни в новом.
// Строки подписаны по порядку: состояние шлюза собирается по seq, и строка с
// seq меньше прежней — копия, а не второе намерение.
func TestTwoIntentsOfOneActionCountOnce(t *testing.T) {
	now := time.Now().UTC()
	lim := Limits{RowLimit: 10, WindowRows: 1000, Window: time.Hour, ActionsPerMinute: 100}
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	signer, _ := gateway.NewSigner(testKey, "esmcp", nil)
	sign := func(step string, b sqlBody) []byte {
		line, err := signer.Sign(gateway.Draft{Time: now.Add(-30 * time.Second), Action: b.ActionID, Step: step, Body: BodyOf(b, b.Info)})
		if err != nil {
			t.Fatal(err)
		}
		return append(line, '\n')
	}
	undo := gateway.Action{ActionID: "u-1", Time: now.Add(-30 * time.Second).Format(time.RFC3339Nano), Agent: "support-bot", Tool: "undo_apply", Undoes: "a-1", Outcome: "pending"}
	first := sign(alert.StepUndo, sqlBody{Action: undo, SQL: "in the order of the journal"})
	second := sign(alert.StepUndo, sqlBody{Action: undo, SQL: "in the order of the foreign keys"})
	done := undo
	done.Outcome, done.Rows = "committed", 3
	data := bytes.Join([][]byte{first, second, sign(alert.StepOutcome, sqlBody{Action: done})}, nil)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	reading := coreOn(t, path, lim)
	if actions, rows, _, err := reading.Usage(now, ""); err != nil || actions != 1 || rows != 3 {
		t.Fatalf("a new session counts %d actions and %d rows, want 1 and 3 (%v)", actions, rows, err)
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	f.Write(second)
	f.Close()
	for name, c := range map[string]*Core{"the session that read the file": reading, "a new session": coreOn(t, path, lim)} {
		if actions, rows, _, err := c.Usage(now, ""); err != nil || actions != 1 || rows != 3 {
			t.Fatalf("after a copy of the second intent, %s counts %d actions and %d rows, want 1 and 3 (%v)", name, actions, rows, err)
		}
	}
}

// otherSystem — адаптер другой системы над той же цепочкой квитанций.
type otherSystem struct{ *fakeAdapter }

func (o otherSystem) Info() Info {
	i := o.fakeAdapter.Info()
	i.Name = "other-server"
	return i
}

// ⭐ Цепочка квитанций — одной системы (P-675): сервер другой системы на том
// же файле получает отказ при запуске (CheckChain), на записи квитанции и на
// счёте пределов, со словами, что делать; свой сервер работает дальше. Новая
// цепочка — ничья.
func TestTheChainOfAnotherSystemIsRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	settings := Settings{Agent: "support-bot", Receipts: Receipts{Path: path, Head: path + ".head", Key: testKey, Gateway: "esmcp"},
		Limits: Limits{ActionsPerMinute: 10, WindowRows: 1000, Window: 10 * time.Minute}}
	clock := time.Now().UTC()
	mine := New(Config{Now: func() time.Time { return clock }}, &fakeAdapter{settings: settings})
	other := New(Config{Now: func() time.Time { return clock }}, otherSystem{&fakeAdapter{settings: settings}})
	if err := other.CheckChain(); err != nil {
		t.Fatalf("a new chain is nobody's: %v", err)
	}
	b := &sqlBody{Action: gateway.Action{ActionID: "k", Time: clock.Format(time.RFC3339Nano), Agent: "support-bot", Tool: "execute", Outcome: "committed", Rows: 5}}
	if err := mine.Keep(b); err != nil {
		t.Fatal(err)
	}
	if err := mine.CheckChain(); err != nil {
		t.Fatalf("its own chain: %v", err)
	}
	err := other.CheckChain()
	if !errors.Is(err, ErrForeignChain) || !strings.Contains(err.Error(), "test-server") || !strings.Contains(err.Error(), "a receipts file of its own") {
		t.Fatalf("the server of another system at start: %v", err)
	}
	b2 := *b
	b2.Action.ActionID = "k2"
	if err := other.Keep(&b2); !errors.Is(err, ErrForeignChain) {
		t.Fatalf("its receipt: %v", err)
	}
	if _, _, _, err := other.Usage(clock, ""); !errors.Is(err, ErrForeignChain) {
		t.Fatalf("its limits: %v", err)
	}
	if actions, rows, _, err := mine.Usage(clock, ""); err != nil || actions != 1 || rows != 5 {
		t.Fatalf("its own server counts %d actions, %d rows (%v)", actions, rows, err)
	}
	raw, _ := os.ReadFile(path)
	if strings.Count(string(raw), "\n") != 1 {
		t.Fatalf("the refused receipt is in the file:\n%s", raw)
	}
}
