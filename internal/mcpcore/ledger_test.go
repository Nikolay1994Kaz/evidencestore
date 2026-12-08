package mcpcore

// Учёт расхода агента и замок его действий (ledger.go) изнутри: что учёт
// держит в памяти, и куда ведёт путь замка. Насквозь — пределы действий
// PostgreSQL, ротация файла квитанций, отмена в очереди за замком — в тестах
// internal/mcpserver.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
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

// Файл квитанций большой и старый: читается только хвост, покрывающий окно,
// потом — только дописанное. Обрывок последней строки и замена файла счёт не
// ломают.
func TestLedgerReadsOnlyWhatTheWindowNeeds(t *testing.T) {
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	now := time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)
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
	s := coreOn(t, path, Limits{ActionsPerMinute: 10, WindowRows: 1000, Window: 10 * time.Minute})
	actions, rows, _, err := s.Usage(now, "")
	if err != nil || actions != 1 || rows != 100 {
		t.Fatalf("usage: %d actions, %d rows, %v", actions, rows, err)
	}
	if len(s.ledger.items) != 3 {
		t.Fatalf("the ledger keeps %d items", len(s.ledger.items))
	}
	// Другой сеанс дописал квитанцию и не дописал следующую.
	buf.Reset()
	line(now, "support-bot", "committed", "", 5)
	f, _ := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	f.Write(buf.Bytes())
	f.WriteString(`{"action_id":"torn","time":"` + now.Format(time.RFC3339Nano) + `","agent":"support-bot","tool":"exe`)
	f.Close()
	if actions, rows, _, _ := s.Usage(now, ""); actions != 2 || rows != 105 {
		t.Fatalf("after an append: %d actions, %d rows", actions, rows)
	}
	// Файл переписали коротким (copytruncate): в нём всё новое, а счёт до
	// ротации остаётся в окне (R2-9 второго захода).
	buf.Reset()
	signer, _ = gateway.NewSigner(testKey, "esmcp", nil)
	line(now, "support-bot", "committed", "", 7)
	os.WriteFile(path, buf.Bytes(), 0o600)
	if actions, rows, _, _ := s.Usage(now.Add(time.Second), ""); actions != 3 || rows != 112 {
		t.Fatalf("after the file was replaced: %d actions, %d rows", actions, rows)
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
// Покрыто ли окно, решает время записи квитанции, а не действия: новый сеанс
// читает хвост до начала окна и считает все действия в нём. Копия старой
// строки, дописанная в конец без ключа, — не по порядку файла: окна она не
// покрывает (P-627).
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
// намерения) оказался первой целой строкой хвоста, который читает новый
// сеанс: раньше него в хвосте ничего нет, и порядок строк его не выдаёт.
// Окно он не покрывает только потому, что записан сейчас (P-627).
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
// — тоже не новое действие: ни в новом сеансе, ни в том, что уже читал файл.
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
	second := sign(alert.StepUndo, sqlBody{Action: undo, SQL: "in the order of the foreign keys"})
	done := undo
	done.Outcome, done.Rows = "committed", 3
	data := bytes.Join([][]byte{sign(alert.StepUndo, sqlBody{Action: undo, SQL: "in the order of the journal"}), second, sign(alert.StepOutcome, sqlBody{Action: done})}, nil)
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
