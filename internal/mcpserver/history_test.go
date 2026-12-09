package mcpserver

// Список действий и поиск действия для отката по файлу квитанций (P-470):
// смысл прежний, в памяти — только то, что ищут, а файл, который не
// прочитался, — ошибка.

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	mrand "math/rand"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
)

// ownLines пишет в файл квитанций path квитанции шлюза тестов: по одной на
// пару «действие, исход», в этом порядке.
type ownLines struct {
	t      *testing.T
	path   string
	signer *gateway.Signer
	lines  [][]byte
}

func newOwnLines(t *testing.T, path string) *ownLines {
	t.Helper()
	signer, err := gateway.NewSigner(testKey, "esmcp", nil)
	if err != nil {
		t.Fatal(err)
	}
	return &ownLines{t: t, path: path, signer: signer}
}

func (o *ownLines) add(id, outcome string) {
	o.raw(signedLine(o.t, o.signer, Receipt{Action: gateway.Action{ActionID: id, Time: time.Now().UTC().Format(time.RFC3339Nano), Agent: "support-bot", Tool: "execute", Outcome: outcome},
		SQL: "UPDATE accounts SET note = 'x' WHERE id = 1"}))
}

func (o *ownLines) raw(line []byte) {
	o.t.Helper()
	o.lines = append(o.lines, line)
	f, err := os.OpenFile(o.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		o.t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.Write(line); err != nil {
		o.t.Fatal(err)
	}
}

// listed — ответ на actions: «действие:исход» по порядку.
func listed(t *testing.T, s *Server, args string) []string {
	t.Helper()
	text, isErr := callText(t, s, "actions", args)
	if isErr {
		t.Fatalf("actions %s: %s", args, text)
	}
	var got struct {
		Actions []Receipt `json:"actions"`
	}
	if err := json.Unmarshal([]byte(text), &got); err != nil {
		t.Fatalf("%v: %s", err, text)
	}
	var out []string
	for _, rc := range got.Actions {
		out = append(out, rc.ActionID+":"+rc.Outcome)
	}
	return out
}

func TestActionsAreTheLatestByTheirFirstReceipt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	s := serverOn(t, &fakeDB{}, path, nil)
	// Файла ещё нет: действий нет, и это не ошибка.
	if got := listed(t, s, `{}`); got != nil {
		t.Fatalf("actions before the first receipt: %q", got)
	}
	o := newOwnLines(t, path)
	// Действие late: намерение — в начале файла, исход — после всех остальных.
	o.add("late", "pending")
	for i := 1; i <= 60; i++ {
		id := fmt.Sprintf("x-%02d", i)
		o.add(id, "pending")
		o.add(id, "committed")
	}
	// Три действия вперемешку: исход второго — раньше исхода первого, у
	// третьего исхода нет.
	o.add("y-1", "pending")
	o.add("y-2", "pending")
	o.add("y-3", "pending")
	o.add("y-2", "committed")
	o.add("y-1", "failed")
	o.add("late", "committed")
	// Чужой агент под тем же ключом и подделка под этого агента — не свои.
	o.raw(signedLine(t, o.signer, Receipt{Action: gateway.Action{ActionID: "another", Time: time.Now().UTC().Format(time.RFC3339Nano), Agent: "another-bot", Tool: "execute", Outcome: "committed"}}))
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	forger, _ := gateway.NewSigner(other, "esmcp", nil)
	o.raw(signedLine(t, forger, Receipt{Action: gateway.Action{ActionID: "forged", Time: time.Now().UTC().Format(time.RFC3339Nano), Agent: "support-bot", Tool: "execute", Outcome: "committed"}}))

	x := func(from, to int) (out []string) {
		for i := from; i <= to; i++ {
			out = append(out, fmt.Sprintf("x-%02d:committed", i))
		}
		return out
	}
	tail := []string{"y-1:failed", "y-2:committed", "y-3:pending"}
	for _, tc := range []struct {
		args string
		want []string
	}{
		{`{}`, append(x(54, 60), tail...)}, // десять по умолчанию
		{`{"limit":1}`, tail[2:]},
		{`{"limit":2}`, tail[1:]},
		{`{"limit":3}`, tail},
		{`{"limit":4}`, append(x(60, 60), tail...)},
		{`{"limit":50}`, append(x(14, 60), tail...)},
		{`{"limit":51}`, append(x(54, 60), tail...)}, // больше пятидесяти — как без числа
		{`{"limit":-1}`, append(x(54, 60), tail...)},
	} {
		if got := listed(t, s, tc.args); strings.Join(got, " ") != strings.Join(tc.want, " ") {
			t.Errorf("actions %s:\n got %q\nwant %q", tc.args, got, tc.want)
		}
	}

	// Действие для отката ищется по всему файлу, а не среди последних:
	// находится последняя его квитанция.
	for id, want := range map[string]string{"late": "committed", "x-01": "committed", "y-1": "failed", "y-3": "pending"} {
		if rc, err := s.receiptOf(id); err != nil || rc == nil || rc.ActionID != id || rc.Outcome != want {
			t.Errorf("the receipt of %s: %+v, %v", id, rc, err)
		}
	}
	for _, id := range []string{"another", "forged", "no-such"} {
		if rc, err := s.receiptOf(id); err != nil || rc != nil {
			t.Errorf("the receipt of %s, which is not this agent's: %+v, %v", id, rc, err)
		}
	}
}

// Без файла квитанций действия — из памяти сервера: последние, не больше, чем
// просили.
func TestActionsFromMemoryWithoutAReceiptsFile(t *testing.T) {
	db := &fakeDB{}
	s := New(Config{Agent: "support-bot", Version: "test", Dial: func(map[string]string) (DB, error) { return db, nil }}, nil)
	n := 0
	s.newID = func() string { n++; return fmt.Sprintf("m-%02d", n) }
	for i := 0; i < 12; i++ {
		if text, isErr := callText(t, s, "execute", `{"sql":"UPDATE accounts SET note = 'x' WHERE id = 1"}`); isErr {
			t.Fatal(text)
		}
	}
	m := func(from, to int) (out []string) {
		for i := from; i <= to; i++ {
			out = append(out, fmt.Sprintf("m-%02d:committed", i))
		}
		return out
	}
	for args, want := range map[string][]string{`{}`: m(3, 12), `{"limit":3}`: m(10, 12), `{"limit":50}`: m(1, 12)} {
		if got := listed(t, s, args); strings.Join(got, " ") != strings.Join(want, " ") {
			t.Errorf("actions %s:\n got %q\nwant %q", args, got, want)
		}
	}
	if rc, err := s.receiptOf("m-02"); err != nil || rc == nil || rc.Outcome != "committed" {
		t.Errorf("the receipt of m-02: %+v, %v", rc, err)
	}
	if rc, err := s.receiptOf("m-13"); err != nil || rc != nil {
		t.Errorf("the receipt of an action that was not: %+v, %v", rc, err)
	}
}

// Список — тот же, что давал прежний способ (все квитанции в память, потом
// хвост): на файле, где квитанции действий перемешаны как угодно и
// повторяются (повтор старой строки дописывает и тот, у кого ключа нет).
func TestActionsMatchTheWholeFileList(t *testing.T) {
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	s := serverOn(t, &fakeDB{}, path, nil)
	o := newOwnLines(t, path)
	rng := mrand.New(mrand.NewSource(470))
	outcomes := []string{"pending", "committed", "failed", "unknown"}
	for i := 0; i < 160; i++ {
		switch {
		case i > 20 && rng.Intn(10) == 0:
			o.raw(o.lines[rng.Intn(len(o.lines))]) // повтор старой строки
		case rng.Intn(3) == 0:
			o.add(fmt.Sprintf("a-%d", rng.Intn(i+1)), outcomes[rng.Intn(len(outcomes))])
		default:
			o.add(fmt.Sprintf("a-%d", i), outcomes[rng.Intn(len(outcomes))])
		}
	}
	// Прежний способ.
	var whole []string
	at := map[string]int{}
	for _, line := range o.lines {
		rc, _, ok := s.own(line[:len(line)-1])
		if !ok {
			t.Fatalf("not a receipt of this server: %s", line)
		}
		if i, seen := at[rc.ActionID]; seen {
			whole[i] = rc.ActionID + ":" + rc.Outcome
			continue
		}
		at[rc.ActionID] = len(whole)
		whole = append(whole, rc.ActionID+":"+rc.Outcome)
	}
	if len(whole) < 80 {
		t.Fatalf("only %d actions: the case checks little", len(whole))
	}
	for _, n := range []int{1, 2, 3, 7, 10, 25, 49, 50} {
		got := listed(t, s, fmt.Sprintf(`{"limit":%d}`, n))
		if want := whole[len(whole)-n:]; strings.Join(got, " ") != strings.Join(want, " ") {
			t.Fatalf("the latest %d actions:\n got %q\nwant %q", n, got, want)
		}
	}
	// Поиск действия для отката — по выборке: каждый поиск читает весь файл.
	for i := 0; i < len(whole); i += len(whole) / 4 {
		id, _, _ := strings.Cut(whole[i], ":")
		if rc, err := s.receiptOf(id); err != nil || rc == nil || rc.ActionID+":"+rc.Outcome != whole[i] {
			t.Fatalf("the receipt of %s: %+v, %v; want %s", id, rc, err, whole[i])
		}
	}
}

// Квитанция несёт SQL агента: список действий держит в памяти последние, а не
// все квитанции файла.
func TestActionsDoNotHoldTheWholeFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	s := serverOn(t, &fakeDB{}, path, nil)
	signer, err := gateway.NewSigner(testKey, "esmcp", nil)
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	sql := "SELECT '" + strings.Repeat("x", 128<<10) + "'"
	const actions = 40 // 5 МиБ квитанций
	for i := 0; i < actions; i++ {
		f.Write(signedLine(t, signer, Receipt{Action: gateway.Action{ActionID: fmt.Sprintf("a-%d", i), Time: time.Now().UTC().Format(time.RFC3339Nano), Agent: "support-bot", Tool: "execute", Outcome: "committed"},
			SQL: sql}))
	}
	f.Close()
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	list, err := s.latest(4)
	runtime.GC()
	runtime.ReadMemStats(&after)
	if err != nil || len(list) != 4 || list[3].ActionID != fmt.Sprintf("a-%d", actions-1) || len(list[3].SQL) != len(sql) {
		t.Fatalf("%d actions, %v", len(list), err)
	}
	if held := int64(after.HeapAlloc) - int64(before.HeapAlloc); held > 2<<20 {
		t.Fatalf("the latest 4 actions hold %d KiB: the receipts of the whole file are kept", held>>10)
	}
	runtime.KeepAlive(list)
}

// Файл квитанций, который не прочитался, — ошибка и списку действий, и
// откату: раньше список молча брался из памяти или обрывался, а откат отвечал
// «такого действия у сервера нет».
func TestUnreadableReceiptsAreAnErrorNotAnEmptyHistory(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "receipts.jsonl")
	s := serverOn(t, &fakeDB{}, path, nil)
	s.cfg.Fetch = func(uint32) ([][]byte, error) { return [][]byte{journalLine()}, nil }
	if text, isErr := callText(t, s, "execute", `{"sql":"UPDATE accounts SET note = 'x' WHERE id = 1"}`); isErr {
		t.Fatal(text)
	}
	refused := func(why string) {
		t.Helper()
		for name, args := range map[string]string{"actions": `{}`, "undo_preview": `{"action_id":"a-1"}`, "undo_apply": `{"action_id":"a-1","reason":"r"}`} {
			text, isErr := callText(t, s, name, args)
			if !isErr || !strings.Contains(text, "the receipts of this server could not be read") || !strings.Contains(text, why) || strings.Contains(text, "is not in this server's receipts") {
				t.Errorf("%s: %v %s", name, isErr, text)
			}
		}
	}
	// Чтение оборвалось посреди файла — в тесте того же имени у ядра
	// (mcpcore): там и чтение файла квитанций (readLines).
	// На месте файла ссылка: квитанции под ней — не файл этого сервера.
	moved := filepath.Join(dir, "moved.jsonl")
	if err := os.Rename(path, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(moved, path); err != nil {
		t.Fatal(err)
	}
	refused("symbolic link")
	// Файла нет вовсе — не ошибка: действия этого сеанса сервер помнит.
	os.Remove(path)
	if got := listed(t, s, `{}`); len(got) != 1 || got[0] != "a-1:committed" {
		t.Fatalf("actions without the file: %q", got)
	}
	if rc, err := s.receiptOf("a-1"); err != nil || rc == nil || rc.Outcome != "committed" {
		t.Fatalf("the receipt of a-1 without the file: %+v, %v", rc, err)
	}
	if rc, err := s.receiptOf("a-2"); err != nil || rc != nil {
		t.Fatalf("the receipt of an action that was not: %+v, %v", rc, err)
	}
}

// Описание `actions` — что список даёт на самом деле: действия агента из
// файла квитанций, всех его сеансов, и откаты, и отказанные чтения. Раньше —
// «`execute` этого сеанса», и агент принимал действие другого своего сеанса за
// чужое (разбор документации 08.12). Оборванное список выясняет сам — так и
// сказано, чтобы агент не ждал следующего действия (P-644).
func TestActionsToolSaysWhereItsListComesFrom(t *testing.T) {
	s, _ := newServer(t, &fakeDB{})
	var actions string
	for _, tool := range s.Tools() {
		if tool["name"] == "actions" {
			actions, _ = tool["description"].(string)
		}
	}
	if !strings.Contains(actions, "any of its sessions") || !strings.Contains(actions, "`undo_apply`") || strings.Contains(actions, "this session") ||
		!strings.Contains(actions, "settled with the database first") {
		t.Fatalf("%q", actions)
	}
}
