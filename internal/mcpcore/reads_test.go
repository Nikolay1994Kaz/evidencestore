package mcpcore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// readsCore — ядро агента agent с пределами lim на квитанциях path и часах now.
func readsCore(path, agent string, lim Limits, now func() time.Time) *Core {
	return New(Config{Now: now}, &fakeAdapter{settings: Settings{Agent: agent, Limits: lim,
		Receipts: Receipts{Path: path, Head: path + ".head", Key: testKey, Gateway: "esmcp"}}})
}

// readOf — чтение, чей ответ — text из rows строк; asked — спрошена ли система.
func readOf(c *Core, text string, rows int, err error) (got string, asked bool, _ error) {
	got, e := c.Read(context.Background(), "query", &sqlBody{SQL: "SELECT phone FROM customers"}, func() (string, int, error) {
		asked = true
		return text, rows, err
	})
	return got, asked, e
}

// ⭐ П. 141: квитанция чтения говорит, кто, когда, каким запросом и сколько
// прочёл, а самих данных в ней нет — и в пересказе ошибки тоже. Правило без
// log_reads — чтения, как прежде, без квитанций.
func TestReadReceipt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	c := readsCore(path, "dev", Limits{LogReads: true}, nil)
	if got, _, err := readOf(c, "+77010000001", 1, nil); err != nil || got != "+77010000001" {
		t.Fatalf("%q %v", got, err)
	}
	system := errors.New(`invalid input syntax for type integer: "+77010000002"`)
	if got, _, err := readOf(c, "", 0, system); !errors.Is(err, system) || got != "" {
		t.Fatalf("the agent must see the error of the system: %q %v", got, err)
	}
	data, _ := os.ReadFile(path)
	if strings.Contains(string(data), "+7701") {
		t.Fatalf("the receipts hold the data: %s", data)
	}
	bs := bodies(t, path)
	if len(bs) != 2 {
		t.Fatalf("%d receipts", len(bs))
	}
	for i, want := range []struct {
		outcome string
		rows    float64
		bytes   int
	}{{"read", 1, 12}, {"failed", 0, len(system.Error())}} {
		b := bs[i]
		r, _ := b["read"].(map[string]any)
		if b["outcome"] != want.outcome || r["rows"] != want.rows || r["bytes"] != float64(want.bytes) ||
			b["agent"] != "dev" || b["tool"] != "query" || b["sql"] != "SELECT phone FROM customers" || b["time"] == nil || b["rows"] != nil {
			t.Errorf("receipt %d: %v, want %+v", i, b, want)
		}
	}
	// Чтения — не действия: в их списке и в счёте частоты их нет.
	if list, err := c.Latest(10); err != nil || len(list) != 0 {
		t.Errorf("the reads are among the actions: %v %v", list, err)
	}
	if n, rows, _, err := c.Usage(time.Now(), ""); err != nil || n != 0 || rows != 0 {
		t.Errorf("the reads are counted as actions: %d, %d rows, %v", n, rows, err)
	}

	plain := filepath.Join(t.TempDir(), "plain.jsonl")
	if got, _, err := readOf(readsCore(plain, "dev", Limits{}, nil), "x", 1, nil); err != nil || got != "x" {
		t.Fatalf("%q %v", got, err)
	}
	if _, err := os.Stat(plain); !os.IsNotExist(err) {
		t.Errorf("a rule without log_reads writes receipts of reads: %v", err)
	}
}

// ⭐ Предел чтений за окно: строками и байтами. Чтение, которое вывело бы за
// него, не отдаётся; когда предел выбран, система чтения не видит. Окно прошло
// — читать снова можно. Тревога — на первый отказ и потом раз за окно.
func TestReadLimit(t *testing.T) {
	at := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	now := func() time.Time { return at }
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	c := readsCore(path, "dev", Limits{LogReads: true, ReadRows: 500, Window: time.Hour}, now)
	last := func() map[string]any { bs := bodies(t, path); return bs[len(bs)-1] }
	for i := 0; i < 2; i++ {
		if _, _, err := readOf(c, "rows", 200, nil); err != nil {
			t.Fatal(err)
		}
	}
	at = at.Add(time.Minute)
	got, asked, err := readOf(c, "secret", 200, nil)
	if err == nil || got != "" || !asked || !strings.Contains(err.Error(), "gave 400 rows and 1 KB in the last 1h, and this one has 200 rows and 1 KB more; the limit is 500 rows in 1h") {
		t.Fatalf("200 rows over 400 of 500: %q %v (asked %v)", got, err, asked)
	}
	if b := last(); b["outcome"] != "refused" || b["cause"] != CauseReadLimit || b["alerted"] != true {
		t.Fatalf("the receipt of the refusal: %v", b)
	}
	// Отказ в счёт не идёт: ровно до предела — можно.
	if _, _, err := readOf(c, "rows", 100, nil); err != nil {
		t.Fatalf("up to the limit: %v", err)
	}
	at = at.Add(time.Minute)
	if got, asked, err := readOf(c, "secret", 1, nil); err == nil || got != "" || asked {
		t.Fatalf("the limit is used up: %q %v, the system was asked: %v", got, err, asked)
	}
	if b := last(); b["outcome"] != "refused" || b["alerted"] != nil {
		t.Fatalf("the second refusal of the window calls people again: %v", b)
	}
	// Другой агент того же шлюза — своим счётом.
	if _, _, err := readOf(readsCore(path, "other", Limits{LogReads: true, ReadRows: 500, Window: time.Hour}, now), "rows", 200, nil); err != nil {
		t.Fatalf("another agent: %v", err)
	}
	// Перезапуск счёта не сбрасывает.
	c = readsCore(path, "dev", Limits{LogReads: true, ReadRows: 500, Window: time.Hour}, now)
	if _, _, err := readOf(c, "secret", 1, nil); err == nil {
		t.Fatal("a new session starts from zero")
	}
	at = at.Add(time.Hour + 2*time.Hour/readBuckets)
	if _, _, err := readOf(c, "rows", 200, nil); err != nil {
		t.Fatalf("after the window: %v", err)
	}
	at = at.Add(time.Second)
	readOf(c, "rows", 200, nil)
	if _, _, err := readOf(c, "secret", 200, nil); err == nil {
		t.Fatal("the limit of the next window")
	}
	if b := last(); b["alerted"] != true {
		t.Fatalf("the refusal of the next window does not call people: %v", b)
	}

	// Тысяча телефонов в одной строке: по строкам — одна, по байтам — нет.
	size := readsCore(filepath.Join(t.TempDir(), "size.jsonl"), "dev", Limits{LogReads: true, ReadRows: 500, ReadBytes: 2 << 10, Window: time.Hour}, now)
	if _, _, err := readOf(size, strings.Repeat("x", 1500), 1, nil); err != nil {
		t.Fatal(err)
	}
	if got, _, err := readOf(size, strings.Repeat("x", 600), 1, nil); err == nil || got != "" || !strings.Contains(err.Error(), "the limit is 500 rows and 2 KB in 1h") {
		t.Fatalf("over the bytes: %q %v", got, err)
	}
	// И в тексте ошибки данных не вынести больше предела.
	if _, _, err := readOf(size, "", 0, errors.New(strings.Repeat("y", 600))); err == nil || strings.Contains(err.Error(), "yyy") {
		t.Fatalf("an error of the system passes the limit: %v", err)
	}
	// Ровно до предела — можно; выбран — система чтения не увидит.
	if _, _, err := readOf(size, strings.Repeat("x", 548), 1, nil); err != nil {
		t.Fatalf("up to the limit of bytes: %v", err)
	}
	if got, asked, err := readOf(size, "x", 1, nil); err == nil || got != "" || asked {
		t.Fatalf("the bytes are used up: %q %v, the system was asked: %v", got, err, asked)
	}
}

// Сеансы агента, читающие разом, вместе не выходят за предел: проверка и
// квитанция — под одним замком, и ответ — после них.
func TestReadsAtOnce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	const sessions = 12
	var in, wg sync.WaitGroup
	in.Add(sessions)
	var mu sync.Mutex
	gave := 0
	for range sessions {
		wg.Go(func() {
			c := readsCore(path, "dev", Limits{LogReads: true, ReadRows: 500, Window: time.Hour}, nil)
			_, err := c.Read(context.Background(), "query", &sqlBody{}, func() (string, int, error) {
				in.Done()
				in.Wait() // все прошли проверку до запроса раньше, чем первый ответил
				return "x", 100, nil
			})
			mu.Lock()
			defer mu.Unlock()
			if err == nil {
				gave++
			}
		})
	}
	wg.Wait()
	if gave != 5 {
		t.Fatalf("%d reads of 100 rows passed a limit of 500", gave)
	}
}

// Квитанция не записалась — ответа агенту нет: иначе прочитанное ушло бы без
// следа и без счёта.
func TestReadWithoutItsReceipt(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "gone")
	c := readsCore(filepath.Join(dir, "receipts.jsonl"), "dev", Limits{LogReads: true}, nil)
	if got, _, err := readOf(c, "secret", 1, nil); err == nil || got != "" || !strings.Contains(err.Error(), "its answer is not given") {
		t.Fatalf("%q %v", got, err)
	}
	// Замок взят, а записать квитанцию некуда — то же.
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if got, _, err := readOf(readsCore(path, "dev", Limits{LogReads: true}, nil), "secret", 1, nil); err == nil || got != "" || !strings.Contains(err.Error(), "the receipt of the read could not be written") {
		t.Fatalf("%q %v", got, err)
	}
}

// О чтении, чью квитанцию адаптер записал сам (роль, выход из транзакции),
// второй нет, а ошибка — та же.
func TestReadNoted(t *testing.T) {
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	why := errors.New("the role is shared")
	for _, lim := range []Limits{{LogReads: true}, {}} {
		if _, _, err := readOf(readsCore(path, "dev", lim, nil), "", 0, Noted(why)); err != why {
			t.Fatalf("%+v: %v", lim, err)
		}
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("a second receipt: %v", err)
	}
}

// Клиент отказался от чтения: агенту не ушло ничего, и в счёт оно не идёт.
func TestReadCancelled(t *testing.T) {
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	if _, _, err := readOf(readsCore(path, "dev", Limits{LogReads: true}, nil), "", 0, fmt.Errorf("the read: %w", ErrCancelled)); !errors.Is(err, ErrCancelled) {
		t.Fatal(err)
	}
	b := bodies(t, path)[0]
	if r := b["read"].(map[string]any); b["outcome"] != "failed" || b["cause"] != CauseCancelled || r["bytes"] != 0.0 {
		t.Fatalf("%v", b)
	}
}

// Состояние шлюза с числом чтений не растёт: чтения лежат корзинами.
func TestReadsStayInBuckets(t *testing.T) {
	const hour = int64(time.Hour / time.Millisecond)
	var list []given
	for i := range int64(10_000) {
		list = pruneReads(append(list, given{At: hour + i*1000, Rows: 1, Bytes: 10}), hour+i*1000, hour)
	}
	rows, size := 0, int64(0)
	for _, g := range list {
		rows, size = rows+g.Rows, size+g.Bytes
	}
	if len(list) > readBuckets+2 {
		t.Errorf("%d buckets", len(list))
	}
	// 3600 чтений последнего часа — все; сверх них — не больше одной корзины.
	if rows < 3600 || rows > 3600+3600/readBuckets+1 || size != int64(rows)*10 {
		t.Errorf("%d rows, %d bytes in the last hour", rows, size)
	}
}

// Предел назван в описании инструмента, как его пишут в правилах.
func TestReadText(t *testing.T) {
	for _, c := range []struct {
		lim  Limits
		want string
	}{
		{Limits{LogReads: true, Window: time.Hour}, ""},
		{Limits{ReadRows: 2000, Window: time.Hour}, "at most 2000 rows in 1h;"},
		{Limits{ReadBytes: 500 << 10, Window: 90 * time.Minute}, "at most 500 KB in 1h30m;"},
		{Limits{ReadRows: 5, ReadBytes: 1 << 10, Window: 30 * time.Minute}, "at most 5 rows and 1 KB in 30m;"},
	} {
		if got := c.lim.ReadText(); (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
			t.Errorf("%+v: %q", c.lim, got)
		}
	}
	var s state
	if err := json.Unmarshal([]byte(`{"agents":{"dev":{"keep":1,"reads":[{"t":5,"r":2,"b":3}]}}}`), &s); err != nil || s.Agents["dev"].Reads[0] != (given{5, 2, 3}) {
		t.Errorf("%+v %v", s, err)
	}
}
