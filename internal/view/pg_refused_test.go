package view

// Строки файла квитанций, которые база не берёт (P-454), и строка длиннее
// куска (P-472). Такую строку шлюз не пишет: её дописывает в файл тот, кто
// может в него писать, — и до исправления одной её хватало, чтобы esview с
// Postgres перестал читать файл навсегда.

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
	"github.com/Nikolay1994Kaz/evidencestore/internal/pgwire"
)

// forged — строка по форме квитанции шлюза gate-test, подписанная не его
// ключом.
func forged(t *testing.T, at time.Time, action, step, body string) []byte {
	t.Helper()
	other := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, ed25519.SeedSize))
	s, err := gateway.NewSigner(other, "gate-test", nil)
	if err != nil {
		t.Fatal(err)
	}
	line, err := s.Sign(gateway.Draft{Time: at, Action: action, Step: step, Body: json.RawMessage(body)})
	if err != nil {
		t.Fatal(err)
	}
	return append(line, '\n')
}

// swap — та же строка с одним изменённым местом (подпись при этом не
// сходится — она и так чужая).
func swap(t *testing.T, line []byte, old, new string) []byte {
	t.Helper()
	if bytes.Count(line, []byte(old)) != 1 {
		t.Fatalf("%q is in the line %d times", old, bytes.Count(line, []byte(old)))
	}
	return bytes.Replace(line, []byte(old), []byte(new), 1)
}

func appendRaw(t *testing.T, path string, b []byte) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.Write(b); err != nil {
		t.Fatal(err)
	}
}

// words — n разных слов через пробел, с номера from: каждое — своя лексема
// поиска. Слова — из четырёх согласных: без гласной русский стеммер от слова
// ничего не отрезает, и двух одинаковых лексем не выходит.
func words(from, n int) string {
	letters := []rune("бвгджзклмнпрстфхцчшщ")
	var b strings.Builder
	for i := from; i < from+n; i++ {
		for x, k := i, 0; k < 4; x, k = x/len(letters), k+1 {
			b.WriteRune(letters[x%len(letters)])
		}
		b.WriteByte(' ')
	}
	return b.String()
}

// noise — n знаков, которые не сжимаются: длинное имя из одной буквы в индекс
// влезает сжатым.
func noise(n int) string {
	var b strings.Builder
	for x := uint32(1); b.Len() < n; {
		x = x*1664525 + 1013904223
		fmt.Fprintf(&b, "%08x", x)
	}
	return b.String()[:n]
}

func TestPGALineTheDatabaseCannotHold(t *testing.T) {
	at := time.Date(2026, 12, 1, 9, 0, 30, 0, time.UTC)
	const maxInt64 = `9223372036854775807`
	cases := []struct {
		name  string
		lines func(t *testing.T) [][]byte
		// want — что сказано о строке, которой в списке нет; rows — сколько
		// чужих строк в список всё же попало.
		want string
		rows int
		// signed — строки пишет сам шлюз (своим ключом, в своей цепочке):
		// сколько их и сколько из них в списке. Не цела из них одна — та,
		// которой в списке нет.
		signed func(g *gate) (lines, rows int)
	}{
		{name: "status", want: "a number in it does not fit a 32-bit column", lines: func(t *testing.T) [][]byte {
			return [][]byte{forged(t, at, "mallory", stepResponse, `{"req":"x1","status":99999999999}`)}
		}},
		{name: "status below", want: "a number in it does not fit a 32-bit column", lines: func(t *testing.T) [][]byte {
			return [][]byte{forged(t, at, "mallory", stepResponse, `{"req":"x1","status":-99999999999}`)}
		}},
		{name: "messages", want: "a number in it does not fit a 32-bit column", lines: func(t *testing.T) [][]byte {
			return [][]byte{forged(t, at, "mallory", stepRequest, `{"req":"x1","prompt":"hi","messages":2147483648}`)}
		}},
		{name: "tool results", want: "a number in it does not fit a 32-bit column", lines: func(t *testing.T) [][]byte {
			return [][]byte{forged(t, at, "mallory", stepRequest, `{"req":"x1","prompt":"hi","tool_results":{"n":2147483648}}`)}
		}},
		{name: "the largest numbers that fit", rows: 2, lines: func(t *testing.T) [][]byte {
			return [][]byte{
				forged(t, at, "mallory", stepRequest, `{"req":"x1","prompt":"hi","messages":2147483647,"tool_results":{"n":-2147483648}}`),
				forged(t, at, "mallory", stepResponse, `{"req":"x2","status":2147483647}`)}
		}},
		{name: "year 0", want: "it has no time, or a time before year 1", lines: func(t *testing.T) [][]byte {
			return [][]byte{forged(t, time.Date(0, 12, 31, 23, 59, 59, 0, time.UTC), "mallory", stepRequest, `{"req":"x1","prompt":"hi"}`)}
		}},
		{name: "year 0 in an answer", want: "it has no time, or a time before year 1", lines: func(t *testing.T) [][]byte {
			return [][]byte{forged(t, time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC), "mallory", stepResponse, `{"req":"x1","status":200}`)}
		}},
		{name: "no time", want: "it has no time, or a time before year 1", lines: func(t *testing.T) [][]byte {
			line := forged(t, at, "mallory", stepRequest, `{"req":"x1","prompt":"hi"}`)
			return [][]byte{swap(t, line, `"time":"2026-12-01T09:00:30Z"`, `"time":"0001-01-01T00:00:00Z"`)}
		}},
		{name: "the first second of year 1", rows: 1, lines: func(t *testing.T) [][]byte {
			line := forged(t, at, "mallory", stepRequest, `{"req":"x1","prompt":"hi"}`)
			return [][]byte{swap(t, line, `"time":"2026-12-01T09:00:30Z"`, `"time":"0001-01-01T00:00:01Z"`)}
		}},
		{name: "a long request name", want: "the request's name is longer than 1024 bytes", lines: func(t *testing.T) [][]byte {
			return [][]byte{forged(t, at, "mallory", stepRequest, `{"req":"`+noise(3000)+`","prompt":"hi"}`)}
		}},
		// Имя отправителя длиннее 256 байт — уже не квитанция (ParseReceipt):
		// до базы оно не доходит.
		{name: "a long sender", lines: func(t *testing.T) [][]byte {
			line := forged(t, at, "mallory", stepRequest, `{"req":"x1","prompt":"hi"}`)
			return [][]byte{swap(t, line, `"action":"mallory"`, `"action":"`+noise(3000)+`"`)}
		}},
		{name: "a long model name", want: "the model's name is longer than 1024 bytes", lines: func(t *testing.T) [][]byte {
			return [][]byte{forged(t, at, "mallory", stepRequest, `{"req":"x1","prompt":"hi","model":"`+noise(3000)+`"}`)}
		}},
		{name: "names as long as fit", rows: 1, lines: func(t *testing.T) [][]byte {
			line := forged(t, at, "mallory", stepRequest, `{"req":"`+noise(1024)+`","prompt":"hi","model":"`+noise(1024)+`"}`)
			return [][]byte{swap(t, line, `"action":"mallory"`, `"action":"`+noise(256)+`"`)}
		}},
		// Дальше — то, чего проверка до записи не видит: отказывает сама база,
		// и кусок пишется по строке.
		{name: "a sum of tokens past bigint", want: "the database does not take this receipt (bigint out of range, SQLSTATE 22003)", rows: 1,
			lines: func(t *testing.T) [][]byte {
				return [][]byte{
					forged(t, at, "mallory", stepResponse, `{"req":"x1","status":200,"usage":{"in":`+maxInt64+`}}`),
					forged(t, at, "mallory", stepResponse, `{"req":"x2","status":200,"usage":{"in":`+maxInt64+`}}`)}
			}},
		// Вопрос и ответ по 256 тысяч знаков из разных слов: поиску (tsvector,
		// не больше 1 МиБ) они велики только вместе, и база отказывает ответу.
		{name: "a text too long for the search", want: "SQLSTATE 54000", rows: 1, lines: func(t *testing.T) [][]byte {
			return [][]byte{
				forged(t, at, "mallory", stepRequest, `{"req":"x1","prompt":"`+words(0, 60000)+`"}`),
				forged(t, at, "mallory", stepResponse, `{"req":"x1","status":200,"answer":"`+words(60000, 60000)+`"}`)}
		}},
		// То же в строках самого шлюза: вторую база не берёт, но цепочка
		// шлюза идёт дальше — следующая за ней квитанция цела и после
		// перезапуска.
		{name: "a line of the gateway itself", want: "the database does not take this receipt (bigint out of range, SQLSTATE 22003)",
			signed: func(g *gate) (int, int) {
				for _, req := range []string{"s1", "s2"} {
					g.write("carol", stepResponse, map[string]any{"req": req, "status": 200, "usage": map[string]int64{"in": math.MaxInt64}})
				}
				return 2, 1
			}},
		{name: "a number of the gateway itself", want: "a number in it does not fit a 32-bit column",
			signed: func(g *gate) (int, int) {
				g.write("carol", stepResponse, map[string]any{"req": "s1", "status": 99999999999})
				return 1, 0
			}},
		// Номер больше 2^53−1 — уже не квитанция (ParseReceipt): в сбой
		// целости он идёт нулём, столбец bigint его держит.
		{name: "a seq past bigint", lines: func(t *testing.T) [][]byte {
			line := forged(t, at, "mallory", stepRequest, `{"req":"x1","prompt":"hi"}`)
			return [][]byte{swap(t, line, `"seq":1,`, `"seq":18446744073709551615,`)}
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			l := newLiveDB(t)
			g := newGate(t)
			for i := 0; i < 3; i++ {
				g.ask("anna", fmt.Sprintf("вопрос до %d", i), "ответ")
			}
			var lines [][]byte
			own, notIntact := 0, 0 // строк шлюза в списке; строк не целых
			if c.signed != nil {
				n := 0
				n, own = c.signed(g)
				lines, notIntact = make([][]byte, n), 1
			} else {
				lines = c.lines(t)
				notIntact = len(lines)
				for _, line := range lines {
					appendRaw(t, g.path, line)
				}
			}
			for i := 0; i < 3; i++ {
				g.ask("boris", fmt.Sprintf("вопрос после %d", i), "ответ")
			}
			p := l.open(g, PGConfig{})
			check := func(asks int) {
				t.Helper()
				rows := list(t, p, Query{})
				intact := 0
				for _, e := range rows {
					if e.Intact {
						intact++
					}
				}
				if intact != asks+own || len(rows) != asks+own+c.rows {
					t.Fatalf("%d rows, %d of them intact; want %d and %d", len(rows), intact, asks+own+c.rows, asks+own)
				}
				st := summary(t, p)
				if st.Receipts != 2*asks+len(lines) || st.NotIntact != notIntact || st.Requests != len(rows) {
					t.Fatalf("status: %+v", st)
				}
				said := false
				for _, pr := range st.Problems {
					said = said || c.want != "" && strings.Contains(pr.What, c.want) && strings.Contains(pr.What, "it is not in the list")
					if c.want == "" && strings.Contains(pr.What, "database") {
						t.Errorf("a line that fits is left out: %s", pr.What)
					}
				}
				if c.want != "" && !said {
					t.Errorf("no problem says %q: %+v", c.want, st.Problems)
				}
				for _, u := range userStats(t, p) {
					switch u.User {
					case "anna":
						if u.Requests != 3 || u.TokensIn != 30 || u.TokensOut != 15 {
							t.Errorf("anna: %+v", u)
						}
					case "boris":
						if u.Requests != asks-3 || u.TokensIn != int64(10*(asks-3)) {
							t.Errorf("boris: %+v", u)
						}
					}
				}
			}
			// Один опрос: файл прочитан до конца, без ошибки.
			poll(t, p)
			check(6)
			poll(t, p) // второй раз ничего не читается и не считается
			check(6)
			// Перезапуск: место в файле и цепочка шлюза — из базы, и цепочка цела.
			g.ask("boris", "после перезапуска", "ответ")
			p = l.open(g, PGConfig{})
			poll(t, p)
			check(7)
		})
	}
}

// Отказ базы не из-за данных (здесь — «на диске нет места», 53100) строк не
// пропускает: кусок читается заново, когда база его примет.
func TestPGARefusalNotAboutTheDataSkipsNothing(t *testing.T) {
	l := newLiveDB(t)
	g := newGate(t)
	g.ask("anna", "первый", "1")
	p := l.open(g, PGConfig{})
	poll(t, p)
	s := pgwire.Ident(l.schema)
	l.exec("CREATE FUNCTION " + s + ".full() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'no room' USING ERRCODE = '53100'; END $$;" +
		"CREATE TRIGGER full_disk BEFORE INSERT ON " + s + ".requests FOR EACH ROW EXECUTE FUNCTION " + s + ".full()")
	g.ask("anna", "второй", "2")
	g.ask("anna", "третий", "3")
	for i := 0; i < 2; i++ {
		if err := p.Poll(); err == nil || !strings.Contains(err.Error(), "53100") {
			t.Fatalf("a poll with the disk full: %v", err)
		}
	}
	l.exec("DROP TRIGGER full_disk ON " + s + ".requests")
	poll(t, p)
	if rows := list(t, p, Query{}); len(rows) != 3 || !rows[0].Intact || !rows[1].Intact || !rows[2].Intact {
		t.Fatalf("rows: %+v", rows)
	}
	if st := summary(t, p); st.Receipts != 6 || st.Requests != 3 || st.NotIntact != 0 || len(st.Problems) != 0 {
		t.Fatalf("status: %+v", st)
	}
	if u := userStats(t, p); len(u) != 1 || u[0].Requests != 3 || u[0].TokensIn != 30 {
		t.Fatalf("users: %+v", u)
	}
}

// Строка самого шлюза, которую база не взяла, двигает его цепочку и в базе:
// она последняя в файле, esview перезапущен — и следующая за ней квитанция
// цела, а не «цепочка порвана».
func TestPGSkippedLineOfTheGatewayMovesItsChain(t *testing.T) {
	l := newLiveDB(t)
	g := newGate(t)
	g.ask("anna", "первый", "1")
	for _, req := range []string{"s1", "s2"} {
		g.write("carol", stepResponse, map[string]any{"req": req, "status": 200, "usage": map[string]int64{"in": math.MaxInt64}})
	}
	poll(t, l.open(g, PGConfig{}))
	g.ask("boris", "второй", "2")
	p := l.open(g, PGConfig{}) // перезапуск: цепочки — из базы
	poll(t, p)
	rows := list(t, p, Query{})
	if len(rows) != 3 || !rows[0].Intact || !rows[1].Intact || !rows[2].Intact || rows[0].User != "boris" {
		t.Fatalf("rows: %+v", rows)
	}
	if st := summary(t, p); st.Receipts != 6 || st.NotIntact != 1 || len(st.Problems) != 1 || !strings.Contains(st.Problems[0].What, "SQLSTATE 22003") {
		t.Fatalf("status: %+v", st)
	}
}

// Построчная запись куска останавливается на отказе не из-за данных: строки
// за ним не пишутся, пока база не примет его, — иначе место в файле ушло бы
// дальше, и эта строка пропала бы.
func TestPGSlowPassStopsAtARefusalNotAboutTheData(t *testing.T) {
	l := newLiveDB(t)
	g := newGate(t)
	p := l.open(g, PGConfig{})
	poll(t, p) // таблицы
	s := pgwire.Ident(l.schema)
	// База отказывает строке x1 как данным (22003), а запросу req0002 — как
	// при полном диске (53100).
	l.exec("CREATE FUNCTION " + s + `.odd() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
	IF NEW.req = 'x1' THEN RAISE EXCEPTION 'out of range' USING ERRCODE = '22003'; END IF;
	IF NEW.req = 'req0002' THEN RAISE EXCEPTION 'no room' USING ERRCODE = '53100'; END IF;
	RETURN NEW; END $$;` +
		"CREATE TRIGGER full_disk BEFORE INSERT ON " + s + ".requests FOR EACH ROW EXECUTE FUNCTION " + s + ".odd()")
	g.ask("anna", "первый", "1")
	appendRaw(t, g.path, forged(t, g.at, "mallory", stepRequest, `{"req":"x1","prompt":"hi"}`)) // из-за неё кусок пишется построчно
	g.ask("anna", "второй", "2")                                                                // req0002
	g.ask("anna", "третий", "3")
	for i := 0; i < 2; i++ {
		if err := p.Poll(); err == nil || !strings.Contains(err.Error(), "53100") {
			t.Fatalf("a poll with the disk full: %v", err)
		}
		if rows := list(t, p, Query{User: "anna"}); len(rows) != 1 || rows[0].Text != "первый" {
			t.Fatalf("written past the line the database did not take: %+v", rows)
		}
	}
	l.exec("DROP TRIGGER full_disk ON " + s + ".requests")
	poll(t, p)
	rows := list(t, p, Query{User: "anna"})
	if len(rows) != 3 || !rows[0].Intact || !rows[1].Intact || !rows[2].Intact || rows[1].Text != "второй" || !rows[1].Answered {
		t.Fatalf("rows: %+v", rows)
	}
	if st := summary(t, p); st.Receipts != 7 || st.Requests != 3 || st.NotIntact != 1 {
		t.Fatalf("status: %+v", st)
	}
	if u := userStats(t, p); len(u) != 1 || u[0].Requests != 3 || u[0].TokensIn != 30 {
		t.Fatalf("users: %+v", u)
	}
}

// Имя файла под Unix — любые байты, а текст базы — только UTF-8: такое имя
// идёт в базу с заменой, и файл читается.
func TestPGAFileNameThatIsNotUTF8(t *testing.T) {
	l := newLiveDB(t)
	g := newGate(t)
	g.ask("anna", "первый", "1")
	odd := filepath.Join(g.dir, "gate-\xff.jsonl")
	if err := os.Rename(g.path, odd); err != nil {
		t.Skipf("this file system takes no such name: %v", err)
	}
	if m, _ := filepath.Glob(filepath.Join(g.dir, "*.jsonl")); len(m) != 1 || m[0] != odd {
		t.Skipf("this file system renamed the file: %q", m)
	}
	p := l.open(g, PGConfig{Files: []string{filepath.Join(g.dir, "*.jsonl")}})
	poll(t, p)
	if rows := list(t, p, Query{}); len(rows) != 1 || !rows[0].Intact {
		t.Fatalf("rows: %+v", rows)
	}
	if st := summary(t, p); st.Receipts != 2 || st.NotIntact != 0 || len(st.Files) != 1 || st.Files[0] != odd {
		t.Fatalf("status: %+v", st)
	}
}

func TestRefused(t *testing.T) {
	for code, want := range map[string]bool{"22003": true, "22008": true, "22021": true, "23502": true, "54000": true,
		"53100": false, "42501": false, "42P01": false, "57014": false, "40P01": false, "25006": false, "08006": false, "": false, "2": false} {
		if got := refused(dbError{&pgwire.PgError{Code: code}}); got != want {
			t.Errorf("SQLSTATE %q: refused %v, want %v", code, got, want)
		}
	}
	if refused(nil) || refused(dbError{os.ErrClosed}) {
		t.Error("not an answer of the database is taken for one")
	}
}

// Строка длиннее куска идёт одной транзакцией сама, а не со всем остатком
// файла (P-472). Без базы: только то, как файл режется на куски.
func TestPGChunkTakesALongLineAlone(t *testing.T) {
	g := newGate(t)
	g.ask("anna", "первый", "1")
	g.ask("anna", "второй", "2")
	before, err := os.Stat(g.path)
	if err != nil {
		t.Fatal(err)
	}
	junk := append(bytes.Repeat([]byte("x"), 3*pgChunk+1<<20), '\n') // окно растёт дважды: 8 и 16 МиБ
	appendRaw(t, g.path, junk)
	g.ask("boris", "третий", "3")
	g.ask("boris", "четвёртый", "4")
	appendRaw(t, g.path, bytes.Repeat([]byte("y"), 2*pgChunk+5)) // без перевода строки: её ещё пишут

	p, err := NewPG(PGConfig{Files: []string{g.path}, Keys: g.keys()})
	if err != nil {
		t.Fatal(err)
	}
	p.tracker = gateway.NewReceiptTracker(g.keys())
	f, err := os.Open(g.path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	size, tail := st.Size(), st.Size()-int64(2*pgChunk+5)
	type piece struct {
		done                int64
		receipts, notIntact int
		rows                int
	}
	var got []piece
	for off := int64(0); ; {
		b, done, err := p.chunk(f, g.path, off, size)
		if err != nil {
			t.Fatal(err)
		}
		if done == off {
			break
		}
		if done < off || len(got) > 10 {
			t.Fatalf("the reading does not move on: %+v, then %d", got, done)
		}
		got = append(got, piece{done, b.receipts, b.notIntact, len(b.reqs)})
		off = done
	}
	want := []piece{
		{before.Size(), 4, 0, 2},
		{before.Size() + int64(len(junk)), 1, 1, 0},
		{tail, 4, 0, 2},
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("pieces (end, receipts, not intact, requests):\n got %v\nwant %v", got, want)
	}
}
