package view

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
)

// gate — файл квитанций, который пишет шлюз (как esgate: request, потом
// response), и индекс над ним.
type gate struct {
	t      *testing.T
	dir    string
	path   string
	head   string
	key    ed25519.PrivateKey
	at     time.Time
	n      int
	prefix string
}

func newGate(t *testing.T) *gate {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "gate.jsonl")
	return &gate{t: t, dir: dir, path: path, head: gateway.DefaultHead(filepath.Join(dir, "gate.key"), path, "gate-test"),
		key: ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize)), at: time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)}
}

func (g *gate) keys() *gateway.KeySet { return gateway.OneKey(g.key.Public().(ed25519.PublicKey)) }

func (g *gate) write(action, step string, body any) {
	g.t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		g.t.Fatal(err)
	}
	g.at = g.at.Add(time.Second)
	if _, err := gateway.AppendHead(g.path, g.head, g.key, "gate-test", gateway.Draft{Time: g.at, Action: action, Step: step, Body: raw}); err != nil {
		g.t.Fatal(err)
	}
}

// ask — запрос сотрудника и ответ модели; возвращает req.
func (g *gate) ask(user, text, answer string) string {
	g.t.Helper()
	g.n++
	req := fmt.Sprintf("%sreq%04d", g.prefix, g.n)
	g.write(user, stepRequest, map[string]any{"req": req, "api": "anthropic", "path": "/v1/messages", "model": "claude-test",
		"prompt": "<system-reminder>\nслужебное напоминание клиента\n</system-reminder>\n\n" + text, "messages": 3, "bytes": 100, "sha256": strings.Repeat("0", 64)})
	g.write(user, stepResponse, map[string]any{"req": req, "status": 200, "answer": answer, "usage": map[string]int{"in": 10, "out": 5},
		"ms": 120, "complete": true, "bytes": 50})
	return req
}

func (g *gate) index(files ...string) *Index {
	g.t.Helper()
	if len(files) == 0 {
		files = []string{g.path}
	}
	ix, err := New(Config{Files: files, Keys: g.keys()})
	if err != nil {
		g.t.Fatal(err)
	}
	if err := ix.Poll(); err != nil {
		g.t.Fatal(err)
	}
	return ix
}

// Запрос и его ответ — одна строка списка; текст человека — без служебных
// блоков клиента; счёт по сотрудникам.
func TestIndexPairsRequestsWithAnswers(t *testing.T) {
	g := newGate(t)
	g.ask("ivanov", "удали заказ 15", "Заказ 15 удалён")
	g.ask("petrov", "отчёт за ноябрь", "Отчёт готов")
	g.ask("ivanov", "а заказ 16?", "Тоже удалён")
	ix := g.index()
	rows := ix.Requests(Query{})
	if len(rows) != 3 || rows[0].Text != "а заказ 16?" || rows[2].Text != "удали заказ 15" {
		t.Fatalf("rows: %+v", rows)
	}
	e := rows[2]
	if e.User != "ivanov" || !e.Answered || e.Answer != "Заказ 15 удалён" || e.Status != 200 || e.TokensIn != 10 || e.TokensOut != 5 ||
		e.Model != "claude-test" || !e.Intact || !e.Complete {
		t.Fatalf("entry: %+v", e)
	}
	if got := ix.Requests(Query{User: "ivanov"}); len(got) != 2 {
		t.Fatalf("ivanov: %d requests", len(got))
	}
	if got := ix.Requests(Query{Text: "НОЯБРЬ"}); len(got) != 1 || got[0].User != "petrov" {
		t.Fatalf("text search: %+v", got)
	}
	if got := ix.Requests(Query{Text: "удалён"}); len(got) != 2 {
		t.Fatalf("search in answers: %d", len(got))
	}
	if got := ix.Requests(Query{Before: rows[0].Req}); len(got) != 2 || got[0].Req != rows[1].Req {
		t.Fatalf("the next page: %+v", got)
	}
	users := ix.Users()
	if len(users) != 2 || users[0].User != "ivanov" || users[0].Requests != 2 || users[0].TokensIn != 20 || users[0].Models["claude-test"] != 2 {
		t.Fatalf("users: %+v", users)
	}
	if st := ix.Status(); st.Receipts != 6 || st.Requests != 3 || st.NotIntact != 0 {
		t.Fatalf("status: %+v", st)
	}
}

// Новое в файле читается при следующем Poll, прочитанное второй раз — нет.
func TestIndexFollowsTheFile(t *testing.T) {
	g := newGate(t)
	g.ask("ivanov", "первый", "1")
	ix := g.index()
	g.ask("ivanov", "второй", "2")
	for i := 0; i < 2; i++ {
		if err := ix.Poll(); err != nil {
			t.Fatal(err)
		}
	}
	if rows := ix.Requests(Query{}); len(rows) != 2 || rows[0].Text != "второй" {
		t.Fatalf("rows: %+v", rows)
	}
	if st := ix.Status(); st.Receipts != 4 || st.NotIntact != 0 {
		t.Fatalf("status: %+v", st)
	}
}

// Изменённая квитанция видна и без хранилища: подпись шлюза не сходится.
func TestIndexSeesAChangedReceipt(t *testing.T) {
	g := newGate(t)
	g.ask("ivanov", "удали заказ 15", "Удалён")
	g.ask("ivanov", "удали заказ 17", "Удалён")
	data, err := os.ReadFile(g.path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(g.path, bytes.Replace(data, []byte("заказ 15"), []byte("заказ 16"), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	ix := g.index()
	rows := ix.Requests(Query{})
	if len(rows) != 2 || rows[1].Intact || rows[1].Problem == "" || !rows[0].Intact {
		t.Fatalf("rows: %+v", rows)
	}
	if st := ix.Status(); st.NotIntact != 1 || len(st.Problems) == 0 {
		t.Fatalf("status: %+v", st)
	}
}

// Поворот файла (переименование): прочитанный файл узнаётся под новым
// именем, второй раз не читается, цепочка идёт дальше в новом файле.
func TestIndexAfterRotation(t *testing.T) {
	g := newGate(t)
	g.ask("ivanov", "до поворота", "1")
	ix := g.index(g.path + "*")
	if err := os.Rename(g.path, g.path+".1"); err != nil {
		t.Fatal(err)
	}
	g.ask("petrov", "после поворота", "2")
	if err := ix.Poll(); err != nil {
		t.Fatal(err)
	}
	rows := ix.Requests(Query{})
	if len(rows) != 2 || rows[0].Text != "после поворота" || !rows[0].Intact || !rows[1].Intact {
		t.Fatalf("rows: %+v", rows)
	}
	if st := ix.Status(); st.Receipts != 4 || st.NotIntact != 0 || len(st.Files) != 2 {
		t.Fatalf("status: %+v", st)
	}
}

// Шаг 2.4: шлюз поворачивает файл сам, и запрос, прочитанный до поворота,
// открывается целиком из повёрнутого файла — место квитанции идёт за
// файлом, а не за именем: под прежним именем уже новый. Повёрнутый файл
// удалили (сборщик отправил его) — карточка говорит, что файла нет, и
// показывает начало текста.
func TestDetailAfterTheGatewayRotatedTheFile(t *testing.T) {
	g := newGate(t)
	long := strings.Repeat("вопрос до поворота ", 200)
	before := g.ask("ivanov", long, "ответ до поворота")
	ix := g.index(g.path + "*")
	rotated := g.path + ".20261208-090000"
	if err := gateway.RotateReceipts(g.path, g.head, rotated); err != nil {
		t.Fatal(err)
	}
	g.ask("petrov", "после поворота", "ответ после")
	if err := ix.Poll(); err != nil {
		t.Fatal(err)
	}
	d, ok := ix.Detail(before)
	if !ok || !strings.HasSuffix(d.Prompt, long) || d.Full != "ответ до поворота" || d.Note != "" {
		t.Fatalf("после поворота: prompt %d bytes, answer %q, note %q", len(d.Prompt), d.Full, d.Note)
	}
	if err := os.Remove(rotated); err != nil {
		t.Fatal(err)
	}
	if err := ix.Poll(); err != nil {
		t.Fatal(err)
	}
	d, ok = ix.Detail(before)
	if !ok || !strings.Contains(d.Note, "no longer there") || d.Prompt != d.Text || !strings.HasPrefix(long, d.Text) {
		t.Fatalf("после удаления: note %q, text %d bytes", d.Note, len(d.Text))
	}
}

// В памяти — начало текста; целиком его читает Detail из файла.
func TestDetailReadsTheWholeText(t *testing.T) {
	g := newGate(t)
	long := strings.Repeat("длинный вопрос ", 400)
	req := g.ask("ivanov", long, strings.Repeat("ответ ", 400))
	ix := g.index()
	e := ix.Requests(Query{})[0]
	if len(e.Text) > previewLen || e.TextLen != len(strings.TrimSpace(long)) {
		t.Fatalf("the preview: %d bytes of %d", len(e.Text), e.TextLen)
	}
	d, ok := ix.Detail(req)
	if !ok || !strings.HasSuffix(d.Prompt, long) || !strings.HasPrefix(d.Prompt, "<system-reminder>") || d.Full != strings.Repeat("ответ ", 400) || d.Note != "" {
		t.Fatalf("detail: prompt %d bytes, answer %d, note %q", len(d.Prompt), len(d.Full), d.Note)
	}
	if _, ok := ix.Detail("nothing"); ok {
		t.Fatal("a request that is not there")
	}
}

func TestPersonText(t *testing.T) {
	for in, want := range map[string]string{
		"<system-reminder>\nx\n</system-reminder>\n\nвопрос":                                               "вопрос",
		"<environment_context>cwd</environment_context>\n<user_instructions>u</user_instructions>\nсделай": "сделай",
		"просто вопрос": "просто вопрос",
		// Команда, выполненная в самом Claude Code, едет со следующим вопросом (P-759).
		"<local-command-caveat>The command below was run directly in Claude Code.</local-command-caveat>\n\n<command-name>/model</command-name>\n            <command-message>model</command-message>\n            <command-args></command-args>\n\n<local-command-stdout>Set model to `Opus 5.5`</local-command-stdout>\n\nСколько заказов?": "Сколько заказов?",
		"<local-command-caveat>c</local-command-caveat>\n<command-name>/a</command-name>\n<local-command-caveat>c</local-command-caveat>\n<command-name>/b</command-name>\n<command-args>x</command-args>\n<local-command-stderr>нет такой</local-command-stderr>\nвопрос":                                                                    "вопрос",
		"<local-command-caveat>c</local-command-caveat>\n<bash-input>git status</bash-input>\n<bash-stdout>чисто</bash-stdout><bash-stderr></bash-stderr>\nвопрос":                                                                                                                                                                            "вопрос",
		// Навык человек набрал сам: видно, какой и с чем.
		"<command-message>review</command-message>\n<command-name>/review</command-name>\n<command-args>12</command-args>\n\nПосмотри запрос на слияние": "/review\n12\n\nПосмотри запрос на слияние",
	} {
		if got := personText(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

// Данные — только с токеном; страница — без него.
func TestServerNeedsTheToken(t *testing.T) {
	g := newGate(t)
	req := g.ask("ivanov", "вопрос", "ответ")
	tok, sum, err := NewToken()
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(g.index(), sum, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv)
	defer ts.Close()
	get := func(path, token string) (int, string) {
		r, _ := http.NewRequest("GET", ts.URL+path, nil)
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	for _, tk := range []string{"", "wrong"} {
		if code, _ := get("/api/requests", tk); code != http.StatusUnauthorized {
			t.Errorf("token %q: %d", tk, code)
		}
	}
	if code, body := get("/api/requests", tok); code != 200 || !strings.Contains(body, `"text":"вопрос"`) {
		t.Errorf("requests: %d %s", code, body)
	}
	if code, body := get("/api/requests?user=nobody", tok); code != 200 || strings.TrimSpace(body) != "[]" {
		t.Errorf("no requests: %d %s", code, body)
	}
	if code, body := get("/api/requests/"+req, tok); code != 200 || !strings.Contains(body, `"answer_full":"ответ"`) {
		t.Errorf("detail: %d %s", code, body)
	}
	if code, _ := get("/api/requests/nothing", tok); code != http.StatusNotFound {
		t.Errorf("no such request: %d", code)
	}
	if code, _ := get("/api/requests?from=yesterday", tok); code != http.StatusBadRequest {
		t.Errorf("a bad date: %d", code)
	}
	if code, body := get("/", ""); code != 200 || !strings.Contains(body, "<!doctype html>") {
		t.Errorf("the page: %d", code)
	}
	if _, err := NewServer(g.index(), "not a hash", slog.New(slog.NewTextHandler(io.Discard, nil))); err == nil {
		t.Error("a token hash that is not 64 hex")
	}
}

// Страница прячет вход и подробности атрибутом hidden, а у этих блоков в
// стилях свой display: без правила [hidden] с !important браузер их
// показывает (01.12: пустая панель подробностей поверх списка с первой
// загрузки; jsdom раскладку не считает и этого не видел).
func TestPageHidesWhatIsHidden(t *testing.T) {
	css, err := ui.ReadFile("ui/app.css")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(css), "[hidden] { display:none !important; }") {
		t.Fatal("app.css: no [hidden] rule that outweighs the blocks' own display")
	}
	html, err := ui.ReadFile("ui/index.html")
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{`id="login" hidden`, `id="app" hidden`, `id="detail" class="detail" hidden`} {
		if !strings.Contains(string(html), id) {
			t.Errorf("index.html: %s is not hidden at first", id)
		}
	}
}

// Страница держится своей CSP (default-src 'self'): ни атрибута style, ни
// встроенного скрипта — браузер их не выполнит, а вёрстка молча поедет; текст
// из квитанций — только как текст, не разметка: в нём то, что набрал
// сотрудник.
func TestPageKeepsToItsCSP(t *testing.T) {
	html, err := ui.ReadFile("ui/index.html")
	if err != nil {
		t.Fatal(err)
	}
	js, err := ui.ReadFile("ui/app.js")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(html), "\n") {
		for _, bad := range []string{" style=", "<script>", "javascript:"} {
			if strings.Contains(line, bad) {
				t.Errorf("index.html: %q in %q", bad, strings.TrimSpace(line))
			}
		}
		if onAttr(line) {
			t.Errorf("index.html: a handler attribute in %q", strings.TrimSpace(line))
		}
	}
	for _, bad := range []string{"innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", `"style"`, "eval(", "new Function"} {
		if strings.Contains(string(js), bad) {
			t.Errorf("app.js: %s", bad)
		}
	}
}

// Каждый файл, на который ссылается страница, лежит рядом с ней: значка не
// было, и браузер на каждой загрузке получал 404 в журнал службы (P-693).
func TestPageFilesAreThere(t *testing.T) {
	html, err := ui.ReadFile("ui/index.html")
	if err != nil {
		t.Fatal(err)
	}
	refs := regexp.MustCompile(`(?:href|src)="([^"]+)"`).FindAllStringSubmatch(string(html), -1)
	if len(refs) < 3 {
		t.Fatalf("index.html names %d files, want the icon, the styles and the script", len(refs))
	}
	for _, m := range refs {
		if raw, err := ui.ReadFile("ui/" + m[1]); err != nil || len(raw) == 0 {
			t.Errorf("index.html names %s: %v", m[1], err)
		}
	}
	if !strings.Contains(string(html), `rel="icon" href="favicon.svg"`) {
		t.Error("index.html: no icon")
	}
}

// onAttr — в строке разметки есть атрибут-обработчик (onclick=…).
func onAttr(line string) bool {
	for _, f := range strings.Fields(line) {
		if strings.HasPrefix(f, "on") && strings.Contains(f, "=") {
			return true
		}
	}
	return false
}

// Файл узнаётся по номеру в системе и по началу: номер удалённого файла,
// доставшийся новому, — новый файл, он читается с начала.
func TestMatchKnowsAFileByIDAndStart(t *testing.T) {
	files := []*fileState{{ID: "u1-2", Head: "aa", Path: "gate.jsonl.1", Off: 500}, {ID: "u1-3", Head: "", Path: "gate.jsonl", Off: 0}}
	if s := match(files, "u1-2", "aa"); s != files[0] || s.Off != 500 {
		t.Fatalf("the same file: %+v", s)
	}
	if s := match(files, "u1-3", "bb"); s != files[1] || s.Head != "bb" || s.Off != 0 {
		t.Fatalf("the first line has come: %+v", s)
	}
	if s := match(files, "u1-2", "cc"); s != files[0] || s.Off != 0 || s.Head != "cc" {
		t.Fatalf("the number of a removed file given to a new one: %+v", s)
	}
	if s := match(files, "u1-9", "aa"); s != nil {
		t.Fatalf("a new file: %+v", s)
	}
}

// Копия файла квитанций рядом: её строки — повторы, они не целы, но в список
// и в счёт второй раз не идут.
func TestIndexCopyOfTheFileIsNotCountedTwice(t *testing.T) {
	g := newGate(t)
	g.ask("ivanov", "первый", "1")
	g.ask("ivanov", "второй", "2")
	ix := g.index(g.path + "*")
	data, err := os.ReadFile(g.path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(g.path+".copy", data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ix.Poll(); err != nil {
		t.Fatal(err)
	}
	if st := ix.Status(); st.Receipts != 8 || st.Requests != 2 || st.NotIntact != 4 {
		t.Fatalf("status: %+v", st)
	}
	if u := ix.Users(); len(u) != 1 || u[0].Requests != 2 || u[0].TokensIn != 20 {
		t.Fatalf("users: %+v", u)
	}
	if rows := ix.Requests(Query{}); len(rows) != 2 || !rows[0].Intact || !rows[1].Intact {
		t.Fatalf("rows: %+v", rows)
	}
}

// Список на пределе: остаются последние MaxEntries запросов, ушедшие не
// находятся ни в списке, ни по имени, а сводка по сотрудникам их помнит.
func TestIndexKeepsTheLastRequests(t *testing.T) {
	g := newGate(t)
	for i := 0; i < 25; i++ {
		g.ask("ivanov", fmt.Sprintf("вопрос %d", i), "ответ")
	}
	ix, err := New(Config{Files: []string{g.path}, Keys: g.keys(), MaxEntries: 10})
	if err != nil {
		t.Fatal(err)
	}
	if err := ix.Poll(); err != nil {
		t.Fatal(err)
	}
	g.ask("ivanov", "вопрос 25", "ответ")
	if err := ix.Poll(); err != nil {
		t.Fatal(err)
	}
	rows := ix.Requests(Query{})
	if len(rows) != 10 || rows[0].Text != "вопрос 25" || rows[9].Text != "вопрос 16" {
		t.Fatalf("rows: %d, %q … %q", len(rows), rows[0].Text, rows[len(rows)-1].Text)
	}
	for _, e := range rows {
		if !e.Answered || !e.Intact {
			t.Fatalf("entry: %+v", e)
		}
	}
	if _, ok := ix.Detail("req0016"); ok {
		t.Error("a request that left the list is still found by its name")
	}
	if d, ok := ix.Detail("req0017"); !ok || d.Prompt == "" {
		t.Errorf("the oldest request of the list is not found: %+v", d)
	}
	if st := ix.Status(); st.Requests != 10 || st.Receipts != 52 || st.NotIntact != 0 {
		t.Fatalf("status: %+v", st)
	}
	if u := ix.Users(); len(u) != 1 || u[0].Requests != 26 || u[0].TokensIn != 260 {
		t.Fatalf("users: %+v", u)
	}
	if len(ix.byReq) != 10 {
		t.Errorf("%d requests by name, 10 in the list", len(ix.byReq))
	}
}

// На пределе новый запрос не копирует весь список (P-463), а ушедшая запись
// не остаётся в массиве под срезом.
func TestIndexTrimDoesNotCopyTheList(t *testing.T) {
	const limit = 4096
	ix := &Index{cfg: Config{MaxEntries: limit}, byReq: map[string]*Entry{}}
	next := make([]*Entry, 3*limit)
	for i := range next {
		next[i] = &Entry{Req: fmt.Sprintf("r%d", i)}
	}
	n := 0
	add := func() {
		e := next[n]
		n++
		ix.byReq[e.Req] = e
		ix.entries = append(ix.entries, e)
		ix.trim()
	}
	for n < limit {
		add()
	}
	// Массив с запасом: append в этом шаге его не заменит, и видно, что
	// место ушедшей записи стёрто.
	ix.entries = append(make([]*Entry, 0, 2*limit), ix.entries...)
	before := ix.entries
	add()
	if before[0] != nil {
		t.Error("the entry that left the list is still held by the array under it")
	}
	if len(ix.entries) != limit || ix.entries[0] != next[1] || ix.entries[limit-1] != next[limit] || len(ix.byReq) != limit {
		t.Fatalf("after one more: %d entries, %d by name", len(ix.entries), len(ix.byReq))
	}
	if _, ok := ix.byReq["r0"]; ok {
		t.Error("the entry that left the list is still found by its name")
	}
	// Массив заменяется раз в четверть списка, а не на каждом запросе.
	if allocs := testing.AllocsPerRun(limit, add); allocs != 0 {
		t.Errorf("%v allocations for a request at the limit: the list is copied", allocs)
	}
	if len(ix.entries) != limit || ix.entries[limit-1] != next[n-1] || len(ix.byReq) != limit || cap(ix.entries) > 2*limit {
		t.Fatalf("at the end: %d entries (room for %d), %d by name", len(ix.entries), cap(ix.entries), len(ix.byReq))
	}
}
