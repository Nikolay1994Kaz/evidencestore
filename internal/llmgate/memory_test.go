package llmgate

// Какие разговоры остаются у своей модели, шлюз помнит и после перезапуска (memory.go;
// DECISIONS, п. 170).

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// reborn — новый шлюз на настройках и файлах прежнего, которого не останавливали: его
// убили. Сроки проб — те же.
func (b *bench) reborn() *logLines {
	b.t.Helper()
	log := &logLines{}
	g, err := New(b.g.cfg, slog.New(slog.NewTextHandler(log, nil)))
	if err != nil {
		b.t.Fatal(err)
	}
	g.clouds.times = b.g.clouds.times
	b.g.Stop() // его пробы с ним и кончились
	b.g = g
	b.front = httptest.NewServer(g)
	b.t.Cleanup(b.front.Close)
	return log
}

// talksFile — файл отметок шлюза.
func (b *bench) talksFile() string { return b.g.cfg.HeadPath + ".talks" }

func (b *bench) talks() string {
	b.t.Helper()
	raw, err := os.ReadFile(b.talksFile())
	if err != nil && !os.IsNotExist(err) {
		b.t.Fatal(err)
	}
	return string(raw)
}

// ⭐ Разговор с личным остаётся у своей модели и после того, как шлюз убили: следующий
// его вопрос, в котором личного уже не узнать, в облако не уходит. Срок — тот же:
// sticky_hours от последнего вопроса.
func TestAPrivateConversationOutlivesTheGateway(t *testing.T) {
	clock := newHandClock()
	b := newDownBench(t, func(c *Config) {
		c.Now = clock.now
		c.Private = &Private{Sticky: 10 * time.Hour}
	})
	ask := func(talk, text string) string {
		t.Helper()
		b.talk = talk
		code, raw := b.chat("", `{"model":"gpt-5.2","messages":[{"role":"user","content":"`+text+`"}]}`)
		if code != http.StatusOK {
			t.Fatalf("%d %s", code, raw)
		}
		return strings.TrimPrefix(said(t, raw), "I am ")
	}
	// Отметка на диске раньше, чем запрос у своей модели.
	before := ""
	b.own.behave(func(w http.ResponseWriter, _ *http.Request) {
		if before == "" {
			before = b.talks()
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"choices":[{"index":0,"message":{"role":"assistant","content":"I am own"},"finish_reason":"stop"}]}`)
	})
	if got := ask("with-the-client", "найди клиента 900101300017"); got != "own" {
		t.Fatalf("a question with an IIN: %s", got)
	}
	if strings.Count(before, "\n") != 1 || !strings.Contains(before, `"why":"private"`) {
		t.Errorf("when the own model got the question, the file said %q", before)
	}
	if log := b.reborn(); log.count("remembered from before this start") != 1 || log.count("private=1") != 1 {
		t.Errorf("the log of the start: %s", log.buf.String())
	}
	clock.advance(9 * time.Hour)
	if got := ask("with-the-client", "а телефон?"); got != "own" {
		t.Errorf("the next question after a restart went to the %s: what the own model said of the client is in this conversation", got)
	}
	if got := ask("another", "привет"); got != "cloud" {
		t.Errorf("another conversation: %s", got)
	}
	// Срок — от последнего вопроса, и после второго перезапуска.
	b.reborn()
	clock.advance(9 * time.Hour)
	if got := ask("with-the-client", "и адрес"); got != "own" {
		t.Errorf("9 hours after the last question: %s", got)
	}
	clock.advance(6 * time.Hour)
	b.reborn()
	clock.advance(4 * time.Hour)
	if got := ask("with-the-client", "спасибо"); got != "cloud" {
		t.Errorf("10 hours after the last question the conversation is still with the own model: %s", got)
	}
	// В файле — отпечатки: ни имени, ни номера разговора, ни слов.
	for _, secret := range []string{"client", "friend", "chat", "900101300017", "office"} {
		if strings.Contains(b.talks(), secret) {
			t.Errorf("the file names %q:\n%s", secret, b.talks())
		}
	}
}

// ⭐ И разговор агента, которому своя модель отвечала, пока облака не было: облако с её
// ответами его не примет. Помнится месяц; субагент — сам по себе.
func TestAnAgentsConversationOutlivesTheGateway(t *testing.T) {
	clock := newHandClock()
	b := newDownBench(t, func(c *Config) { c.Now = clock.now })
	b.times(func(d *downTimes) { d.agents = 0 })
	b.net.Store(netRefused)
	code, raw := b.claude("old")
	want(t, "the cloud is down", "own", code, raw)
	code, raw = b.claude("old", headerAgentID, "helper")
	want(t, "a subagent", "own", code, raw)
	b.own.status.Store(404) // своя модель не ответила: держать нечего
	b.claude("refused")
	b.own.status.Store(0)
	log := b.reborn()
	if log.count("down=2") != 1 {
		t.Errorf("the log of the start: %s", log.buf.String())
	}
	b.net.Store(netOK)
	clock.advance(29 * 24 * time.Hour)
	for _, c := range []struct{ session, agent, model string }{
		{"old", "", "own"}, {"old", "helper", "own"}, {"old", "another", "cloud"}, {"refused", "", "cloud"}, {"new", "", "cloud"},
	} {
		code, raw := b.claude(c.session, headerAgentID, c.agent)
		want(t, fmt.Sprintf("%+v", c), c.model, code, raw)
	}
	b.reborn()
	clock.advance(30 * 24 * time.Hour)
	code, raw = b.claude("old")
	want(t, "a month after the last answer", "cloud", code, raw)
}

// Файл испорчен, оборван на полуслове или пришёл из будущего (часы перевели назад): что
// читается — помнится, и шлюз работает. Оборванная строка следующей не съедает.
func TestTheFileOfConversationsIsNotWhole(t *testing.T) {
	clock := newHandClock()
	b := newDownBench(t, func(c *Config) { c.Now = clock.now })
	line := func(why, talk string, at time.Time) string {
		raw, _ := json.Marshal(talkMark{at, why, talkIDOf(talk)})
		return string(raw) + "\n"
	}
	now := clock.now()
	write := func(s string) {
		t.Helper()
		if err := os.WriteFile(b.talksFile(), []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("не json\n" + line("private", "a", now.Add(-time.Hour)) + strings.Repeat("x", 10_000) + "\n" + `{"why":"private"}` + "\n" + `{"at":"2027-01-02T09:00:00Z","why":"private","talk":"short"}` + "\n" +
		line("other", "b", now) + line("private", "c", now.Add(time.Hour)) + line("private", "d", now.Add(-25*time.Hour)) +
		line("private", "e", now.Add(-time.Minute)) + line("private", "e", now.Add(-23*time.Hour)) + line("private", "torn", now)[:40])
	log := b.reborn()
	has := func(talk string) bool { return b.g.privacy.sticky.has(talk, clock.now()) }
	for talk, want := range map[string]bool{"a": true, "b": false, "c": true, "d": false, "e": true, "torn": false} {
		if has(talk) != want {
			t.Errorf("the conversation %q is remembered: %v, want %v", talk, has(talk), want)
		}
	}
	if log.count("cannot be read and are skipped") != 1 || log.count("lines=4") != 1 || log.count("private=3") != 1 {
		t.Errorf("the log: %s", log.buf.String())
	}
	b.g.privacy.sticky.mark("next", clock.now())
	if log = b.reborn(); !has("next") || log.count("lines=5") != 1 {
		t.Errorf("a mark after the torn line: %v; %s", has("next"), log.buf.String())
	}
	// Битые строки уходят с первой же чисткой, и больше о них не говорится.
	b.g.Tidy()
	log = b.reborn()
	if !has("next") || !has("a") || log.count("WARN") != 0 {
		t.Errorf("after the file was cleaned: next %v, a %v; %s", has("next"), has("a"), log.buf.String())
	}
	// Отметка из будущего считается нынешней: час спустя она живёт ещё 23 часа, не 24.
	clock.advance(24 * time.Hour)
	if has("c") || has("e") {
		t.Error("a day later the conversations are still kept")
	}
}

// Отметку писать некуда — запрос идёт своим путём, помнит процесс, а в журнале об этом одна
// строка. Место нашлось — отметки снова ложатся.
func TestTheFileOfConversationsCannotBeWritten(t *testing.T) {
	b := newDownBench(t)
	if err := os.Mkdir(b.talksFile(), 0o700); err != nil {
		t.Fatal(err)
	}
	log := b.reborn()
	if log.count("could not be read: one that went there before this start may go to the cloud") != 1 {
		t.Errorf("the log of the start: %s", log.buf.String())
	}
	s := b.g.privacy.sticky
	s.mark("a", time.Now())
	s.mark("b", time.Now())
	if !s.has("a", time.Now()) || !s.has("b", time.Now()) || log.count("the gateway remembers it only until it stops") != 1 {
		t.Errorf("the log: %s", log.buf.String())
	}
	if err := os.Remove(b.talksFile()); err != nil {
		t.Fatal(err)
	}
	s.mark("c", time.Now())
	if err := os.Rename(b.talksFile(), b.talksFile()+".away"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(b.talksFile(), 0o700); err != nil {
		t.Fatal(err)
	}
	s.mark("d", time.Now())
	if log.count("the gateway remembers it only until it stops") != 2 {
		t.Errorf("the file went wrong a second time, and the log is silent: %s", log.buf.String())
	}
}

// Файл не растёт: когда лишнего в нём больше, чем нужного, он переписывается, и
// забытого в нём нет. Отметки, которые приходят в это время, не теряются.
func TestTheFileOfConversationsStaysShort(t *testing.T) {
	clock := newHandClock()
	b := newDownBench(t, func(c *Config) { c.Now = clock.now })
	line := func(why, talk string, at time.Time) string {
		raw, _ := json.Marshal(talkMark{at, why, talkIDOf(talk)})
		return string(raw) + "\n"
	}
	now := clock.now()
	if err := os.WriteFile(b.talksFile(), []byte(line(markPrivate, "forgotten", now.Add(-25*time.Hour))+
		strings.Repeat(line(markPrivate, "busy", now), memoryDead-10)+line(markDown, "agent", now)), 0o600); err != nil {
		t.Fatal(err)
	}
	b.reborn()
	s := b.g.privacy.sticky
	lines := func() int { return strings.Count(b.talks(), "\n") }
	b.g.Tidy()
	if n := lines(); n != memoryDead-8 {
		t.Fatalf("%d lines, and the file is not long yet: want %d", n, memoryDead-8)
	}
	for range 150 { // лишнего больше, чем нужного, сколько бы отметок ни успело прийти
		s.mark("busy", clock.now())
	}
	marked := make(chan struct{})
	go func() {
		defer close(marked)
		for i := range 50 {
			s.mark(fmt.Sprint("during ", i), clock.now())
		}
	}()
	b.g.Tidy()
	<-marked
	if n := lines(); n > 60 {
		t.Errorf("%d lines after the file was made shorter", n)
	}
	rest, err := filepath.Glob(b.talksFile() + ".*")
	if err != nil || len(rest) != 0 {
		t.Errorf("left beside the file: %v %v", rest, err)
	}
	b.reborn()
	if !b.g.privacy.sticky.has("busy", clock.now()) || !b.g.clouds.talks.has("agent", clock.now()) || b.g.privacy.sticky.has("agent", clock.now()) {
		t.Error("what the shorter file remembers is not what the gateway remembered")
	}
	for i := range 50 {
		if !b.g.privacy.sticky.has(fmt.Sprint("during ", i), clock.now()) {
			t.Errorf("the mark %d that came while the file was being written is lost", i)
		}
	}
	if len(b.g.privacy.sticky.seen) != 51 {
		t.Errorf("%d conversations are remembered, want 51", len(b.g.privacy.sticky.seen))
	}
}

// Длинный файл, в котором почти всё нужно, каждую минуту заново не пишется.
func TestTheFileOfConversationsIsNotRewrittenInVain(t *testing.T) {
	clock := newHandClock()
	b := newDownBench(t, func(c *Config) { c.Now = clock.now })
	var was strings.Builder
	for i := range memoryDead + 500 {
		raw, _ := json.Marshal(talkMark{clock.now(), markPrivate, talkIDOf(fmt.Sprint(i % memoryDead))})
		was.Write(append(raw, '\n'))
	}
	if err := os.WriteFile(b.talksFile(), []byte(was.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	b.reborn()
	b.g.Tidy()
	if b.talks() != was.String() {
		t.Errorf("1,000 conversations in 1,500 lines: the file was written anew, and now has %d lines", strings.Count(b.talks(), "\n"))
	}
}

// Проверка настроек (esgate -check) заводит такой же шлюз, а файла не создаёт: созданный
// администратором, он достался бы не службе. И без головы цепочки его нет.
func TestTheFileOfConversationsIsMadeByItsFirstMark(t *testing.T) {
	b := newDownBench(t)
	b.reborn()
	b.g.Tidy()
	if _, err := os.Lstat(b.talksFile()); !os.IsNotExist(err) {
		t.Errorf("there is a file, and no conversation went to the own model: %v", err)
	}
	b.g.privacy.sticky.mark("", time.Now())
	if _, err := os.Lstat(b.talksFile()); !os.IsNotExist(err) {
		t.Errorf("a request without a conversation is in the file: %v", err)
	}
	b.g.privacy.sticky.mark("a", time.Now())
	fi, err := os.Lstat(b.talksFile())
	if err != nil {
		t.Fatal(err)
	}
	if mode := fi.Mode().Perm(); mode&0o077 != 0 && os.PathSeparator == '/' {
		t.Errorf("the file is open to others: %v", mode)
	}
	headless := newBench(t, plainAPI, func(c *Config) { c.HeadPath = "" })
	headless.g.clouds.talks.mark("a", time.Now())
	headless.g.Tidy()
	if headless.g.memory != nil || !headless.g.clouds.talks.has("a", time.Now()) {
		t.Error("a gateway without a head does not remember in the process")
	}
}

// Мест нет — уходит тот, что молчит дольше, и только ради нового: отметка разговора,
// который шлюз и так помнит, чужого не выкидывает (P-1207). Часы назад разговора не
// забывают.
func TestStickyPushesOutOnlyForTheNew(t *testing.T) {
	s, now := newSticky(time.Hour), time.Unix(1_800_000_000, 0)
	s.mark("oldest", now.Add(-time.Minute))
	for i := range maxSticky - 1 {
		s.mark(fmt.Sprint(i), now)
	}
	s.mark("7", now)
	if !s.has("oldest", now) || len(s.seen) != maxSticky {
		t.Fatalf("a mark of a known conversation pushed out another: %d kept", len(s.seen))
	}
	s.mark("7", now.Add(-50*time.Minute))
	if !s.has("7", now.Add(20*time.Minute)) {
		t.Error("an earlier mark moved the conversation back")
	}
	s.mark("new", now)
	if s.has("oldest", now) || !s.has("new", now) || !s.has("7", now) || len(s.seen) != maxSticky {
		t.Errorf("the longest silent one is still there, or the new one is not: %d kept", len(s.seen))
	}
	// Срок вышел у всех — места освобождаются разом.
	s.mark("later", now.Add(2*time.Hour))
	if len(s.seen) != 1 {
		t.Errorf("%d conversations are kept, and the term of all but one is over", len(s.seen))
	}
}
