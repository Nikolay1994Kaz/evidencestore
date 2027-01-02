package collector

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/config"
	"github.com/Nikolay1994Kaz/evidencestore/internal/input"
	"github.com/Nikolay1994Kaz/evidencestore/internal/pki"
)

// Первый запуск, а хранилища нет (P-1132; DECISIONS, п. 152): источник ждёт его, всё
// написанное тем временем приходит, а ошибка, которая сама не пройдёт, кончает
// запуск сразу.

// gate — дорога к хранилищу, которую можно перекрыть. Порт слушает всегда; пока
// дорога закрыта, соединение рвётся раньше рукопожатия, а у глухой (mute) висит.
type gate struct {
	to         string
	open, mute atomic.Bool
	asked      atomic.Int64 // соединений
}

// gate ставит перед хранилищем стенда закрытую дорогу.
func (r *rig) gate(t *testing.T) *gate {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	g := &gate{to: strings.TrimPrefix(r.cfg.Server, "https://")}
	r.cfg.Server = "https://" + ln.Addr().String()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go g.serve(c)
			g.asked.Add(1)
		}
	}()
	return g
}

func (g *gate) serve(c net.Conn) {
	defer c.Close()
	if g.mute.Load() {
		io.Copy(io.Discard, c)
		return
	}
	if !g.open.Load() {
		return
	}
	s, err := net.Dial("tcp", g.to)
	if err != nil {
		return
	}
	defer s.Close()
	go func() { io.Copy(s, c); s.Close() }()
	io.Copy(c, s)
}

// quickWait — паузы между вопросами хранилищу — миллисекунды, а не до минуты.
func quickWait(t *testing.T, d time.Duration) {
	t.Helper()
	saved := waitPause
	waitPause = d
	t.Cleanup(func() { waitPause = saved })
}

// soon ждёт, пока сбудется ok.
func soon(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(20 * time.Second); !ok(); time.Sleep(2 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("не дождались: %s", what)
		}
	}
}

// lockedLog — журнал сборщика, который читают, пока он работает.
type lockedLog struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *lockedLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// running — сборщик в работе (Run), как его держит служба.
type running struct {
	stop func() error // остановить и сказать, чем кончил Run
	log  *lockedLog
}

func (r *rig) run(t *testing.T) running {
	t.Helper()
	log := &lockedLog{}
	c, err := New(r.cfg, slog.New(slog.NewTextHandler(log, nil)))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- c.Run(ctx) }()
	var once sync.Once
	var end error
	stop := func() error {
		once.Do(func() {
			cancel()
			select {
			case end = <-done:
			case <-time.After(20 * time.Second):
				end = errors.New("Run не кончился за 20 с после отмены")
			}
			c.Close()
		})
		return end
	}
	t.Cleanup(func() { stop() })
	return running{stop, log}
}

// waiting — новый сборщик, который спросил закрытое хранилище один раз и ждёт.
func (r *rig) waiting(t *testing.T) *Collector {
	t.Helper()
	c, err := New(r.cfg, quiet)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	wait := errWait{}
	if err := c.Bootstrap(context.Background()); !errors.As(err, &wait) || wait.what != waitsToBegin {
		t.Fatalf("сборщик не ждёт: %v", err)
	}
	return c
}

// ⭐ Хранилище поднялось через несколько вопросов: источник начинает сам. Без
// from_start приходит всё, что написано с запуска, а не с ответа, — и когда сборщик
// перезапустили посреди ожидания.
func TestFirstStartWaitsForTheStore(t *testing.T) {
	for _, from := range []bool{true, false} {
		for _, again := range []bool{false, true} {
			t.Run(fmt.Sprintf("from_start %v, перезапуск %v", from, again), func(t *testing.T) {
				quickWait(t, 5*time.Millisecond)
				r := newRig(t)
				g := r.gate(t)
				r.cfg.FromStart, r.cfg.FlushEvery = from, config.Duration(time.Millisecond)
				appendLines(t, r.cfg.File, "old\n", "half")
				c := r.run(t)
				soon(t, "второй вопрос", func() bool { return g.asked.Load() >= 2 })
				appendLines(t, r.cfg.File, "-done\n", "m1\n")
				if again {
					if err := c.stop(); err != nil {
						t.Fatalf("остановлен, пока ждал: %v", err)
					}
					appendLines(t, r.cfg.File, "m2\n")
					c = r.run(t)
					soon(t, "отказ после перезапуска", func() bool { return strings.Contains(c.log.String(), "waiting for the store") })
				} else {
					appendLines(t, r.cfg.File, "m2\n")
				}
				appendLines(t, r.cfg.File, "m3\n")
				if last, _ := r.st.LastSeq("abs-core"); last != 0 {
					t.Fatal("хранилище недоступно, а записи в нём есть")
				}
				g.open.Store(true)
				want := "half-done m1 m2 m3"
				if from {
					want = "old " + want
				}
				soon(t, "строки ожидания", func() bool { return r.numbered(t) == want })
				appendLines(t, r.cfg.File, "after\n")
				soon(t, "строка после ожидания", func() bool { return r.numbered(t) == want+" after" })
				if err := c.stop(); err != nil {
					t.Fatal(err)
				}
				if log := c.log.String(); !strings.Contains(log, "waiting for the store") || !strings.Contains(log, waitsToBegin) || strings.Contains(log, "level=ERROR") {
					t.Fatalf("журнал:\n%s", log)
				}
				// Начал — и дальше идёт с буфера, что бы ни лежало рядом от первого запуска.
				r.cfg.FromStart = !from
				c2 := r.collector(t)
				appendLines(t, r.cfg.File, "next\n")
				cycle(t, c2)
				if got := r.numbered(t); got != want+" after next" {
					t.Fatalf("после перезапуска: %s", got)
				}
			})
		}
	}
}

// ⭐ Журнал повернули дважды между двумя вопросами хранилищу: пауза доходит до
// минуты, и средний файл — тот, что появился и ушёл с пути, — пропал бы молча.
// Сборщик и в паузе смотрит на путь.
func TestFirstStartSeesRotationsBetweenQuestions(t *testing.T) {
	for _, from := range []bool{true, false} {
		r := newRig(t)
		g := r.gate(t)
		r.cfg.FromStart, r.cfg.FlushEvery = from, config.Duration(time.Millisecond)
		log := r.cfg.File
		appendLines(t, log, "old\n")
		c := r.waiting(t)
		asked := g.asked.Load()
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { c.idle(ctx, time.Hour); close(done) }()
		known := func(n int) func() bool {
			return func() bool {
				var files []fileState
				readJSON(c.startPath(), &files)
				return len(files) == n
			}
		}
		appendLines(t, log, "a1\n")
		rename(t, log, log+".1")
		appendLines(t, log, "b1\n")
		soon(t, "второй файл в реестре", known(2))
		rename(t, log+".1", log+".2")
		rename(t, log, log+".1")
		appendLines(t, log, "c1\n")
		soon(t, "третий файл в реестре", known(3))
		appendLines(t, log+".1", "b2\n") // приложение ещё пишет в прежний
		cancel()
		select {
		case <-done:
		case <-time.After(20 * time.Second):
			t.Fatal("пауза не кончилась с отменой")
		}
		if g.asked.Load() != asked {
			t.Fatal("в паузе сборщик спрашивал хранилище")
		}
		c.Close()

		g.open.Store(true)
		c = r.collector(t)
		cycle(t, c)
		cycle(t, c)
		want := "a1 b1 b2 c1"
		if from {
			want = "old " + want
		}
		if got := r.numbered(t); got != want {
			t.Fatalf("from_start %v: у хранилища %s, ждали %s", from, got, want)
		}
	}
}

// То же, когда пауза короче шага чтения (flush_every) и смотреть в ней некогда: на
// файлы сборщик смотрит и перед самим вопросом.
func TestFirstStartLooksBeforeEveryQuestion(t *testing.T) {
	r := newRig(t)
	g := r.gate(t)
	r.cfg.FromStart = true
	log := r.cfg.File
	appendLines(t, log, "a\n")
	c := r.waiting(t)
	for i, line := range []string{"b\n", "c\n"} {
		rename(t, log, fmt.Sprintf("%s.%d", log, i+1))
		appendLines(t, log, line)
		if wait := (errWait{}); !errors.As(c.Bootstrap(context.Background()), &wait) {
			t.Fatal("сборщик не ждёт")
		}
	}
	g.open.Store(true)
	if err := c.Bootstrap(context.Background()); err != nil {
		t.Fatal(err)
	}
	cycle(t, c)
	cycle(t, c)
	if got := r.numbered(t); got != "a b c" {
		t.Fatalf("у хранилища %s", got)
	}
}

// Ждущий сборщик жив, и показатели это говорят всю паузу, а не раз в минуту: иначе
// тревога «цикл стоит» (docs/monitoring.md) звала бы человека зря. Так же у входа и у
// сервера, поднятого из копии.
func TestWaitingCollectorShowsThatItLives(t *testing.T) {
	r, _ := inputRig(t)
	r.gate(t)
	r.cfg.FlushEvery = config.Duration(time.Millisecond)
	c := r.waiting(t)
	var ticks atomic.Int64
	c.now = func() time.Time { return time.Unix(1_800_000_000+ticks.Add(1), 0) }
	loop := func() float64 {
		for _, f := range c.Metrics() {
			if f.Name == "escollect_loop_timestamp_seconds" {
				return f.Samples[0].Value
			}
		}
		return 0
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { c.idle(ctx, time.Hour); close(done) }()
	soon(t, "первый проход паузы", func() bool { return loop() > 0 })
	was := loop()
	soon(t, "следующий", func() bool { return loop() > was })
	cancel()
	<-done
}

func rename(t *testing.T, from, to string) {
	t.Helper()
	if err := os.Rename(from, to); err != nil {
		t.Fatal(err)
	}
}

// ⭐ Журнал обрезали или заменили, пока источник ждал: прежних строк не узнать, и на
// их месте — пропуск номера, а не тишина. Что написано после — приходит.
func TestFirstStartLosesNothingInSilence(t *testing.T) {
	cut := func(t *testing.T, log string) { // copytruncate
		t.Helper()
		if err := os.Truncate(log, 0); err != nil {
			t.Fatal(err)
		}
	}
	for name, tc := range map[string]struct {
		from bool
		do   func(t *testing.T, log string, look func())
		want string
	}{
		"обрезан, и сборщик это видел": {true, func(t *testing.T, log string, look func()) {
			cut(t, log)
			look()
			appendLines(t, log, "a much longer first line than it was\n", "n2\n")
		}, "- a much longer first line than it was|n2"},
		"обрезан и дорос между двумя взглядами": {true, func(t *testing.T, log string, look func()) {
			cut(t, log)
			appendLines(t, log, "a much longer first line than it was\n", "n2\n")
			look()
		}, "- a much longer first line than it was|n2"},
		"обрезан и ушёл с пути раньше взгляда": {true, func(t *testing.T, log string, look func()) {
			cut(t, log)
			appendLines(t, log, "n1\n")
			rename(t, log, log+".1")
			appendLines(t, log, "n2\n")
			look()
		}, "- n1|n2"},
		"обрезан, а первая строка у него всегда та же": {true, func(t *testing.T, log string, look func()) {
			cut(t, log)
			appendLines(t, log, "header\n")
			look()
			appendLines(t, log, "n1\n", "n2\n", "n3\n", "n4\n")
			look()
		}, "- header|n1|n2|n3|n4"},
		"заменён строками той же длины": {true, func(t *testing.T, log string, look func()) {
			cut(t, log)
			appendLines(t, log, "HEADER\n", "y1\n", "y2\n")
			later := time.Now().Add(time.Second) // время изменения идёт шагами в миллисекунды
			if err := os.Chtimes(log, later, later); err != nil {
				t.Fatal(err)
			}
			look()
		}, "- HEADER|y1|y2"},
		"обрезан, а новая первая строка ещё не дописана": {true, func(t *testing.T, log string, look func()) {
			cut(t, log)
			appendLines(t, log, "a line that is not finished")
			look()
			appendLines(t, log, " yet\n", "n2\n")
		}, "- a line that is not finished yet|n2"},
		"обрезан, без from_start": {false, func(t *testing.T, log string, look func()) {
			cut(t, log)
			look()
			appendLines(t, log, "n1\n", "n2\n", "n3\n", "n4\n", "n5\n")
			look()
		}, "- n1|n2|n3|n4|n5"},
		"обрезан дважды": {true, func(t *testing.T, log string, look func()) {
			cut(t, log)
			appendLines(t, log, "n1\n")
			look()
			cut(t, log)
			look()
			appendLines(t, log, "n2\n")
			look()
		}, "- n2"},
		"удалён": {true, func(t *testing.T, log string, look func()) {
			rename(t, log, log+".1")
			appendLines(t, log, "n1\n")
			look()
			if err := os.Remove(log + ".1"); err != nil {
				t.Fatal(err)
			}
		}, "- n1"},
		"цел": {true, func(t *testing.T, log string, look func()) {
			look()
			appendLines(t, log, "n1\n")
			look()
			appendLines(t, log, "n2\n")
		}, "header|x1|x2|n1|n2"},
		"цел, без from_start": {false, func(t *testing.T, log string, look func()) {
			look()
			appendLines(t, log, "n1\n")
			look()
		}, "n1"},
	} {
		for _, again := range []bool{false, true} { // и после перезапуска посреди ожидания
			t.Run(fmt.Sprintf("%s, перезапуск %v", name, again), func(t *testing.T) {
				r := newRig(t)
				g := r.gate(t)
				r.cfg.FromStart = tc.from
				appendLines(t, r.cfg.File, "header\n", "x1\n", "x2\n")
				c := r.waiting(t)
				tc.do(t, r.cfg.File, c.look)
				if again {
					c.Close()
					c = r.waiting(t)
				}
				g.open.Store(true)
				if err := c.Bootstrap(context.Background()); err != nil {
					t.Fatal(err)
				}
				for range 3 {
					cycle(t, c)
				}
				got := r.bodies(t)
				gap := ""
				for len(got) > 0 && strings.HasPrefix(got[0], "<нет ") {
					gap, got = "- ", got[1:]
				}
				if s := gap + strings.Join(got, "|"); s != tc.want {
					t.Fatalf("у хранилища: %s\nждали:       %s", s, tc.want)
				}
			})
		}
	}
}

// Файл, пустой или с недописанной первой строкой при запуске, растёт, пока сборщик
// ждёт: это не «другой файл». А по дописанной строке его узнают, когда обрежут.
func TestFirstStartLearnsTheFirstLine(t *testing.T) {
	for _, first := range []string{"", "hea"} {
		for _, lost := range []bool{false, true} {
			r := newRig(t)
			g := r.gate(t)
			log := r.cfg.File
			appendLines(t, log, first)
			c := r.waiting(t)
			appendLines(t, log, strings.TrimPrefix("header one\n", first), "x1\n")
			c.look()
			want := "header one x1"
			if lost {
				if err := os.WriteFile(log, []byte("another beginning\nn1\n"), 0o600); err != nil { // тот же inode
					t.Fatal(err)
				}
				want = "- another beginning n1"
			}
			c.Close()
			c = r.waiting(t) // первая строка пережила перезапуск
			g.open.Store(true)
			if err := c.Bootstrap(context.Background()); err != nil {
				t.Fatal(err)
			}
			cycle(t, c)
			if got := r.numbered(t); got != want {
				t.Fatalf("при запуске %q, заменён %v: у хранилища %s, ждали %s", first, lost, got, want)
			}
		}
	}
}

// Ждать можно и сутки, а журнал растёт каждую секунду: на диск ложатся новости, а не
// каждый взгляд.
func TestFirstStartWritesOnlyNews(t *testing.T) {
	r := newRig(t)
	r.gate(t)
	log := r.cfg.File
	appendLines(t, log, "a first line\n", "a second line\n")
	c := r.waiting(t)
	writes := 0
	c.persistHook = func(what string) error {
		if what == "start" {
			writes++
		}
		return nil
	}
	for _, tc := range []struct {
		name string
		do   func()
		want int
	}{
		{"ничего не изменилось", func() {}, 0},
		{"файл вырос", func() { appendLines(t, log, "more\n") }, 0},
		{"файл обрезан", func() {
			if err := os.Truncate(log, 0); err != nil {
				t.Fatal(err)
			}
		}, 1},
		{"обрезанный растёт", func() { appendLines(t, log, "again\n") }, 0},
		{"и ещё", func() { appendLines(t, log, "and again\n") }, 0},
		{"новый файл", func() { rename(t, log, log+".1"); appendLines(t, log, "b\n") }, 1},
	} {
		writes = 0
		tc.do()
		c.look()
		if writes != tc.want {
			t.Errorf("%s: записей на диск %d, ждали %d", tc.name, writes, tc.want)
		}
	}
}

// Номер удалённого файла достался новому, а потом и третьему: на диске — рождение
// третьего. С прежним перезапуск счёл бы пропавшим файл, который цел, и ушедший с пути
// не нашёлся бы (симуляция: один сценарий из восьмисот).
func TestFirstStartRemembersWhoHasTheNumber(t *testing.T) {
	r := newRig(t)
	g := r.gate(t)
	log := r.cfg.File
	appendLines(t, log, "a1\n")
	c := r.waiting(t)
	var ino uint64
	for ino = range c.files {
	}
	if c.files[ino].birth == 0 {
		t.Skip("времени рождения файла эта система не говорит")
	}
	for range 2 { // под этим номером был другой, и ещё другой
		c.files[ino].birth = 12345
		if err := c.saveStart(); err != nil {
			t.Fatal(err)
		}
		appendLines(t, log, "more\n")
		c.look()
	}
	c.Close()
	rename(t, log, log+".1")
	g.open.Store(true)
	c = r.collector(t)
	cycle(t, c)
	if got := r.numbered(t); got != "- a1 more more" {
		t.Fatalf("у хранилища: %s", got)
	}
}

// redone — признаки другого содержимого, каждый сам по себе.
func TestRedone(t *testing.T) {
	was := tracked{birth: 10, head: "a", off: 4, lsize: 9}
	for name, tc := range map[string]struct {
		now  tracked
		want bool
	}{
		"тот же": {tracked{birth: 10, head: "a", lsize: 9}, false},
		"дорос":  {tracked{birth: 10, head: "a", lsize: 90}, false},
		"родился в другое время":        {tracked{birth: 11, head: "a", lsize: 90}, true},
		"рождения не узнать":            {tracked{head: "a", lsize: 90}, false},
		"стал короче":                   {tracked{birth: 10, head: "a", lsize: 8}, true},
		"начинается иначе":              {tracked{birth: 10, head: "b", lsize: 90}, true},
		"первую строку не прочитать":    {tracked{birth: 10, lsize: 90}, false},
		"короче, и строки не прочитать": {tracked{birth: 10, lsize: 1}, true},
		"короче места, а не последнего взгляда (после перезапуска)": {tracked{birth: 10, head: "a", lsize: 3}, true},
	} {
		if got := redone(&was, &tc.now); got != tc.want {
			t.Errorf("%s: %v", name, got)
		}
	}
	restarted := tracked{birth: 10, head: "a", off: 4} // размер последнего взгляда на диск не ложится
	if !redone(&restarted, &tracked{birth: 10, head: "a", lsize: 3}) || redone(&restarted, &tracked{birth: 10, head: "a", lsize: 4}) {
		t.Error("после перезапуска файл сверяют с местом чтения")
	}
}

// Другие настройки, пока источник ждал, — другое место: путь, маска, from_start.
func TestFirstStartAfterOtherSettings(t *testing.T) {
	for name, tc := range map[string]struct {
		change func(r *rig)
		want   string
	}{
		"прежние":                     {func(*rig) {}, "a-meanwhile a-new"},
		"другой файл":                 {func(r *rig) { r.cfg.File += ".b" }, "b-new"},
		"другой файл с начала":        {func(r *rig) { r.cfg.File += ".b"; r.cfg.FromStart = true }, "b-old b-meanwhile b-new"},
		"тот же с начала":             {func(r *rig) { r.cfg.FromStart = true }, "a-old a-meanwhile a-new"},
		"маска вместо файла":          {func(r *rig) { r.cfg.File, r.cfg.Glob = "", r.cfg.File+"*" }, "a-new b-new"},
		"маска, где тот же один файл": {func(r *rig) { r.cfg.File, r.cfg.Glob = "", r.cfg.File }, "a-meanwhile a-new"},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			g := r.gate(t)
			r.cfg.FromStart = false
			a := r.cfg.File
			b := a + ".b"
			appendLines(t, a, "a-old\n")
			appendLines(t, b, "b-old\n")
			r.waiting(t).Close()
			appendLines(t, a, "a-meanwhile\n")
			appendLines(t, b, "b-meanwhile\n")
			tc.change(r)
			c := r.waiting(t)
			appendLines(t, a, "a-new\n")
			appendLines(t, b, "b-new\n")
			g.open.Store(true)
			if err := c.Bootstrap(context.Background()); err != nil {
				t.Fatal(err)
			}
			cycle(t, c)
			if got := r.numbered(t); got != tc.want {
				t.Fatalf("у хранилища %s, ждали %s", got, tc.want)
			}
		})
	}
}

// Остановка во время ожидания и во время самого вопроса: Run кончается сразу и без
// ошибки.
func TestFirstStartStopsWhileItWaits(t *testing.T) {
	for _, mute := range []bool{false, true} {
		r := newRig(t)
		g := r.gate(t)
		g.mute.Store(mute)
		c := r.run(t)
		soon(t, "вопрос", func() bool { return g.asked.Load() > 0 })
		if !mute {
			soon(t, "ожидание", func() bool { return strings.Contains(c.log.String(), "waiting for the store") })
		}
		began := time.Now()
		if err := c.stop(); err != nil {
			t.Fatalf("хранилище молчит %v: %v", mute, err)
		}
		if d := time.Since(began); d > 5*time.Second {
			t.Fatalf("хранилище молчит %v: остановка заняла %s", mute, d)
		}
	}
}

// ⭐ Чего ждут, а чего нет. Ожидание помогает, когда хранилища нет, оно занято или
// молчит. Остальное само не пройдёт, и ожидание выдавало бы неверную настройку за
// работающую службу: первый запуск кончается ошибкой сразу.
func TestFirstStartWaitsOnlyWhenItHelps(t *testing.T) {
	quickWait(t, time.Millisecond)
	status := func(code int) func(http.Handler) http.Handler {
		return func(http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "said by the test", code) })
		}
	}
	answer := func(do func(w http.ResponseWriter)) func(http.Handler) http.Handler {
		return func(http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { do(w) })
		}
	}
	for name, tc := range map[string]struct {
		wrap  func(http.Handler) http.Handler
		tune  func(t *testing.T, r *rig)
		waits bool
		says  string // что сказано в ошибке
	}{
		"500":               {wrap: status(500), waits: true},
		"502":               {wrap: status(502), waits: true},
		"503":               {wrap: status(503), waits: true},
		"429":               {wrap: status(429), waits: true},
		"порт закрыт":       {tune: func(_ *testing.T, r *rig) { r.cfg.Server = "https://127.0.0.1:1" }, waits: true},
		"имя не находится":  {tune: func(_ *testing.T, r *rig) { r.cfg.Server = "https://store.invalid" }, waits: true},
		"соединение рвётся": {tune: func(t *testing.T, r *rig) { r.gate(t) }, waits: true},
		"ответ оборван":     {wrap: answer(func(http.ResponseWriter) { panic(http.ErrAbortHandler) }), waits: true},
		"ответ не дошёл целиком": {wrap: answer(func(w http.ResponseWriter) { io.WriteString(w, `{"last_seq":`) }), waits: true},

		"400":          {wrap: status(400), says: "400"},
		"401":          {wrap: status(401), says: "401"},
		"403":          {wrap: status(403), says: "403"},
		"404":          {wrap: status(404), says: "404"},
		"не хранилище": {wrap: answer(func(w http.ResponseWriter) { io.WriteString(w, "<html>welcome</html>") }), says: "invalid character"},
		"чужой ключ хранилища": {tune: func(t *testing.T, r *rig) {
			pub, _, err := ed25519.GenerateKey(nil)
			if err != nil {
				t.Fatal(err)
			}
			r.cfg.StoreKey = base64.StdEncoding.EncodeToString(pub)
		}, says: "key"},
		"чужая установка": {tune: func(t *testing.T, r *rig) {
			if err := r.st.BindEpoch("abs-core", strings.Repeat("ab", 16)); err != nil {
				t.Fatal(err)
			}
		}, says: "sources bind"},
		"сертификат сервера чужой": {tune: func(t *testing.T, r *rig) {
			ca, _ := pki.NewCA("another")
			r.cfg.CA = filepath.Join(t.TempDir(), "ca.crt")
			if err := pki.WriteCert(r.cfg.CA, ca.Cert); err != nil {
				t.Fatal(err)
			}
		}, says: "certificate"},
		"сертификат сборщика чужой": {tune: func(t *testing.T, r *rig) {
			ca, _ := pki.NewCA("another")
			cl, _ := ca.Client("abs-core")
			dir := t.TempDir()
			if err := cl.Write(dir, "abs-core"); err != nil {
				t.Fatal(err)
			}
			r.cfg.Cert, r.cfg.Key = filepath.Join(dir, "abs-core.crt"), filepath.Join(dir, "abs-core.key")
		}, says: "certificate"},
		"хранилище без TLS": {tune: func(t *testing.T, r *rig) {
			hs := httptest.NewServer(http.NotFoundHandler())
			t.Cleanup(hs.Close)
			r.cfg.Server = "https" + strings.TrimPrefix(hs.URL, "http")
		}, says: "HTTP response to HTTPS client"},
	} {
		t.Run(name, func(t *testing.T) {
			var wraps []func(http.Handler) http.Handler
			if tc.wrap != nil {
				wraps = append(wraps, tc.wrap)
			}
			r := newRig(t, wraps...)
			if tc.tune != nil {
				tc.tune(t, r)
			}
			log := &lockedLog{}
			c, err := New(r.cfg, slog.New(slog.NewTextHandler(log, nil)))
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			ctx, stop := context.WithTimeout(context.Background(), 20*time.Second) // ошибка приходит сразу, а срок — на медленную машину
			defer stop()
			if tc.waits { // сказал, что ждёт, и ждёт дальше, пока его не остановят (P-1215)
				go func() {
					for ctx.Err() == nil && !strings.Contains(log.String(), waitsToBegin) {
						time.Sleep(5 * time.Millisecond)
					}
					time.Sleep(200 * time.Millisecond)
					stop()
				}()
			}
			err = c.Run(ctx)
			if tc.waits {
				if err != nil || ctx.Err() == nil || !strings.Contains(log.String(), waitsToBegin) {
					t.Fatalf("источник вышел, а не ждал: %v; журнал:\n%s", err, log)
				}
				return
			}
			if err == nil || ctx.Err() != nil || strings.Contains(log.String(), "waiting for the store") {
				t.Fatalf("источник ждал того, что само не пройдёт: %v; журнал:\n%s", err, log)
			}
			if !strings.Contains(err.Error(), tc.says) {
				t.Fatalf("ошибка не говорит %q: %v", tc.says, err)
			}
		})
	}
}

// Срок ответа вышел — тоже ожидание; отдельно от прочих: срок клиента — 30 с.
func TestPassingTimeouts(t *testing.T) {
	r := newRig(t)
	g := r.gate(t)
	g.mute.Store(true)
	c, err := New(r.cfg, quiet)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.http.Timeout = 50 * time.Millisecond
	wait := errWait{}
	if err := c.Bootstrap(context.Background()); !errors.As(err, &wait) || wait.what != waitsToBegin {
		t.Fatalf("срок ответа вышел: %v", err)
	}
}

// escollect -once не ждёт: Bootstrap отвечает сразу. Место занято, и следующий такой
// запуск берёт написанное после первого.
func TestFirstStartOnce(t *testing.T) {
	r := newRig(t)
	g := r.gate(t)
	r.cfg.FromStart = false
	appendLines(t, r.cfg.File, "old\n")
	c, err := New(r.cfg, quiet)
	if err != nil {
		t.Fatal(err)
	}
	began := time.Now()
	if err := c.Bootstrap(context.Background()); err == nil || !strings.Contains(err.Error(), waitsToBegin) || time.Since(began) > 10*time.Second {
		t.Fatalf("без хранилища: %v за %s", err, time.Since(began))
	}
	c.Close()
	appendLines(t, r.cfg.File, "between\n")
	g.open.Store(true)
	c = r.collector(t)
	if _, err := c.ReadAll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := c.SendOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := r.numbered(t); got != "between" {
		t.Fatalf("у хранилища: %s", got)
	}
}

// Упал в любой точке записи первого запуска: ни потери, ни повтора, ни пропуска.
// Место решено раз, когда start.json на диске.
func TestFirstStartSurvivesACrash(t *testing.T) {
	crash := errors.New("упал")
	for n := 0; ; n++ {
		r := newRig(t)
		g := r.gate(t)
		r.cfg.FromStart = false
		appendLines(t, r.cfg.File, "old\n")
		points, at := 0, ""
		die := func(c *Collector) {
			c.persistHook = func(what string) error {
				if points++; points == n+1 {
					at = what
					return crash
				}
				return nil
			}
		}
		step := func(name string) { // запуск, который доходит до ожидания, а мог и упасть
			c, err := New(r.cfg, quiet)
			if err != nil {
				t.Fatal(err)
			}
			if at == "" {
				die(c)
			}
			err = c.Bootstrap(context.Background())
			wait := errWait{}
			if !errors.As(err, &wait) && !(at != "" && errors.Is(err, crash)) {
				t.Fatalf("точка %d (%s), %s: %v", n, at, name, err)
			}
			c.persistHook = nil
			c.Close()
		}
		step("первый запуск")
		var was startState
		begun, err := readJSON(filepath.Join(r.cfg.SpoolDir, "start.json"), &was)
		if err != nil {
			t.Fatal(err)
		}
		appendLines(t, r.cfg.File, "m1\n")
		step("второй запуск")
		log := r.cfg.File
		rename(t, log, log+".1")
		appendLines(t, log, "m2\n")
		step("третий запуск")
		appendLines(t, log, "m3\n")
		g.open.Store(true)
		c, err := New(r.cfg, quiet)
		if err != nil {
			t.Fatal(err)
		}
		if at == "" {
			die(c)
		}
		if err := c.Bootstrap(context.Background()); err != nil && !errors.Is(err, crash) {
			t.Fatalf("точка %d (%s): %v", n, at, err)
		}
		c.persistHook = nil
		c.Close()
		c = r.collector(t)
		cycle(t, c)
		want := "m1 m2 m3"
		if !begun { // место занял второй запуск: первый не дожил
			want = "m2 m3"
		}
		if got := r.numbered(t); got != want {
			t.Fatalf("точка %d (%s): у хранилища %s, ждали %s", n, at, got, want)
		}
		if at == "" {
			if n < 8 {
				t.Fatalf("точек записи всего %d: падать негде", n)
			}
			return
		}
	}
}

// Сборщик поставили заново, а хранилище держит записи прежнего: ждущий продолжает
// его нумерацию.
func TestFirstStartGoesOnWithTheNumbers(t *testing.T) {
	r := newRig(t)
	c := r.collector(t)
	appendLines(t, r.cfg.File, "r1\n", "r2\n")
	cycle(t, c)
	c.Close()
	g := r.gate(t)
	r.cfg.SpoolDir = filepath.Join(t.TempDir(), "another")
	r.cfg.FromStart = false
	c = r.waiting(t)
	if err := r.st.BindEpoch("abs-core", c.epoch); err != nil {
		t.Fatal(err)
	}
	appendLines(t, r.cfg.File, "n1\n")
	g.open.Store(true)
	if err := c.Bootstrap(context.Background()); err != nil {
		t.Fatal(err)
	}
	cycle(t, c)
	if got := r.numbered(t); got != "r1 r2 n1" {
		t.Fatalf("у хранилища: %s", got)
	}
}

// Копия снята, пока источник ждал, и сервер поднят из неё: место — то же, на файле
// из копии, и приходит всё, что написано с первого запуска.
func TestFirstStartRestoredFromACopy(t *testing.T) {
	r, log := receiptsRig(t)
	r.cfg.FromStart = false
	g := r.gate(t)
	appendLines(t, log, "old\n")
	c := r.waiting(t)
	appendLines(t, log, "m1\n")
	c.Close()
	r.copyNow(t).put(t)
	s := r.restored(t, false)
	if s.Issued != 0 || s.Read != 0 || s.New != 0 {
		t.Fatalf("ничего ещё не прочитано, а %+v", s)
	}
	appendLines(t, log, "m2\n")
	if err := r.st.BindEpoch("abs-core", s.Epoch); err != nil {
		t.Fatal(err)
	}
	g.open.Store(true)
	c = r.collector(t)
	cycle(t, c)
	if got := r.numbered(t); got != "m1 m2" {
		t.Fatalf("у хранилища: %s", got)
	}
}

// Пока источник ждёт, шлюз спрашивает у его spool_dir, можно ли убрать повёрнутый
// файл квитанций: нельзя, ничего ещё не отправлено.
func TestFirstStartKeepsTheReceipts(t *testing.T) {
	r, log := receiptsRig(t)
	r.gate(t)
	appendLines(t, log, "r1\n")
	c := r.waiting(t)
	rename(t, log, log+".20261227-120000")
	appendLines(t, log, "r2\n")
	c.look()
	for _, f := range []string{log, log + ".20261227-120000"} {
		if sentNow(t, r, f) {
			t.Errorf("%s назван отправленным", filepath.Base(f))
		}
	}
}

// beginner — вход, который занимает своё место до ответа хранилища.
type beginner struct {
	*fakeInput
	began, gaveUp int
	fail          error
}

func (b *beginner) Begin(ctx context.Context) error {
	if b.sink == nil {
		return errors.New("Begin раньше Open")
	}
	b.began++
	return b.fail
}

func (b *beginner) GiveUp(context.Context) error { b.gaveUp++; return errors.New("not released") }

var _ input.Beginner = (*beginner)(nil)

// Хранилище отказало так, что ждать незачем: вход отпускает своё место один раз, а
// ошибка — хранилища, не входа. Пока ждут и когда начали, места не отпускают.
func TestFirstStartGivesUpThePlace(t *testing.T) {
	r, src := inputRig(t)
	in := &beginner{fakeInput: &fakeInput{src: src}}
	r.cfg.in = in
	g := r.gate(t)
	r.waiting(t).Close()
	if in.gaveUp != 0 {
		t.Fatal("хранилища нет, источник ждёт, а место отпущено")
	}
	g.open.Store(true)
	good := r.cfg.StoreKey
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	r.cfg.StoreKey = base64.StdEncoding.EncodeToString(pub)
	log := &lockedLog{}
	c, err := New(r.cfg, slog.New(slog.NewTextHandler(log, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Bootstrap(context.Background()); !errors.Is(err, ErrStoreKey) || in.gaveUp != 1 || !strings.Contains(log.String(), "not released") {
		t.Fatalf("чужое хранилище: %v, место отпущено %d раз; журнал:\n%s", err, in.gaveUp, log)
	}
	c.Close()
	r.cfg.StoreKey = good
	c = r.collector(t)
	cycle(t, c)
	if in.gaveUp != 1 {
		t.Fatal("источник начал, а место отпущено")
	}
}

// Вход занимает место раньше каждого вопроса хранилищу; не вышло — сборщик говорит об
// этом и ждёт дальше. Источнику, который уже начал, Begin не нужен.
func TestFirstStartOfAnInput(t *testing.T) {
	r, src := inputRig(t)
	g := r.gate(t)
	in := &beginner{fakeInput: &fakeInput{src: src}, fail: errors.New("the database does not answer")}
	r.cfg.in = in
	log := &lockedLog{}
	c, err := New(r.cfg, slog.New(slog.NewTextHandler(log, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	wait := errWait{}
	for i := 1; i <= 3; i++ {
		if err := c.Bootstrap(context.Background()); !errors.As(err, &wait) {
			t.Fatalf("сборщик не ждёт: %v", err)
		}
		if in.began != i || g.asked.Load() < int64(i) {
			t.Fatalf("вопросов %d, а Begin звали %d раз", i, in.began)
		}
		if i == 2 {
			in.fail = nil
		}
	}
	if n := strings.Count(log.String(), "where this source begins is not settled yet"); n != 2 || !strings.Contains(log.String(), "the database does not answer") {
		t.Fatalf("сказано %d раз из 2:\n%s", n, log)
	}
	src.add("meanwhile")
	g.open.Store(true)
	if err := c.Bootstrap(context.Background()); err != nil {
		t.Fatal(err)
	}
	cycle(t, c)
	c.Close()
	if got := r.numbered(t); got != "meanwhile" {
		t.Fatalf("у хранилища: %s", got)
	}
	again := &beginner{fakeInput: &fakeInput{src: src}}
	r.cfg.in = again
	r.collector(t)
	if again.began != 0 {
		t.Fatal("источник уже начал, а Begin позвали")
	}
}

// start.json и start-files.json понятны и сборщику, у которого путь не из UTF-8.
func TestFirstStartOnAPathOutsideUTF8(t *testing.T) {
	r := newRig(t)
	g := r.gate(t)
	r.cfg.FromStart = false
	r.cfg.File = filepath.Join(r.logDir, "audit-\xff.log")
	if err := os.WriteFile(r.cfg.File, []byte("old\n"), 0o600); err != nil {
		t.Skipf("такого имени система не берёт: %v", err)
	}
	r.waiting(t).Close()
	appendLines(t, r.cfg.File, "m1\n")
	r.waiting(t).Close()
	g.open.Store(true)
	c := r.collector(t)
	cycle(t, c)
	if got := r.numbered(t); got != "m1" {
		t.Fatalf("у хранилища: %s", got)
	}
}

// Каталога журнала нет или он не читается: место занять нельзя, и запуск кончается
// ошибкой, как и при живом хранилище.
func TestFirstStartNeedsThePath(t *testing.T) {
	r := newRig(t)
	r.gate(t)
	if err := os.Mkdir(r.cfg.File, 0o700); err != nil { // на месте файла — каталог
		t.Fatal(err)
	}
	c, err := New(r.cfg, quiet)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	wait := errWait{}
	if err := c.Bootstrap(context.Background()); err == nil || errors.As(err, &wait) || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("%v", err)
	}
}

// ⭐ Реестр на диск не ложится — нет места или файл держит антивирус, — а хранилище тем
// временем ответило. Увиденное сборщик помнит и так: файл, который ушёл с пути раньше
// первого прохода, приходит (P-1148; нашла симуляция на Windows, сценарий 24).
func TestFirstStartRemembersWhatItCouldNotWrite(t *testing.T) {
	r := newRig(t)
	g := r.gate(t)
	log := r.cfg.File
	appendLines(t, log, "a1\n")
	c := r.waiting(t)
	said := &lockedLog{}
	c.log = slog.New(slog.NewTextHandler(said, nil))
	c.persistHook = func(what string) error {
		if what == "start" {
			return errors.New("no space left on device")
		}
		return nil
	}
	rotate := func(n int, line string) {
		t.Helper()
		rename(t, log, fmt.Sprintf("%s.%d", log, n))
		appendLines(t, log, line)
	}
	rotate(1, "b1\n")
	c.look()
	c.look()
	rotate(2, "c1\n") // второй ушёл с пути, а на диске о нём ни слова
	g.open.Store(true)
	if err := c.Bootstrap(context.Background()); err != nil {
		t.Fatal(err)
	}
	rotate(3, "d1\n") // и третий — до первого прохода
	cycle(t, c)
	cycle(t, c)
	if got := r.numbered(t); got != "a1 b1 c1 d1" {
		t.Fatalf("у хранилища %s, ждали все четыре файла", got)
	}
	if n := strings.Count(said.String(), "a log file appeared"); n != 2 {
		t.Errorf("о двух новых файлах сказано %d раз:\n%s", n, said)
	}
}

// Место не записать на диск, когда сборщик уже ждёт: он говорит об этом, ждёт дальше
// и записывает, когда выйдет.
func TestFirstStartLooksAgainAfterAFailedWrite(t *testing.T) {
	r := newRig(t)
	g := r.gate(t)
	appendLines(t, r.cfg.File, "a1\n")
	c := r.waiting(t)
	log := &lockedLog{}
	c.log = slog.New(slog.NewTextHandler(log, nil))
	rename(t, r.cfg.File, r.cfg.File+".1")
	appendLines(t, r.cfg.File, "b1\n")
	full := errors.New("no space left on device")
	c.persistHook = func(string) error { return full }
	c.look()
	if !strings.Contains(log.String(), "no space left on device") {
		t.Fatalf("не сказано, что записать не вышло:\n%s", log)
	}
	c.persistHook = nil
	c.look()
	var files []fileState
	raw, err := os.ReadFile(c.startPath())
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &files); err != nil || len(files) != 2 {
		t.Fatalf("в start-files.json %d файлов (%v), ждали 2", len(files), err)
	}
	rename(t, r.cfg.File, r.cfg.File+".2")
	appendLines(t, r.cfg.File, "c1\n")
	c.Close()
	g.open.Store(true)
	c = r.collector(t)
	cycle(t, c)
	if got := r.numbered(t); got != "a1 b1 c1" {
		t.Fatalf("у хранилища: %s", got)
	}
}
