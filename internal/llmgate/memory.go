package llmgate

// КАКИЕ РАЗГОВОРЫ ОСТАЮТСЯ У СВОЕЙ МОДЕЛИ — И ПОСЛЕ ПЕРЕЗАПУСКА (DECISIONS, п. 170).
//
// Таких два рода: разговор, в котором нашлось личное (privacy.sticky — сутки или
// сколько сказано в настройках), и разговор агента, которому своя модель отвечала, пока
// облака не было (clouds.talks — месяц). Помнил о них только процесс. Обновили шлюз или
// перезагрузили машину — и следующий запрос такого разговора уходил в облако: с ответом
// своей модели о личном, которого проверка в нём не узнаёт, или с её блоками
// размышлений, которых облако не примет.
//
// Теперь каждая отметка — строка в файле рядом с головой цепочки, «<голова>.talks».
// Ложится она вовремя: с личным — раньше, чем запрос уйдёт, у агента — раньше, чем до него
// дойдёт первое слово ответа. О таком разговоре шлюз помнит и после kill -9, и после
// пропавшего питания. Имён и номеров разговоров в файле нет — отпечатки.
//
// Из квитанций того же не взять: повёрнутый файл шлюз удаляет, как только его отправили
// сборщики, а помнить надо месяц; и по ним пришлось бы угадывать, начала ли своя модель
// отвечать. Файл говорит ровно то, что помнил процесс.

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// talkID — разговор в памяти шлюза и в её файле: отпечаток его имени.
type talkID [16]byte

func talkIDOf(name string) talkID {
	sum := sha256.Sum256([]byte(name))
	return talkID(sum[:16])
}

func (id talkID) MarshalText() ([]byte, error) { return hex.AppendEncode(nil, id[:]), nil }

func (id *talkID) UnmarshalText(text []byte) error {
	raw, err := hex.DecodeString(string(text))
	if err == nil && len(raw) != len(id) {
		err = fmt.Errorf("%d bytes, want %d", len(raw), len(id))
	}
	copy(id[:], raw)
	return err
}

// sticky — разговоры, которые остаются у своей модели, и когда каждый был там последний
// раз. Разговор без имени не помнится: держать нечего.
type sticky struct {
	ttl time.Duration
	// keep кладёт отметку на диск; nil — памяти на диске нет.
	keep func(id talkID, at time.Time)

	mu   sync.Mutex
	seen map[talkID]time.Time
}

const maxSticky = 100_000

// defaultSticky — сколько помнить разговор с личным, когда настройки не говорят
// (Private.Sticky).
const defaultSticky = 24 * time.Hour

func newSticky(ttl time.Duration) *sticky {
	return &sticky{ttl: ttl, seen: map[talkID]time.Time{}}
}

func (s *sticky) has(talk string, now time.Time) bool {
	if talk == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.seen[talkIDOf(talk)]
	return ok && now.Sub(t) < s.ttl
}

func (s *sticky) mark(talk string, now time.Time) {
	if talk == "" {
		return
	}
	id := talkIDOf(talk)
	s.mu.Lock()
	s.put(id, now, now)
	s.mu.Unlock()
	if s.keep != nil {
		s.keep(id, now)
	}
}

// put — разговор id был у своей модели в at. Мест нет — уходят забытые, а если свежи
// все — тот, что молчит дольше. Под s.mu.
func (s *sticky) put(id talkID, at, now time.Time) {
	old, known := s.seen[id]
	if known && at.Before(old) {
		return
	}
	if !known && len(s.seen) >= maxSticky {
		s.forget(now)
		if len(s.seen) >= maxSticky {
			var out talkID
			var last time.Time
			for k, t := range s.seen {
				if last.IsZero() || t.Before(last) {
					out, last = k, t
				}
			}
			delete(s.seen, out)
		}
	}
	s.seen[id] = at
}

// forget убирает разговоры, которые больше не помнятся. Под s.mu.
func (s *sticky) forget(now time.Time) {
	for k, t := range s.seen {
		if now.Sub(t) >= s.ttl {
			delete(s.seen, k)
		}
	}
}

// Какого рода отметка (talkMark.Why).
const (
	markPrivate = "private"
	markDown    = "down"
)

// talkMark — строка файла: разговор Talk был у своей модели в At.
type talkMark struct {
	At   time.Time `json:"at"`
	Why  string    `json:"why"`
	Talk talkID    `json:"talk"`
}

// memory — файл отметок. of — чьи они: род отметки → разговоры этого рода.
type memory struct {
	path string
	log  *slog.Logger
	of   map[string]*sticky

	mu sync.Mutex
	// lines — строк в файле, broken — среди них есть нечитаемые; said — отчего не легла
	// прошлая отметка: та же причина в журнал второй раз не пишется.
	lines  int
	broken bool
	said   string
}

// memoryDead — столько лишних строк файл держит, пока его не перепишут (tidy).
const memoryDead = 1000

// openMemory читает файл path, если он есть, и отдаёт каждому роду его разговоры; дальше
// отметки ложатся туда. Сам файл не создаёт: настройки проверяет (esgate -check) и не тот,
// от чьего имени работает служба. Не прочитался — шлюз работает дальше и говорит об этом.
func openMemory(path string, log *slog.Logger, now time.Time, of map[string]*sticky) *memory {
	m := &memory{path: path, log: log, of: of}
	bad, err := m.load(now)
	if err != nil {
		log.Warn("which conversations stay with the office's own model could not be read: one that went there before this start may go to the cloud", "file", path, "err", err)
	} else if bad > 0 {
		log.Warn("lines of the file that says which conversations stay with the office's own model cannot be read and are skipped", "file", path, "lines", bad)
	}
	m.broken = bad > 0
	if n := m.count(); len(n) > 0 {
		log.Info("conversations that stay with the office's own model are remembered from before this start", n...)
	}
	for why, s := range of {
		s.keep = func(id talkID, at time.Time) { m.add(talkMark{at.UTC(), why, id}) }
	}
	return m
}

// count — сколько разговоров каждого рода помнится: пары для строки журнала; пусто — ни
// одного.
func (m *memory) count() (out []any) {
	for _, why := range []string{markPrivate, markDown} {
		if s := m.of[why]; s != nil && len(s.seen) > 0 {
			out = append(out, why, len(s.seen))
		}
	}
	return out
}

// load читает отметки; bad — строк, которые не читаются. Строка, которую оборвало на
// последней записи, — не беда: её разговор своей модели ещё не видела.
func (m *memory) load(now time.Time) (bad int, err error) {
	f, err := os.Open(m.path)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	defer f.Close()
	r := bufio.NewReader(f)
	for {
		line, err := r.ReadSlice('\n')
		for errors.Is(err, bufio.ErrBufferFull) { // такой длинной строки шлюз не писал
			line = nil
			_, err = r.ReadSlice('\n')
		}
		if err == io.EOF {
			return bad, nil
		}
		if err != nil {
			return bad, err
		}
		m.lines++
		var k talkMark
		if line == nil || json.Unmarshal(line, &k) != nil || k.At.IsZero() {
			bad++
			continue
		}
		s := m.of[k.Why]
		if s == nil {
			continue // такого рода разговоров у шлюза с этими настройками нет
		}
		// Часы перевели назад — отметка из будущего всё равно отметка.
		if k.At.After(now) {
			k.At = now
		}
		if now.Sub(k.At) < s.ttl {
			s.mu.Lock()
			s.put(k.Talk, k.At, now)
			s.mu.Unlock()
		}
	}
}

// add кладёт отметку в файл. Не легла — шлюз помнит её сам, до своей остановки.
func (m *memory) add(k talkMark) {
	m.mu.Lock()
	defer m.mu.Unlock()
	err := m.write(k)
	if err == nil {
		m.said = ""
		return
	}
	if why := err.Error(); why != m.said {
		m.said = why
		m.log.Error("that a conversation stays with the office's own model could not be written down: the gateway remembers it only until it stops", "file", m.path, "err", err)
	}
}

func (m *memory) write(k talkMark) error {
	line, err := json.Marshal(k)
	if err != nil {
		return err
	}
	// Файл не держится открытым: его заменяет tidy, а под Windows открытый не заменить.
	f, err := os.OpenFile(m.path, os.O_RDWR|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	line = append(line, '\n')
	if last := make([]byte, 1); fi.Size() > 0 {
		if _, err := f.ReadAt(last, fi.Size()-1); err != nil {
			return err
		}
		if last[0] != '\n' { // прошлую запись оборвало: её строка кончается здесь
			line = append([]byte("\n"), line...)
		}
	}
	if _, err := f.Write(line); err != nil {
		return err
	}
	m.lines++
	return f.Sync()
}

// tidy переписывает файл, когда строк, которые уже ничего не значат, в нём больше, чем
// нужных, или есть нечитаемые. Отметка, пришедшая за это время, ждёт (add) и ложится в
// новый файл.
func (m *memory) tidy(now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.lines < memoryDead && !m.broken {
		return
	}
	var out bytes.Buffer
	n := 0
	for why, s := range m.of {
		s.mu.Lock()
		s.forget(now)
		for id, at := range s.seen {
			line, _ := json.Marshal(talkMark{at.UTC(), why, id})
			out.Write(append(line, '\n'))
			n++
		}
		s.mu.Unlock()
	}
	if m.lines < 2*n+memoryDead && !m.broken {
		return
	}
	if err := replaceFile(m.path, out.Bytes()); err != nil {
		m.log.Warn("the file that says which conversations stay with the office's own model could not be made shorter: the gateway tries again in a minute", "file", m.path, "err", err)
		return
	}
	m.lines, m.broken = n, false
}

// replaceFile заменяет файл path целиком: оборванная запись прежнего не портит.
func replaceFile(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(data)
	if err = errors.Join(err, tmp.Sync(), tmp.Close()); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
