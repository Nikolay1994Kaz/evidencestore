package policy

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// Every — как часто файл сверяется с версией в работе: при вопросе к
// правилам, не чаще. Тот же срок, что у списка сотрудников (users.Every).
const Every = 10 * time.Second

// Options — настройки файла правил.
type Options struct {
	// Service — чьи правила читаются: имя службы в access и в service правил.
	Service string
	// Kind — вид службы: какие слова у её правил; пусто — LLM (шлюз).
	Kind Kind
	// Check — проверка версии сверх общей, при загрузке и при каждой замене:
	// у шлюза — что маршруты правил у него есть и что маршрут правила с
	// private умеет уводить личное к локальной модели. Версия, её не
	// прошедшая, в работу не идёт. nil — без неё.
	Check func(*Rules) error
	// Log — куда писать о версиях и о том, почему новая не принята; nil —
	// никуда.
	Log *slog.Logger
	// Now — часы; nil — time.Now.
	Now func() time.Time
}

// File — правила из файла. Вопрос к правилам идёт к версии, прочитанной
// последней удачно. Не чаще раза в Every файл читается снова; изменился —
// новая версия проверяется, как при загрузке, идёт в работу и называется в
// журнале целиком. Файл не прочитался, версия с ошибкой, проверка не
// пройдена — в работе остаётся прежняя, причина — в журнал (строка на каждую
// новую причину), попытка — при следующей сверке.
type File struct {
	path string
	opts Options

	cur atomic.Pointer[Rules]

	mu      sync.Mutex // сверку ведёт один вопрос к правилам
	next    time.Time
	lastErr string
}

// Load читает и проверяет файл; ошибка — служба не запускается.
func Load(path string, opts Options) (*File, error) {
	if opts.Log == nil {
		opts.Log = slog.New(slog.DiscardHandler)
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Kind == "" {
		opts.Kind = LLM
	}
	f := &File{path: path, opts: opts}
	r, err := f.load()
	if err != nil {
		return nil, err
	}
	f.cur.Store(r)
	f.next = opts.Now().Add(Every)
	opts.Log.Info("rules loaded", f.attrs(r)...)
	return f, nil
}

// Path — путь файла правил.
func (f *File) Path() string { return f.path }

// Rules — версия в работе; файл сверяется, если пришло время.
func (f *File) Rules() *Rules {
	f.sweep()
	return f.cur.Load()
}

func (f *File) sweep() {
	if !f.mu.TryLock() {
		return
	}
	defer f.mu.Unlock()
	now := f.opts.Now()
	if now.Before(f.next) {
		return
	}
	f.next = now.Add(Every)
	old := f.cur.Load()
	r, err := f.load()
	switch {
	case err != nil:
		if err.Error() != f.lastErr {
			f.opts.Log.Error("rules not reloaded: the previous version stays in use", "file", f.path, "version", old.Short(), "err", err)
		}
		f.lastErr = err.Error()
	case r.sum != old.sum:
		f.lastErr = ""
		f.cur.Store(r)
		f.opts.Log.Info("rules changed", append([]any{"previous", old.Short()}, f.attrs(r)...)...)
	case f.lastErr != "":
		f.lastErr = ""
		f.opts.Log.Info("rules read again: the version in use did not change", "file", f.path, "version", old.Short())
	}
}

// attrs — строка журнала о версии: отпечаток и правила своей службы
// целиком — по журналу видно, что разрешала каждая версия.
func (f *File) attrs(r *Rules) []any {
	own, _ := json.Marshal(ownRules(r))
	groups, _ := json.Marshal(r.groups)
	return []any{"file", f.path, "service", r.service, "version", r.Version(), "rules", len(r.own),
		"other_services_rules", r.others, "own", string(own), "groups", string(groups)}
}

// ownRules — правила своей службы с номерами, для журнала: слова, как в
// файле (заданные), без службы.
func ownRules(r *Rules) []map[string]any {
	out := make([]map[string]any, 0, len(r.own))
	for _, x := range r.own {
		m := map[string]any{}
		raw, _ := json.Marshal(x.Rule)
		json.Unmarshal(raw, &m)
		delete(m, "service")
		m["n"] = x.N
		out = append(out, m)
	}
	return out
}

func (f *File) load() (*Rules, error) {
	fh, err := os.Open(f.path)
	if err != nil {
		return nil, err
	}
	defer fh.Close()
	raw, err := io.ReadAll(io.LimitReader(fh, MaxFile+1))
	if err != nil {
		return nil, err
	}
	r, err := Parse(raw, f.opts.Service, f.opts.Kind)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", f.path, err)
	}
	if f.opts.Check != nil {
		if err := f.opts.Check(r); err != nil {
			return nil, fmt.Errorf("%s: %w", f.path, err)
		}
	}
	return r, nil
}
