// Package setlog — ЗАПИСЬ О СМЕНЕ ПРАВИЛ И ЛЮДЕЙ (DECISIONS, п. 165).
//
// Кому что можно, решают два файла: список сотрудников (internal/users) и правила
// (internal/policy). Правят их команды esgate users, установщики и руки администратора. В
// квитанции каждого запроса и действия — отпечаток правил, по которым его пустили, а кто и
// что в них поменял, в журнале не было: отпечаток другой — и всё.
//
// Теперь смена файла — квитанция шлюза (шаг settings) в той же цепочке, что запросы: что стало
// иначе, строка за строкой, прежний и новый отпечаток, когда шлюз это увидел и кто поменял.
// Хранилище улик получает её с остальными. Файлы шлюз читает сам, раз в Every: ответ на вопрос
// «что в них сейчас» не зависит от того, был ли запрос и чем файл правили. Поменяли, пока шлюз
// стоял, — он увидит это при запуске: что было в файлах в прошлый раз, лежит в файле состояния
// рядом с головой цепочки.
//
// Кто поменял, шлюз видеть не может: файл не говорит, чьей рукой он записан. Команды esgate
// users и установщики оставляют рядом с файлом записку (note.go) — имя и команду. Записки нет —
// так и сказано: файл правили руками. Записка — слово того, кто правил, а не доказательство;
// доказательство — сама смена и её время.
//
// Токенов и их отпечатков в квитанции нет, только «токен новый».
package setlog

import (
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
	"slices"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/strictjson"
	"github.com/Nikolay1994Kaz/evidencestore/internal/users"
	"github.com/Nikolay1994Kaz/evidencestore/internal/utf8file"
)

// Step — шаг квитанции о смене. Её действие — ActionPeople или ActionRules: с двоеточием, так
// что с именем человека, чьим действием названы запросы, оно не спутается (users.ValidName).
const (
	Step         = "settings"
	ActionPeople = "settings:people"
	ActionRules  = "settings:rules"
)

// Что сменилось (Body.What).
const (
	People = "people"
	Rules  = "rules"
)

// Every — как часто файлы сверяются с записанным.
const Every = 10 * time.Second

// settle — столько ждать записки о файле, который записан только что: команда пишет их не разом.
const settle = 3 * time.Second

// maxFile — предел каждого из файлов; службы больших тоже не читают.
const maxFile = 4 << 20

// maxChanges — сколько байт изменений помещается в одну квитанцию; остальные — счётом (More).
const maxChanges = 512 << 10

// Body — тело квитанции.
type Body struct {
	What string `json:"what"` // People или Rules
	File string `json:"file"`
	// Was, Now — SHA-256 файла: прежнего (пусто — записывается впервые) и нынешнего. У правил
	// это версия, которую называют квитанции запросов и действий. Now пуст — файла в настройках
	// шлюза больше нет.
	Was string `json:"was,omitempty"`
	Now string `json:"now,omitempty"`
	// Since — с какого времени шлюз знал прежний файл.
	Since *time.Time `json:"since,omitempty"`
	// First — шлюз записывает этот файл впервые: изменения — весь файл, каким он застал его.
	First bool `json:"first,omitempty"`
	// Stopped — файл поменяли, пока шлюз стоял: когда именно, он не знает.
	Stopped bool `json:"stopped,omitempty"`
	// By — кто и чем поменял, по запискам команд. Hand — записок нет, или последняя правка шла
	// после них: файл правили руками, и кто — неизвестно.
	By   []By `json:"by,omitempty"`
	Hand bool `json:"hand,omitempty"`
	// Count — сколько теперь людей или правил.
	Count   int      `json:"count"`
	Changes []Change `json:"changes,omitempty"`
	More    int      `json:"more,omitempty"` // изменений сверх записанных
}

// Change — одно изменение: о человеке, о группе правил или о правиле. Was нет — появилось,
// Now нет — убрано.
type Change struct {
	Person string `json:"person,omitempty"`
	Group  string `json:"group,omitempty"`
	// Rule — место правила в файле, с 1: нынешнее, у убранного — прежнее.
	Rule int             `json:"rule,omitempty"`
	Was  json.RawMessage `json:"was,omitempty"`
	Now  json.RawMessage `json:"now,omitempty"`
	// Token — у человека теперь другой токен.
	Token bool `json:"token,omitempty"`
}

// Config — за чем следить и куда писать.
type Config struct {
	// People, Rules — файлы; "" — шлюз работает без него.
	People, Rules string
	// State — файл состояния.
	State string
	// Write пишет квитанцию; written — строка в файле, даже если сброс на диск не удался.
	Write func(action, step string, at time.Time, body any) (written bool, err error)
	Log   *slog.Logger
	Now   func() time.Time
}

// Watch — слежение за обоими файлами. Зовёт Check один поток.
type Watch struct {
	cfg  Config
	st   state
	live map[string]bool   // файл сверен с тех пор, как шлюз запущен: дальше он видел всё сам
	said map[string]string // о какой беде с файлом уже сказано
}

// state — что в файлах было при последней квитанции.
type state struct {
	People *seen `json:"people,omitempty"`
	Rules  *seen `json:"rules,omitempty"`
}

type seen struct {
	File string    `json:"file,omitempty"`
	Sum  string    `json:"sum"`
	At   time.Time `json:"at"`
	// Entries — люди по порядку; Groups, Entries — группы и правила.
	Entries []entry `json:"entries,omitempty"`
	Groups  []entry `json:"groups,omitempty"`
}

// entry — человек, группа или правило: имя, текст без секретов в одном виде и отпечаток токена.
type entry struct {
	Name string          `json:"name,omitempty"`
	Text json.RawMessage `json:"text"`
	Key  string          `json:"key,omitempty"`
}

// New читает состояние. Его нет — файлы запишутся как впервые; оно испорчено — тоже, и об этом
// сказано: отпечатки прежних файлов остались в прежних квитанциях.
func New(cfg Config) *Watch {
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.DiscardHandler)
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	w := &Watch{cfg: cfg, live: map[string]bool{}, said: map[string]string{}}
	raw, err := os.ReadFile(cfg.State)
	if err == nil {
		err = json.Unmarshal(raw, &w.st)
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		w.st = state{}
		cfg.Log.Warn("what the rules and the list of people were when they were last recorded could not be read: both are recorded as if for the first time", "file", cfg.State, "err", err)
	}
	return w
}

// Check сверяет файлы с записанным и пишет квитанцию о том, что стало иначе.
func (w *Watch) Check() {
	for _, f := range []struct {
		what, action, path string
		was                **seen
		read               func([]byte) (*seen, error)
	}{{People, ActionPeople, w.cfg.People, &w.st.People, readPeople}, {Rules, ActionRules, w.cfg.Rules, &w.st.Rules, readRules}} {
		if f.path == "" && *f.was == nil {
			continue // файла нет и не было
		}
		now, err := w.look(f.path, *f.was, f.read)
		if err != nil {
			// Службы такой файл не берут и работают по прежнему: менять нечего, пока его не
			// исправят. В журнале службы о нём уже сказано; здесь — почему нет квитанции.
			if w.said[f.what] != err.Error() {
				w.cfg.Log.Warn("a change of a settings file is not recorded yet: the file cannot be read as it is, and the services go on with the one before", "file", f.path, "err", err)
			}
			w.said[f.what] = err.Error()
			continue
		}
		delete(w.said, f.what)
		if now == nil || w.record(f.what, f.action, f.path, f.was, now) {
			w.live[f.what] = true
		}
	}
}

// look — каков файл теперь, если он не тот, что записан; nil — тот же, или записан только что,
// и записка о нём ещё может прийти.
func (w *Watch) look(path string, was *seen, read func([]byte) (*seen, error)) (*seen, error) {
	if path == "" {
		if was.Sum == "" {
			return nil, nil
		}
		return &seen{}, nil
	}
	at := w.cfg.Now() // до чтения: записка, что придёт следом, — уже о следующем файле
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxFile {
		return nil, fmt.Errorf("larger than %d bytes", maxFile)
	}
	sum := sumOf(raw)
	if was != nil && sum == was.Sum {
		return nil, nil
	}
	now, err := read(raw)
	if err != nil {
		return nil, err
	}
	now.File, now.Sum, now.At = path, sum, at
	if fi, err := f.Stat(); err == nil && was != nil && at.Sub(fi.ModTime()).Abs() < settle {
		if _, hand, err := authors(path, was.Sum, sum, was.At); hand && err == nil {
			return nil, nil
		}
	}
	return now, nil
}

// record пишет квитанцию о смене и запоминает нынешний файл. false — не записалась: следующая
// сверка попробует снова.
func (w *Watch) record(what, action, path string, was **seen, now *seen) bool {
	at := w.cfg.Now()
	if now.At.IsZero() {
		now.At = at
	}
	b := Body{What: what, File: path, Now: now.Sum, Count: len(now.Entries)}
	old := *was
	if old == nil {
		b.First, old = true, &seen{}
	} else {
		b.Was, b.Stopped = old.Sum, !w.live[what]
		if !old.At.IsZero() {
			since := old.At
			b.Since = &since
		}
		if path == "" {
			b.File = old.File // настройки шлюза файла больше не называют
		} else {
			var err error
			if b.By, b.Hand, err = authors(path, old.Sum, now.Sum, old.At); err != nil {
				w.cfg.Log.Warn("who changed a settings file cannot be read: let the gateway's account read the notes of the commands, and the next change names them", "file", notesPath(path), "err", err)
			}
		}
	}
	if what == People {
		b.Changes = people(old.Entries, now.Entries)
	} else {
		b.Changes = append(groups(old.Groups, now.Groups), rules(old.Entries, now.Entries)...)
	}
	all := len(b.Changes)
	b.Changes, b.More = cut(b.Changes)
	written, err := w.cfg.Write(action, Step, at, b)
	if err != nil {
		w.cfg.Log.Error("the receipt of a change of a settings file was not written in full: it is tried again", "file", b.File, "what", what, "written", written, "err", err)
	}
	if !written {
		return false
	}
	*was = now
	by := make([]string, len(b.By))
	for i, x := range b.By {
		by[i] = x.Name + " (" + x.With + ")"
	}
	w.cfg.Log.Info("a change of a settings file is recorded", "file", b.File, "what", what, "changes", all, "by", by, "by_hand", b.Hand, "first", b.First)
	if err := w.save(); err != nil {
		w.cfg.Log.Error("what has been recorded about the rules and the people could not be kept: after a restart this change is recorded once more", "file", w.cfg.State, "err", err)
	}
	return true
}

// save кладёт состояние заменой файла: прерванная запись прежнего не портит.
func (w *Watch) save() error {
	raw, err := json.Marshal(w.st)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(w.cfg.State), filepath.Base(w.cfg.State)+".")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(raw)
	if err = errors.Join(err, tmp.Sync(), tmp.Close()); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), w.cfg.State)
}

func sumOf(raw []byte) string { s := sha256.Sum256(raw); return hex.EncodeToString(s[:]) }

// readPeople — люди из файла, без отпечатков токенов: вместо них — отпечаток отпечатка, по
// которому видно, что токен другой.
func readPeople(raw []byte) (*seen, error) {
	list, err := users.ParseFile(raw)
	if err != nil {
		return nil, err
	}
	s := &seen{}
	for _, p := range list {
		key := sha256.Sum256([]byte("evidencestore settings log\n" + p.Token))
		text, err := canonical(p)
		if err != nil {
			return nil, err
		}
		s.Entries = append(s.Entries, entry{Name: p.Name, Text: text, Key: hex.EncodeToString(key[:8])})
	}
	return s, nil
}

// readRules — группы и правила из файла как есть: чьи слова в них годны, решает каждая служба.
func readRules(raw []byte) (*seen, error) {
	text, err := utf8file.Text(raw)
	if err != nil {
		return nil, err
	}
	var f struct {
		Groups []map[string]any `json:"groups"`
		Rules  []map[string]any `json:"rules"`
	}
	if err := strictjson.Decode(text, &f); err != nil {
		return nil, err
	}
	if f.Rules == nil {
		return nil, errors.New(`no "rules" list`)
	}
	s := &seen{}
	for _, g := range f.Groups {
		name, _ := g["name"].(string)
		t, err := canonical(g)
		if err != nil {
			return nil, err
		}
		s.Groups = append(s.Groups, entry{Name: name, Text: t})
	}
	for _, r := range f.Rules {
		t, err := canonical(r)
		if err != nil {
			return nil, err
		}
		s.Entries = append(s.Entries, entry{Text: t})
	}
	return s, nil
}

// canonical — JSON в одном виде: ключи по алфавиту, без пробелов. Отпечатка токена в нём нет.
func canonical(v any) (json.RawMessage, error) {
	raw, err := marshal(v)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		return nil, err
	}
	delete(m, "token_sha256")
	return marshal(m)
}

func marshal(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(b.Bytes(), "\n"), nil
}

// people — кого убрали, добавили и поменяли; порядок строк в файле ничего не значит.
func people(was, now []entry) []Change {
	var out []Change
	for _, e := range was {
		if find(now, e.Name) < 0 {
			out = append(out, Change{Person: e.Name, Was: e.Text})
		}
	}
	for _, e := range now {
		i := find(was, e.Name)
		switch {
		case i < 0:
			out = append(out, Change{Person: e.Name, Now: e.Text})
		case !bytes.Equal(was[i].Text, e.Text) || was[i].Key != e.Key:
			c := Change{Person: e.Name, Token: was[i].Key != e.Key}
			if !bytes.Equal(was[i].Text, e.Text) {
				c.Was, c.Now = was[i].Text, e.Text
			}
			out = append(out, c)
		}
	}
	return out
}

// groups — то же о группах правил.
func groups(was, now []entry) []Change {
	out := people(was, now)
	for i := range out {
		out[i].Group, out[i].Person = out[i].Person, ""
	}
	return out
}

func find(list []entry, name string) int {
	return slices.IndexFunc(list, func(e entry) bool { return e.Name == name })
}

// rules — что стало с правилами. Имени у правила нет, а порядок решает: сверяются тексты по
// порядку (наибольшая общая подпоследовательность). Убранное и добавленное на том же месте —
// одно изменённое правило, если они об одном (pairs).
func rules(was, now []entry) []Change {
	from := 0
	for from < len(was) && from < len(now) && bytes.Equal(was[from].Text, now[from].Text) {
		from++
	}
	a, b := len(was), len(now)
	for a > from && b > from && bytes.Equal(was[a-1].Text, now[b-1].Text) {
		a, b = a-1, b-1
	}
	kept := common(was[from:a], now[from:b])
	var out []Change
	i, j := from, from
	gap := func(a, b int) { // правила между двумя общими: убранные — i…a, добавленные — j…b
		old, taken := pairs(was[i:a], now[j:b])
		for x := range a - i {
			if !taken[x] {
				out = append(out, Change{Rule: i + x + 1, Was: was[i+x].Text})
			}
		}
		for y, x := range old {
			c := Change{Rule: j + y + 1, Now: now[j+y].Text}
			if x >= 0 {
				c.Was = was[i+x].Text
			}
			out = append(out, c)
		}
		i, j = a, b
	}
	for _, k := range kept {
		gap(from+k[0], from+k[1])
		i, j = i+1, j+1
	}
	gap(a, b)
	return out
}

// pairs — для каждого нового правила номер прежнего, которым оно было, или -1, и какие прежние
// так нашлись: сперва правила той же службы о тех же людях и маршруте, потом — той же службы.
func pairs(was, now []entry) (old []int, taken []bool) {
	old = make([]int, len(now))
	for y := range old {
		old[y] = -1
	}
	taken = make([]bool, len(was))
	for _, key := range []func(about) string{func(r about) string { return fmt.Sprintf("%q %q %q", r.Service, r.Who, r.Route) }, func(r about) string { return fmt.Sprintf("%q", r.Service) }} {
		left := map[string][]int{}
		for x, e := range was {
			if !taken[x] {
				k := key(aboutOf(e))
				left[k] = append(left[k], x)
			}
		}
		for y, e := range now {
			if old[y] >= 0 {
				continue
			}
			if k := key(aboutOf(e)); len(left[k]) > 0 {
				old[y] = left[k][0]
				taken[old[y]], left[k] = true, left[k][1:]
			}
		}
	}
	return old, taken
}

// about — о чём правило.
type about struct{ Service, Who, Route any }

func aboutOf(e entry) (r about) {
	_ = json.Unmarshal(e.Text, &r)
	return r
}

// maxPairs — сколько пар правил сверяет common: больше — файлы считаются разными целиком.
const maxPairs = 4 << 20

// common — наибольшая общая подпоследовательность: пары номеров в a и b.
func common(a, b []entry) [][2]int {
	if len(a) == 0 || len(b) == 0 || len(a)*len(b) > maxPairs {
		return nil
	}
	n := len(b) + 1
	best := make([]int, (len(a)+1)*n) // best[i*n+j] — сколько общего у a[i:] и b[j:]
	for i := len(a) - 1; i >= 0; i-- {
		for j := len(b) - 1; j >= 0; j-- {
			if bytes.Equal(a[i].Text, b[j].Text) {
				best[i*n+j] = best[(i+1)*n+j+1] + 1
			} else {
				best[i*n+j] = max(best[(i+1)*n+j], best[i*n+j+1])
			}
		}
	}
	var out [][2]int
	for i, j := 0, 0; i < len(a) && j < len(b); {
		switch {
		case bytes.Equal(a[i].Text, b[j].Text):
			out = append(out, [2]int{i, j})
			i, j = i+1, j+1
		case best[(i+1)*n+j] >= best[i*n+j+1]:
			i++
		default:
			j++
		}
	}
	return out
}

// cut — сколько изменений помещается в квитанцию и сколько осталось за ней.
func cut(all []Change) ([]Change, int) {
	size := 0
	for i, c := range all {
		size += len(c.Was) + len(c.Now) + len(c.Person) + len(c.Group) + 64
		if size > maxChanges {
			return all[:i], len(all) - i
		}
	}
	return all, 0
}
