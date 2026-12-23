// Package fileundo — копии файлов до команды агента и откат того, что она с
// ними сделала (DECISIONS, п. 135).
//
// Claude Code возвращает (/rewind) только файлы, которые в том же разговоре
// правил сам, а Codex — никакие: стёртое командой — rm, git clean, своим
// скриптом — не вернуть. Хуки обоих клиентов зовут программу до вызова
// инструмента и после него:
//
//   - Before: папка проекта сверяется с прошлым снимком, содержимое нового и
//     изменившегося ложится в хранилище по своему хэшу;
//   - After: папка сверяется ещё раз, и что в ней изменилось — запись Change:
//     какой файл, каким был и каким стал;
//   - Plan и Apply: вернуть то, что сделал вызов N, не трогая файлов, которые
//     изменились после него.
//
// Сохраняется не всё. Большие файлы и папки зависимостей (node_modules…) не
// копируются: о пропаже такого Change говорит, что копии нет. Вне папки проекта
// сохраняются только пути, названные в самой команде (words.go).
//
// Хранилище — папка пользователя:
//
//	blobs/ab/cd…      содержимое файлов по SHA-256
//	objects/ab/cd…    объекты git: жёсткие ссылки на неизменяемые файлы
//	roots/<id>/       папка проекта: её путь и снимки (N.idx)
//	calls/<id>.json   вызовы, о которых пришло только Before
//	changes/N.json    что сделал вызов
//
// В копиях — всё, что лежало в папке, и ключи тоже: хранилище открыто только
// своему пользователю.
package fileundo

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Limits — сколько сохранять. Нулевые поля — по умолчанию (DefaultLimits).
type Limits struct {
	// Files — сколько файлов и папок в снимке папки проекта; больше — папка
	// целиком не сохраняется, только названное в команде.
	Files int
	// File — файл больше этого не копируется.
	File int64
	// Total — сколько нового содержимого за один раз.
	Total int64
	// Budget — сколько времени на один снимок папки проекта: команда агента
	// ждёт его.
	Budget time.Duration
	// NamedFiles, NamedTotal, NamedBudget — то же для путей вне папки проекта.
	NamedFiles  int
	NamedTotal  int64
	NamedBudget time.Duration
}

// DefaultLimits — пределы по умолчанию.
var DefaultLimits = Limits{
	Files: 40_000, File: 50 << 20, Total: 1 << 30, Budget: 20 * time.Second,
	NamedFiles: 5_000, NamedTotal: 256 << 20, NamedBudget: 5 * time.Second,
}

// bigAgain — через сколько папка, не поместившаяся в пределы, пробуется снова.
const bigAgain = 24 * time.Hour

// callMax — вызов, о конце которого не сказано столько времени, кончился.
const callMax = 12 * time.Hour

// Store — хранилище копий.
type Store struct {
	// OnChange зовётся о каждом записанном изменении, по порядку номеров; nil —
	// не надо. Отказ возвращают Before, After и Apply; само изменение записано.
	OnChange func(*Change) error

	dir    string
	limits Limits
	home   string
	now    func() time.Time
}

// Open — хранилище в папке dir; её заводит первая запись. home — домашняя папка
// человека: целиком она не сохраняется.
func Open(dir, home string, limits Limits) *Store {
	d := DefaultLimits
	set := func(v *int64, def int64) {
		if *v <= 0 {
			*v = def
		}
	}
	files, named := int64(limits.Files), int64(limits.NamedFiles)
	set(&files, int64(d.Files))
	set(&named, int64(d.NamedFiles))
	limits.Files, limits.NamedFiles = int(files), int(named)
	set(&limits.File, d.File)
	set(&limits.Total, d.Total)
	set(&limits.NamedTotal, d.NamedTotal)
	set((*int64)(&limits.Budget), int64(d.Budget))
	set((*int64)(&limits.NamedBudget), int64(d.NamedBudget))
	return &Store{dir: dir, limits: limits, home: filepath.Clean(home), now: time.Now}
}

// Call — вызов инструмента, как о нём сказал хук клиента.
type Call struct {
	// ID — номер вызова у клиента (tool_use_id). Parent — вызов, внутри
	// которого он идёт: Codex узнаёт apply_patch в команде оболочки и
	// выполняет его сам, а о конце самой команды не говорит.
	ID     string `json:"id"`
	Parent string `json:"-"`
	// Client — claude-code или codex; Session — разговор, Turn — вопрос в нём.
	Client  string `json:"client,omitempty"`
	Session string `json:"session,omitempty"`
	Turn    string `json:"turn,omitempty"`
	Tool    string `json:"tool,omitempty"`
	// Command — команда оболочки; "" — правка файлов Files, названных самим
	// инструментом.
	Command string   `json:"command,omitempty"`
	Files   []string `json:"-"`
	Cwd     string   `json:"cwd,omitempty"`
}

// State — каким был файл.
type State struct {
	// Kind — file, link, dir, object (объект git) или lost — копии нет: Why.
	Kind   string      `json:"kind"`
	Mode   fs.FileMode `json:"mode,omitempty"`
	Size   int64       `json:"size,omitempty"`
	Time   time.Time   `json:"time,omitzero"`
	Hash   string      `json:"hash,omitempty"` // у файла — SHA-256 содержимого
	Target string      `json:"target,omitempty"`
	Why    string      `json:"why,omitempty"`
}

// Виды State.
const (
	File   = "file"
	Link   = "link"
	Dir    = "dir"
	Object = "object"
	Lost   = "lost"
)

// Что стало с файлом (FileChange.Op).
const (
	Deleted  = "deleted"
	Modified = "modified"
	Created  = "created"
)

// FileChange — что вызов сделал с одним файлом. Path — от папки группы, через
// «/»; Raw — он же байтами, когда имя не в UTF-8: JSON испортил бы его.
type FileChange struct {
	Path   string `json:"path"`
	Raw    []byte `json:"raw,omitempty"`
	Op     string `json:"op"`
	Before *State `json:"before,omitempty"`
	After  *State `json:"after,omitempty"`
}

// name — путь файла, каким он был.
func (f *FileChange) name() string {
	if f.Raw != nil {
		return string(f.Raw)
	}
	return f.Path
}

// Group — изменения под одной папкой: папка проекта или папка пути, названного в
// команде.
type Group struct {
	Root  string       `json:"root"`
	Files []FileChange `json:"files"`
}

// Change — что сделал с файлами один вызов инструмента.
type Change struct {
	N int `json:"n"`
	Call
	Began time.Time `json:"began"`
	Ended time.Time `json:"ended"`
	// Unfinished — клиент не сказал, чем кончился вызов: его прервали,
	// запретили, или он ушёл в фон. В этот промежуток файлы мог менять и
	// человек. Outside — изменения между вызовами: человек, редактор, фоновая
	// команда.
	Unfinished bool `json:"unfinished,omitempty"`
	Outside    bool `json:"outside,omitempty"`
	// Undoes — откат изменения с этим номером.
	Undoes int     `json:"undoes,omitempty"`
	Groups []Group `json:"groups"`
	// Partial — папка проекта целиком не сохранена, и почему: здесь только
	// названное в команде.
	Partial string `json:"partial,omitempty"`
}

// openCall — вызов, о котором пришло только Before.
type openCall struct {
	Call
	Began time.Time `json:"began"`
	// Root и Snap — папка проекта и номер её снимка до вызова; Snap 0 — папка
	// целиком не снята: Partial.
	Root    string  `json:"root,omitempty"`
	Snap    int     `json:"snap,omitempty"`
	Partial string  `json:"partial,omitempty"`
	Named   []named `json:"named,omitempty"`
	// Last — номер последнего изменения до вызова: записанное после него мог
	// сделать другой вызов, шедший рядом.
	Last int `json:"last"`
}

// named — пути, снятые отдельно от папки проекта: папка Root и имена в ней.
type named struct {
	Root  string   `json:"root"`
	Names [][]byte `json:"names"`
	Index []byte   `json:"index"` // снимок (index.encode)
}

func (s *Store) path(parts ...string) string {
	return filepath.Join(append([]string{s.dir}, parts...)...)
}

// id — короткое имя файла для строки, в которой может быть что угодно.
func id(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:12])
}

// Before — вызов c начинается: сохранить файлы, которые он может изменить.
// Ошибка — сохранено не всё; вызову она не мешает.
func (s *Store) Before(c Call) error {
	if c.Command != "" && readOnly(c.Command) {
		return nil
	}
	release, err := s.lockAll(false)
	if err != nil {
		return err
	}
	defer release()
	if c.Parent != "" {
		_ = os.Remove(s.path("calls", id(c.Parent)+".json"))
	}
	call := openCall{Call: c, Began: s.now().UTC()}
	var errs []error
	// До снимка: записанное после него другими сверяется с этим вызовом.
	if call.Last, err = s.lastChange(); err != nil {
		errs = append(errs, err)
	}
	if c.Command != "" {
		if errs = append(errs, s.beforeCommand(&call)); call.Snap == 0 && len(call.Named) == 0 {
			// Сохранить нечего или не вышло: After сравнивать не с чем.
			return errors.Join(errs...)
		}
	} else {
		var paths []string
		for _, f := range c.Files {
			paths = append(paths, absIn(c.Cwd, f))
		}
		call.Named, err = s.snapNamed(paths)
		errs = append(errs, err)
	}
	return errors.Join(append(errs, s.saveCall(&call))...)
}

func (s *Store) saveCall(call *openCall) error {
	return writeJSON(s.path("calls", id(call.ID)+".json"), call)
}

// beforeCommand — снимок папки проекта и путей, названных в команде.
func (s *Store) beforeCommand(call *openCall) error {
	c := call.Call
	root, why := s.rootOf(s.startsIn(c.Command, c.Cwd))
	call.Root = root
	var errs []error
	if why == "" {
		p, err := s.openRoot(root)
		if err != nil {
			return err
		}
		defer p.close()
		if why = p.big(s.now()); why == "" {
			big, err := s.beforeRoot(p, call)
			if big != nil {
				why, err = big.why, errors.Join(err, p.markBig(big.why, s.now()))
			}
			errs = append(errs, err)
		}
	}
	call.Partial = why
	paths := slices.DeleteFunc(s.namedIn(c.Command, c.Cwd, call.Snap == 0), func(p string) bool { return call.Snap != 0 && within(root, p) })
	var err error
	call.Named, err = s.snapNamed(paths)
	return errors.Join(append(errs, err)...)
}

// beforeRoot — снимок папки проекта p до вызова call. Что изменилось с прошлого
// снимка, сделал не он: вызов этого же разговора, о конце которого клиент не
// сказал, или кто-то вне вызовов. big — папка переросла пределы: вызов
// начинается без её снимка.
func (s *Store) beforeRoot(p *root, call *openCall) (big *tooBig, err error) {
	old, err := p.load(0)
	if err != nil {
		return nil, err
	}
	cur, big, err := s.see(p.path, old)
	if err != nil || cur == nil {
		return big, err
	}
	var errs []error
	if old != nil {
		// since — до записанного здесь за незаконченными вызовами: «вне вызовов»
		// его не повторяет.
		since, err := s.lastChange()
		errs = append(errs, err)
		calls, err := s.calls()
		errs = append(errs, err)
		// Кончившиеся — с последнего: что менялось, пока шли несколько, скорее
		// сделал начавшийся позже.
		running := false
		for _, o := range slices.Backward(calls) {
			if o.Root != p.path || o.Snap == 0 {
				continue
			}
			if !over(o, call, s.now()) {
				running = true
				continue
			}
			errs = append(errs, s.settle(p, o, cur))
		}
		// Идёт рядом другой вызов — что изменилось, скажет его After.
		if !running {
			change := Change{Began: old.taken, Ended: s.now().UTC(), Outside: true, Call: Call{Cwd: p.path}}
			errs = append(errs, s.record(&change, []Group{{Root: p.path, Files: diff(old, cur)}}, since))
		}
	}
	if big != nil {
		return big, errors.Join(errs...)
	}
	if call.Snap, err = p.store(cur, old, s.usedSnaps(p.path, "")); err == nil {
		// Ещё под замком папки: вызов, начавшийся следом, увидит, что снимок
		// нужен, и не уберёт его.
		err = s.saveCall(call)
	}
	return nil, errors.Join(append(errs, err)...)
}

// see — папка root сейчас. Переросла пределы (команда распаковала архив) — big и
// то, что видно без копий: какие файлы снимка last целы, а каких нет; без него
// не видно ничего, и cur — nil.
func (s *Store) see(root string, last *index) (cur *index, big *tooBig, err error) {
	cur, err = s.scan(root, last)
	if !errors.As(err, &big) {
		return cur, nil, err
	}
	if last == nil {
		return nil, big, nil
	}
	cur, err = s.look(root, last)
	return cur, big, err
}

// over — вызов o кончился, хотя клиент об этом не сказал: в том же разговоре
// идёт уже другой вопрос, или прошло полдня.
func over(o openCall, now *openCall, at time.Time) bool {
	if at.Sub(o.Began) > callMax {
		return true
	}
	return o.Client == now.Client && o.Session != "" && o.Session == now.Session && o.Turn != now.Turn
}

// After — вызов id кончился. Возвращает, что он сделал с файлами; nil — ничего
// или о вызове не известно (Before не было: команда только читала).
func (s *Store) After(callID string) (*Change, error) {
	release, err := s.lockAll(false)
	if err != nil {
		return nil, err
	}
	defer release()
	path := s.path("calls", id(callID)+".json")
	var o openCall
	if err := readJSON(path, &o); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	return s.finish(&o, false)
}

// finish — вызов o кончился: что он сделал, записывается за ним. unfinished —
// клиент об этом не сказал.
func (s *Store) finish(o *openCall, unfinished bool) (*Change, error) {
	var errs []error
	var groups []Group
	if o.Snap != 0 {
		g, err := s.afterRoot(o)
		errs = append(errs, err)
		groups = append(groups, g...)
	}
	named, err := s.namedNow(o)
	errs = append(errs, err)
	groups = append(groups, named...)
	change := Change{Call: o.Call, Began: o.Began, Ended: s.now().UTC(), Unfinished: unfinished, Partial: o.Partial}
	errs = append(errs, s.record(&change, groups, o.Last), os.Remove(s.path("calls", id(o.ID)+".json")))
	if change.N == 0 {
		return nil, errors.Join(errs...)
	}
	return &change, errors.Join(errs...)
}

// afterRoot — что изменилось в папке проекта вызова o; снимок после него — новый
// последний.
func (s *Store) afterRoot(o *openCall) ([]Group, error) {
	p, err := s.openRoot(o.Root)
	if err != nil {
		return nil, err
	}
	defer p.close()
	old, err := p.load(o.Snap)
	if err != nil {
		return nil, err
	}
	last, err := p.load(0)
	if err != nil {
		return nil, err
	}
	switch {
	case old == nil && last == nil:
		return nil, nil
	case old == nil:
		old = last // снимок вызова пропал: что изменилось с последнего
	case last == nil:
		last = old
	}
	cur, big, err := s.see(p.path, last)
	if err != nil {
		return nil, err
	}
	if big != nil {
		err = p.markBig(big.why, s.now())
	} else {
		_, err = p.store(cur, last, s.usedSnaps(p.path, o.ID))
	}
	return []Group{{Root: p.path, Files: diff(old, cur)}}, err
}

// namedNow — что изменилось в путях, снятых отдельно, и поправка снимка папки
// проекта: правку файла инструментом он иначе счёл бы сделанной вне вызовов.
func (s *Store) namedNow(o *openCall) ([]Group, error) {
	var groups []Group
	var errs []error
	for _, n := range o.Named {
		old, err := decodeIndex(n.Index)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		cur, err := s.scanNames(s.namedBudget(), n.Root, n.Names, old)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		files := diff(old, cur)
		if len(files) == 0 {
			continue
		}
		groups = append(groups, Group{Root: n.Root, Files: files})
		if o.Command == "" {
			errs = append(errs, s.patchRoots([]string{o.Cwd, n.Root}, n.Root, old, cur))
		}
	}
	return groups, errors.Join(errs...)
}

// settle — вызов o кончился без слова клиента: что изменилось с его снимка до
// снимка cur, записывается за ним. Под замком папки p.
func (s *Store) settle(p *root, o openCall, cur *index) error {
	old, err := p.load(o.Snap)
	if err != nil {
		return err
	}
	var groups []Group
	if old != nil {
		groups = []Group{{Root: p.path, Files: diff(old, cur)}}
	}
	named, err := s.namedNow(&o)
	groups = append(groups, named...)
	change := Change{Call: o.Call, Began: o.Began, Ended: s.now().UTC(), Unfinished: true, Partial: o.Partial}
	return errors.Join(err, s.record(&change, groups, o.Last), os.Remove(s.path("calls", id(o.ID)+".json")))
}

// Settle закрывает вызовы, о конце которых клиент не сказал: их изменения видны
// в списке и до следующей команды агента. Вызов моложе young мог ещё не
// кончиться и остаётся.
func (s *Store) Settle(young time.Duration) error {
	release, err := s.lockAll(false)
	if err != nil {
		return err
	}
	defer release()
	calls, err := s.calls()
	errs := []error{err}
	for _, o := range slices.Backward(calls) {
		if s.now().Sub(o.Began) >= young {
			_, err := s.finish(&o, true)
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// calls — вызовы, о которых пришло только Before, по времени.
func (s *Store) calls() ([]openCall, error) {
	names, err := filepath.Glob(s.path("calls", "*.json"))
	if err != nil {
		return nil, err
	}
	var out []openCall
	for _, n := range names {
		var o openCall
		if err := readJSON(n, &o); err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				continue // кончился, пока читали
			}
			// Недописанный файл: программу убили посреди записи.
			_ = os.Remove(n)
			continue
		}
		out = append(out, o)
	}
	slices.SortFunc(out, func(a, b openCall) int { return a.Began.Compare(b.Began) })
	return out, nil
}

// usedSnaps — снимки папки path, с которыми сравнят незаконченные вызовы, кроме
// вызова but. Снимок бывает и общим: папка давно не менялась, и два вызова
// начались с одного.
func (s *Store) usedSnaps(path, but string) map[int]bool {
	used := map[int]bool{}
	calls, _ := s.calls()
	for _, o := range calls {
		if o.Root == path && (but == "" || o.ID != but) {
			used[o.Snap] = true
		}
	}
	return used
}

// lastChange — номер последнего записанного изменения; 0 — их не было.
func (s *Store) lastChange() (int, error) {
	raw, err := os.ReadFile(s.path("changes", "last"))
	if errors.Is(err, fs.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(strings.TrimSpace(string(raw)))
}

func changeName(n int) string { return fmt.Sprintf("%06d.json", n) }

// record записывает изменение c с файлами groups под следующим номером; пустое
// не записывается (N остаётся 0). То, что записал за собой вызов, шедший рядом
// (номера после since), в него не идёт: иначе одно удаление числилось бы за
// двумя командами.
func (s *Store) record(c *Change, groups []Group, since int) error {
	if err := os.MkdirAll(s.path("changes"), 0o700); err != nil {
		return err
	}
	unlock, err := lockFile(s.path("changes", "lock"), true)
	if err != nil {
		return err
	}
	defer unlock()
	last, err := s.lastChange()
	if err != nil {
		return err
	}
	told := map[string]*State{} // путь → каким он стал у записанного рядом
	for n := since + 1; n <= last; n++ {
		var o Change
		if readJSON(s.path("changes", changeName(n)), &o) != nil {
			continue
		}
		for _, g := range o.Groups {
			for _, f := range g.Files {
				told[filepath.Join(g.Root, f.name())] = f.After
			}
		}
	}
	for _, g := range groups {
		files := slices.DeleteFunc(slices.Clone(g.Files), func(f FileChange) bool {
			after, ok := told[filepath.Join(g.Root, f.name())]
			return ok && sameState(after, f.After)
		})
		if len(files) > 0 {
			c.Groups = append(c.Groups, Group{Root: g.Root, Files: files})
		}
	}
	if len(c.Groups) == 0 {
		return nil
	}
	c.N = last + 1
	if err := writeJSON(s.path("changes", changeName(c.N)), c); err != nil {
		c.N = 0
		return err
	}
	if err := writeFile(s.path("changes", "last"), []byte(strconv.Itoa(c.N)+"\n")); err != nil || s.OnChange == nil {
		return err
	}
	return s.OnChange(c)
}

// Change — изменение n.
func (s *Store) Change(n int) (*Change, error) {
	var c Change
	if err := readJSON(s.path("changes", changeName(n)), &c); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("no change %d: its number is wrong, or it was cleaned out as an old one", n)
		}
		return nil, err
	}
	return &c, nil
}

// Changes — изменения, новые первыми, не больше max (0 — все).
func (s *Store) Changes(max int) ([]*Change, error) {
	names, err := filepath.Glob(s.path("changes", "[0-9]*.json"))
	if err != nil {
		return nil, err
	}
	slices.Sort(names)
	slices.Reverse(names)
	var out []*Change
	for _, n := range names {
		if max > 0 && len(out) == max {
			break
		}
		var c Change
		if readJSON(n, &c) == nil {
			out = append(out, &c)
		}
	}
	return out, nil
}

// Counts — сколько файлов стёрто, изменено и создано; git — сколько из них
// служебных файлов .git: в прочие счёты они не входят.
func (c *Change) Counts() (deleted, modified, created, git int) {
	for _, g := range c.Groups {
		for _, f := range g.Files {
			switch {
			case inGit(f.Path):
				git++
			case f.IsDir():
			case f.Op == Deleted:
				deleted++
			case f.Op == Modified:
				modified++
			default:
				created++
			}
		}
	}
	return
}

// IsDir — изменение — о папке, а не о файле. Папка, на месте которой теперь
// файл, и папка зависимостей, которой нет в копиях, — о них говорят, как о
// файле.
func (f *FileChange) IsDir() bool {
	for _, st := range []*State{f.Before, f.After} {
		if st != nil && st.Kind != Dir {
			return false
		}
	}
	return true
}

func readJSON(path string, v any) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(raw, v); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

func writeJSON(path string, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return writeFile(path, raw)
}

// writeFile пишет файл хранилища целиком или не пишет.
func writeFile(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".new-*")
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		os.Remove(f.Name())
	}
	return err
}
