package fileundo

// Снимок папки: что в ней лежит и где копии. Файл, у которого с прошлого снимка
// не изменились размер, время, номер и права, второй раз не читается: сверка
// папки в тысячи файлов — десятки миллисекунд, и команда агента её не замечает.

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// entry — файл в снимке.
type entry struct {
	kind  byte // виды ниже
	mode  fs.FileMode
	size  int64
	mtime int64  // нс
	ctime int64  // нс; 0 — система не говорит
	ino   uint64 // 0 — система не говорит
	// ref — SHA-256 содержимого, цель ссылки, имя объекта git или почему копии
	// нет.
	ref string
}

const (
	kFile   = 'f'
	kLink   = 'l'
	kDir    = 'd'
	kObject = 'o'
	kLost   = 'x'
)

// index — снимок папки: путь от неё, через «/», → файл. taken — когда снят.
type index struct {
	taken time.Time
	files map[string]entry
}

// racy — файл, изменённый не раньше чем за столько до снимка, при следующем
// перечитывается: время файла у иных систем — с точностью до двух секунд, и
// правка вслед за снимком его не меняет.
const racy = 2 * time.Second

// tooBig — папка не помещается в пределы.
type tooBig struct{ why string }

func (e *tooBig) Error() string { return e.why }

// heavy — папки, которые не копируются: их ставят или собирают заново. Папка с
// CACHEDIR.TAG — такая же, что бы ни значило её имя (bford.info/cachedir).
var heavy = map[string]bool{
	"node_modules": true, "bower_components": true, ".pnpm-store": true,
	"venv": true, ".venv": true, ".tox": true, ".nox": true, "__pycache__": true, ".mypy_cache": true, ".pytest_cache": true, ".ruff_cache": true,
	".gradle": true, ".next": true, ".nuxt": true, ".svelte-kit": true, ".turbo": true, ".parcel-cache": true, ".cache": true,
	".terraform": true, ".dart_tool": true, "Pods": true, "DerivedData": true,
}

const (
	whyHeavy   = "a folder of dependencies or a cache: it is not copied"
	whyBig     = "over the size limit of one file"
	whyUnread  = "it could not be read"
	whyDevice  = "it is on another disk"
	whyOutgrew = "the folder outgrew the limits"
)

const cacheTag = "Signature: 8a477f597d28d172789f06886806bc55"

// gitObject — неизменяемый файл git: имя говорит о содержимом. Путь — от папки
// снимка; в скобках — имя для хранилища.
var gitObject = regexp.MustCompile(`(?:^|/)\.git/(?:modules/.+/)?(?:objects/([0-9a-f]{2}/[0-9a-f]{38,62}|pack/pack-[0-9a-f]{40,64}\.(?:pack|idx|rev|bitmap|mtimes))|(lfs/objects/[0-9a-f]{2}/[0-9a-f]{2}/[0-9a-f]{64}))$`)

// objectsDir — папка объектов git.
var objectsDir = regexp.MustCompile(`(?:^|/)\.git/(?:modules/.+/)?(?:lfs/)?objects(?:/|$)`)

// inGit — служебный файл репозитория.
func inGit(p string) bool {
	return p == ".git" || strings.HasPrefix(p, ".git/") || strings.Contains(p, "/.git/") || strings.HasSuffix(p, "/.git")
}

// gitDir — папка .git, в которой лежит p: «sub/.git»; "" — p не в ней.
func gitDir(p string) string {
	if p == ".git" || strings.HasPrefix(p, ".git/") {
		return ".git"
	}
	if i := strings.Index(p+"/", "/.git/"); i >= 0 {
		return p[:i+len("/.git")]
	}
	return ""
}

// budget — сколько ещё можно: файлов, нового содержимого, времени.
type budget struct {
	files, seen int
	total       int64
	deadline    time.Time
}

func (s *Store) budget() *budget {
	return &budget{files: s.limits.Files, total: s.limits.Total, deadline: s.now().Add(s.limits.Budget)}
}

// namedBudget — то же для путей вне папки проекта, на все пути вызова.
func (s *Store) namedBudget() *budget {
	return &budget{files: s.limits.NamedFiles, total: s.limits.NamedTotal, deadline: s.now().Add(s.limits.NamedBudget)}
}

// scanner — один проход по папке.
type scanner struct {
	s    *Store
	root string
	old  *index
	out  *index
	left *budget
	dev  uint64
}

// scan — снимок папки root, с копиями нового; old — прошлый (nil — его нет).
// Папки нет — снимок пуст.
func (s *Store) scan(root string, old *index) (*index, error) {
	c := &scanner{s: s, root: root, old: old, left: s.budget(), out: &index{taken: s.now(), files: map[string]entry{}}}
	fi, err := os.Stat(root)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return c.out, nil
	case err != nil:
		return nil, err
	case !fi.IsDir():
		return c.out, nil
	}
	_, _, c.dev = statOf(fi)
	if err := c.dir(""); err != nil {
		return nil, err
	}
	return c.out, nil
}

// step считает увиденное и время.
func (c *scanner) step() error {
	b := c.left
	if b.seen++; b.seen > b.files {
		return &tooBig{fmt.Sprintf("the folder has over %d files", b.files)}
	}
	if b.seen%64 == 0 && c.s.now().After(b.deadline) {
		return &tooBig{"the folder took too long to read"}
	}
	return nil
}

// dir — содержимое папки rel.
func (c *scanner) dir(rel string) error {
	full := filepath.Join(c.root, filepath.FromSlash(rel))
	list, err := os.ReadDir(full)
	if err != nil {
		if rel == "" {
			return err
		}
		// Папку стёрли, пока её читали, или она закрыта: её файлов не видно.
		if !errors.Is(err, fs.ErrNotExist) {
			c.out.files[rel] = entry{kind: kLost, ref: whyUnread}
		} else {
			delete(c.out.files, rel)
		}
		return nil
	}
	if rel != "" && isCache(full, list) {
		c.out.files[rel] = entry{kind: kLost, ref: whyHeavy}
		return nil
	}
	for _, d := range list {
		if err := c.step(); err != nil {
			return err
		}
		if err := c.one(path.Join(rel, d.Name())); err != nil {
			return err
		}
	}
	return nil
}

func isCache(full string, list []fs.DirEntry) bool {
	if !slices.ContainsFunc(list, func(d fs.DirEntry) bool { return d.Name() == "CACHEDIR.TAG" }) {
		return false
	}
	f, err := openRead(filepath.Join(full, "CACHEDIR.TAG"))
	if err != nil {
		return false
	}
	defer f.Close()
	b := make([]byte, len(cacheTag))
	_, err = io.ReadFull(f, b)
	return err == nil && string(b) == cacheTag
}

// one — файл или папка rel со всем, что в ней.
func (c *scanner) one(rel string) error {
	full := filepath.Join(c.root, filepath.FromSlash(rel))
	fi, err := os.Lstat(full)
	if err != nil {
		return nil // стёрли, пока читали
	}
	ino, ctime, dev := statOf(fi)
	e := entry{mode: fi.Mode().Perm(), size: fi.Size(), mtime: fi.ModTime().UnixNano(), ctime: ctime, ino: ino}
	switch m := fi.Mode(); {
	case m.IsDir():
		switch {
		case full == c.s.dir: // само хранилище
			return nil
		case heavy[path.Base(rel)]:
			c.out.files[rel] = entry{kind: kLost, ref: whyHeavy}
			return nil
		case dev != c.dev:
			c.out.files[rel] = entry{kind: kLost, ref: whyDevice}
			return nil
		}
		c.out.files[rel] = entry{kind: kDir, mode: m.Perm()}
		return c.dir(rel)
	case m&fs.ModeSymlink != 0:
		target, err := os.Readlink(full)
		if err != nil {
			return nil
		}
		c.out.files[rel] = entry{kind: kLink, ref: target, mtime: e.mtime}
		return nil
	case !m.IsRegular():
		return nil // сокет, канал, устройство
	}
	var was entry
	if c.old != nil {
		was = c.old.files[rel]
	}
	if g := gitObject.FindStringSubmatch(rel); g != nil {
		e.kind, e.ref = kObject, g[1]+g[2]
		if was.kind != kObject || was.size != e.size {
			if err := c.object(full, &e); err != nil {
				return err
			}
		}
		c.out.files[rel] = e
		return nil
	}
	if c.same(was, e) {
		e.kind, e.ref = was.kind, was.ref
		c.out.files[rel] = e
		return nil
	}
	if err := c.content(full, &e); err != nil {
		return err
	}
	c.out.files[rel] = e
	return nil
}

// same — файл с прошлого снимка не менялся, и его копия (или то, что её нет)
// известна.
func (c *scanner) same(was, now entry) bool {
	if was.kind != kFile && was.kind != kLost || was.size != now.size || was.mtime != now.mtime || was.ctime != now.ctime || was.ino != now.ino {
		return false
	}
	return was.kind == kLost || now.stamp() < c.old.taken.Add(-racy).UnixNano()
}

// stamp — когда файл менялся в последний раз: время изменения сведений о нём, а
// где система его не говорит — время самого файла.
func (e *entry) stamp() int64 {
	if e.ctime != 0 {
		return e.ctime
	}
	return e.mtime
}

// content кладёт содержимое файла full в хранилище.
func (c *scanner) content(full string, e *entry) error {
	if e.size > c.s.limits.File {
		e.kind, e.ref = kLost, whyBig
		return nil
	}
	hash, n, fresh, err := c.s.save(full)
	var big *tooBig
	switch {
	case errors.As(err, &big):
		e.kind, e.ref = kLost, whyBig
		return nil
	case errors.Is(err, errStore):
		return err // хранилищу негде или нельзя писать: дальше так же
	case err != nil:
		e.kind, e.ref = kLost, whyUnread
		return nil
	}
	e.kind, e.ref, e.size = kFile, hash, n
	return c.spend(n, fresh)
}

// spend — сколько нового содержимого ещё можно.
func (c *scanner) spend(n int64, fresh bool) error {
	if !fresh {
		return nil
	}
	if c.left.total -= n; c.left.total < 0 {
		return &tooBig{"the folder has too much to copy"}
	}
	return nil
}

// object — объект git: он не меняется, и копия ему — жёсткая ссылка; на другом
// диске — копия, если он не больше обычного предела.
func (c *scanner) object(full string, e *entry) error {
	dst := c.s.objectPath(e.ref)
	if _, err := os.Lstat(dst); err == nil {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return errors.Join(errStore, err)
	}
	if err := os.Link(full, dst); err == nil || errors.Is(err, fs.ErrExist) {
		return nil
	}
	if e.size > c.s.limits.File {
		e.kind, e.ref = kLost, whyBig
		return nil
	}
	if err := copyFile(full, dst); err != nil {
		if errors.Is(err, errStore) {
			return err
		}
		e.kind, e.ref = kLost, whyUnread
		return nil
	}
	return c.spend(e.size, true)
}

// look — как теперь выглядят файлы снимка old в папке root, без копий и без
// новых файлов: папка переросла пределы, но что с сохранёнными, видно и так.
func (s *Store) look(root string, old *index) (*index, error) {
	c := &scanner{s: s, old: old}
	out := &index{taken: s.now(), files: map[string]entry{}}
	for rel, was := range old.files {
		fi, err := lstat(root, rel)
		if err != nil {
			continue
		}
		ino, ctime, _ := statOf(fi)
		now := entry{mode: fi.Mode().Perm(), size: fi.Size(), mtime: fi.ModTime().UnixNano(), ctime: ctime, ino: ino}
		switch m := fi.Mode(); {
		case m.IsDir() && was.kind == kLost && was.mtime == 0: // папка зависимостей
			out.files[rel] = was
		case m.IsDir():
			out.files[rel] = entry{kind: kDir, mode: now.mode}
		case m&fs.ModeSymlink != 0:
			if t, err := os.Readlink(filepath.Join(root, filepath.FromSlash(rel))); err == nil {
				out.files[rel] = entry{kind: kLink, ref: t, mtime: now.mtime}
			}
		case !m.IsRegular():
		case was.kind == kObject || c.same(was, now):
			out.files[rel] = was
		default:
			now.kind, now.ref = kLost, whyOutgrew
			out.files[rel] = now
		}
	}
	return out, nil
}

// scanNames — снимок имён names в папке root: файлов и папок со всем, что в них.
// Имени нет — нет и в снимке. Не поместилось в пределы left — о нём известно
// только, что оно было.
func (s *Store) scanNames(left *budget, root string, names [][]byte, old *index) (*index, error) {
	c := &scanner{s: s, root: root, old: old, left: left, out: &index{taken: s.now(), files: map[string]entry{}}}
	type found struct {
		name string
		fi   fs.FileInfo
	}
	// Сначала файлы: папка, которая займёт весь предел, их не вытеснит.
	var files, dirs []found
	for _, n := range names {
		fi, err := os.Lstat(filepath.Join(root, string(n)))
		switch {
		case errors.Is(err, fs.ErrNotExist) || isNotDir(err):
		case err != nil:
			return nil, err
		case fi.IsDir():
			dirs = append(dirs, found{filepath.ToSlash(string(n)), fi})
		default:
			files = append(files, found{filepath.ToSlash(string(n)), fi})
		}
	}
	for _, n := range append(files, dirs...) {
		var err error
		name := n.name
		_, _, c.dev = statOf(n.fi)
		if err = c.step(); err == nil {
			err = c.one(name)
		}
		var big *tooBig
		if errors.As(err, &big) {
			for p := range c.out.files {
				if p == name || strings.HasPrefix(p, name+"/") {
					delete(c.out.files, p)
				}
			}
			c.out.files[name] = entry{kind: kLost, ref: big.why}
			err = nil
		}
		if err != nil {
			return nil, err
		}
	}
	return c.out, nil
}

// snapNamed — пути paths, снятые отдельно: по папкам, в которых они лежат.
func (s *Store) snapNamed(paths []string) ([]named, error) {
	var out []named
	for _, full := range paths {
		root, name := filepath.Dir(full), filepath.Base(full)
		if full == root || within(s.dir, full) {
			continue // корень диска или само хранилище
		}
		i := slices.IndexFunc(out, func(n named) bool { return n.Root == root })
		if i < 0 {
			i, out = len(out), append(out, named{Root: root})
		}
		out[i].Names = append(out[i].Names, []byte(name))
	}
	left := s.namedBudget()
	for i := range out {
		ix, err := s.scanNames(left, out[i].Root, out[i].Names, nil)
		if err != nil {
			return out[:i], err
		}
		out[i].Index = ix.encode()
	}
	return out, nil
}

// diff — чем снимок b отличается от a: по путям. Время файла не в счёт. Объекты
// git — только когда пропал сам репозиторий: git add и gc заводят и убирают их
// тысячами, и сами по себе они никому не нужны.
func diff(a, b *index) []FileChange {
	var out []FileChange
	gone := map[string]bool{} // папки .git, которых больше нет
	for p := range a.files {
		if d := gitDir(p); d != "" && p == d+"/HEAD" {
			if _, ok := b.files[p]; !ok {
				gone[d] = true
			}
		}
	}
	// store — объект git или папка, где они лежат.
	store := func(p string, e entry) bool { return e.kind == kObject || e.kind == kDir && objectsDir.MatchString(p) }
	for p, x := range a.files {
		if store(p, x) && !gone[gitDir(p)] {
			continue
		}
		y, ok := b.files[p]
		switch {
		case !ok:
			out = append(out, change(p, Deleted, &x, nil))
		case !sameEntry(x, y):
			out = append(out, change(p, Modified, &x, &y))
		}
	}
	for p, y := range b.files {
		if _, ok := a.files[p]; !ok && !store(p, y) {
			out = append(out, change(p, Created, nil, &y))
		}
	}
	slices.SortFunc(out, func(a, b FileChange) int { return strings.Compare(a.name(), b.name()) })
	return out
}

// sameEntry — файл тот же: вид, содержимое и права. Без копии о содержимом
// судят по размеру и времени.
func sameEntry(a, b entry) bool {
	if a.kind != b.kind || a.mode != b.mode {
		return false
	}
	if a.kind == kLost {
		return a.size == b.size && a.mtime == b.mtime
	}
	return a.ref == b.ref
}

func change(p, op string, a, b *entry) FileChange {
	f := FileChange{Path: p, Op: op, Before: a.state(), After: b.state()}
	if !utf8.ValidString(p) {
		f.Path, f.Raw = strings.ToValidUTF8(p, "\uFFFD"), []byte(p)
	}
	return f
}

func (e *entry) state() *State {
	if e == nil {
		return nil
	}
	st := &State{Mode: e.mode, Size: e.size}
	if e.mtime != 0 {
		st.Time = time.Unix(0, e.mtime).UTC()
	}
	switch e.kind {
	case kFile:
		st.Kind, st.Hash = File, e.ref
	case kLink:
		st.Kind, st.Target = Link, e.ref
	case kDir:
		st.Kind = Dir
	case kObject:
		st.Kind, st.Hash = Object, e.ref
	default:
		st.Kind, st.Why = Lost, e.ref
	}
	return st
}

// sameState — состояние одно и то же; nil — файла нет.
func sameState(a, b *State) bool {
	if a == nil || b == nil {
		return a == b
	}
	if a.Kind != b.Kind || a.Mode != b.Mode {
		return false
	}
	if a.Kind == Lost {
		return a.Size == b.Size && a.Time.Equal(b.Time)
	}
	return a.Hash == b.Hash && a.Target == b.Target
}

// indexHead — первая строка файла снимка: по ней узнаётся его вид.
const indexHead = "evidencestore files 1"

// encode — снимок текстом: строка на файл, поля через табуляцию, путь —
// последним.
func (x *index) encode() []byte {
	b := make([]byte, 0, 160*len(x.files)+64)
	b = append(b, indexHead...)
	b = append(b, '\t')
	b = strconv.AppendInt(b, x.taken.UnixNano(), 10)
	b = append(b, '\n')
	for p, e := range x.files {
		b = append(b, e.kind, '\t')
		b = strconv.AppendUint(b, uint64(e.mode), 8)
		for _, v := range []int64{e.size, e.mtime, e.ctime} {
			b = append(b, '\t')
			b = strconv.AppendInt(b, v, 10)
		}
		b = append(b, '\t')
		b = strconv.AppendUint(b, e.ino, 10)
		b = append(b, '\t')
		b = append(b, escapes.Replace(e.ref)...)
		b = append(b, '\t')
		b = append(b, escapes.Replace(p)...)
		b = append(b, '\n')
	}
	return b
}

var (
	escapes   = strings.NewReplacer(`\`, `\\`, "\n", `\n`, "\t", `\t`)
	unescapes = strings.NewReplacer(`\\`, `\`, `\n`, "\n", `\t`, "\t")
)

var errIndex = errors.New("a damaged list of the folder's files")

func decodeIndex(raw []byte) (*index, error) {
	head, rest, ok := bytes.Cut(raw, []byte("\n"))
	name, at, ok2 := strings.Cut(string(head), "\t")
	taken, err := strconv.ParseInt(at, 10, 64)
	if !ok || !ok2 || err != nil || name != indexHead {
		return nil, errIndex
	}
	x := &index{taken: time.Unix(0, taken), files: make(map[string]entry, bytes.Count(rest, []byte("\n")))}
	for len(rest) > 0 {
		var line []byte
		if line, rest, ok = bytes.Cut(rest, []byte("\n")); !ok {
			return nil, errIndex // последняя строка не дописана
		}
		f := strings.SplitN(string(line), "\t", 8)
		if len(f) != 8 || len(f[0]) != 1 {
			return nil, errIndex
		}
		e := entry{kind: f[0][0], ref: unescapes.Replace(f[6])}
		mode, err := strconv.ParseUint(f[1], 8, 32)
		e.mode = fs.FileMode(mode)
		for i, v := range []*int64{&e.size, &e.mtime, &e.ctime} {
			var n int64
			var nerr error
			n, nerr = strconv.ParseInt(f[2+i], 10, 64)
			*v, err = n, errors.Join(err, nerr)
		}
		ino, ierr := strconv.ParseUint(f[5], 10, 64)
		if e.ino = ino; errors.Join(err, ierr) != nil {
			return nil, errIndex
		}
		x.files[unescapes.Replace(f[7])] = e
	}
	return x, nil
}

// validHash — имя копии: SHA-256 шестнадцатерично. Имя идёт в путь файла.
func validHash(h string) bool {
	b, err := hex.DecodeString(h)
	return err == nil && len(b) == 32 && strings.ToLower(h) == h
}
