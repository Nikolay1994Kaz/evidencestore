package fileundo

// Копии содержимого и снимки папок проекта на диске.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// errStore — отказало само хранилище (диск полон, нет прав), а не файл
// человека.
var errStore = errors.New("the store of copies cannot be written")

// inMemory — файл не больше этого читается целиком: хэш известен до записи, и
// копия, которая уже есть, не пишется.
const inMemory = 4 << 20

func (s *Store) blobPath(hash string) string { return s.path("blobs", hash[:2], hash[2:]) }

// objectPath — копия объекта git: имя — его путь в .git/objects.
func (s *Store) objectPath(name string) string { return s.path("objects", filepath.FromSlash(name)) }

// save кладёт содержимое файла full в хранилище: его SHA-256, размер и была ли
// запись (fresh — такой копии ещё не было).
func (s *Store) save(full string) (hash string, n int64, fresh bool, err error) {
	f, err := openRead(full)
	if err != nil {
		return "", 0, false, err
	}
	defer f.Close()
	head := make([]byte, 0, 64<<10)
	buf := bytes.NewBuffer(head)
	if n, err = io.Copy(buf, io.LimitReader(f, inMemory+1)); err != nil {
		return "", 0, false, err
	}
	if n <= inMemory {
		sum := sha256.Sum256(buf.Bytes())
		hash = hex.EncodeToString(sum[:])
		fresh, err = s.put(hash, bytes.NewReader(buf.Bytes()))
		return hash, n, fresh, err
	}
	// Большой — во временный файл, хэш по ходу.
	dir := s.path("blobs")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", 0, false, errors.Join(errStore, err)
	}
	tmp, err := os.CreateTemp(dir, ".new-*")
	if err != nil {
		return "", 0, false, errors.Join(errStore, err)
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	h := sha256.New()
	w := &storeWriter{w: io.MultiWriter(tmp, h)}
	n, err = io.Copy(w, io.MultiReader(buf, io.LimitReader(f, s.limits.File+1-inMemory-1)))
	switch {
	case err != nil:
		return "", 0, false, err
	case n > s.limits.File:
		return "", n, false, &tooBig{whyBig} // вырос, пока читали
	}
	hash = hex.EncodeToString(h.Sum(nil))
	dst := s.blobPath(hash)
	if have(dst, n) {
		return hash, n, false, nil
	}
	if err := errors.Join(tmp.Close(), os.MkdirAll(filepath.Dir(dst), 0o700)); err != nil {
		return "", 0, false, errors.Join(errStore, err)
	}
	if err := os.Rename(tmp.Name(), dst); err != nil {
		return "", 0, false, errors.Join(errStore, err)
	}
	return hash, n, true, nil
}

// storeWriter отличает отказ записи в хранилище от отказа чтения файла.
type storeWriter struct{ w io.Writer }

func (w *storeWriter) Write(p []byte) (int, error) {
	n, err := w.w.Write(p)
	if err != nil {
		err = errors.Join(errStore, err)
	}
	return n, err
}

// have — копия в хранилище есть, и она целая: недописанная — другого размера.
func have(dst string, n int64) bool {
	fi, err := os.Lstat(dst)
	return err == nil && fi.Mode().IsRegular() && fi.Size() == n
}

// put пишет копию hash, если её ещё нет.
func (s *Store) put(hash string, r *bytes.Reader) (fresh bool, err error) {
	dst := s.blobPath(hash)
	if have(dst, r.Size()) {
		return false, nil
	}
	data, _ := io.ReadAll(r)
	if err := writeFile(dst, data); err != nil {
		return false, errors.Join(errStore, err)
	}
	return true, nil
}

// copyFile — копия файла src на месте dst.
func copyFile(src, dst string) error {
	f, err := openRead(src)
	if err != nil {
		return err
	}
	defer f.Close()
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".new-*")
	if err != nil {
		return errors.Join(errStore, err)
	}
	defer os.Remove(tmp.Name())
	_, err = io.Copy(&storeWriter{tmp}, f)
	if cerr := tmp.Close(); err == nil && cerr != nil {
		err = errors.Join(errStore, cerr)
	}
	if err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), dst); err != nil {
		return errors.Join(errStore, err)
	}
	return nil
}

// root — папка проекта в хранилище, под замком.
type root struct {
	s      *Store
	path   string // сама папка
	dir    string // её место в хранилище
	unlock func()
}

// openRoot берёт папку проекта path под замок: снимок её — один за раз.
func (s *Store) openRoot(path string) (*root, error) {
	p := &root{s: s, path: path, dir: s.path("roots", id(path))}
	if err := os.MkdirAll(p.dir, 0o700); err != nil {
		return nil, errors.Join(errStore, err)
	}
	unlock, err := lockFile(filepath.Join(p.dir, "lock"), true)
	if err != nil {
		return nil, err
	}
	p.unlock = unlock
	return p, nil
}

func (p *root) close() { p.unlock() }

// rootInfo — что известно о папке проекта, кроме снимков.
type rootInfo struct {
	Path string `json:"path"`
	// Last — номер последнего снимка; At — когда он снят.
	Last int       `json:"last"`
	At   time.Time `json:"at"`
	// Big — почему папка не сохраняется целиком, и с какого времени.
	Big   string    `json:"big,omitempty"`
	BigAt time.Time `json:"big_at,omitzero"`
}

func (p *root) info() rootInfo {
	var i rootInfo
	if readJSON(filepath.Join(p.dir, "root.json"), &i) != nil {
		return rootInfo{Path: p.path}
	}
	return i
}

func (p *root) setInfo(i rootInfo) error {
	i.Path = p.path
	return writeJSON(filepath.Join(p.dir, "root.json"), i)
}

// big — почему папка не сохраняется целиком; "" — сохраняется (или пора
// попробовать снова).
func (p *root) big(now time.Time) string {
	if i := p.info(); i.Big != "" && now.Sub(i.BigAt) < bigAgain {
		return i.Big
	}
	return ""
}

func (p *root) markBig(why string, now time.Time) error {
	i := p.info()
	i.Big, i.BigAt = why, now
	return p.setInfo(i)
}

func (p *root) snapPath(n int) string { return filepath.Join(p.dir, strconv.Itoa(n)+".idx") }

// load — снимок n; 0 — последний. nil — такого нет (или файл повреждён: тогда
// папка снимается заново).
func (p *root) load(n int) (*index, error) {
	if n == 0 {
		if n = p.info().Last; n == 0 {
			return nil, nil
		}
	}
	raw, err := os.ReadFile(p.snapPath(n))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	x, err := decodeIndex(raw)
	if err != nil {
		return nil, nil
	}
	return x, nil
}

// store записывает снимок cur последним и называет его номер. Прежние снимки,
// кроме нужных незаконченным вызовам (used), убираются. Снимок пишется и тогда,
// когда в папке ничего не изменилось: с новым временем файлы, правленные перед
// прошлым снимком, больше не перечитываются.
func (p *root) store(cur, old *index, used map[int]bool) (int, error) {
	i := p.info()
	same := old != nil && i.Last != 0 && !fresher(cur, old)
	if same {
		if _, err := os.Lstat(p.snapPath(i.Last)); err == nil {
			return i.Last, nil
		}
	}
	n := i.Last + 1
	if err := writeFile(p.snapPath(n), cur.encode()); err != nil {
		return 0, errors.Join(errStore, err)
	}
	last := i.Last
	i.Last, i.At, i.Big, i.BigAt = n, cur.taken.UTC(), "", time.Time{}
	if err := p.setInfo(i); err != nil {
		return 0, errors.Join(errStore, err)
	}
	names, _ := filepath.Glob(filepath.Join(p.dir, "*.idx"))
	for _, name := range names {
		k, err := strconv.Atoi(strings.TrimSuffix(filepath.Base(name), ".idx"))
		if err == nil && k <= last && !used[k] {
			_ = os.Remove(name)
		}
	}
	return n, nil
}

// fresher — снимок cur стоит записать вместо old: в папке что-то изменилось,
// или у old есть файлы, которые из-за его времени перечитывались бы каждый раз.
func fresher(cur, old *index) bool {
	if len(cur.files) != len(old.files) {
		return true
	}
	line := old.taken.Add(-racy).UnixNano()
	for p, e := range cur.files {
		o, ok := old.files[p]
		if !ok || o != e || e.kind == kFile && e.stamp() >= line {
			return true
		}
	}
	return false
}

// patchRoots вносит в последние снимки папок проектов то, что инструмент правки
// (или откат) сделал с файлами папки dir: иначе следующий снимок счёл бы это
// сделанным вне вызовов. at — где идёт работа: проект файла — по ним.
func (s *Store) patchRoots(at []string, dir string, old, cur *index) error {
	var errs []error
	done := map[string]bool{}
	for _, d := range at {
		if top, why := s.rootOf(d); why == "" && !done[top] && within(top, dir) {
			done[top] = true
			errs = append(errs, s.patchRoot(top, dir, old, cur))
		}
	}
	return errors.Join(errs...)
}

func (s *Store) patchRoot(top, dir string, old, cur *index) error {
	if _, err := os.Lstat(s.path("roots", id(top), "root.json")); err != nil {
		return nil // папка ещё не снималась
	}
	p, err := s.openRoot(top)
	if err != nil {
		return err
	}
	defer p.close()
	last, err := p.load(0)
	if err != nil || last == nil {
		return err
	}
	rel, err := filepath.Rel(top, dir)
	if err != nil {
		return err
	}
	next := &index{taken: last.taken, files: last.files}
	at := func(name string) string {
		if rel == "." {
			return name
		}
		return filepath.ToSlash(rel) + "/" + name
	}
	for name := range old.files {
		delete(next.files, at(name))
	}
	for name, e := range cur.files {
		next.files[at(name)] = e
	}
	// Папки, заведённые для нового файла.
	for d := filepath.ToSlash(rel); d != "." && d != "/" && d != ""; d = pathDir(d) {
		if _, ok := next.files[d]; ok {
			break
		}
		if fi, err := os.Lstat(filepath.Join(top, filepath.FromSlash(d))); err == nil && fi.IsDir() {
			next.files[d] = entry{kind: kDir, mode: fi.Mode().Perm()}
		}
	}
	i := p.info()
	n := i.Last + 1
	if err := writeFile(p.snapPath(n), next.encode()); err != nil {
		return err
	}
	prev := i.Last
	i.Last = n
	if err := p.setInfo(i); err != nil {
		return err
	}
	if !s.usedSnaps(top, "")[prev] {
		_ = os.Remove(p.snapPath(prev))
	}
	return nil
}

func pathDir(p string) string {
	if i := strings.LastIndexByte(p, '/'); i >= 0 {
		return p[:i]
	}
	return "."
}

// lockAll — замок всего хранилища: общий — у хуков, свой (alone) — у чистки.
func (s *Store) lockAll(alone bool) (func(), error) {
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return nil, errors.Join(errStore, err)
	}
	return lockFile(s.path("lock"), alone)
}

// lockFile берёт замок файла path (заводит его) и ждёт, пока он занят; alone —
// один, иначе вместе с другими такими же.
func lockFile(path string, alone bool) (func(), error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, errors.Join(errStore, err)
	}
	if err := flock(f, alone); err != nil {
		f.Close()
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return func() { f.Close() }, nil
}

// valid — состояние из записи: имя копии идёт в путь, и чужого там быть не
// должно.
func (st *State) valid() bool {
	switch st.Kind {
	case File:
		return validHash(st.Hash)
	case Object:
		return gitObject.MatchString(".git/objects/"+st.Hash) || gitObject.MatchString(".git/"+st.Hash)
	}
	return true
}
