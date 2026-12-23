package fileundo

// Откат: вернуть файлы, какими они были до вызова. Файл, который после вызова
// изменил кто-то ещё, не трогается без force; созданное вызовом остаётся, пока
// не попросят убрать. Перед откатом сохраняется то, что лежит на месте файлов
// сейчас: откат — тоже изменение, и его возвращают так же.

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

// Что будет с файлом (Step.Do).
const (
	// Back — вернётся, каким был.
	Back = "back"
	// Remove — создан вызовом и будет убран.
	Remove = "remove"
	// Same — и так такой, каким был.
	Same = "same"
	// Left — создан вызовом и остаётся.
	Left = "left"
	// Moved — после вызова его изменил кто-то ещё: остаётся (без force).
	Moved = "moved"
	// NoCopy — копии нет: Why.
	NoCopy = "no-copy"
	// Failed — не вышло: Why (только у Apply).
	Failed = "failed"
)

// Step — что откат сделает с одним файлом.
type Step struct {
	Root string
	FileChange
	Do  string
	Why string
}

// Options — чем откат отличается от обычного.
type Options struct {
	// Force — вернуть и файлы, которые после вызова изменил кто-то ещё.
	Force bool
	// Created — убрать файлы, которые вызов создал.
	Created bool
}

// Plan — что откат изменения n сделает сейчас: ничего не меняет.
func (s *Store) Plan(n int, o Options) (*Change, []Step, error) {
	c, err := s.Change(n)
	if err != nil {
		return nil, nil, err
	}
	steps, err := s.plan(c, o)
	return c, steps, err
}

func (s *Store) plan(c *Change, o Options) ([]Step, error) {
	// Откат отката убирает то, что откат вернул: до него этих файлов не было.
	created := o.Created || c.Undoes != 0
	var out []Step
	for _, g := range c.Groups {
		if !filepath.IsAbs(g.Root) {
			return nil, fmt.Errorf("change %d: a folder without a full path: %q", c.N, g.Root)
		}
		first := len(out)
		for _, f := range g.Files {
			if !filepath.IsLocal(filepath.FromSlash(f.name())) {
				return nil, fmt.Errorf("change %d: a file outside its folder: %q", c.N, f.Path)
			}
			st := Step{Root: g.Root, FileChange: f}
			if err := s.judge(&st, o.Force, created); err != nil {
				return nil, err
			}
			out = append(out, st)
		}
		fit(g.Root, out[first:])
		// Репозиторий — одно целое: ветка, вернувшаяся без индекса, а журнал без
		// ветки — это уже не то состояние, какое было. Изменилось хоть что-то —
		// его служебные файлы остаются как есть.
		moved := map[string]bool{}
		for _, st := range out[first:] {
			if d := gitDir(st.name()); d != "" && st.Do == Moved {
				moved[d] = true
			}
		}
		for i := first; i < len(out); i++ {
			if d := gitDir(out[i].name()); moved[d] && (out[i].Do == Back || out[i].Do == Remove) {
				out[i].Do, out[i].Why = Moved, "the repository has moved on since"
			}
		}
	}
	return out, nil
}

// fit — чему некуда вернуться: на месте папки файла теперь файл или ссылка, на
// месте его самого — папка, в которой что-то остаётся. Что уходит этим же
// откатом, не помеха. Папки в steps — раньше того, что в них.
func fit(root string, steps []Step) {
	mine, gone := map[string]*Step{}, map[string]string{}
	for i := range steps {
		st := &steps[i]
		if mine[st.name()] = st; st.Do == Remove {
			gone[strings.ToLower(st.name())] = st.name()
		}
	}
	// Команда сменила в имени только регистр, а диск его не различает (macOS,
	// Windows): созданный README.md и бывший readme.md — один файл. Он уходит, и
	// вернуть надо второй.
	for i := range steps {
		st := &steps[i]
		if as, ok := gone[strings.ToLower(st.name())]; ok && st.Do == Same && st.Op == Deleted {
			a, err1 := lstat(root, as)
			b, err2 := lstat(root, st.name())
			if err1 == nil && err2 == nil && os.SameFile(a, b) {
				st.Do = Back
			}
		}
	}
	known := map[string]bool{".": true}
	var folder func(p string) bool // на этом месте после отката папка — или можно её завести
	folder = func(p string) bool {
		yes, ok := known[p]
		if ok {
			return yes
		}
		if yes = folder(path.Dir(p)); yes {
			if st := mine[p]; st == nil || st.Do != Back || st.Before.Kind != Dir {
				fi, err := lstat(root, p)
				yes = err != nil || fi.IsDir()
			}
		}
		known[p] = yes
		return yes
	}
	for i := range steps {
		st := &steps[i]
		if st.Do != Back {
			continue
		}
		if !folder(path.Dir(st.name())) {
			st.Do, st.Why = Moved, "there is a file in place of its folder now"
			continue
		}
		if fi, err := lstat(root, st.name()); err != nil || !fi.IsDir() || st.Before.Kind == Dir {
			continue
		}
		_ = filepath.WalkDir(filepath.Join(root, filepath.FromSlash(st.name())), func(p string, _ fs.DirEntry, err error) error {
			rel, _ := filepath.Rel(root, p)
			if in := mine[filepath.ToSlash(rel)]; in == st || in != nil && in.Do == Remove && err == nil {
				return nil
			}
			st.Do, st.Why = Moved, "there is a folder in its place now"
			return fs.SkipAll
		})
	}
}

// judge решает о файле: каким он был, каким стал и какой сейчас.
func (s *Store) judge(st *Step, force, created bool) error {
	if st.Op != Created && (st.Before == nil || !st.Before.valid()) {
		return fmt.Errorf("a damaged record about %q", st.Path)
	}
	now, err := s.current(st.Root, st.name(), st.Before, st.After)
	if err != nil {
		st.Do, st.Why = NoCopy, err.Error()
		return nil
	}
	if sameState(now, st.Before) {
		st.Do = Same
		return nil
	}
	untouched := sameState(now, st.After)
	if st.Op == Created {
		switch {
		case !created:
			st.Do = Left
		case now == nil:
			st.Do = Same
		case untouched || force && now.Kind != Dir:
			st.Do = Remove
		default:
			st.Do, st.Why = Moved, "it was changed since"
		}
		return nil
	}
	if ok, why := s.kept(st.Before); !ok {
		st.Do, st.Why = NoCopy, why
		return nil
	}
	switch {
	case untouched || now == nil: // после изменения ещё и стёрт — возвращать можно: на его месте пусто
		st.Do = Back
	case now.Kind == Dir && st.Before.Kind != Dir:
		st.Do, st.Why = Moved, "there is a folder in its place now"
	case st.Before.Kind == Dir && now.Kind != Dir:
		st.Do, st.Why = Moved, "there is a file in its place now"
	case force:
		st.Do = Back
	case st.Op == Deleted:
		st.Do, st.Why = Moved, "another file is in its place now"
	default:
		st.Do, st.Why = Moved, "it was changed since"
	}
	return nil
}

// kept — копия на месте.
func (s *Store) kept(st *State) (ok bool, why string) {
	p := ""
	switch st.Kind {
	case Lost:
		return false, st.Why
	case File:
		p = s.blobPath(st.Hash)
	case Object:
		p = s.objectPath(st.Hash)
	default:
		return true, ""
	}
	if !have(p, st.Size) {
		return false, "its copy is no longer kept"
	}
	return true, ""
}

// lstat — что лежит под именем name в папке root. Папка на пути, ставшая ссылкой,
// — уже не та папка: снимок за ссылки не заходит, и откат — тоже.
func lstat(root, name string) (fs.FileInfo, error) {
	for i := range len(name) {
		if name[i] != '/' {
			continue
		}
		fi, err := os.Lstat(filepath.Join(root, filepath.FromSlash(name[:i])))
		if err != nil {
			return nil, err
		}
		if !fi.IsDir() {
			return nil, fs.ErrNotExist
		}
	}
	return os.Lstat(filepath.Join(root, filepath.FromSlash(name)))
}

// current — какой файл сейчас; nil — его нет. Содержимое читается, только если
// размер такой же, как у одного из ожидаемых состояний: другой файл и так
// другой.
func (s *Store) current(root, name string, want ...*State) (*State, error) {
	full := filepath.Join(root, filepath.FromSlash(name))
	fi, err := lstat(root, name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	st := &State{Mode: fi.Mode().Perm(), Size: fi.Size(), Time: fi.ModTime().UTC()}
	switch m := fi.Mode(); {
	case m.IsDir():
		for _, w := range want {
			if w != nil && w.Kind == Lost && w.Time.IsZero() {
				return w, nil // папка зависимостей: какой была, неизвестно, но она на месте
			}
		}
		return &State{Kind: Dir, Mode: m.Perm()}, nil
	case m&fs.ModeSymlink != 0:
		t, err := os.Readlink(full)
		return &State{Kind: Link, Target: t}, err
	case !m.IsRegular():
		return &State{Kind: Lost, Why: "it is not a regular file"}, nil
	}
	st.Kind, st.Why = Lost, "it is another file"
	for _, w := range want {
		switch {
		case w == nil:
		case w.Kind == Lost && w.Size == st.Size && w.Time.Equal(st.Time) && w.Mode == st.Mode:
			return w, nil
		case w.Kind == Object && w.Size == st.Size:
			st.Kind, st.Hash, st.Why = Object, w.Hash, ""
			return st, nil
		case w.Kind == File && w.Size == st.Size && st.Kind != File:
			h, err := hashOf(full)
			if err != nil {
				return nil, err
			}
			if st.Kind, st.Hash, st.Why = File, h, ""; sameState(st, w) {
				return st, nil // хотя бы каким он стал, и не было известно
			}
		}
	}
	return st, nil
}

func hashOf(full string) (string, error) {
	f, err := openRead(full)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Apply откатывает изменение n: решает о каждом файле заново (между показом
// плана и согласием проходит время) и возвращает сделанное. undo — запись об
// откате; nil — менять было нечего.
func (s *Store) Apply(n int, o Options) (steps []Step, undo *Change, err error) {
	release, err := s.lockAll(false)
	if err != nil {
		return nil, nil, err
	}
	defer release()
	c, err := s.Change(n)
	if err != nil {
		return nil, nil, err
	}
	if steps, err = s.plan(c, o); err != nil {
		return nil, nil, err
	}
	since, err := s.lastChange()
	if err != nil {
		return nil, nil, err
	}
	began := s.now().UTC()
	// Что лежит на месте файлов сейчас — в хранилище: без этого откат не
	// вернуть, и начинать его нельзя.
	before := map[string]*index{}
	// names — что откат меняет: сами файлы и папки для них, которых сейчас нет.
	names := map[string]map[string]bool{}
	touched := func(st Step) bool { return st.Do == Back || st.Do == Remove }
	for _, st := range steps {
		if !touched(st) {
			continue
		}
		if before[st.Root] == nil {
			before[st.Root], names[st.Root] = &index{taken: s.now(), files: map[string]entry{}}, map[string]bool{}
		}
		for name := st.name(); name != "." && !names[st.Root][name]; name = path.Dir(name) {
			if name != st.name() {
				if _, err := lstat(st.Root, name); err == nil {
					break
				}
			}
			names[st.Root][name] = true
			one, err := s.scanNamedIn(st.Root, name)
			if err != nil {
				return nil, nil, err
			}
			maps.Copy(before[st.Root].files, one.files)
		}
	}
	for _, r := range roots(steps) {
		s.applyRoot(r, steps, touched)
	}
	undo = &Change{Call: Call{Tool: "undo", Cwd: c.Cwd}, Began: began, Ended: s.now().UTC(), Undoes: n}
	var groups []Group
	for _, r := range roots(steps) {
		if before[r] == nil {
			continue
		}
		after := &index{taken: s.now(), files: map[string]entry{}}
		for name := range names[r] {
			one, err := s.scanNamedIn(r, name)
			if err != nil {
				return steps, nil, err
			}
			maps.Copy(after.files, one.files)
		}
		groups = append(groups, Group{Root: r, Files: diff(before[r], after)})
		if err := s.patchRoots([]string{c.Cwd, r}, r, before[r], after); err != nil {
			return steps, nil, err
		}
	}
	if err := s.record(undo, groups, since); err != nil {
		return steps, nil, err
	}
	if undo.N == 0 {
		undo = nil
	}
	return steps, undo, nil
}

// scanNamedIn — снимок одного файла отката: папка — без содержимого.
func (s *Store) scanNamedIn(root, name string) (*index, error) {
	out := &index{taken: s.now(), files: map[string]entry{}}
	fi, err := lstat(root, name)
	if errors.Is(err, fs.ErrNotExist) {
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	if fi.IsDir() {
		out.files[name] = entry{kind: kDir, mode: fi.Mode().Perm()}
		return out, nil
	}
	c := &scanner{s: s, root: root, left: &budget{files: 1, total: 1 << 62}, out: out}
	return out, c.one(name)
}

func roots(steps []Step) []string {
	var out []string
	for _, st := range steps {
		if !slices.Contains(out, st.Root) {
			out = append(out, st.Root)
		}
	}
	return out
}

// applyRoot возвращает файлы одной папки. Пишет через os.Root: ссылка,
// оказавшаяся на пути, за её пределы не выведет. Отказ с одним файлом другим не
// мешает.
func (s *Store) applyRoot(dir string, steps []Step, touched func(Step) bool) {
	var mine []*Step
	for i := range steps {
		if steps[i].Root == dir && touched(steps[i]) {
			mine = append(mine, &steps[i])
		}
	}
	if len(mine) == 0 {
		return
	}
	fail := func(st *Step, err error) {
		if err != nil {
			st.Do, st.Why = Failed, err.Error()
		}
	}
	err := os.MkdirAll(dir, 0o755) // стёрта и сама папка проекта
	var r *os.Root
	if err == nil {
		r, err = os.OpenRoot(dir)
	}
	if err != nil {
		for _, st := range mine {
			fail(st, err)
		}
		return
	}
	defer r.Close()
	// Сначала убирается созданное — снизу вверх, и папка — только пустая. Потом
	// возвращаются папки — сверху вниз и открытыми для записи; их настоящие права
	// — в конце.
	slices.SortStableFunc(mine, func(a, b *Step) int { return strings.Compare(a.name(), b.name()) })
	for _, st := range slices.Backward(mine) {
		if st.Do == Remove {
			err := r.Remove(filepath.FromSlash(st.name()))
			if errors.Is(err, fs.ErrNotExist) {
				err = nil
			}
			if err != nil && st.After != nil && st.After.Kind == Dir {
				st.Do, st.Why = Left, "the folder is not empty"
				continue
			}
			fail(st, err)
		}
	}
	for _, st := range mine {
		if st.Do == Back {
			fail(st, clear(r, st))
		}
	}
	for _, st := range mine {
		if st.Do == Back && st.Before.Kind != Dir {
			fail(st, s.putBack(r, st))
		}
	}
	for _, st := range slices.Backward(mine) {
		if st.Do == Back && st.Before.Kind == Dir {
			fail(st, r.Chmod(filepath.FromSlash(st.name()), st.Before.Mode))
		}
	}
}

// clear готовит место: папка вместо файла убирается (пустая), файл или ссылка
// вместо папки — тоже, и папка заводится. Что лежало, уже в хранилище.
func clear(r *os.Root, st *Step) error {
	name, dir := filepath.FromSlash(st.name()), st.Before.Kind == Dir
	fi, err := r.Lstat(name)
	if err == nil && fi.IsDir() != dir {
		if err := r.Remove(name); err != nil {
			return err
		}
	}
	if !dir {
		return nil
	}
	if err := r.MkdirAll(name, 0o700|st.Before.Mode); err != nil {
		return err
	}
	return r.Chmod(name, 0o700|st.Before.Mode)
}

// putBack возвращает файл или ссылку на место: целиком через временный рядом.
func (s *Store) putBack(r *os.Root, st *Step) error {
	name := filepath.FromSlash(st.name())
	if d := path.Dir(st.name()); d != "." {
		if err := r.MkdirAll(filepath.FromSlash(d), 0o755); err != nil {
			return err
		}
	}
	tmp := filepath.Join(filepath.Dir(name), fmt.Sprintf(".esme-%d-%s", os.Getpid(), id(st.name())[:8]))
	defer r.Remove(tmp)
	if st.Before.Kind == Link {
		if err := r.Symlink(st.Before.Target, tmp); err != nil {
			return err
		}
		return r.Rename(tmp, name)
	}
	src := s.objectPath(st.Before.Hash)
	if st.Before.Kind == File {
		src = s.blobPath(st.Before.Hash)
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := r.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	h := sha256.New()
	_, err = io.Copy(io.MultiWriter(out, h), in)
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if st.Before.Kind == File && hex.EncodeToString(h.Sum(nil)) != st.Before.Hash {
		return errors.New("its copy in the store is damaged")
	}
	if err := r.Chmod(tmp, st.Before.Mode); err != nil {
		return err
	}
	if !st.Before.Time.IsZero() {
		if err := r.Chtimes(tmp, st.Before.Time, st.Before.Time); err != nil {
			return err
		}
	}
	return r.Rename(tmp, name)
}
