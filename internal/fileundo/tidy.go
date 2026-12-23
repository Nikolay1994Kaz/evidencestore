package fileundo

// Чистка: копии живут, пока на них указывает изменение или снимок папки. Старые
// изменения и папки, к которым давно не возвращались, убираются, а сверх
// предела места — начиная с самых старых.

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"time"
)

// Keep — сколько хранить.
type Keep struct {
	For   time.Duration
	Bytes int64
}

// DefaultKeep — две недели и не больше 4 ГиБ.
var DefaultKeep = Keep{For: 14 * 24 * time.Hour, Bytes: 4 << 30}

// Size — что лежит в хранилище.
type Size struct {
	Changes int   // изменений, которые можно вернуть
	Folders int   // папок проектов
	Bytes   int64 // место копий; объекты git, которые есть и в самом репозитории, его не занимают
	// Big — папки, которые целиком не сохраняются, и почему.
	Big []Folder
}

// Folder — папка проекта в хранилище.
type Folder struct{ Path, Why string }

// Size — сколько хранится, ничего не меняя.
func (s *Store) Size() (Size, error) {
	if _, err := os.Lstat(s.dir); errors.Is(err, fs.ErrNotExist) {
		return Size{}, nil
	}
	release, err := s.lockAll(false)
	if err != nil {
		return Size{}, err
	}
	defer release()
	var out Size
	for _, d := range []string{"blobs", "objects"} {
		s.eachCopy(d, func(_ string, fi fs.FileInfo) {
			if links(fi) < 2 {
				out.Bytes += fi.Size()
			}
		})
	}
	names, _ := filepath.Glob(s.path("changes", "[0-9]*.json"))
	out.Changes = len(names)
	names, _ = filepath.Glob(s.path("roots", "*", "root.json"))
	for _, n := range names {
		var i rootInfo
		if readJSON(n, &i) != nil {
			continue
		}
		if out.Folders++; i.Big != "" && s.now().Sub(i.BigAt) < bigAgain {
			out.Big = append(out.Big, Folder{i.Path, i.Big})
		}
	}
	return out, nil
}

// source — то, что держит копии: изменение, снимки папки, незаконченный вызов.
type source struct {
	at     time.Time
	hashes []string // копии содержимого и, с приставкой objects/, объекты git
	files  []string // что убрать вместе с ним
	kind   string   // change, folder, call
	pinned bool     // нужен незаконченному вызову: остаётся и сверх предела места
}

// Tidy убирает лишнее и говорит, что осталось. На это время хуки ждут.
func (s *Store) Tidy(k Keep) (Size, error) {
	if _, err := os.Lstat(s.dir); errors.Is(err, fs.ErrNotExist) {
		return Size{}, nil
	}
	release, err := s.lockAll(true)
	if err != nil {
		return Size{}, err
	}
	defer release()
	sizes := map[string]int64{}
	for _, d := range []string{"blobs", "objects"} {
		s.eachCopy(d, func(name string, fi fs.FileInfo) {
			if links(fi) > 1 {
				sizes[name] = 0 // тот же файл лежит и в репозитории
			} else {
				sizes[name] = fi.Size()
			}
		})
	}
	var errs []error
	cut := s.now().Add(-k.For)
	used := map[string]bool{}
	var out Size
	for _, src := range s.sources() {
		var add int64
		for _, h := range src.hashes {
			if !used[h] {
				add += sizes[h]
			}
		}
		if src.at.Before(cut) || out.Bytes+add > k.Bytes && !src.pinned {
			for _, f := range src.files {
				errs = append(errs, os.RemoveAll(f))
			}
			continue
		}
		for _, h := range src.hashes {
			if !used[h] {
				used[h] = true
				out.Bytes += sizes[h]
			}
		}
		switch src.kind {
		case "change":
			out.Changes++
		case "folder":
			out.Folders++
		}
	}
	for name := range sizes {
		if !used[name] {
			errs = append(errs, os.Remove(s.path(filepath.FromSlash(name))))
		}
	}
	return out, errors.Join(errs...)
}

// eachCopy — копии папки dir хранилища; недописанные (программу убили посреди
// записи) — тоже: на них никто не указывает.
func (s *Store) eachCopy(dir string, each func(name string, fi fs.FileInfo)) {
	_ = filepath.WalkDir(s.path(dir), func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		fi, err := d.Info()
		if err != nil {
			return nil
		}
		rel, err := filepath.Rel(s.dir, p)
		if err == nil {
			each(filepath.ToSlash(rel), fi)
		}
		return nil
	})
}

// sources — всё, что держит копии, новое первым.
func (s *Store) sources() []source {
	var out []source
	open := map[string]time.Time{} // папка → когда начался незаконченный вызов в ней
	names, _ := filepath.Glob(s.path("calls", "*.json"))
	for _, n := range names {
		var o openCall
		src := source{kind: "call", files: []string{n}, pinned: true}
		if readJSON(n, &o) == nil {
			src.at, open[o.Root] = o.Began, o.Began
			for _, m := range o.Named {
				if x, err := decodeIndex(m.Index); err == nil {
					src.hashes = append(src.hashes, x.copies()...)
				}
			}
		}
		out = append(out, src)
	}
	names, _ = filepath.Glob(s.path("changes", "[0-9]*.json"))
	for _, n := range names {
		var c Change
		src := source{kind: "change", files: []string{n}}
		if readJSON(n, &c) == nil {
			src.at = c.Ended
			for _, g := range c.Groups {
				for _, f := range g.Files {
					for _, st := range []*State{f.Before, f.After} {
						if st != nil && st.valid() {
							src.hashes = append(src.hashes, copyName(st.Kind, st.Hash)...)
						}
					}
				}
			}
		}
		out = append(out, src)
	}
	dirs, _ := filepath.Glob(s.path("roots", "*"))
	for _, d := range dirs {
		var i rootInfo
		src := source{kind: "folder", files: []string{d}}
		if readJSON(filepath.Join(d, "root.json"), &i) == nil {
			src.at = later(later(i.At, i.BigAt), open[i.Path])
			_, src.pinned = open[i.Path]
		}
		snaps, _ := filepath.Glob(filepath.Join(d, "*.idx"))
		for _, p := range snaps {
			if raw, err := os.ReadFile(p); err == nil {
				if x, err := decodeIndex(raw); err == nil {
					src.hashes = append(src.hashes, x.copies()...)
				}
			}
		}
		out = append(out, src)
	}
	slices.SortStableFunc(out, func(a, b source) int { return b.at.Compare(a.at) })
	return out
}

func later(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

// copies — копии, на которые указывает снимок.
func (x *index) copies() []string {
	var out []string
	for _, e := range x.files {
		switch e.kind {
		case kFile:
			out = append(out, copyName(File, e.ref)...)
		case kObject:
			out = append(out, copyName(Object, e.ref)...)
		}
	}
	return out
}

func copyName(kind, hash string) []string {
	switch {
	case kind == File && len(hash) > 2:
		return []string{"blobs/" + hash[:2] + "/" + hash[2:]}
	case kind == Object:
		return []string{"objects/" + hash}
	}
	return nil
}
