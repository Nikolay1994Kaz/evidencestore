package main

// Файлы, которые программа пишет от администратора (P-864, P-869, P-870).
//
// В профиле человека (~/.codex) хозяин — он сам: он может заранее положить
// туда ссылку на чужой файл или папку, а программа идёт от root или от
// администратора. Поэтому профиль открывается как os.Root: ссылка, которая
// ведёт из профиля, — отказ, а не запись туда; .codex и файлы в ней — только
// настоящие (не ссылки), прежний файл читается, только если он обычный и
// принадлежит владельцу профиля (machine.Readable).
//
// Новый файл пишется рядом и сразу с правами 0600, получает владельца и
// права (machine.Give, machine.ForOwner), сбрасывается на диск и
// переименованием встаёт на место прежнего. Файл с токеном не бывает
// открытым всем ни на миг, а тот, кто держал прежний файл открытым, нового
// содержимого через него не прочтёт: это другой файл.

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
)

// maxProfileFile — больше прежний config.toml не читается: файл в профиле —
// во власти человека, а программа держит его в памяти.
const maxProfileFile = 4 << 20

// owner — владелец профиля, которому отдаются его файлы: на Linux — uid и
// gid его папки; на Windows файлы профиля и так его (права папки), known —
// false.
type owner struct {
	uid, gid int
	known    bool
}

// writeAtomic пишет файл name в папке dir целиком: новый файл рядом
// (O_EXCL, 0600), запись, prepare (владелец и права), сброс на диск и
// переименование поверх прежнего. Не вышло — прежний файл как был, нового
// рядом не остаётся.
func writeAtomic(dir *os.Root, name string, data []byte, prepare func(*os.File) error) error {
	var f *os.File
	var tmp string
	for i := 0; ; i++ {
		var b [8]byte
		if _, err := rand.Read(b[:]); err != nil {
			return err
		}
		// С точки и без расширения: программы, которые читают папку
		// (managed-settings.d — файлы *.json), полузаписанный файл не берут.
		tmp = "." + name + ".essetup-" + hex.EncodeToString(b[:])
		var err error
		if f, err = dir.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600); err == nil {
			break
		}
		if !errors.Is(err, fs.ErrExist) || i == 9 {
			return err
		}
	}
	_, err := f.Write(data)
	if err == nil {
		err = prepare(f)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = dir.Rename(tmp, name)
	}
	if err != nil {
		dir.Remove(tmp)
	}
	return err
}

// plainDir — name в dir — настоящая папка, а не ссылка (на Windows — и не
// точка соединения): только в такую программа пишет.
func plainDir(dir *os.Root, name, shown string) error {
	fi, err := dir.Lstat(name)
	if err != nil {
		return err
	}
	if fi.Mode().Type() != fs.ModeDir {
		return fmt.Errorf("%s is a link or not a folder: the settings are written only into a folder of the profile itself", shown)
	}
	return nil
}

// readOwn — прежний текст файла name в dir; had — был ли файл. Файл — только
// обычный (не ссылка, не канал, не устройство), не больше maxProfileFile и
// такой, какой владелец профиля и сам мог бы прочесть (machine.Readable):
// чужой файл, подложенный жёсткой ссылкой, не читается и в копию не идёт.
func readOwn(dir *os.Root, name, shown string, m machine, own owner) (text string, had bool, err error) {
	fi, err := dir.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	if !fi.Mode().IsRegular() {
		return "", false, fmt.Errorf("%s is a link or not a plain file: the settings are not written through it, make it a plain file", shown)
	}
	// O_NONBLOCK: канал, подставленный между проверкой и открытием, не
	// повесит программу.
	f, err := dir.OpenFile(name, os.O_RDONLY|openNonblock, 0)
	if err != nil {
		return "", false, err
	}
	defer f.Close()
	got, err := f.Stat()
	if err != nil {
		return "", false, err
	}
	switch {
	case !got.Mode().IsRegular() || !os.SameFile(fi, got):
		return "", false, fmt.Errorf("%s changed while it was read: run the program again", shown)
	case !m.Readable(got, own):
		return "", false, fmt.Errorf("%s does not belong to the owner of the profile: it is not read and not changed (give it to the owner, or take it away)", shown)
	case got.Size() > maxProfileFile:
		return "", false, fmt.Errorf("%s is larger than %d bytes: it is not a settings file of Codex", shown, maxProfileFile)
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxProfileFile+1))
	if err != nil {
		return "", false, err
	}
	if len(raw) > maxProfileFile {
		return "", false, fmt.Errorf("%s is larger than %d bytes: it is not a settings file of Codex", shown, maxProfileFile)
	}
	return string(raw), true, nil
}

// editCodex меняет ~/.codex/config.toml профиля o.userHome: edit получает
// прежний текст (had — был ли файл) и отдаёт новый; change == false — файл не
// трогается. keep — прежний файл остаётся рядом, в config.toml.bak. Папку
// .codex, которой не было, программа заводит и отдаёт владельцу.
func editCodex(o *options, m machine, own owner, keep bool, edit func(old string, had bool) (string, bool)) (changed bool, err error) {
	home, err := os.OpenRoot(o.userHome)
	if err != nil {
		return false, fmt.Errorf("the profile %s: %w", o.userHome, err)
	}
	defer home.Close()
	path := codexFile(o)
	folder := filepath.Dir(path)
	made := false
	if err := home.Mkdir(".codex", 0o700); err == nil {
		made = true
	} else if !errors.Is(err, fs.ErrExist) {
		return false, err
	}
	if err := plainDir(home, ".codex", folder); err != nil {
		return false, err
	}
	dir, err := home.OpenRoot(".codex")
	if err != nil {
		return false, err
	}
	defer dir.Close()
	if made {
		f, err := dir.Open(".")
		if err != nil {
			return false, err
		}
		err = m.Give(f, folder, own, 0o700)
		f.Close()
		if err != nil {
			return false, err
		}
	}
	old, had, err := readOwn(dir, "config.toml", path, m, own)
	if err != nil {
		return false, err
	}
	text, change := edit(old, had)
	if !change {
		return false, nil
	}
	give := func(name string) func(*os.File) error {
		return func(f *os.File) error { return m.Give(f, name, own, 0o600) }
	}
	if had && keep {
		// Прежний файл остаётся рядом: в нём мог быть свой поставщик.
		if err := writeAtomic(dir, "config.toml.bak", []byte(old), give(path+".bak")); err != nil {
			return false, err
		}
	}
	if err := writeAtomic(dir, "config.toml", []byte(text), give(path)); err != nil {
		return false, err
	}
	return true, nil
}

// writeClaude — файл управляемых настроек Claude Code: папка — у
// администратора, файл читает только владелец профиля (machine.ForOwner).
func writeClaude(path string, data []byte, m machine, own owner) error {
	folder := filepath.Dir(path)
	if err := os.MkdirAll(folder, 0o755); err != nil {
		return err
	}
	dir, err := os.OpenRoot(folder)
	if err != nil {
		return err
	}
	defer dir.Close()
	return writeAtomic(dir, filepath.Base(path), data, func(f *os.File) error { return m.ForOwner(f, path, own) })
}
