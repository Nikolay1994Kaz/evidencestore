package main

// Файлы, которые программа пишет от администратора (P-864, P-869, P-870).
//
// В профиле человека (~/.codex) хозяин — он сам: он может заранее положить
// туда ссылку на чужой файл или папку, а программа идёт от root или от
// администратора. Поэтому профиль открывается как os.Root: ссылка, которая
// ведёт из профиля, — отказ, а не запись туда. .codex — папка владельца
// профиля (в том числе по ссылке внутри профиля, как у dotfiles) или пустая
// папка администратора, которую программа отдаёт владельцу; файлы в ней —
// только настоящие (не ссылки), прежний файл читается, только если он
// обычный и принадлежит владельцу профиля (machine.Readable).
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

// beforeOpen (только тесты) зовётся между проверкой и открытием: в readOwn —
// с именем файла, в profileDir — с именем папки (".codex"). Так тест подменяет файл или папку
// в этот миг.
var beforeOpen func(name string)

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

// codexMode — что editCodex делает с ~/.codex.
type codexMode int

const (
	// codexCheck — только проверить, что настройка сможет записать: до
	// корней и файла Claude Code, чтобы отказ по .codex не оставлял машину
	// настроенной наполовину. Ничего не меняется.
	codexCheck codexMode = iota
	// codexSetup — завести папку, если её нет; прежний файл — в .bak.
	codexSetup
	// codexRemove — папки нет — убирать нечего; .bak не пишется.
	codexRemove
)

// profileDir открывает папку name профиля home (~/.codex, ~/.claude; folder —
// её полный путь, для слов ошибки). Годится папка владельца профиля
// — и по ссылке внутри профиля (dotfiles: .codex -> dotfiles/codex) — или
// пустая папка администратора на диске профиля: её программа завела сейчас
// или прошлым запуском, и она отдаётся владельцу. Иное — отказ: папку root с
// чужими файлами или точку монтирования внутри профиля программа владельцу не
// отдаёт. Папки нет и она не заводится (проверка, удаление) — (nil, nil).
func profileDir(home *os.Root, name, folder string, m machine, own owner, mode codexMode) (*os.Root, error) {
	if mode == codexSetup {
		if err := home.Mkdir(name, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
			return nil, err
		}
	}
	// Ссылка проходится, только пока ведёт внутри профиля (os.Root); канал на
	// месте папки — сразу отказ, а не ожидание (openDir).
	f, err := home.OpenFile(name, os.O_RDONLY|openDir, 0)
	if errors.Is(err, fs.ErrNotExist) && mode != codexSetup {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("%s is not a folder of the profile (a link out of the profile, or not a folder): %w", folder, err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.IsDir() {
		return nil, fmt.Errorf("%s is not a folder", folder)
	}
	if !m.Owns(fi, own) {
		profile, err := home.Stat(".")
		if err != nil {
			return nil, err
		}
		names, rerr := f.Readdirnames(1)
		if !m.Fresh(fi, profile) || len(names) > 0 || rerr != io.EOF {
			return nil, fmt.Errorf("%s does not belong to the owner of the profile: the settings are not written into it (give it to the owner)", folder)
		}
		if mode != codexCheck {
			if err := m.Give(f, folder, own, 0o700); err != nil {
				return nil, err
			}
		}
	}
	// Дальше всё — через папку, открытую заново: та ли это папка, что
	// проверена, а не подставленная в этот миг другая.
	if beforeOpen != nil {
		beforeOpen(name)
	}
	dir, err := home.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	got, err := dir.Stat(".")
	if err == nil && !os.SameFile(fi, got) {
		err = fmt.Errorf("%s changed while it was opened: run the program again", folder)
	}
	if err != nil {
		dir.Close()
		return nil, err
	}
	return dir, nil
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
	if beforeOpen != nil {
		beforeOpen(name)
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
	case !os.SameFile(fi, got):
		// Тот же файл — и тот же вид файла: обычный, проверенный выше.
		return "", false, fmt.Errorf("%s changed while it was read: run the program again", shown)
	case !m.Readable(got, own):
		return "", false, fmt.Errorf("%s does not belong to the owner of the profile: it is not read and not changed (give it to the owner, or take it away)", shown)
	}
	// Размер — по прочитанному, а не по Stat: файл мог вырасти после него.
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
// трогается. С codexSetup прежний файл остаётся рядом, в config.toml.bak, а
// папку .codex, которой не было, программа заводит и отдаёт владельцу; с
// codexCheck — только проверяет, что всё это сможет (edit, если он есть,
// видит прежний текст, но его ответ не пишется).
func editCodex(o *options, m machine, own owner, mode codexMode, edit func(old string, had bool) (string, bool)) (changed bool, err error) {
	home, err := os.OpenRoot(o.userHome)
	if err != nil {
		return false, fmt.Errorf("the profile %s: %w", o.userHome, err)
	}
	defer home.Close()
	path := codexFile(o)
	dir, err := profileDir(home, ".codex", filepath.Dir(path), m, own, mode)
	if err != nil || dir == nil {
		return false, err
	}
	defer dir.Close()
	old, had, err := readOwn(dir, "config.toml", path, m, own)
	if err != nil {
		return false, err
	}
	keep := mode != codexRemove && had
	if keep {
		// Прежний файл встанет на место .bak переименованием, а поверх папки
		// файл не переименовать.
		if fi, err := dir.Lstat("config.toml.bak"); err == nil && fi.IsDir() {
			return false, fmt.Errorf("%s.bak is a folder: the previous settings are kept in a file of this name, take the folder away", path)
		}
	}
	if mode == codexCheck {
		// edit здесь — только взгляд на прежний текст (свой отказ он уносит
		// сам): записи нет.
		if edit != nil {
			edit(old, had)
		}
		return false, nil
	}
	text, change := edit(old, had)
	if !change {
		return false, nil
	}
	give := func(name string) func(*os.File) error {
		return func(f *os.File) error { return m.Give(f, name, own, 0o600) }
	}
	if keep {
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
	if err := mkdirs(folder); err != nil {
		return err
	}
	dir, err := os.OpenRoot(folder)
	if err != nil {
		return err
	}
	defer dir.Close()
	return writeAtomic(dir, filepath.Base(path), data, func(f *os.File) error { return m.ForOwner(f, path, own) })
}

// mkdirs заводит папки до folder с правами 0755, какой бы ни была umask:
// под sudo с umask 027 папки вышли бы 0750, человек не дошёл бы до файла, и
// Claude Code молча пошёл бы мимо шлюза. Папки, которые уже есть, не
// трогаются.
func mkdirs(folder string) error {
	fi, err := os.Stat(folder)
	if err == nil {
		if !fi.IsDir() {
			return fmt.Errorf("%s is not a folder", folder)
		}
		return nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if parent := filepath.Dir(folder); parent != folder {
		if err := mkdirs(parent); err != nil {
			return err
		}
	}
	if err := os.Mkdir(folder, 0o755); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return nil
		}
		return err
	}
	return os.Chmod(folder, 0o755)
}
