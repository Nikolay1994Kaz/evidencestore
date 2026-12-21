//go:build linux

package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"sort"
	"syscall"
)

const usage = `essetup sets up an employee's Linux machine for the evidencestore gateway:
the machine trusts the gateway's certificate, and Claude Code and Codex send
their requests through the gateway with the employee's personal token.

  sudo ./essetup                  with the employee's file (NAME.essetup) in the same folder
  sudo ./essetup -file ivanov.essetup
  sudo ./essetup -gateway https://gate.office.example:8443 -token estk_... [-ca-cert office-ca.crt] [-mcp pg-shop:8444,1c-trade:8445]
  sudo ./essetup -remove

The employee's file is made on the office server, with the person's token:
esgate users add -name ivanov -access llm -setup ivanov.essetup

The program needs root rights: started without them, it starts itself again
through sudo. It sets up the account that ran sudo; -user-home names the
profile of another.

  ./essetup -user -file ivanov.essetup

-user needs no root rights: it writes only the settings in the person's own
profile (~/.claude/settings.json, ~/.codex/config.toml), which they can
change.

`

// linuxMachine — эта машина с Linux (DECISIONS, п. 115).
type linuxMachine struct{}

func newMachine() (machine, error) { return linuxMachine{}, nil }

// rootPrefix — начало имени файла корня, положенного настройкой: по нему
// удаление убирает только свои (на Windows то же делает «понятное имя»,
// clientsetup.RootName).
const rootPrefix = "evidencestore-gateway-ca-"

// userHome — профиль человека, чью машину настраивают: программа идёт от
// root через sudo, и её собственный профиль — /root.
func userHome() string {
	if os.Geteuid() == 0 {
		if name := os.Getenv("SUDO_USER"); name != "" && name != "root" {
			if u, err := user.Lookup(name); err == nil && u.HomeDir != "" {
				return u.HomeDir
			}
		}
	}
	home, _ := os.UserHomeDir()
	return home
}

func (linuxMachine) Elevated() bool { return os.Geteuid() == 0 }

func (linuxMachine) Rights() (ask, refused string) {
	return "Root rights are needed: the settings go where a user of the machine cannot change them. sudo asks for your password now.",
		"root rights were not given (%v): start the program as root, such as: sudo ./essetup"
}

// Elevate — та же программа через sudo, вместо этой: пароль sudo спрашивает
// в том же окне, и код выхода — уже её. Возвращается только с ошибкой.
func (linuxMachine) Elevate(args []string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	sudo, err := exec.LookPath("sudo")
	if err != nil {
		return errors.New("no sudo on this machine")
	}
	return syscall.Exec(sudo, append([]string{"sudo", "--", exe}, args...), os.Environ())
}

// ClaudeFile — управляемые настройки Claude Code: файл в /etc, который
// пользователь машины не меняет.
func (linuxMachine) ClaudeFile() string {
	return "/etc/claude-code/managed-settings.d/evidencestore.json"
}

// store — куда система берёт корни, добавленные администратором, и чем
// собирает из них общий набор.
type store struct {
	dir    string
	update []string
	// fresh — параметр, с которым набор собирается заново: без него корень,
	// убранный из папки, в наборе остаётся.
	fresh string
}

// stores — известные системы: Debian и Ubuntu; RHEL и Fedora; Arch; openSUSE.
var stores = []store{
	{"/usr/local/share/ca-certificates", []string{"update-ca-certificates"}, "--fresh"},
	{"/etc/pki/ca-trust/source/anchors", []string{"update-ca-trust", "extract"}, ""},
	{"/etc/ca-certificates/trust-source/anchors", []string{"update-ca-trust", "extract"}, ""},
	{"/etc/pki/trust/anchors", []string{"update-ca-certificates"}, "--fresh"},
}

// tool — путь программы name: от root через su и в иных оболочках каталогов
// sbin в PATH нет.
func tool(name string) (string, bool) {
	if p, err := exec.LookPath(name); err == nil {
		return p, true
	}
	for _, dir := range []string{"/usr/sbin", "/usr/bin", "/sbin", "/bin", "/usr/local/sbin"} {
		p := filepath.Join(dir, name)
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			return p, true
		}
	}
	return "", false
}

func findStore() (store, error) {
	for _, s := range stores {
		if fi, err := os.Stat(s.dir); err != nil || !fi.IsDir() {
			continue
		}
		if p, ok := tool(s.update[0]); ok {
			s.update = append([]string{p}, s.update[1:]...)
			return s, nil
		}
	}
	return store{}, errors.New("no known place for the trusted CA certificates on this system (update-ca-certificates or update-ca-trust with its folder; on Debian and Ubuntu: apt install ca-certificates)")
}

// rebuild собирает набор корней системы заново.
func (s store) rebuild(fresh bool) error {
	args := s.update[1:]
	if fresh && s.fresh != "" {
		args = append(args[:len(args):len(args)], s.fresh)
	}
	if out, err := exec.Command(s.update[0], args...).CombinedOutput(); err != nil {
		return fmt.Errorf("%s: %w: %s", filepath.Base(s.update[0]), err, bytes.TrimSpace(out))
	}
	return nil
}

// AddRoot кладёт сертификат УЦ в корни системы: их читают Claude Code, Codex,
// curl и git. Имя файла — своё, чтобы удаление убрало этот корень и никакой
// другой.
func (linuxMachine) AddRoot(der []byte) (bool, error) {
	if len(der) == 0 {
		return false, errors.New("an empty certificate")
	}
	s, err := findStore()
	if err != nil {
		return false, err
	}
	sum := sha256.Sum256(der)
	path := filepath.Join(s.dir, fmt.Sprintf("%s%x.crt", rootPrefix, sum[:6]))
	text := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if old, err := os.ReadFile(path); err == nil && bytes.Equal(old, text) {
		// Лежит — но набор мог быть собран без него: собрать не вредно.
		return false, s.rebuild(false)
	}
	if err := os.WriteFile(path, text, 0o644); err != nil {
		return false, err
	}
	if err := os.Chmod(path, 0o644); err != nil {
		return false, err
	}
	return true, s.rebuild(false)
}

// RemoveRoots убирает корни, положенные настройкой, и называет их.
func (linuxMachine) RemoveRoots() ([]string, error) {
	s, err := findStore()
	if err != nil {
		// Некуда было класть — нечего и убирать.
		return nil, nil
	}
	found, _ := filepath.Glob(filepath.Join(s.dir, rootPrefix+"*.crt"))
	sort.Strings(found)
	var removed []string
	for _, path := range found {
		name := "(no name)"
		if raw, err := os.ReadFile(path); err == nil {
			if b, _ := pem.Decode(raw); b != nil {
				if c, err := x509.ParseCertificate(b.Bytes); err == nil {
					name = c.Subject.String()
				}
			}
		}
		if err := os.Remove(path); err != nil {
			return removed, fmt.Errorf("the CA %s is not removed from the trusted roots: %w", name, err)
		}
		removed = append(removed, name)
	}
	if len(removed) == 0 {
		return nil, nil
	}
	return removed, s.rebuild(true)
}

// Токен на Linux — в самом config.toml у Codex (InlineToken): общей среды
// машины, которую видели бы и терминал, и редактор с рабочего стола, нет.
func (linuxMachine) InlineToken() bool           { return true }
func (linuxMachine) HasToken() bool              { return false }
func (linuxMachine) SetToken(token string) error { return nil }

// OwnConsole — своего окна у программы нет: её запускают из терминала.
func (linuxMachine) OwnConsole() bool { return false }

// homeOwner — владелец профиля home.
func homeOwner(home string) (uid, gid int, err error) {
	fi, err := os.Stat(home)
	if err != nil {
		return 0, 0, fmt.Errorf("the profile %s: %w", home, err)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || !fi.IsDir() {
		return 0, 0, fmt.Errorf("the profile %s is not a folder", home)
	}
	return int(st.Uid), int(st.Gid), nil
}

// Owner — владелец папки профиля: ему отдаются файлы профиля, его группе —
// чтение файла управляемых настроек.
func (linuxMachine) Owner(home string) (owner, error) {
	uid, gid, err := homeOwner(home)
	if err != nil {
		return owner{}, err
	}
	return owner{uid: uid, gid: gid, known: true}, nil
}

// Give отдаёт файл или папку владельцу профиля и закрывает от остальных: так
// лежит и auth.json самого Codex. По дескриптору (fchown, fchmod), а не по
// пути: путь в профиле во власти его владельца.
func (linuxMachine) Give(f *os.File, name string, o owner, mode os.FileMode) error {
	if !o.known {
		return fmt.Errorf("%s: the owner of the profile is not known", name)
	}
	if err := f.Chown(o.uid, o.gid); err != nil {
		return err
	}
	return f.Chmod(mode)
}

// ForOwner — файл управляемых настроек остаётся у root, читает его только
// группа владельца профиля: в файле токен человека, а другие учётные записи
// машины с ним ходили бы под его именем. Учётная запись, которая файл не
// читает, идёт без этих настроек — мимо шлюза.
func (linuxMachine) ForOwner(f *os.File, name string, o owner) error {
	if !o.known {
		return fmt.Errorf("%s: the owner of the profile is not known", name)
	}
	if err := f.Chown(0, o.gid); err != nil {
		return err
	}
	return f.Chmod(0o640)
}

// Owns — папка профиля принадлежит его владельцу.
func (linuxMachine) Owns(fi os.FileInfo, o owner) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && o.known && int(st.Uid) == o.uid
}

// Fresh — папка root (её завела программа, она идёт от root) на том же
// устройстве, что профиль: точку монтирования внутри профиля программа
// владельцу не отдаёт.
func (linuxMachine) Fresh(fi, profile os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	ps, pok := profile.Sys().(*syscall.Stat_t)
	return ok && pok && int(st.Uid) == os.Geteuid() && st.Dev == ps.Dev
}

// Readable — прежний файл профиля можно читать от root: он принадлежит
// владельцу профиля, и тот прочёл бы его и сам. Чужой файл (/etc/shadow,
// config.toml коллеги), подложенный жёсткой ссылкой там, где ядро это
// разрешает (fs.protected_hardlinks = 0), или файл root, который человек
// перенёс к себе в .codex (папка его — и переименовать в ней он может любой
// файл), под это не подходят.
func (linuxMachine) Readable(fi os.FileInfo, o owner) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || !o.known || !fi.Mode().IsRegular() {
		return false
	}
	return int(st.Uid) == o.uid
}

// ProfileNote — профиль самого root: программу запустили не через sudo, и
// настройка дойдёт до root, а не до человека.
func (linuxMachine) ProfileNote(home string) string {
	uid, _, err := homeOwner(home)
	if err != nil || uid != 0 {
		return ""
	}
	return "the profile " + home + " is root's own: Claude Code and Codex of the person's account are not set up. Start the program through sudo from that account, or name the profile: -user-home /home/NAME"
}
