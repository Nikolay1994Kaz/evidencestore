//go:build linux

package main

import (
	"bytes"
	"encoding/pem"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// fakeStore — папка корней и «программа сборки набора», которая пишет, с чем
// её звали: настоящие — у root (их проверяет scripts/linux-check.py).
func fakeStore(t *testing.T) (dir, calls string) {
	t.Helper()
	root := t.TempDir()
	dir, calls = filepath.Join(root, "anchors"), filepath.Join(root, "calls")
	tool := filepath.Join(root, "update-ca-test")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tool, []byte("#!/bin/sh\necho \"run $*\" >>"+calls+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	old := stores
	// Первой — папка, которой нет: она пропускается.
	stores = []store{{filepath.Join(root, "none"), []string{tool}, ""}, {dir, []string{tool, "extract"}, "--fresh"}}
	t.Cleanup(func() { stores = old })
	return dir, calls
}

// ⭐ Корень на Linux: файл со своим именем в папке корней системы и сборка
// набора; второй раз — корень уже там; удаление убирает только файлы со своим
// именем и собирает набор заново (--fresh: иначе убранный корень в наборе
// остался бы). Корень, положенный администратором под другим именем, остаётся.
func TestRootsOfTheSystem(t *testing.T) {
	dir, calls := fakeStore(t)
	s := newStand(t)
	_, der := s.file("ivanov")
	other := filepath.Join(dir, "corporate-ca.crt")
	os.WriteFile(other, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
	m := linuxMachine{}

	added, err := m.AddRoot(der)
	if err != nil || !added {
		t.Fatalf("AddRoot: %v %v", added, err)
	}
	found, _ := filepath.Glob(filepath.Join(dir, rootPrefix+"*.crt"))
	if len(found) != 1 {
		t.Fatalf("the files of the store: %v", found)
	}
	raw, _ := os.ReadFile(found[0])
	if b, _ := pem.Decode(raw); b == nil || string(b.Bytes) != string(der) {
		t.Fatalf("the file is not the certificate in PEM:\n%s", raw)
	}
	if fi, _ := os.Stat(found[0]); fi.Mode().Perm() != 0o644 {
		t.Fatalf("the root is %v: every program of the machine reads it, want 0644", fi.Mode().Perm())
	}
	if added, err = m.AddRoot(der); err != nil || added {
		t.Fatalf("AddRoot again: %v %v", added, err)
	}
	if _, err := m.AddRoot(nil); err == nil {
		t.Fatal("an empty certificate is taken")
	}

	removed, err := m.RemoveRoots()
	if err != nil || len(removed) != 1 || !strings.Contains(removed[0], "office") {
		t.Fatalf("RemoveRoots: %v %v", removed, err)
	}
	if left, _ := os.ReadDir(dir); len(left) != 1 || left[0].Name() != "corporate-ca.crt" {
		t.Fatalf("after the removal the store holds %v", left)
	}
	if again, err := m.RemoveRoots(); err != nil || len(again) != 0 {
		t.Fatalf("RemoveRoots again: %v %v", again, err)
	}
	log, _ := os.ReadFile(calls)
	if string(log) != "run extract\nrun extract\nrun extract --fresh\n" {
		t.Fatalf("the store was rebuilt as:\n%s", log)
	}

	// Системы без известного места для корней: отказ со словами, а удалять
	// там нечего.
	stores = nil
	if _, err := m.AddRoot(der); err == nil || !strings.Contains(err.Error(), "no known place") {
		t.Fatalf("AddRoot without a store: %v", err)
	}
	if removed, err := m.RemoveRoots(); err != nil || removed != nil {
		t.Fatalf("RemoveRoots without a store: %v %v", removed, err)
	}
}

// ⭐ Программа сборки набора кончилась ошибкой — корень не считается
// положенным молча: отказ с её словами.
func TestTheStoreIsNotRebuilt(t *testing.T) {
	dir, _ := fakeStore(t)
	s := newStand(t)
	_, der := s.file("ivanov")
	tool := filepath.Join(filepath.Dir(dir), "update-ca-fails")
	os.WriteFile(tool, []byte("#!/bin/sh\necho 'the bundle is read-only' >&2\nexit 3\n"), 0o755)
	stores = []store{{dir, []string{tool}, ""}}
	if _, err := (linuxMachine{}).AddRoot(der); err == nil || !strings.Contains(err.Error(), "the bundle is read-only") {
		t.Fatalf("AddRoot with a failing tool: %v", err)
	}
}

// ⭐ Файлы профиля — владельцу профиля и никому больше: файл 0600, папка 0700
// (как auth.json у Codex), по дескриптору; профиль, которого нет, — отказ.
// Прежний файл читается, только если он владельца профиля (P-864). Передачу
// другому пользователю проверяют scripts/linux-check.py и
// TestLinksInTheProfileAsRoot: она требует root.
func TestFilesOfTheProfile(t *testing.T) {
	home := t.TempDir()
	dir := filepath.Join(home, ".codex")
	file := filepath.Join(dir, "config.toml")
	os.Mkdir(dir, 0o755)
	os.WriteFile(file, []byte("x"), 0o644)
	m := linuxMachine{}
	own, err := m.Owner(home)
	if err != nil || !own.known || own.uid != os.Getuid() {
		t.Fatalf("the owner of %s: %+v %v", home, own, err)
	}
	for path, want := range map[string]os.FileMode{file: 0o600, dir: 0o700} {
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		err = m.Give(f, path, own, want)
		f.Close()
		if err != nil {
			t.Fatal(err)
		}
		if fi, _ := os.Stat(path); fi.Mode().Perm() != want {
			t.Fatalf("%s is %v, want %v", path, fi.Mode().Perm(), want)
		}
	}
	fi, _ := os.Stat(file)
	if !m.Readable(fi, own) {
		t.Fatal("the profile's own file is not readable")
	}
	// Файл другого (не root) владельца — не читается; от root тест отдаёт
	// файл другому uid сам.
	other := owner{uid: own.uid + 1, gid: own.gid, known: true}
	if os.Geteuid() == 0 {
		os.Chown(file, 4243, 4243)
		fi, _ = os.Stat(file)
		other = own
	}
	if m.Readable(fi, other) {
		t.Fatal("a file of another uid is readable")
	}
	if dfi, _ := os.Stat(dir); m.Readable(dfi, own) {
		t.Fatal("a folder is taken for a file")
	}
	// Отказ называет профиль: без него тот же вызов кончился бы отказом
	// системы отдать файл root — словами не о том.
	if _, err := m.Owner(filepath.Join(home, "nobody")); err == nil || !strings.Contains(err.Error(), "the profile") {
		t.Fatalf("a profile that is not there: %v", err)
	}
	f, _ := os.Open(file)
	defer f.Close()
	if err := m.Give(f, file, owner{}, 0o600); err == nil {
		t.Fatal("a file is given to an owner nobody named")
	}
	if note := m.ProfileNote(home); (os.Geteuid() == 0) != (note != "") {
		t.Fatalf("the note about the profile of uid %d: %q", os.Geteuid(), note)
	}
	if m.ClaudeFile() != "/etc/claude-code/managed-settings.d/evidencestore.json" || !m.InlineToken() || m.OwnConsole() || m.HasToken() {
		t.Fatal("the machine is not as Linux is")
	}
}

// ⭐ Ссылки в профиле при настройке от root (P-864). Владелец профиля
// (uid 4242) заранее кладёт в ~/.codex ссылки на файлы и папки root; настоящая
// программа с настоящим linuxMachine не пишет через них и не читает их, а
// файлы, которые пишет, сразу закрыты (P-869): ни файла root с текстом
// человека, ни копии файла root в профиле, ни файла root, отданного человеку.
// Тест — от root, как идёт программа (CI: linux-check.py, задание
// linux-install, гоняет его от root).
func TestLinksInTheProfileAsRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root, as essetup runs on Linux")
	}
	const uid, gid = 4242, 4242
	secret := "root:$6$hash-of-the-root-password:19000:0:99999:7:::\n"
	for _, c := range []struct {
		name  string
		plant func(t *testing.T, codex, sys string)
		why   string
	}{
		{"config.toml.bak -> a new file of root", func(t *testing.T, codex, sys string) {
			os.WriteFile(filepath.Join(codex, "config.toml"), []byte("attacker ALL=(ALL) NOPASSWD: ALL\n"), 0o600)
			os.Chown(filepath.Join(codex, "config.toml"), uid, gid)
			os.Symlink(filepath.Join(sys, "sudoers.d", "zz"), filepath.Join(codex, "config.toml.bak"))
		}, ""},
		{"config.toml -> a file of root", func(t *testing.T, codex, sys string) {
			os.Symlink(filepath.Join(sys, "shadow"), filepath.Join(codex, "config.toml"))
		}, "is a link or not a plain file"},
		{"config.toml -> a hard link to a file of root", func(t *testing.T, codex, sys string) {
			if err := os.Link(filepath.Join(sys, "shadow"), filepath.Join(codex, "config.toml")); err != nil {
				t.Skipf("no hard link here: %v", err)
			}
		}, "does not belong to the owner of the profile"},
		{"config.toml is a file of root moved into .codex", func(t *testing.T, codex, sys string) {
			// Папка — человека, и переименовать в неё он может любой файл,
			// до которого дотянется: здесь — файл root без второй ссылки.
			os.WriteFile(filepath.Join(codex, "config.toml"), []byte(secret), 0o600)
		}, "does not belong to the owner of the profile"},
		{".codex -> a folder of root", func(t *testing.T, codex, sys string) {
			os.Remove(codex)
			os.Symlink(filepath.Join(sys, "containerd"), codex)
		}, "is a link or not a folder"},
		{"config.toml is a pipe", func(t *testing.T, codex, sys string) {
			if err := syscall.Mkfifo(filepath.Join(codex, "config.toml"), 0o600); err != nil {
				t.Skipf("no pipe here: %v", err)
			}
		}, "is a link or not a plain file"},
	} {
		t.Run(c.name, func(t *testing.T) {
			base := t.TempDir()
			os.Chmod(base, 0o755)
			sys := filepath.Join(base, "etc")
			for _, d := range []string{"sudoers.d", "containerd"} {
				os.MkdirAll(filepath.Join(sys, d), 0o700)
			}
			os.WriteFile(filepath.Join(sys, "shadow"), []byte(secret), 0o600)
			os.WriteFile(filepath.Join(sys, "containerd", "config.toml"), []byte(secret), 0o600)
			home := filepath.Join(base, "home", "kim")
			codex := filepath.Join(home, ".codex")
			os.MkdirAll(codex, 0o700)
			for _, p := range []string{home, codex} {
				os.Chown(p, uid, gid)
			}
			c.plant(t, codex, sys)
			claude := filepath.Join(base, "claude", "managed-settings.d", "evidencestore.json")
			var out bytes.Buffer
			code := run([]string{"-gateway", "https://127.0.0.1:1", "-token", testToken, "-user-home", home, "-no-pause"},
				env{m: claudeAt{path: claude}, dir: base, home: base, stdin: strings.NewReader(""), stdout: &out, stderr: &out,
					probe: func(string) (string, error) { return "", errors.New("not in the test") }})
			t.Logf("essetup: exit %d\n%s", code, out.String())
			if c.why != "" && (code == 0 || !strings.Contains(out.String(), c.why)) {
				t.Errorf("want a refusal with %q", c.why)
			}
			// Ничего у root не тронуто.
			if raw, _ := os.ReadFile(filepath.Join(sys, "shadow")); string(raw) != secret {
				t.Errorf("the file of root is changed:\n%s", raw)
			}
			if raw, _ := os.ReadFile(filepath.Join(sys, "containerd", "config.toml")); string(raw) != secret {
				t.Errorf("the file of root in its folder is changed:\n%s", raw)
			}
			if _, err := os.Lstat(filepath.Join(sys, "sudoers.d", "zz")); err == nil {
				t.Error("a file of root is made with the person's text")
			}
			filepath.WalkDir(sys, func(p string, d fs.DirEntry, err error) error {
				if err == nil {
					if fi, _ := os.Lstat(p); fi != nil {
						if st := fi.Sys().(*syscall.Stat_t); st.Uid != 0 {
							t.Errorf("%s belongs to uid %d now", p, st.Uid)
						}
					}
				}
				return nil
			})
			// Копии файла root в профиле нет, а файлы профиля — его владельцу,
			// 0600.
			filepath.WalkDir(home, func(p string, d fs.DirEntry, err error) error {
				if err != nil || !d.Type().IsRegular() {
					return nil
				}
				raw, _ := os.ReadFile(p)
				planted := c.why == "does not belong to the owner of the profile" && p == filepath.Join(home, ".codex", "config.toml")
				if strings.Contains(string(raw), "hash-of-the-root-password") && !planted {
					t.Errorf("a copy of the file of root is in the profile: %s", p)
				}
				if fi, _ := os.Lstat(p); fi.Mode().IsRegular() && filepath.Base(p) != "config.toml" || c.why == "" {
					if st := fi.Sys().(*syscall.Stat_t); fi.Mode().IsRegular() && (st.Uid != uid || fi.Mode().Perm() != 0o600) && strings.HasPrefix(filepath.Base(p), "config.toml") {
						t.Errorf("%s is uid %d %v, want %d 0600", p, st.Uid, fi.Mode().Perm(), uid)
					}
				}
				return nil
			})
			// Файл настроек Claude Code — сразу root:группа человека 0640.
			if fi, err := os.Stat(claude); err == nil {
				st := fi.Sys().(*syscall.Stat_t)
				if st.Uid != 0 || st.Gid != gid || fi.Mode().Perm() != 0o640 {
					t.Errorf("the settings of Claude Code are uid %d gid %d %v", st.Uid, st.Gid, fi.Mode().Perm())
				}
			}
		})
	}
}

// ⭐ Неверный профиль (опечатка в -user-home) — отказ до любой записи: нет
// файла Claude Code с токеном, открытого всем, и корней (P-869).
func TestWrongProfileWritesNothing(t *testing.T) {
	base := t.TempDir()
	claude := filepath.Join(base, "claude", "managed-settings.d", "evidencestore.json")
	var out bytes.Buffer
	code := run([]string{"-gateway", "https://127.0.0.1:1", "-token", testToken, "-user-home", filepath.Join(base, "home", "ivnaov"), "-no-pause"},
		env{m: claudeAt{path: claude}, dir: base, home: base, stdin: strings.NewReader(""), stdout: &out, stderr: &out,
			probe: func(string) (string, error) { return "", errors.New("not in the test") }})
	if code == 0 || !strings.Contains(out.String(), "the profile") {
		t.Fatalf("exit %d\n%s", code, out.String())
	}
	if _, err := os.Lstat(claude); err == nil {
		t.Fatal("the settings of Claude Code are written for a profile that is not there")
	}
}

// claudeAt — настоящий linuxMachine, у которого файл Claude Code — во
// временной папке, а корней нет (настройка без УЦ).
type claudeAt struct {
	linuxMachine
	path string
}

func (c claudeAt) ClaudeFile() string { return c.path }
func (claudeAt) Elevated() bool       { return true }
