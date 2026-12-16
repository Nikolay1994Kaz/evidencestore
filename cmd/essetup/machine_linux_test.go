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
	"time"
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
		}, "is not a folder of the profile"},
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

// ⭐ Папка .codex при настройке от root: своя папка человека — и по ссылке
// внутри профиля (dotfiles) — годится; пустая папка root, оставленная прошлым
// запуском, отдаётся ему; папка root с чужими файлами — и по ссылке внутри
// профиля (.cache/pip после sudo pip) — не отдаётся и не пишется; канал на
// месте папки или за ссылкой — отказ сразу, а не ожидание. Отказ — до файла
// Claude Code (P-869).
func TestCodexFolderAsRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root, as essetup runs on Linux")
	}
	const uid, gid = 4242, 4242
	for _, c := range []struct {
		name  string
		plant func(t *testing.T, home string)
		why   string
		after func(t *testing.T, home string)
	}{
		{"a link to the person's own folder", func(t *testing.T, home string) {
			own := filepath.Join(home, "dotfiles", "codex")
			os.MkdirAll(own, 0o700)
			for _, d := range []string{filepath.Dir(own), own} {
				os.Chown(d, uid, gid)
			}
			os.Symlink(filepath.Join("dotfiles", "codex"), filepath.Join(home, ".codex"))
		}, "", func(t *testing.T, home string) {
			fi, err := os.Stat(filepath.Join(home, "dotfiles", "codex", "config.toml"))
			if err != nil || fi.Sys().(*syscall.Stat_t).Uid != uid || fi.Mode().Perm() != 0o600 {
				t.Fatalf("config.toml in the folder of the link: %v %v", fi, err)
			}
		}},
		{"an empty folder of root left by an earlier run", func(t *testing.T, home string) {
			os.Mkdir(filepath.Join(home, ".codex"), 0o755)
		}, "", func(t *testing.T, home string) {
			fi, _ := os.Stat(filepath.Join(home, ".codex"))
			if st := fi.Sys().(*syscall.Stat_t); st.Uid != uid || fi.Mode().Perm() != 0o700 {
				t.Fatalf(".codex is uid %d %v", st.Uid, fi.Mode().Perm())
			}
		}},
		{"a link to a folder of root with root's files", func(t *testing.T, home string) {
			pip := filepath.Join(home, ".cache", "pip")
			os.MkdirAll(pip, 0o755)
			os.Chown(filepath.Join(home, ".cache"), uid, gid)
			os.WriteFile(filepath.Join(pip, "selfcheck.json"), []byte("{}"), 0o644)
			os.Symlink(filepath.Join(".cache", "pip"), filepath.Join(home, ".codex"))
		}, "does not belong to the owner of the profile", func(t *testing.T, home string) {
			pip := filepath.Join(home, ".cache", "pip")
			fi, _ := os.Stat(pip)
			if fi.Sys().(*syscall.Stat_t).Uid != 0 || fi.Mode().Perm() != 0o755 {
				t.Fatal("the folder of root is given to the person")
			}
			if names, _ := os.ReadDir(pip); len(names) != 1 {
				t.Fatalf("written into the folder of root: %v", names)
			}
		}},
		{"an empty folder of another person", func(t *testing.T, home string) {
			os.Mkdir(filepath.Join(home, ".codex"), 0o700)
			os.Chown(filepath.Join(home, ".codex"), 4243, 4243)
		}, "does not belong to the owner of the profile", func(t *testing.T, home string) {
			if fi, _ := os.Stat(filepath.Join(home, ".codex")); fi.Sys().(*syscall.Stat_t).Uid != 4243 {
				t.Fatal("the folder of another person is given away")
			}
		}},
		{"a folder of root with root's files", func(t *testing.T, home string) {
			os.Mkdir(filepath.Join(home, ".codex"), 0o700)
			os.WriteFile(filepath.Join(home, ".codex", "config.toml"), []byte("# root's\n"), 0o600)
		}, "does not belong to the owner of the profile", nil},
		{"a pipe in place of .codex", func(t *testing.T, home string) {
			if err := syscall.Mkfifo(filepath.Join(home, ".codex"), 0o600); err != nil {
				t.Skipf("no pipe here: %v", err)
			}
		}, "is not a folder of the profile", nil},
		{"a link to a pipe in the profile", func(t *testing.T, home string) {
			if err := syscall.Mkfifo(filepath.Join(home, "pipe"), 0o600); err != nil {
				t.Skipf("no pipe here: %v", err)
			}
			os.Symlink("pipe", filepath.Join(home, ".codex"))
		}, "is not a folder of the profile", nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			base := t.TempDir()
			os.Chmod(base, 0o755)
			home := filepath.Join(base, "home", "kim")
			os.MkdirAll(home, 0o700)
			os.Chown(home, uid, gid)
			c.plant(t, home)
			claude := filepath.Join(base, "claude", "managed-settings.d", "evidencestore.json")
			var out bytes.Buffer
			done := make(chan int, 1)
			go func() {
				done <- run([]string{"-gateway", "https://127.0.0.1:1", "-token", testToken, "-user-home", home, "-no-pause"},
					env{m: claudeAt{path: claude}, dir: base, home: base, stdin: strings.NewReader(""), stdout: &out, stderr: &out,
						probe: func(string) (string, error) { return "", errors.New("not in the test") }})
			}()
			var code int
			select {
			case code = <-done:
			case <-time.After(20 * time.Second):
				t.Fatal("essetup waits")
			}
			t.Logf("essetup: exit %d\n%s", code, out.String())
			if c.why == "" && code != 0 || c.why != "" && (code == 0 || !strings.Contains(out.String(), c.why)) {
				t.Fatalf("want %q", c.why)
			}
			if _, err := os.Lstat(claude); (err == nil) != (c.why == "") {
				t.Errorf("the settings of Claude Code: %v (a refusal comes before them)", err)
			}
			if c.after != nil {
				c.after(t, home)
			}
		})
	}
}

// statInfo — FileInfo с заданными uid и устройством.
type statInfo struct {
	os.FileInfo
	st syscall.Stat_t
}

func (s statInfo) Sys() any { return &s.st }

// ⭐ Отдать владельцу можно только папку root на диске профиля: точку
// монтирования (другое устройство) — нет, папку другого пользователя — нет.
func TestFreshOnlyOnTheProfilesDisk(t *testing.T) {
	m := linuxMachine{}
	me := uint32(os.Geteuid())
	profile := statInfo{st: syscall.Stat_t{Dev: 7}}
	for _, c := range []struct {
		dir  syscall.Stat_t
		want bool
	}{
		{syscall.Stat_t{Uid: me, Dev: 7}, true},
		{syscall.Stat_t{Uid: me, Dev: 8}, false},
		{syscall.Stat_t{Uid: me + 1, Dev: 7}, false},
	} {
		if got := m.Fresh(statInfo{st: c.dir}, profile); got != c.want {
			t.Errorf("uid %d device %d: %v, want %v", c.dir.Uid, c.dir.Dev, got, c.want)
		}
	}
	if !m.Owns(statInfo{st: syscall.Stat_t{Uid: 4242}}, owner{uid: 4242, known: true}) ||
		m.Owns(statInfo{st: syscall.Stat_t{Uid: 4242}}, owner{uid: 4243, known: true}) ||
		m.Owns(statInfo{st: syscall.Stat_t{Uid: 4242}}, owner{uid: 4242}) {
		t.Fatal("Owns: the owner of the profile only, when known")
	}
}

// ⭐ Папки файла Claude Code — 0755 и под umask 027 (sudo с umask CIS):
// иначе человек не дошёл бы до файла, и Claude Code молча пошёл бы мимо
// шлюза. Папку, которая уже есть, программа не трогает.
func TestClaudeFoldersUnderUmask027(t *testing.T) {
	old := syscall.Umask(0o027)
	defer syscall.Umask(old)
	base := t.TempDir()
	kept := filepath.Join(base, "etc")
	os.Mkdir(kept, 0o750)
	path := filepath.Join(kept, "claude-code", "managed-settings.d", "evidencestore.json")
	m := &fakeMachine{}
	if err := writeClaude(path, []byte("{}"), m, owner{}); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{filepath.Join(kept, "claude-code"), filepath.Dir(path)} {
		if fi, _ := os.Stat(d); fi.Mode().Perm() != 0o755 {
			t.Errorf("%s is %v, want 0755", d, fi.Mode().Perm())
		}
	}
	if fi, _ := os.Stat(kept); fi.Mode().Perm() != 0o750 {
		t.Errorf("the folder that was there is changed: %v", fi.Mode().Perm())
	}
}
