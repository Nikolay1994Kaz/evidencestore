//go:build linux

package main

import (
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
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
// (как auth.json у Codex); через ссылку не пишется; профиль, которого нет, —
// отказ. Передачу другому пользователю проверяет scripts/linux-check.py: она
// требует root.
func TestFilesOfTheProfile(t *testing.T) {
	home := t.TempDir()
	dir := filepath.Join(home, ".codex")
	file := filepath.Join(dir, "config.toml")
	os.Mkdir(dir, 0o755)
	os.WriteFile(file, []byte("x"), 0o644)
	m := linuxMachine{}
	for path, want := range map[string]os.FileMode{file: 0o600, dir: 0o700} {
		if err := m.Private(path, home); err != nil {
			t.Fatal(err)
		}
		if fi, _ := os.Stat(path); fi.Mode().Perm() != want {
			t.Fatalf("%s is %v, want %v", path, fi.Mode().Perm(), want)
		}
	}
	link := filepath.Join(dir, "link.toml")
	os.Symlink(file, link)
	if err := m.Private(link, home); err == nil || !strings.Contains(err.Error(), "is a link") {
		t.Fatalf("a link: %v", err)
	}
	// Отказ называет профиль: без него тот же вызов кончился бы отказом
	// системы отдать файл root — словами не о том.
	if err := m.Private(file, filepath.Join(home, "nobody")); err == nil || !strings.Contains(err.Error(), "the profile") {
		t.Fatalf("a profile that is not there: %v", err)
	}
	if err := m.ForOwner(file, filepath.Join(home, "nobody")); err == nil || !strings.Contains(err.Error(), "the profile") {
		t.Fatalf("a profile that is not there, for the settings of Claude Code: %v", err)
	}
	if note := m.ProfileNote(home); (os.Geteuid() == 0) != (note != "") {
		t.Fatalf("the note about the profile of uid %d: %q", os.Geteuid(), note)
	}
	if m.ClaudeFile() != "/etc/claude-code/managed-settings.d/evidencestore.json" || !m.InlineToken() || m.OwnConsole() || m.HasToken() {
		t.Fatal("the machine is not as Linux is")
	}
}
