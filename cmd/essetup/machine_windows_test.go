//go:build windows

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// ⭐ Ссылки в профиле на Windows (P-864): копия программы с правами
// администратора (бывает, и под учётной записью администратора, который ввёл
// пароль) не пишет через точку соединения на месте .codex и через
// символическую ссылку на месте config.toml.bak. Точку соединения обычный
// пользователь делает сам (mklink /J), ссылку на файл — в режиме
// разработчика. Без ссылок файл пишется, прежний остаётся в .bak.
func TestWindowsLinksInTheProfile(t *testing.T) {
	base := t.TempDir()
	outside := filepath.Join(base, "outside")
	home := filepath.Join(base, "home")
	for _, d := range []string{outside, home} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	theirs := "# not the profile's\n"
	os.WriteFile(filepath.Join(outside, "config.toml"), []byte(theirs), 0o644)
	codex := filepath.Join(home, ".codex")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", codex, outside).CombinedOutput(); err != nil {
		t.Fatalf("mklink /J: %v %s", err, out)
	}
	o := &options{userHome: home}
	edit := func(old string, had bool) (string, bool) { return old + "model_provider = \"esgate\"\n", true }
	if _, err := editCodex(o, winMachine{}, owner{}, codexSetup, edit); err == nil || !strings.Contains(err.Error(), "is not a folder of the profile") {
		t.Fatalf("a junction in place of .codex: %v", err)
	}
	if raw, _ := os.ReadFile(filepath.Join(outside, "config.toml")); string(raw) != theirs {
		t.Fatalf("the file behind the junction is changed:\n%s", raw)
	}
	if _, err := os.Lstat(filepath.Join(outside, "config.toml.bak")); err == nil {
		t.Fatal("a copy is made behind the junction")
	}
	if err := os.Remove(codex); err != nil {
		t.Fatal(err)
	}

	// Настоящая папка; config.toml.bak — ссылка на файл вне профиля.
	os.Mkdir(codex, 0o755)
	os.WriteFile(filepath.Join(codex, "config.toml"), []byte("# mine\n"), 0o644)
	target := filepath.Join(outside, "target.txt")
	os.WriteFile(target, []byte(theirs), 0o644)
	linked := os.Symlink(target, filepath.Join(codex, "config.toml.bak")) == nil
	changed, err := editCodex(o, winMachine{}, owner{}, codexSetup, edit)
	if raw, _ := os.ReadFile(target); string(raw) != theirs {
		t.Fatalf("the file behind the link is changed:\n%s", raw)
	}
	if !linked {
		t.Log("no symbolic link here (no developer mode, no rights): the junction case above is the one checked")
	}
	if err != nil && !linked {
		t.Fatalf("a plain .codex: %v", err)
	}
	if err == nil {
		if !changed {
			t.Fatal("the file is not changed")
		}
		if raw, _ := os.ReadFile(filepath.Join(codex, "config.toml")); string(raw) != "# mine\nmodel_provider = \"esgate\"\n" {
			t.Fatalf("config.toml:\n%s", raw)
		}
		bak := filepath.Join(codex, "config.toml.bak")
		if fi, err := os.Lstat(bak); err != nil || !fi.Mode().IsRegular() {
			t.Fatalf("config.toml.bak is not a plain file: %v %v", fi, err)
		}
		if raw, _ := os.ReadFile(bak); string(raw) != "# mine\n" {
			t.Fatalf("config.toml.bak:\n%s", raw)
		}
	}
}
