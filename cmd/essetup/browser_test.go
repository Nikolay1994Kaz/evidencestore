package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Nikolay1994Kaz/evidencestore/internal/browserext"
)

const testExtension = "abcdefghijklmnopabcdefghijklmnop"

// ask — вопрос расширения host так, как его задаёт браузер: длина (4 байта)
// и JSON; ответ — так же.
func ask(t *testing.T, origin, home string) map[string]string {
	t.Helper()
	var in, out bytes.Buffer
	q := []byte(`{"get":"config"}`)
	binary.Write(&in, binary.NativeEndian, uint32(len(q)))
	in.Write(q)
	if code := host(origin, &in, &out, home); code != 0 {
		t.Fatalf("host: %d", code)
	}
	var n uint32
	binary.Read(&out, binary.NativeEndian, &n)
	if int(n) != out.Len() {
		t.Fatalf("the reply is %d bytes, says %d", out.Len(), n)
	}
	var r map[string]string
	if err := json.Unmarshal(out.Bytes(), &r); err != nil {
		t.Fatal(err)
	}
	return r
}

// ⭐ -user с шлюзом, который раздаёт расширение: ID — из его updates.xml,
// копия программы, browser.json с адресом шлюза и токеном, описание host у
// браузеров, профиль которых есть; host отдаёт адрес и токен только этому
// расширению; удаление убирает всё. Шлюз без расширения — браузер не
// трогается.
func TestUserBrowser(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the registry: scripts/windows-check.ps1")
	}
	s := newStand(t)
	s.m.elevated = false
	s.file("ivanov")
	s.exe = filepath.Join(s.dir, "essetup")
	os.WriteFile(s.exe, []byte("#!/bin/sh\n# the program\n"), 0o755)
	chromium := filepath.Join(s.home, ".config", "chromium")
	os.MkdirAll(chromium, 0o700)
	var asked []string
	s.fetch = func(url string) ([]byte, error) {
		asked = append(asked, url)
		return browserext.UpdateXML(testExtension, "1.0.0", "https://gate.office.example:8443"+browserext.CRXPath), nil
	}
	code, out, errs := s.run("-user", "-no-pause")
	if code != 0 || errs != "" {
		t.Fatalf("exit %d\n%s\n%s", code, out, errs)
	}
	if len(asked) != 1 || asked[0] != "https://gate.office.example:8443/browser/updates.xml" {
		t.Fatalf("asked %v", asked)
	}
	dir := browserDir(s.home)
	var c browserConfig
	json.Unmarshal([]byte(s.read(filepath.Join(dir, browserFile))), &c)
	if c.Gateway != "https://gate.office.example:8443" || c.Token != testToken || c.Extension != testExtension {
		t.Fatalf("browser.json: %+v", c)
	}
	if fi, _ := os.Stat(filepath.Join(dir, browserFile)); fi.Mode().Perm() != 0o600 {
		t.Fatalf("browser.json mode %v", fi.Mode())
	}
	if s.read(hostExe(s.home)) != s.read(s.exe) {
		t.Fatal("no copy of the program")
	}
	var m struct {
		Name, Path, Type string
		Allowed          []string `json:"allowed_origins"`
	}
	json.Unmarshal([]byte(s.read(filepath.Join(chromium, "NativeMessagingHosts", hostManifest))), &m)
	if m.Name != hostName || m.Path != hostExe(s.home) || m.Type != "stdio" || len(m.Allowed) != 1 || m.Allowed[0] != "chrome-extension://"+testExtension+"/" {
		t.Fatalf("the host's manifest: %+v", m)
	}
	if _, err := os.Stat(filepath.Join(s.home, ".config", "google-chrome")); err == nil {
		t.Fatal("a profile of Chrome made up")
	}
	if !strings.Contains(out, "the browser: the extension "+testExtension) || !strings.Contains(out, "Chromium") || strings.Contains(out, testToken) {
		t.Fatalf("the output:\n%s", out)
	}
	if r := ask(t, "chrome-extension://"+testExtension+"/", s.home); r["gateway"] != c.Gateway || r["token"] != testToken {
		t.Fatalf("the reply: %v", r)
	}
	if r := ask(t, "chrome-extension://bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb/", s.home); r["token"] != "" || r["error"] == "" {
		t.Fatalf("another extension got: %v", r)
	}

	if code, out, errs := s.run("-user", "-remove", "-no-pause"); code != 0 || errs != "" || !strings.Contains(out, "removed the browser's settings") {
		t.Fatalf("remove: %d\n%s\n%s", code, out, errs)
	}
	for _, p := range []string{dir, filepath.Join(chromium, "NativeMessagingHosts", hostManifest)} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("%s is left: %v", p, err)
		}
	}
	if r := ask(t, "chrome-extension://"+testExtension+"/", s.home); r["token"] != "" || !strings.Contains(r["error"], "essetup -user") {
		t.Fatalf("after removal: %v", r)
	}

	// Шлюз без расширения (404) — браузер не трогается, это не ошибка.
	s.fetch = func(string) ([]byte, error) { return nil, statusError{404} }
	if code, out, errs := s.run("-user", "-no-pause"); code != 0 || errs != "" || !strings.Contains(out, "does not hand out the browser extension") {
		t.Fatalf("no extension: %d\n%s\n%s", code, out, errs)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("the browser is set up without an extension")
	}
	// Шлюз молчит о расширении — замечание, остальное записано.
	s.fetch = func(string) ([]byte, error) { return []byte("<html/>"), nil }
	if code, _, errs := s.run("-user", "-no-pause"); code != 0 || !strings.Contains(errs, "warning: the browser is not set up") {
		t.Fatalf("a broken answer: %d %s", code, errs)
	}
}

// Браузер запускает программу с адресом расширения первым словом: это host,
// а не настройка.
func TestHostLaunch(t *testing.T) {
	if !hostLaunch([]string{"chrome-extension://" + testExtension + "/", "--parent-window=0"}) || hostLaunch([]string{"-user"}) || hostLaunch(nil) {
		t.Fatal("hostLaunch")
	}
	var out bytes.Buffer
	if code := host("chrome-extension://x/", strings.NewReader("\xff\xff\xff\x7f"), &out, t.TempDir()); code == 0 || out.Len() != 0 {
		t.Fatal("a question of 2 GiB is taken")
	}
}
