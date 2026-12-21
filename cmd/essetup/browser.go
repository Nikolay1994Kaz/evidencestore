package main

// Расширение браузера (DECISIONS, п. 123): что человек отправил на сайте ИИ
// из Chrome или Edge, расширение передаёт шлюзу с его личным токеном. Само
// расширение ставит групповая политика с адреса шлюза; адрес шлюза и токен
// оно берёт у essetup на этой машине — native messaging: браузер запускает
// копию essetup из профиля человека (host evidencestore.browser), и та
// отвечает тем, что записала настройка -user. ID расширения essetup узнаёт
// у шлюза (updates.xml): только это расширение и может спросить.

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/Nikolay1994Kaz/evidencestore/internal/browserext"
	"github.com/Nikolay1994Kaz/evidencestore/internal/clientsetup"
)

const (
	// hostName — имя host native messaging у браузера.
	hostName = "evidencestore.browser"
	// browserFile — адрес шлюза, токен и ID расширения: их отдаёт host.
	browserFile = "browser.json"
	// hostManifest — описание host для браузера.
	hostManifest = hostName + ".json"
	// maxHostMessage — предел вопроса расширения.
	maxHostMessage = 1 << 20
)

// browserConfig — то, что host отдаёт расширению, и чьему.
type browserConfig struct {
	Gateway   string `json:"gateway"`
	Token     string `json:"token"`
	Extension string `json:"extension"`
}

// browserDir — папка essetup в профиле home: копия программы для браузера,
// browser.json и описание host.
func browserDir(home string) string {
	if runtime.GOOS == "windows" {
		return filepath.Join(home, "AppData", "Local", "evidencestore")
	}
	return filepath.Join(home, ".local", "share", "evidencestore")
}

// hostExe — копия программы, которую запускает браузер.
func hostExe(home string) string {
	name := "essetup"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	return filepath.Join(browserDir(home), name)
}

// hostLaunch — программу запустил браузер как host native messaging: первым
// словом идёт страница расширения (chrome-extension://ID/).
func hostLaunch(args []string) bool {
	return len(args) > 0 && strings.HasPrefix(args[0], "chrome-extension://")
}

// host отвечает расширению origin на один вопрос: адрес шлюза и токен
// (или чего нет). Браузер запускает host на каждый вопрос заново.
func host(origin string, in io.Reader, out io.Writer, home string) int {
	var n uint32
	if err := binary.Read(in, binary.NativeEndian, &n); err != nil || n > maxHostMessage {
		return 1
	}
	if _, err := io.CopyN(io.Discard, in, int64(n)); err != nil {
		return 1
	}
	reply := map[string]string{}
	raw, err := os.ReadFile(filepath.Join(browserDir(home), browserFile))
	var c browserConfig
	if err == nil {
		err = json.Unmarshal(raw, &c)
	}
	switch {
	case err != nil || c.Gateway == "" || c.Token == "":
		reply["error"] = "this person's browser is not set up: essetup -user sets it up"
	case origin != "chrome-extension://"+c.Extension+"/":
		reply["error"] = "this extension is not the gateway's"
	default:
		reply["gateway"], reply["token"] = c.Gateway, c.Token
	}
	b, _ := json.Marshal(reply)
	if err := binary.Write(out, binary.NativeEndian, uint32(len(b))); err != nil {
		return 1
	}
	if _, err := out.Write(b); err != nil {
		return 1
	}
	return 0
}

// browserSetup — расширение браузера этого человека: спросить у шлюза ID
// расширения, записать browser.json, копию программы и описание host,
// назвать host браузерам. Шлюз без расширения — ничего, с замечанием.
func browserSetup(o *options, s *clientsetup.Setup, e env, say func(string, ...any)) error {
	raw, err := e.fetch(s.Base() + browserext.UpdatesPath)
	var st statusError
	if errors.As(err, &st) && st.code == 404 {
		say("the browser: the gateway does not hand out the browser extension (no browser_key in its config), so the browser is left alone")
		return nil
	}
	if err != nil {
		return fmt.Errorf("the gateway's browser extension (%s): %w", browserext.UpdatesPath, err)
	}
	id := browserext.UpdateID(raw)
	if id == "" {
		return fmt.Errorf("the gateway's %s names no extension", browserext.UpdatesPath)
	}
	dir := browserDir(o.userHome)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	cfg, _ := json.MarshalIndent(browserConfig{Gateway: s.Base(), Token: s.Token, Extension: id}, "", "  ")
	if err := writeFileAtomic(filepath.Join(dir, browserFile), cfg, 0o600); err != nil {
		return err
	}
	exe := hostExe(o.userHome)
	if e.exe != exe {
		prog, err := os.ReadFile(e.exe)
		if err != nil {
			return fmt.Errorf("the program for the browser: %w", err)
		}
		if old, err := os.ReadFile(exe); err != nil || string(old) != string(prog) {
			// Копию, которую браузер держит запущенной, Windows заменить не
			// даёт: остаётся прежняя — она отвечает так же, по browser.json.
			if err := writeFileAtomic(exe, prog, 0o700); err != nil && !(runtime.GOOS == "windows" && fileExists(exe)) {
				return err
			}
		}
	}
	manifest, _ := json.MarshalIndent(map[string]any{
		"name":            hostName,
		"description":     "evidencestore: the gateway's address and this person's token, for the evidencestore browser extension",
		"path":            exe,
		"type":            "stdio",
		"allowed_origins": []string{"chrome-extension://" + id + "/"},
	}, "", "  ")
	path := filepath.Join(dir, hostManifest)
	if err := writeFileAtomic(path, manifest, 0o644); err != nil {
		return err
	}
	where, err := registerHost(o.userHome, path, manifest)
	if err != nil {
		return err
	}
	say("the browser: the extension %s gets the gateway's address and the token from %s (%s); the extension itself comes with a group policy", id, exe, strings.Join(where, ", "))
	return nil
}

// browserRemove убирает настройку браузера; что не убралось, не мешает
// остальному.
func browserRemove(home string, say func(string, ...any)) error {
	var errs []error
	where, err := unregisterHost(home)
	if err != nil {
		errs = append(errs, err)
	}
	dir := browserDir(home)
	removed := len(where) > 0
	for _, name := range []string{browserFile, hostManifest, filepath.Base(hostExe(home))} {
		err := os.Remove(filepath.Join(dir, name))
		switch {
		case err == nil:
			removed = true
		case errors.Is(err, os.ErrNotExist):
		case name == filepath.Base(hostExe(home)):
			// Запущенную браузером копию Windows удалить не даёт; без
			// browser.json она ничего не отдаёт.
		default:
			errs = append(errs, err)
		}
	}
	os.Remove(dir) // пустую
	if removed {
		say("removed the browser's settings (%s)", dir)
	}
	return errors.Join(errs...)
}

// writeFileAtomic пишет файл целиком или не пишет: через временный рядом.
func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	_, err = tmp.Write(data)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Chmod(tmp.Name(), mode)
	}
	if err == nil {
		err = os.Rename(tmp.Name(), path)
	}
	if err != nil {
		os.Remove(tmp.Name())
	}
	return err
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
