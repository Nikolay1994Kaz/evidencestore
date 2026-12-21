package main

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Nikolay1994Kaz/evidencestore/internal/browserext"
	"github.com/Nikolay1994Kaz/evidencestore/internal/crx"
)

// esgate browser создаёт ключ один раз и называет ID и строку политики;
// шлюз с этим ключом раздаёт расширение с тем же ID: ответ о версии с
// адресом CRX на том имени, которым его спросили, и сам CRX.
func TestBrowserExtension(t *testing.T) {
	dir, path := checkBench(t, func(s string) string {
		return strings.Replace(s, `"collector_spools"`, `"browser_key": "browser.pem", "collector_spools"`, 1)
	})
	key := filepath.Join(dir, "browser.pem")
	var out, errb bytes.Buffer
	if code := browserCmd([]string{"-key", key, "-new", "-gateway", "https://gate.office.example:8443/", "-unpacked", filepath.Join(dir, "unpacked")}, &out, &errb); code != 0 {
		t.Fatalf("%d %s", code, errb.String())
	}
	k, err := browserext.LoadKey(key)
	if err != nil {
		t.Fatal(err)
	}
	id := crx.ID(crx.PublicKey(k))
	if !strings.Contains(out.String(), "created "+key) || !strings.Contains(out.String(), "extension ID: "+id) ||
		!strings.Contains(out.String(), "  "+id+";https://gate.office.example:8443/browser/updates.xml\n") {
		t.Fatalf("%s", out.String())
	}
	if _, err := os.Stat(filepath.Join(dir, "unpacked", "manifest.json")); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if code := browserCmd([]string{"-key", key, "-new"}, &out, &errb); code != 0 || !strings.Contains(out.String(), "kept "+key) || !strings.Contains(out.String(), "extension ID: "+id) {
		t.Fatalf("again: %d %s", code, out.String())
	}

	cfg, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, lines, err := check(cfg, path); err != nil || !strings.Contains(strings.Join(lines, "\n"), "browser extension "+id+" version ") {
		t.Fatalf("check: %v %q", err, lines)
	}
	mux := http.NewServeMux()
	browserHandlers(mux, cfg.browser)
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()
	get := func(p string) (int, []byte) {
		resp, err := srv.Client().Get(srv.URL + p)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, raw
	}
	code, up := get(browserext.UpdatesPath)
	if code != 200 || browserext.UpdateID(up) != id || !bytes.Contains(up, []byte("codebase='"+srv.URL+browserext.CRXPath+"'")) {
		t.Fatalf("updates.xml: %d %s", code, up)
	}
	code, raw := get(browserext.CRXPath)
	if got, _, err := crx.Read(raw); code != 200 || err != nil || got != id {
		t.Fatalf("the CRX: %d %q %v", code, got, err)
	}

	// Ключ, который не ключ, — отказ при запуске.
	os.WriteFile(key, []byte("not a key"), 0o600)
	if _, err := loadConfig(path); err == nil || !strings.Contains(err.Error(), "browser_key") {
		t.Fatalf("a broken key: %v", err)
	}
}
