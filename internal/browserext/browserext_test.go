package browserext

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/Nikolay1994Kaz/evidencestore/internal/crx"
)

// Расширение собирается подписанным: ID у CRX — от ключа, в manifest.json —
// тот же открытый ключ и версия; та же сборка дважды — тот же архив.
func TestBuild(t *testing.T) {
	path := filepath.Join(t.TempDir(), "browser.pem")
	if err := NewKey(path); err != nil {
		t.Fatal(err)
	}
	if err := NewKey(path); err == nil {
		t.Fatal("a key over the key")
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode())
	}
	key, err := LoadKey(path)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Build(key)
	if err != nil {
		t.Fatal(err)
	}
	id, archive, err := crx.Read(b.CRX)
	if err != nil || id != b.ID || !bytes.Equal(archive, b.Zip) || b.Version != extensionVersion {
		t.Fatalf("built: %q %q %v", id, b.Version, err)
	}
	z, err := zip.NewReader(bytes.NewReader(b.Zip), int64(len(b.Zip)))
	if err != nil {
		t.Fatal(err)
	}
	var m struct{ Key, Version string }
	names := map[string]bool{}
	for _, f := range z.File {
		names[f.Name] = true
		if f.Name == "manifest.json" {
			r, _ := f.Open()
			raw, _ := io.ReadAll(r)
			json.Unmarshal(raw, &m)
		}
	}
	der, _ := base64.StdEncoding.DecodeString(m.Key)
	if crx.ID(der) != b.ID || !names["background.js"] || !names["content.js"] || !names["page.js"] {
		t.Fatalf("manifest key %q, files %v", m.Key, names)
	}
	again, _ := Build(key)
	if !bytes.Equal(again.Zip, b.Zip) {
		t.Fatal("the same key and files gave another archive")
	}
	up := UpdateXML(b.ID, b.Version, "https://gate.office.example:8443"+CRXPath)
	if UpdateID(up) != b.ID || !bytes.Contains(up, []byte("codebase='https://gate.office.example:8443/browser/extension.crx' version='"+b.Version+"'")) {
		t.Fatalf("updates.xml: %s", up)
	}
	for _, bad := range []string{"", "<gupdate/>", "<gupdate><app appid='x'/></gupdate>"} {
		if UpdateID([]byte(bad)) != "" {
			t.Fatalf("an ID from %q", bad)
		}
	}
	os.WriteFile(path, []byte("-----BEGIN RSA PRIVATE KEY-----\nAA==\n-----END RSA PRIVATE KEY-----\n"), 0o600)
	if _, err := LoadKey(path); err == nil {
		t.Fatal("a PKCS #1 file read as the key")
	}
}

// Версия расширения — то, по чему браузер решает, брать ли новое: файлы
// расширения изменились, а версия в manifest.json прежняя, — браузеры офиса
// останутся со старым. Изменили файлы — поднимите "version" в manifest.json
// и запишите здесь новые версию и сумму.
const (
	extensionVersion = "1.0.0"
	extensionSum     = "a1908f779f511fb1550a91bfdcf9bfb2998ff2fadb703d8000728b2dd52f00c8"
)

func TestVersionRaised(t *testing.T) {
	h := sha256.New()
	var version string
	fs.WalkDir(files, "extension", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		raw, _ := files.ReadFile(p)
		if p == "extension/manifest.json" {
			var m struct{ Version string }
			json.Unmarshal(raw, &m)
			version = m.Version
		}
		h.Write([]byte(p + "\x00"))
		h.Write(raw)
		return nil
	})
	sum := hex.EncodeToString(h.Sum(nil))
	if version != extensionVersion || sum != extensionSum {
		t.Fatalf("the extension's files changed (sum %s) or its version did (%s): raise \"version\" in extension/manifest.json, then set extensionVersion and extensionSum here", sum, version)
	}
}
