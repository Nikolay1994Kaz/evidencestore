// Package browserext — расширение браузера (DECISIONS, п. 123): что человек
// отправил на сайте ИИ (ChatGPT, Claude, Gemini, DeepSeek, Copilot), оно
// видит в миг отправки и передаёт шлюзу (llmgate, browser.go). Файлы
// расширения — в extension/; шлюз собирает из них CRX своим ключом и раздаёт
// машинам офиса: групповая политика ставит расширение по адресу
// updates.xml шлюза, без магазина и без своего веб-сервера.
package browserext

import (
	"archive/zip"
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"embed"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/crx"
)

//go:embed extension
var files embed.FS

// Пути шлюза: CRX и ответ браузеру о его версии (протокол обновлений
// расширений Chrome; его же читает Edge).
const (
	UpdatesPath = "/browser/updates.xml"
	CRXPath     = "/browser/extension.crx"
)

// Built — собранное расширение: ID (от ключа), версия, CRX и тот же архив
// без подписи (распакованное расширение для «Загрузить распакованное»).
type Built struct {
	ID, Version string
	CRX, Zip    []byte
}

// Build собирает расширение, подписанное key. В manifest.json — "key"
// (открытый ключ): распакованное расширение получает тот же ID, что и CRX.
func Build(key *rsa.PrivateKey) (*Built, error) {
	var names []string
	if err := fs.WalkDir(files, "extension", func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			names = append(names, p)
		}
		return err
	}); err != nil {
		return nil, err
	}
	sort.Strings(names)
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	version := ""
	for _, p := range names {
		raw, err := files.ReadFile(p)
		if err != nil {
			return nil, err
		}
		name := p[len("extension/"):]
		if name == "manifest.json" {
			if raw, version, err = withKey(raw, key); err != nil {
				return nil, err
			}
		}
		// Время в архиве — постоянное: тот же ключ и те же файлы — тот же архив.
		w, err := z.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Deflate, Modified: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)})
		if err != nil {
			return nil, err
		}
		if _, err := w.Write(raw); err != nil {
			return nil, err
		}
	}
	if err := z.Close(); err != nil {
		return nil, err
	}
	packed, err := crx.Pack(buf.Bytes(), key)
	if err != nil {
		return nil, err
	}
	return &Built{ID: crx.ID(crx.PublicKey(key)), Version: version, CRX: packed, Zip: buf.Bytes()}, nil
}

// withKey — manifest.json с открытым ключом key и версия расширения из него.
func withKey(raw []byte, key *rsa.PrivateKey) ([]byte, string, error) {
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, "", fmt.Errorf("manifest.json: %w", err)
	}
	v, _ := m["version"].(string)
	if v == "" {
		return nil, "", errors.New("manifest.json: no version")
	}
	m["key"] = base64.StdEncoding.EncodeToString(crx.PublicKey(key))
	out, err := json.MarshalIndent(m, "", "  ")
	return out, v, err
}

// UpdateXML — ответ браузеру на вопрос о версии: где взять CRX (codebase —
// полный адрес) и какой он версии.
func UpdateXML(id, version, codebase string) []byte {
	var b bytes.Buffer
	b.WriteString("<?xml version='1.0' encoding='UTF-8'?>\n<gupdate xmlns='http://www.google.com/update2/response' protocol='2.0'>\n  <app appid='")
	xml.EscapeText(&b, []byte(id))
	b.WriteString("'>\n    <updatecheck codebase='")
	xml.EscapeText(&b, []byte(codebase))
	b.WriteString("' version='")
	xml.EscapeText(&b, []byte(version))
	b.WriteString("' />\n  </app>\n</gupdate>\n")
	return b.Bytes()
}

// UpdateID — ID расширения из ответа UpdateXML; "" — ответ не такой.
func UpdateID(raw []byte) string {
	var r struct {
		Apps []struct {
			ID string `xml:"appid,attr"`
		} `xml:"app"`
	}
	if xml.Unmarshal(raw, &r) != nil || len(r.Apps) != 1 || !validID(r.Apps[0].ID) {
		return ""
	}
	return r.Apps[0].ID
}

// validID — ID расширения: 32 буквы a…p.
func validID(s string) bool {
	if len(s) != 32 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 'a' || s[i] > 'p' {
			return false
		}
	}
	return true
}

// LoadKey — ключ расширения из файла PEM (PKCS #8, как у Chrome
// --pack-extension-key).
func LoadKey(path string) (*rsa.PrivateKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	b, _ := pem.Decode(raw)
	if b == nil || b.Type != "PRIVATE KEY" {
		return nil, fmt.Errorf("%s: not a PEM private key (PKCS #8)", path)
	}
	k, err := x509.ParsePKCS8PrivateKey(b.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	key, ok := k.(*rsa.PrivateKey)
	if !ok || key.N.BitLen() < 2048 {
		return nil, fmt.Errorf("%s: an RSA key of 2048 bits or more", path)
	}
	return key, nil
}

// NewKey создаёт ключ расширения в path (RSA 2048, PKCS #8, права 0600);
// файл, который уже есть, не трогает: ключ — это ID расширения у всех машин
// офиса.
func NewKey(path string) error {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if err := pem.Encode(f, &pem.Block{Type: "PRIVATE KEY", Bytes: der}); err != nil {
		f.Close()
		os.Remove(path)
		return err
	}
	return f.Close()
}

// Files — файлы архива расширения: имя — содержимое.
func Files(zipped []byte) (map[string][]byte, error) {
	z, err := zip.NewReader(bytes.NewReader(zipped), int64(len(zipped)))
	if err != nil {
		return nil, err
	}
	out := map[string][]byte{}
	for _, f := range z.File {
		if strings.ContainsAny(f.Name, `/\:`) || f.Name == "" || f.Name[0] == '.' {
			return nil, fmt.Errorf("a file %q in the extension", f.Name)
		}
		r, err := f.Open()
		if err != nil {
			return nil, err
		}
		raw, err := io.ReadAll(io.LimitReader(r, 4<<20))
		r.Close()
		if err != nil {
			return nil, err
		}
		out[f.Name] = raw
	}
	return out, nil
}
