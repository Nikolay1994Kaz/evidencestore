// Package verifypage — проверка доказательства в браузере (DECISIONS, п. 136):
// одна страница, в которой лежит сама программа esverify, собранная в
// WebAssembly. Её открывают двойным щелчком, без сервера и без интернета:
// положили файлы — страница говорит словами, сходится ли доказательство.
//
// Проверяет не страница, а esverify — та же, что в терминале, без единой правки:
// файлы ей даёт engine.js (диск в памяти), а app.js узнаёт положенное по
// содержимому, зовёт её и пересказывает отчёт. Своих правил проверки у страницы
// нет, и разойтись с программой им не в чем.
//
// Страница ничего не отправляет: это сказано и браузеру (CSP: connect-src нет,
// скрипты — только те, что вшиты, по их хэшам).
package verifypage

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"crypto/x509"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

//go:embed page.html
var page string

//go:embed page.css
var style string

//go:embed engine.js
var engine string

//go:embed app.js
var app string

//go:embed checks.ru.json
var checks string

//go:embed notes.ru.json
var notes string

// Root — сертификат службы времени, которой страница доверяет сразу: как службу
// зовут по-русски и по-английски и сам сертификат (DER).
type Root struct {
	RU, EN string
	DER    []byte
}

// Parts — из чего собирается страница.
type Parts struct {
	// Program — esverify под js/wasm; Glue — wasm_exec.js того же Go, которым она
	// собрана: с другим она не запустится.
	Program []byte
	Glue    string
	Roots   []Root
}

// Build — страница целиком: один файл HTML. Из одних и тех же частей — один и
// тот же файл.
func Build(p Parts) ([]byte, error) {
	if !bytes.HasPrefix(p.Program, []byte("\x00asm")) {
		return nil, errors.New("verifypage: the program is not WebAssembly")
	}
	if len(p.Roots) == 0 {
		return nil, errors.New("verifypage: no certificates of a time-stamp authority")
	}
	type root struct {
		Name map[string]string `json:"name"`
		DER  string            `json:"der"`
	}
	var roots []root
	for _, r := range p.Roots {
		if _, err := x509.ParseCertificate(r.DER); err != nil {
			return nil, fmt.Errorf("verifypage: a certificate of %s: %w", r.EN, err)
		}
		roots = append(roots, root{map[string]string{"ru": r.RU, "en": r.EN}, base64.StdEncoding.EncodeToString(r.DER)})
	}
	rootsJSON, err := json.Marshal(roots)
	if err != nil {
		return nil, err
	}
	var packed bytes.Buffer
	z, _ := gzip.NewWriterLevel(&packed, gzip.BestCompression) // без времени: файл один и тот же
	if _, err := z.Write(p.Program); err != nil {
		return nil, err
	}
	if err := z.Close(); err != nil {
		return nil, err
	}
	scripts := []string{engine, p.Glue, app}
	csp := "default-src 'none'; script-src 'wasm-unsafe-eval'"
	for _, s := range scripts {
		if low := strings.ToLower(s); strings.Contains(low, "</script") || strings.Contains(low, "<!--") {
			return nil, errors.New("verifypage: a script that would end its own element")
		}
		csp += " " + hash(s)
	}
	csp += "; style-src " + hash(style) + "; form-action 'none'; base-uri 'none'"
	parts := map[string]string{
		"csp": csp, "style": style, "engine": engine, "glue": p.Glue, "app": app,
		"roots": string(rootsJSON), "checks": checks, "notes": notes, "program": base64.StdEncoding.EncodeToString(packed.Bytes()),
	}
	var out bytes.Buffer
	for rest := page; ; {
		text, after, ok := strings.Cut(rest, "{{")
		out.WriteString(text)
		if !ok {
			return out.Bytes(), nil
		}
		name, tail, ok := strings.Cut(after, "}}")
		v, known := parts[name]
		if !ok || !known {
			return nil, fmt.Errorf("verifypage: the page has no part %q", name)
		}
		if name == "roots" || name == "checks" || name == "notes" {
			// Данные внутри script: «<» кончил бы его раньше времени.
			v = strings.ReplaceAll(v, "<", `\u003c`)
		}
		out.WriteString(v)
		rest = tail
	}
}

// hash — разрешение CSP на один вшитый скрипт или стиль.
func hash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
}
