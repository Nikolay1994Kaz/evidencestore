// showcase собирает витрину (DECISIONS, п. 168): страницу руководителя над журналом
// выдуманного офиса, которая работает в браузере без сервера.
//
//	go run ./scripts/showcase -o dist/showcase
//	go run ./scripts/showcase -serve 127.0.0.1:8087
//
// Это папка для любого хостинга файлов: index.html — по-русски, en/index.html — по-английски.
// Страница — из internal/view, как в esview; данные пишет и читает internal/showcase под
// js/wasm. Запускать из корня репозитория.
package main

import (
	"bytes"
	"compress/gzip"
	"embed"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/Nikolay1994Kaz/evidencestore/internal/view"
)

//go:embed site
var site embed.FS

func main() {
	out := flag.String("o", "", "the folder to write the demo into; it is made anew")
	serve := flag.String("serve", "", "show the demo on this address, such as 127.0.0.1:8087")
	flag.Parse()
	if err := run(*out, *serve); err != nil {
		fmt.Fprintln(os.Stderr, "showcase:", err)
		os.Exit(1)
	}
}

func run(out, serve string) error {
	if out == "" && serve == "" {
		return errors.New("-o FOLDER or -serve ADDRESS")
	}
	if out == "" {
		tmp, err := os.MkdirTemp("", "showcase-*")
		if err != nil {
			return err
		}
		defer os.RemoveAll(tmp)
		out = filepath.Join(tmp, "site")
	}
	files, err := build()
	if err != nil {
		return err
	}
	if err := write(out, files); err != nil {
		return err
	}
	if serve == "" {
		return nil
	}
	fmt.Println("http://" + serve)
	return http.ListenAndServe(serve, http.FileServer(http.Dir(out)))
}

// build — файлы витрины: имя → содержимое.
func build() (map[string][]byte, error) {
	program, err := compile()
	if err != nil {
		return nil, err
	}
	root, err := exec.Command("go", "env", "GOROOT").Output()
	if err != nil {
		return nil, fmt.Errorf("go env GOROOT: %w", err)
	}
	glue, err := os.ReadFile(filepath.Join(strings.TrimSpace(string(root)), "lib", "wasm", "wasm_exec.js"))
	if err != nil {
		return nil, err
	}
	files := map[string][]byte{"showcase.wasm.gz": program, "wasm_exec.js": glue}
	for _, name := range []string{"worker.js", "showcase.js", "showcase.css"} {
		if files[name], err = fs.ReadFile(site, "site/"+name); err != nil {
			return nil, err
		}
	}
	for _, l := range []struct {
		dir, root string
		english   bool
	}{{"", "", false}, {"en/", "../", true}} {
		page, err := view.Files(l.english)
		if err != nil {
			return nil, err
		}
		for name, raw := range page {
			if name == "index.html" {
				if raw, err = dress(raw, l.root, l.english); err != nil {
					return nil, err
				}
			}
			files[l.dir+name] = raw
		}
	}
	return files, nil
}

// compile собирает программу под браузер и сжимает: хостинг файлов сам её не сожмёт.
func compile() ([]byte, error) {
	tmp, err := os.MkdirTemp("", "showcase-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	wasm := filepath.Join(tmp, "showcase.wasm")
	cmd := exec.Command("go", "build", "-trimpath", "-ldflags", "-s -w", "-o", wasm, "./scripts/showcase/app")
	cmd.Env = append(os.Environ(), "GOOS=js", "GOARCH=wasm", "CGO_ENABLED=0")
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("building the demo for the browser: %w", err)
	}
	raw, err := os.ReadFile(wasm)
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	z, err := gzip.NewWriterLevel(&b, gzip.BestCompression)
	if err != nil {
		return nil, err
	}
	if _, err := z.Write(raw); err != nil {
		return nil, err
	}
	if err := z.Close(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// Запреты страницы: esview ставит их в заголовке ответа, а хостинг файлов — нет. Сверх них
// здесь разрешена одна сборка WebAssembly.
const policy = `<meta http-equiv="Content-Security-Policy" content="default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; base-uri 'none'; form-action 'none'">`

// dress добавляет странице полоску витрины и запреты; root — путь от страницы к корню витрины.
func dress(page []byte, root string, english bool) ([]byte, error) {
	title, about := "Витрина evidencestore: что ИИ-помощники делают в офисе", "Страница руководителя на журнале выдуманного офиса: кто что спросил у ИИ, что личное не ушло в облако, что агенты поменяли в базах и кто это разрешил. Работает в браузере, ставить ничего не нужно."
	if english {
		title, about = "evidencestore demo: what AI assistants do in an office", "The manager's page over the journal of a made-up office: who asked AI what, which private data did not go to the cloud, what agents changed in databases and who allowed it. It runs in the browser, with nothing to install."
	}
	s := string(page)
	for _, x := range []struct{ after, add string }{
		{`<meta charset="utf-8">`, "\n" + policy + "\n" + `<meta name="description" content="` + about + `">` + "\n" + `<meta property="og:title" content="` + title + `">` + "\n" + `<meta property="og:description" content="` + about + `">`},
		{`<link rel="stylesheet" href="app.css">`, "\n" + `<link rel="stylesheet" href="` + root + `showcase.css">`},
	} {
		if strings.Count(s, x.after) != 1 {
			return nil, fmt.Errorf("index.html has no single %s", x.after)
		}
		s = strings.Replace(s, x.after, x.after+x.add, 1)
	}
	const first = `<script src="`
	i := strings.Index(s, first)
	if i < 0 {
		return nil, errors.New("index.html has no scripts")
	}
	return []byte(s[:i] + `<script src="` + root + `showcase.js"></script>` + "\n" + s[i:]), nil
}

// write кладёт витрину в папку out. Чужую папку не трогает: прежнюю витрину узнаёт по
// программе в ней.
func write(out string, files map[string][]byte) error {
	old, err := os.ReadDir(out)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if len(old) > 0 {
		if _, err := os.Stat(filepath.Join(out, "showcase.wasm.gz")); err != nil {
			return fmt.Errorf("%s is not empty and is not a demo: name another folder", out)
		}
		if err := os.RemoveAll(out); err != nil {
			return err
		}
	}
	for name, raw := range files {
		path := filepath.Join(out, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(path, raw, 0o644); err != nil {
			return err
		}
	}
	return nil
}
