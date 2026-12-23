// verifypage собирает страницу проверки доказательства в браузере
// (internal/verifypage, DECISIONS, п. 136):
//
//	go run ./scripts/verifypage -o dist/esverify.html
//
// esverify собирается под js/wasm теми же ключами, что программы выпуска
// (scripts/release.sh), wasm_exec.js — из того же Go, корни служб времени — из
// configs/tsa. Запускать из корня репозитория.
package main

import (
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/Nikolay1994Kaz/evidencestore/internal/verifypage"
)

// authorities — папка configs/tsa → как службу зовут люди.
var authorities = []struct{ dir, ru, en string }{{"digicert", "DigiCert", "DigiCert"}, {"nca-kz", "НУЦ РК", "the NCA of Kazakhstan"}}

func main() {
	out := flag.String("o", "esverify.html", "the page")
	flag.Parse()
	if err := run(*out); err != nil {
		fmt.Fprintln(os.Stderr, "verifypage:", err)
		os.Exit(1)
	}
}

func run(out string) error {
	tmp, err := os.MkdirTemp("", "verifypage-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	wasm := filepath.Join(tmp, "esverify.wasm")
	build := exec.Command("go", "build", "-trimpath", "-ldflags", "-s -w", "-o", wasm, "./cmd/esverify")
	build.Env = append(os.Environ(), "GOOS=js", "GOARCH=wasm", "CGO_ENABLED=0")
	build.Stdout, build.Stderr = os.Stdout, os.Stderr
	if err := build.Run(); err != nil {
		return fmt.Errorf("building esverify for the browser: %w", err)
	}
	var p verifypage.Parts
	if p.Program, err = os.ReadFile(wasm); err != nil {
		return err
	}
	root, err := exec.Command("go", "env", "GOROOT").Output()
	if err != nil {
		return fmt.Errorf("go env GOROOT: %w", err)
	}
	glue, err := os.ReadFile(filepath.Join(strings.TrimSpace(string(root)), "lib", "wasm", "wasm_exec.js"))
	if err != nil {
		return err
	}
	p.Glue = string(glue)
	for _, a := range authorities {
		files, err := filepath.Glob(filepath.Join("configs", "tsa", a.dir, "*.c*r*")) // .crt и .cer
		if err != nil {
			return err
		}
		if len(files) == 0 {
			return fmt.Errorf("configs/tsa/%s: no certificates; run it from the root of the repository", a.dir)
		}
		for _, f := range files {
			der, err := os.ReadFile(f)
			if err != nil {
				return err
			}
			p.Roots = append(p.Roots, verifypage.Root{RU: a.ru, EN: a.en, DER: der})
		}
	}
	html, err := verifypage.Build(p)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
		return err
	}
	return os.WriteFile(out, html, 0o644)
}
