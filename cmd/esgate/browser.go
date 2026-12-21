package main

// Расширение браузера (DECISIONS, п. 123): шлюз с ключом расширения
// (browser_key) собирает его и раздаёт машинам офиса — Chrome и Edge ставят
// его по групповой политике ExtensionInstallForcelist с адресом updates.xml
// шлюза. esgate browser создаёт ключ и называет ID расширения и строку
// политики.

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/browserext"
)

// browserKeyWhy — чем опасен ключ расширения, открытый всем.
const browserKeyWhy = "whoever reads it can sign an extension with this gateway's extension ID, and an office browser that fetches it from a server they control takes it as the gateway's"

const browserUsage = `usage: esgate browser -key FILE [-new] [-gateway URL] [-unpacked DIR]

The browser extension: what a person sends on an AI chat site (ChatGPT,
Claude, Gemini, DeepSeek, Copilot) goes to the gateway, which records it.
The gateway signs the extension with its key and serves it to the office's
browsers at /browser/updates.xml; group policy installs it from there.

  -key FILE      the extension's key (PEM); the same key, the same extension ID
  -new           create the key if FILE does not exist
  -gateway URL   the gateway's address as the office's machines call it, for
                 the policy line (default: from the server file, if any)
  -unpacked DIR  also write the extension unpacked into DIR (a new folder),
                 to load it by hand or to publish it in a store

Then put "browser_key": "FILE" in the gateway's config and restart it.
`

func browserCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("esgate browser", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, browserUsage) }
	key := fs.String("key", "", "the extension's key (PEM)")
	create := fs.Bool("new", false, "create the key if there is none")
	gateway := fs.String("gateway", "", "the gateway's address as the office's machines call it")
	unpacked := fs.String("unpacked", "", "write the extension unpacked into this new folder")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 || *key == "" {
		fs.Usage()
		return 2
	}
	if err := browserRun(*key, *create, *gateway, *unpacked, stdout); err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	return 0
}

func browserRun(keyFile string, create bool, gateway, unpacked string, stdout io.Writer) error {
	if create {
		switch err := browserext.NewKey(keyFile); {
		case err == nil:
			fmt.Fprintln(stdout, "created", keyFile, "(keep it: the extension's ID on every office machine comes from it)")
		case errors.Is(err, os.ErrExist):
			fmt.Fprintln(stdout, "kept", keyFile, "(it is there already)")
		default:
			return err
		}
	}
	k, err := browserext.LoadKey(keyFile)
	if err != nil {
		return err
	}
	b, err := browserext.Build(k)
	if err != nil {
		return err
	}
	if gateway == "" {
		if d, err := readServerDefaults(serverFile); err == nil && d != nil {
			gateway = d.Gateway
		}
	}
	if gateway == "" {
		gateway = "https://GATEWAY:8443"
	}
	if unpacked != "" {
		if err := writeUnpacked(b.Zip, unpacked); err != nil {
			return err
		}
		fmt.Fprintln(stdout, "unpacked into", unpacked)
	}
	fmt.Fprintln(stdout, "extension ID:", b.ID)
	fmt.Fprintln(stdout, "version:     ", b.Version)
	fmt.Fprintf(stdout, "gateway config: \"browser_key\": %q\n", keyFile)
	fmt.Fprintln(stdout, "group policy for Chrome and Edge, ExtensionInstallForcelist:")
	fmt.Fprintln(stdout, "  "+b.ID+";"+strings.TrimRight(gateway, "/")+browserext.UpdatesPath)
	return nil
}

// writeUnpacked — архив расширения файлами в новую папку dir.
func writeUnpacked(zipped []byte, dir string) error {
	if err := os.Mkdir(dir, 0o755); err != nil {
		return err
	}
	files, err := browserext.Files(zipped)
	if err != nil {
		return err
	}
	for name, raw := range files {
		if err := os.WriteFile(filepath.Join(dir, name), raw, 0o644); err != nil {
			return err
		}
	}
	return nil
}

// browserText — строки esgate -check о расширении.
func browserText(cfg *Config) []string {
	if cfg.browser == nil {
		return nil
	}
	return []string{"browser extension " + cfg.browser.ID + " version " + cfg.browser.Version + ": served at " + browserext.UpdatesPath +
		"; group policy ExtensionInstallForcelist: " + cfg.browser.ID + ";https://<the gateway's address>" + browserext.UpdatesPath}
}

// browserHandlers — раздача расширения: ответ о версии и сам CRX. Без
// токена: браузер спрашивает их сам, а секретов в расширении нет — адрес
// шлюза и токен человека оно берёт у essetup на машине.
func browserHandlers(mux *http.ServeMux, b *browserext.Built) {
	if b == nil {
		return
	}
	mux.HandleFunc("GET "+browserext.UpdatesPath, func(w http.ResponseWriter, r *http.Request) {
		scheme := "https"
		if r.TLS == nil {
			scheme = "http"
		}
		w.Header().Set("Content-Type", "application/xml; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		w.Write(browserext.UpdateXML(b.ID, b.Version, scheme+"://"+r.Host+browserext.CRXPath))
	})
	mux.HandleFunc("GET "+browserext.CRXPath, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-chrome-extension")
		w.Header().Set("Cache-Control", "no-cache")
		http.ServeContent(w, r, "extension.crx", time.Time{}, bytes.NewReader(b.CRX))
	})
}
