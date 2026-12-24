package main

// Установка хранилища службой systemd, без контейнера (DECISIONS, п. 140):
// этими командами его заводит deploy/linux/install-store.sh. host init — то же,
// что docker init, но каталоги, адрес и порт называет установщик; host
// add-source — источник с выпущенным сборщику сертификатом. Сертификат ложится
// в папку, откуда его забирает установщик, — архива для другого хоста здесь
// нет: сборщик офиса один на все источники, и сертификаты уходят ему вместе.

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Nikolay1994Kaz/evidencestore/internal/config"
	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
)

func cmdHost(args []string) error {
	if len(args) == 0 {
		return errors.New("host: init or add-source")
	}
	switch args[0] {
	case "init":
		return cmdHostInit(args[1:], os.Stdout)
	case "add-source":
		return cmdHostAddSource(args[1:], os.Stdout)
	}
	return fmt.Errorf("host: unknown command %q: init or add-source", args[0])
}

func cmdHostInit(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("host init", flag.ExitOnError)
	dir := fs.String("dir", "", "the directory of the store's settings and keys, new or empty")
	data := fs.String("data", "", "the directory of the records")
	roots := fs.String("roots", "", "the directory of the root keys, secret: they open the keyring, and nothing else may hold a copy of them")
	backup := fs.String("backup", "", "the directory of the keyring's copy: created here, its parent must exist (another disk)")
	mirror := fs.String("mirror", "", "the directory of the copy of the root keys, secret too: created here, its parent must exist (another disk)")
	hosts := fs.String("host", "", "the names and addresses collectors reach the store by, comma-separated (the server certificate is issued for them)")
	listen := fs.String("listen", "127.0.0.1:8465", "the address the store listens on")
	tsa := fs.String("tsa", "digicert", "time-stamps: digicert, nca (the NCA of Kazakhstan) or local (the demo TSA built into the store, for a trial)")
	tsaDir := fs.String("tsa-files", "", "the directory with the certificates of the time-stamping services (tsa of the release)")
	fs.Parse(args)

	for _, f := range []struct{ name, v string }{{"dir", *dir}, {"data", *data}, {"roots", *roots}, {"backup", *backup}, {"mirror", *mirror}} {
		if !filepath.IsAbs(f.v) {
			return fmt.Errorf("host init: -%s %q: an absolute path", f.name, f.v)
		}
	}
	var names []string
	for h := range strings.SplitSeq(*hosts, ",") {
		if h = strings.TrimSpace(h); h != "" {
			names = append(names, h)
		}
	}
	if len(names) == 0 {
		return errors.New("host init: -host: the names and addresses collectors reach the store by")
	}
	if _, ok := dockerTSA[*tsa]; !ok {
		return fmt.Errorf("host init: -tsa %q: digicert, nca or local", *tsa)
	}
	_, port, err := net.SplitHostPort(*listen)
	if err != nil {
		return fmt.Errorf("host init: -listen %q: host:port", *listen)
	}
	pub, err := setupStore(storePlan{
		dockerPaths: dockerPaths{*dir, *tsaDir, *data, *roots, *backup, *mirror},
		cmd:         "host init", listen: *listen,
		url: "https://" + net.JoinHostPort(names[0], port),
		brokenOff: fmt.Sprintf("nothing is stored yet: empty %s, %s and %s, delete %s and %s, and start again",
			*dir, *data, *roots, *backup, *mirror),
	}, names, *tsa)
	if err != nil {
		return err
	}
	fmt.Fprintln(out, pub)
	return nil
}

func hasGatewayKey(s config.Source, key string) bool {
	return strings.EqualFold(s.GatewayKey, key) ||
		slices.ContainsFunc(s.GatewayKeys, func(k gateway.KeyEntry) bool { return strings.EqualFold(k.Key, key) })
}

// cmdHostAddSource добавляет источник, если его ещё нет. Есть он и с тем же
// ключом шлюза — ничего не меняется («kept»): установщик зовёт команду на
// каждый источник при каждом запуске. Ключ другой — отказ: прежние квитанции
// подписаны прежним ключом, и молча сменить его значит объявить их чужими.
func cmdHostAddSource(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("host add-source", flag.ExitOnError)
	cfgPath := fs.String("config", "", "the store's config")
	name := fs.String("name", "", "the source's name")
	contentType := fs.String("content-type", "receipt/v2", "what is in the records")
	gatewayKey := fs.String("gateway-key", "", "the public key the receipts are signed with (64 hex)")
	subject := fs.String("subject-field", "", "the field records are told apart by")
	retention := fs.Int("retention-months", 0, "months to keep the source's records before their key is offered for destruction; 0 — forever")
	issued := fs.String("out", "", "the directory the collector's certificate and key are written to: NAME.crt, NAME.key")
	fs.Parse(args)

	if !safeName(*name) {
		return fmt.Errorf("host add-source: -name %q: lowercase letters, digits, '-' and '_', starting with a letter or a digit, at most 63", *name)
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	if have, ok := cfg.Source(*name); ok {
		if *gatewayKey != "" && !hasGatewayKey(have, *gatewayKey) {
			return fmt.Errorf("host add-source: the source %s is in %s with another gateway key. The receipts in the store are signed with the earlier key: add the new one to its gateway_keys (docs/receipts.md) and run this again", *name, *cfgPath)
		}
		fmt.Fprintln(out, "kept")
		return nil
	}
	entry := map[string]any{"name": *name, "content_type": *contentType}
	if *gatewayKey != "" {
		entry["gateway_key"] = *gatewayKey
	}
	if *subject != "" {
		entry["subject_field"] = *subject
	}
	if *retention != 0 {
		entry["retention_months"] = *retention
	}
	src, err := newSource("host add-source", *cfgPath, *name, entry)
	if err != nil {
		return err
	}
	defer os.Remove(src.tmp)
	// Сертификат — раньше конфига: оборвалось между ними — источника в конфиге
	// нет, и следующий запуск выпустит новый поверх.
	if err := src.cert.Write(*issued, *name); err != nil {
		return fmt.Errorf("host add-source: %w (the config is unchanged)", err)
	}
	if err := os.Rename(src.tmp, *cfgPath); err != nil {
		return fmt.Errorf("host add-source: %w", err)
	}
	fmt.Fprintln(out, "added")
	return nil
}
