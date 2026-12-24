package main

import (
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
	"github.com/Nikolay1994Kaz/evidencestore/internal/users"
	"github.com/Nikolay1994Kaz/evidencestore/internal/view"
	"github.com/Nikolay1994Kaz/evidencestore/internal/winacl"
)

// checkSettings — -check: то, что проверяет запуск, без запуска (права файлов,
// сертификат, список сотрудников), и то, о чём служба промолчала бы: файлы
// квитанций, которых ей не прочесть, маска, под которую ничего не подходит, и
// чужой gateway_key — с ним страница назвала бы нецелой каждую квитанцию.
// База из postgres не открывается: в ней служба заводит свои таблицы.
func checkSettings(configPath string, cfg *Config, keys *gateway.KeySet, out io.Writer) error {
	log := slog.New(slog.NewTextHandler(out, &slog.HandlerOptions{Level: slog.LevelWarn, ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
		if a.Key == slog.TimeKey {
			return slog.Attr{}
		}
		return a
	}}))
	if err := checkFiles(configPath, cfg); err != nil {
		return err
	}
	if cfg.TLSCert != "" {
		if _, err := tls.LoadX509KeyPair(cfg.TLSCert, cfg.TLSKey); err != nil {
			return fmt.Errorf("tls_cert, tls_key: %w", err)
		}
	}
	var errs []error
	source := func(what string, files []string, keys *gateway.KeySet) {
		s := view.ActionSource{Name: what, Files: files, Keys: keys}
		n, err := s.Readable()
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: the receipts cannot be read: %w", what, err))
			return
		}
		if n == 0 {
			fmt.Fprintf(out, "%s: no file matches %s yet\n", what, strings.Join(files, ", "))
			return
		}
		at, err := s.LastReceipt()
		switch {
		case err != nil:
			errs = append(errs, fmt.Errorf("%s: %w", what, err))
		case at.IsZero():
			fmt.Fprintf(out, "%s: files of receipts: %d, nothing in them yet\n", what, n)
		default:
			fmt.Fprintf(out, "%s: files of receipts: %d, the last receipt is of %s\n", what, n, at.UTC().Format(time.RFC3339))
		}
	}
	source("requests to the models", cfg.Receipts, keys)
	for _, a := range cfg.actions {
		source("actions of "+a.Name, a.Files, a.Keys)
	}
	if cfg.Postgres != "" {
		fmt.Fprintf(out, "the list is kept in PostgreSQL for %d days; the database is not opened by -check\n", cfg.KeepDays)
	}
	if cfg.UsersFile == "" {
		fmt.Fprintln(out, "one token for everybody opens the page (token_sha256), and it sees every department")
		return errors.Join(errs...)
	}
	people, err := users.Load(cfg.UsersFile, users.Options{Service: cfg.Service, Log: log,
		Check: func([]users.Entry) error { return winacl.CheckConfig(cfg.UsersFile) }})
	if err != nil {
		return errors.Join(append(errs, err)...)
	}
	n := 0
	for _, p := range people.People() {
		if !slices.Contains(p.Access, cfg.Service) {
			continue
		}
		n++
		sees := "sees " + strings.Join(p.Sees, ", ")
		switch {
		case slices.Contains(p.Sees, "*"):
			sees = "sees every department"
		case len(p.Sees) == 0:
			sees = "sees no department: sees is empty"
		}
		fmt.Fprintf(out, "%s %s\n", p.Name, sees)
	}
	if n == 0 {
		fmt.Fprintf(out, "nobody opens the page yet: a person needs %s in access and departments (or \"*\") in sees of %s\n", cfg.Service, cfg.UsersFile)
	}
	return errors.Join(errs...)
}
