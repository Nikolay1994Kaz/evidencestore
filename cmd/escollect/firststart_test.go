package main

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/collector"
	"github.com/Nikolay1994Kaz/evidencestore/internal/config"
	"github.com/Nikolay1994Kaz/evidencestore/internal/pki"
	"github.com/Nikolay1994Kaz/evidencestore/internal/server"
	"github.com/Nikolay1994Kaz/evidencestore/internal/store"
	"github.com/Nikolay1994Kaz/evidencestore/internal/tlsreload"
)

// ⭐ P-1132: в одном процессе источник, который уже работал, и новый, а хранилища нет.
// Раньше новый останавливался на первом вопросе и молчал до перезапуска руками,
// прочие же работали, и видно этого не было. Теперь он ждёт, и приходит всё, что
// написано в оба журнала.
func TestANewSourceWaitsBesideAnOldOne(t *testing.T) {
	dir := t.TempDir()
	ca, err := pki.NewCA("ca")
	if err != nil {
		t.Fatal(err)
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	srv, err := ca.Server("127.0.0.1")
	must(err)
	must(srv.Write(dir, "server"))
	must(pki.WriteCert(filepath.Join(dir, "ca.crt"), ca.Cert))
	names := []string{"old", "new"}
	scfg := &config.Config{
		DataDir: filepath.Join(dir, "data"), RootsDir: filepath.Join(dir, "roots"),
		TLS: config.TLS{Cert: filepath.Join(dir, "server.crt"), Key: filepath.Join(dir, "server.key"), ClientCA: filepath.Join(dir, "ca.crt")},
		TSA: config.TSA{URL: "local"},
	}
	for _, name := range names {
		cl, err := ca.Client(name)
		must(err)
		must(cl.Write(dir, name))
		scfg.Sources = append(scfg.Sources, config.Source{Name: name, ContentType: "syslog"})
	}
	scfg.Defaults()
	_, err = store.Init(scfg)
	must(err)
	quiet := slog.New(slog.DiscardHandler)
	st, err := store.Open(scfg, store.Options{Logger: quiet, NoBackground: true})
	must(err)
	defer st.Close()
	tlsCfg, err := server.TLSConfig(scfg, tlsreload.Options{})
	must(err)

	// Адрес хранилища известен заранее, а слушать его начнут потом.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	must(err)
	address := ln.Addr().String()
	up := func(ln net.Listener) *http.Server {
		hs := &http.Server{Handler: server.New(scfg, st, quiet).IntakeHandler(), TLSConfig: tlsCfg}
		go hs.ServeTLS(ln, "", "")
		return hs
	}
	var sources []string
	logs := map[string]string{}
	for _, name := range names {
		logs[name] = filepath.Join(dir, name+".log")
		sources = append(sources, fmt.Sprintf(`{"cert": %q, "key": %q, "spool_dir": %q, "file": %q}`, name+".crt", name+".key", "spool-"+name, name+".log"))
		must(os.WriteFile(logs[name], []byte("before\n"), 0o600))
	}
	write := func(name, line string) {
		t.Helper()
		f, err := os.OpenFile(logs[name], os.O_APPEND|os.O_WRONLY, 0)
		must(err)
		_, err = f.WriteString(line + "\n")
		must(err)
		must(f.Close())
	}
	load := func(sources ...string) ([]*collector.Config, []*collector.Collector) {
		t.Helper()
		path := filepath.Join(dir, "collector.json")
		must(os.WriteFile(path, []byte(fmt.Sprintf(`{"server": "https://%s", "ca": "ca.crt", "store_key": %q, "flush_every": "10ms", "sources": [%s]}`,
			address, st.PublicKey(), strings.Join(sources, ","))), 0o600))
		cfgs, err := collector.LoadConfigs(path)
		must(err)
		var cs []*collector.Collector
		for _, cfg := range cfgs {
			c, err := collector.New(cfg, quiet)
			must(err)
			cs = append(cs, c)
		}
		return cfgs, cs
	}

	// «old» начал, пока хранилище было.
	hs := up(ln)
	_, cs := load(sources[0])
	must(cs[0].Bootstrap(t.Context()))
	must(cs[0].Close())
	hs.Close()

	cfgs, cs := load(sources...)
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	done := make(chan error, 1)
	go func() { done <- runAll(ctx, cfgs, cs, quiet) }()
	started := filepath.Join(dir, "spool-new", "start.json")
	for end := time.Now().Add(20 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if _, err := os.Stat(started); err == nil {
			break
		}
		if time.Now().After(end) {
			t.Fatal("the new source did not take its place")
		}
	}
	write("old", "meanwhile")
	write("new", "meanwhile")
	select {
	case err := <-done:
		t.Fatalf("the sources stopped instead of waiting: %v", err)
	case <-time.After(300 * time.Millisecond):
	}

	ln, err = net.Listen("tcp", address)
	if err != nil {
		t.Skipf("the port of the store was taken by another program: %v", err)
	}
	hs = up(ln)
	defer hs.Close()
	for end := time.Now().Add(30 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		a, _ := st.LastSeq("old")
		b, _ := st.LastSeq("new")
		if a == 1 && b == 1 { // «before» обоих — до запуска, без from_start
			break
		}
		if time.Now().After(end) {
			t.Fatalf("the store has %d records of the old source and %d of the new one, want 1 and 1", a, b)
		}
	}
	stop()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	for _, c := range cs {
		must(c.Close())
	}
}
