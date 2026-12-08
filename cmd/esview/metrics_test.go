package main

import (
	"context"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
	"github.com/Nikolay1994Kaz/evidencestore/internal/view"
)

// failingList — список, который не читается (база недоступна).
type failingList struct{ *view.Index }

func (failingList) Poll() error { return errors.New("the database is down") }

func freeAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

// ⭐ Шаг 3.3: страница /metrics esview — показатели страницы и неудачные
// чтения квитанций; адрес без порта — отказ настроек.
func TestMetricsPage(t *testing.T) {
	tok := strings.Repeat("a", 64)
	base := `"listen":"127.0.0.1:8096","receipts":["r/gate.jsonl"],"gateway_key":"` + testKey + `","token_sha256":"` + tok + `"`
	if _, _, err := loadConfig(writeConfig(t, `{`+base+`,"metrics_listen":"9467"}`)); err == nil || !strings.Contains(err.Error(), "metrics_listen") {
		t.Fatalf("an address without a host: %v", err)
	}
	dir := t.TempDir()
	pub, err := gateway.GenerateKey(filepath.Join(dir, "gate.key"))
	if err != nil {
		t.Fatal(err)
	}
	keys, err := gateway.ParseKeySet([]gateway.KeyEntry{{Key: hex.EncodeToString(pub)}})
	if err != nil {
		t.Fatal(err)
	}
	ix, err := view.New(view.Config{Files: []string{filepath.Join(dir, "gate.jsonl")}, Keys: keys})
	if err != nil {
		t.Fatal(err)
	}
	list := failingList{ix}
	_, sum, err := view.NewToken()
	if err != nil {
		t.Fatal(err)
	}
	page, err := view.NewServerWith(list, view.ServerConfig{TokenSHA256: sum})
	if err != nil {
		t.Fatal(err)
	}
	cfg := &Config{Listen: freeAddr(t), MetricsListen: freeAddr(t)}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errc := make(chan error, 1)
	go func() { errc <- serve(ctx, cfg, nil, list, page, slog.New(slog.DiscardHandler)) }()
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		resp, err := http.Get("http://" + cfg.MetricsListen + "/metrics")
		if err == nil {
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if n := valueOf(string(body), "esview_read_errors_total"); n >= 1 && strings.Contains(string(body), "esview_up 1\n") {
				break
			}
		}
		select {
		case err := <-errc:
			t.Fatalf("esview stopped: %v", err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("no metrics page with a read error: %v", err)
		}
	}
	cancel()
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
	// Адрес занят — esview не запускается.
	cfg2 := &Config{Listen: freeAddr(t), MetricsListen: cfg.Listen}
	busy, err := net.Listen("tcp", cfg2.MetricsListen)
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	if err := serve(context.Background(), cfg2, nil, list, page, slog.New(slog.DiscardHandler)); err == nil || !strings.Contains(err.Error(), "metrics_listen") {
		t.Fatalf("a taken metrics address: %v", err)
	}
}

// valueOf — значение показателя без меток со страницы; -1 — нет.
func valueOf(page, name string) float64 {
	for _, line := range strings.Split(page, "\n") {
		if v, ok := strings.CutPrefix(line, name+" "); ok {
			f, err := strconv.ParseFloat(v, 64)
			if err == nil {
				return f
			}
		}
	}
	return -1
}
