package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/collector/progress"
	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
	"github.com/Nikolay1994Kaz/evidencestore/internal/llmgate"
)

// writeSpool пишет spool_dir сборщика, прочитавшего файл path до конца;
// хранилище подтвердило acked при выданном к снимку seq 5.
func writeSpool(t *testing.T, dir, path string, acked uint64) {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	id, head, err := progress.Identify(f)
	if err != nil {
		t.Fatal(err)
	}
	fi, _ := f.Stat()
	files, _ := json.Marshal([]map[string]any{{"inode": id, "offset": fi.Size(), "head": head, "seq": 5}})
	state, _ := json.Marshal(map[string]uint64{"acked": acked})
	// Сначала снимок, потом состояние: сборщик пишет их по одному.
	if err := os.WriteFile(filepath.Join(dir, "files.json"), files, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "state.json"), state, 0o600); err != nil {
		t.Fatal(err)
	}
}

// ⭐ Шаг 2.4: пока шлюз работает, он раз в tidyEvery смотрит, что сборщик
// отправил, и удаляет отправленный повёрнутый файл; с остановкой цикл
// кончается.
func TestTidyLoopDeletesWhatTheCollectorSent(t *testing.T) {
	saved := tidyEvery
	tidyEvery = 20 * time.Millisecond
	t.Cleanup(func() { tidyEvery = saved })
	dir := t.TempDir()
	key := filepath.Join(dir, "keys", "gate.key")
	os.MkdirAll(filepath.Dir(key), 0o700)
	if _, err := gateway.GenerateKey(key); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadConfig(writeConfig(t, `{"listen": "127.0.0.1:8787", "receipts": "`+filepath.ToSlash(filepath.Join(dir, "receipts", "gate.jsonl"))+
		`", "key": "`+filepath.ToSlash(key)+`", "collector_spools": ["`+filepath.ToSlash(filepath.Join(dir, "spool"))+`"]}`))
	if err != nil {
		t.Fatal(err)
	}
	os.MkdirAll(filepath.Dir(cfg.Receipts), 0o700)
	os.MkdirAll(cfg.CollectorSpools[0], 0o700)
	rotated := cfg.Receipts + ".20261208-090000"
	if err := os.WriteFile(rotated, []byte(`{"receipt":1}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	writeSpool(t, cfg.CollectorSpools[0], rotated, 4) // выдано 5, подтверждено 4
	k, err := gateway.LoadKey(cfg.Key)
	if err != nil {
		t.Fatal(err)
	}
	g, err := llmgate.New(llmgate.Config{
		Routes: cfg.routes, UserHeader: cfg.UserHeader,
		ReceiptsPath: cfg.Receipts, HeadPath: cfg.Head, Key: k, Gateway: cfg.Gateway,
		RotateBytes: int64(cfg.RotateMB) << 20, Collectors: cfg.CollectorSpools,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { defer close(done); loop(ctx, tidyEvery, g.Tidy) }()
	time.Sleep(5 * tidyEvery)
	if _, err := os.Stat(rotated); err != nil {
		t.Fatalf("удалён до подтверждения хранилища: %v", err)
	}
	writeSpool(t, cfg.CollectorSpools[0], rotated, 5)
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(tidyEvery) {
		if _, err := os.Stat(rotated); os.IsNotExist(err) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("хранилище подтвердило всё, а повёрнутый файл не удалён")
		}
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("цикл чистки не кончился с остановкой")
	}
}
