package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/mcpcore"
	"github.com/Nikolay1994Kaz/evidencestore/internal/mcpserver"
)

// TestSettleAtStartDoesNotHoldTheStart — исходы действий, оборвавшихся при
// прежнем запуске, выясняются в фоне: запуск не ждёт их, даже когда замок
// действий агента держит идущее действие другого его запуска (клиент MCP
// ждёт ответа на initialize). Отпустили замок — выяснение идёт, и экземпляр
// сервера, на котором оно шло, закрыт.
func TestSettleAtStartDoesNotHoldTheStart(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	server := func(agent string) *mcpserver.Server {
		return mcpserver.New(mcpserver.Config{Agent: agent, Version: "test", ReceiptsPath: path, HeadPath: path + ".head", Key: key, Gateway: "esmcp",
			PGSource: "postgres", Dial: func(map[string]string) (mcpserver.DB, error) { return nil, errors.New("no database in this test") }}, nil)
	}
	unlock, err := server("support-bot").Core().ActionLock(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	closed := make(chan string, 2)
	start := time.Now()
	settleAtStart([]string{"support-bot", "night-report"}, func(name string) (*mcpcore.Core, func()) {
		s := server(name)
		return s.Core(), func() { s.Close(); closed <- name }
	}, slog.New(slog.DiscardHandler))
	if d := time.Since(start); d > time.Second {
		t.Fatalf("the start waited %s for the outcomes", d)
	}
	// У агента без чужого действия выяснение кончилось; у того, чей замок
	// держат, — ждёт.
	select {
	case name := <-closed:
		if name != "night-report" {
			t.Fatalf("%s finished while its lock was held", name)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the outcomes of night-report were not settled")
	}
	select {
	case name := <-closed:
		t.Fatalf("%s finished while its lock was held", name)
	case <-time.After(200 * time.Millisecond):
	}
	unlock()
	select {
	case name := <-closed:
		if name != "support-bot" {
			t.Fatal(name)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("the outcomes of support-bot were not settled after its lock was let go")
	}
}

// TestSettleAtStartSurvivesAPanic — паника в фоновом выяснении при запуске
// не роняет процесс: ERROR в журнал сервера, оборванные выяснит первое
// действие агента (P-630).
func TestSettleAtStartSurvivesAPanic(t *testing.T) {
	var mu sync.Mutex
	var logs bytes.Buffer
	log := slog.New(slog.NewTextHandler(writerFunc(func(p []byte) (int, error) {
		mu.Lock()
		defer mu.Unlock()
		return logs.Write(p)
	}), nil))
	settleAtStart([]string{"support-bot"}, func(string) (*mcpcore.Core, func()) {
		panic("a bug in the start of the server")
	}, log)
	for wait := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		mu.Lock()
		l := logs.String()
		mu.Unlock()
		if strings.Contains(l, "level=ERROR") && strings.Contains(l, "a failure inside the server") && strings.Contains(l, "a bug in the start of the server") {
			return
		}
		if time.Now().After(wait) {
			t.Fatalf("the server's log: %s", l)
		}
	}
}

type writerFunc func(p []byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

// TestStartAgents — чьи оборванные действия выясняются при запуске: по stdio
// — агента настроек, в сетевом режиме — всех агентов из agents (людей из
// списка — их первое действие).
func TestStartAgents(t *testing.T) {
	if got := startAgents(&Config{}, "support-bot"); len(got) != 1 || got[0] != "support-bot" {
		t.Fatalf("stdio: %v", got)
	}
	cfg := &Config{Listen: "127.0.0.1:8445", agents: []mcpcore.HTTPAgent{{Name: "a"}, {Name: "b"}}}
	if got := startAgents(cfg, "a"); len(got) != 2 || got[0] != "a" || got[1] != "b" {
		t.Fatalf("network: %v", got)
	}
}
