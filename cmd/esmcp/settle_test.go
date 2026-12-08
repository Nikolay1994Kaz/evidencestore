package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"log/slog"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/alert"
	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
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
	settleAtStart([]string{"support-bot", "night-report"}, nil, func(name string) (*mcpcore.Core, func()) {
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
	settleAtStart([]string{"support-bot"}, nil, func(string) (*mcpcore.Core, func()) {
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
// — агента настроек, в сетевом режиме — всех агентов из agents и (cutOff)
// всех, у кого они есть в файле квитанций.
func TestStartAgents(t *testing.T) {
	if got := startAgents(&Config{}, "support-bot"); len(got) != 1 || got[0] != "support-bot" {
		t.Fatalf("stdio: %v", got)
	}
	if cutOff(&Config{}, func() *mcpcore.Core { t.Fatal("stdio reads the receipts file for others"); return nil }) != nil {
		t.Fatal("stdio settles other agents at start")
	}
	cfg := &Config{Listen: "127.0.0.1:8445", agents: []mcpcore.HTTPAgent{{Name: "a"}, {Name: "b"}}}
	if got := startAgents(cfg, "a"); len(got) != 2 || got[0] != "a" || got[1] != "b" {
		t.Fatalf("network: %v", got)
	}
	if cutOff(cfg, func() *mcpcore.Core { return nil }) == nil {
		t.Fatal("the network mode settles only the agents of the config at start")
	}
}

// TestSettleAtStartSettlesThePeople — в сетевом режиме запуск выясняет
// оборванные действия всех имён из файла квитанций, а не только agents
// конфига: человек из списка сотрудников, чьё действие оборвал kill -9, иначе
// ждал бы исхода, а сервер — его следующего действия (P-644). Чьё действие
// кончилось исходом, того не трогает; паника при чтении файла запуск не
// роняет, и agents конфига выясняются всё равно.
func TestSettleAtStartSettlesThePeople(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	server := func(agent string) *mcpserver.Server {
		return mcpserver.New(mcpserver.Config{Agent: agent, Version: "test", ReceiptsPath: path, HeadPath: path + ".head", Key: key, Gateway: "esmcp",
			PGSource: "postgres", Dial: func(map[string]string) (mcpserver.DB, error) { return nil, errors.New("no database in this test") }}, nil)
	}
	write := func(agent, id string, outcome bool) {
		c := server(agent).Core()
		rc := &mcpserver.Receipt{Action: gateway.Action{ActionID: id, Time: time.Now().UTC().Format(time.RFC3339Nano), Agent: agent, Tool: "execute", Outcome: mcpcore.OutcomePending}, SQL: "UPDATE t"}
		if err := c.Intent(rc, alert.StepIntent); err != nil {
			t.Fatal(err)
		}
		if outcome {
			rc.Outcome = "committed"
			if err := c.Keep(rc); err != nil {
				t.Fatal(err)
			}
		}
	}
	write("ivanov", "a-1", false)
	write("petrov", "a-2", true)
	write("sidorov", "a-3", false)
	cfg := &Config{Listen: "127.0.0.1:8445", agents: []mcpcore.HTTPAgent{{Name: "night-report"}}}
	for _, tc := range []struct {
		more func() *mcpcore.Core
		want []string
	}{
		{func() *mcpcore.Core { return server("night-report").Core() }, []string{"ivanov", "night-report", "sidorov"}},
		{func() *mcpcore.Core { panic("a bug in the reading of the receipts") }, []string{"night-report"}},
	} {
		var mu sync.Mutex
		var got []string
		all := make(chan struct{})
		settleAtStart(startAgents(cfg, "night-report"), cutOff(cfg, tc.more), func(name string) (*mcpcore.Core, func()) {
			mu.Lock()
			got = append(got, name)
			if len(got) == len(tc.want) {
				close(all)
			}
			mu.Unlock()
			s := server(name)
			return s.Core(), s.Close
		}, slog.New(slog.DiscardHandler))
		select {
		case <-all:
		case <-time.After(10 * time.Second):
			mu.Lock()
			t.Fatalf("settled at start: %v, want %v", got, tc.want)
		}
		time.Sleep(100 * time.Millisecond) // лишних тоже нет
		mu.Lock()
		slices.Sort(got)
		if !slices.Equal(got, tc.want) {
			t.Fatalf("settled at start: %v, want %v", got, tc.want)
		}
		mu.Unlock()
	}
}

// TestSettleAtStartDoesNotWaitForTheReceiptsFile — чтение файла квитанций,
// чтобы найти, чьи действия оборваны, идёт в фоне: на большом файле оно
// долгое (P-641), а клиент MCP ждёт ответа на initialize. Прочитано —
// выясняются и найденные.
func TestSettleAtStartDoesNotWaitForTheReceiptsFile(t *testing.T) {
	release := make(chan struct{})
	settled := make(chan string, 2)
	returned := make(chan struct{})
	go func() {
		settleAtStart([]string{"night-report"}, func() ([]string, error) {
			<-release
			return []string{"ivanov"}, nil
		}, func(name string) (*mcpcore.Core, func()) {
			settled <- name
			return mcpserver.New(mcpserver.Config{Agent: name, Version: "test"}, nil).Core(), func() {}
		}, slog.New(slog.DiscardHandler))
		close(returned)
	}()
	select {
	case <-returned:
	case <-time.After(time.Second):
		close(release)
		t.Fatal("the start waited for the receipts file")
	}
	close(release)
	got := map[string]bool{}
	for range 2 {
		select {
		case name := <-settled:
			got[name] = true
		case <-time.After(5 * time.Second):
			t.Fatalf("settled: %v", got)
		}
	}
	if !got["night-report"] || !got["ivanov"] {
		t.Fatalf("settled: %v", got)
	}
}
