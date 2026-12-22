package alert

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// ⭐ Очередь, в которую пишут несколько процессов (сеансы esmcp по stdio): тот,
// кто её открывает, не режет строку, которую другой в этот миг дописывает; а
// настоящий обрывок закрывает следующая тревога — приклейся она к нему, её не
// прочёл бы никто, хотя Append сказал, что она записана.
func TestSharedQueue(t *testing.T) {
	h := newHook(t)
	path := filepath.Join(t.TempDir(), "alerts.jsonl")
	other, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	const line = `{"signals":[{"kind":"canary","detail":"from the other session"}]}`
	other.WriteString(line[:20])
	q, err := OpenShared(path)
	if err != nil {
		t.Fatal(err)
	}
	defer q.Close()
	other.WriteString(line[20:] + "\n")
	var logs syncWriter
	n, err := Start(Options{File: path, Dir: filepath.Dir(path), Targets: []Target{{Name: "slack", Type: TypeSlack, URL: h.srv.URL}}, Pace: time.Millisecond, Poll: 10 * time.Millisecond},
		slog.New(slog.NewTextHandler(&logs, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	if data, _ := os.ReadFile(path); string(data) != line+"\n" {
		t.Fatalf("the alert being written was cut: %q", data)
	}
	raise := func(what string) {
		t.Helper()
		e := Event{}
		e.Add(KindCanary, what)
		if err := q.Append(e); err != nil {
			t.Fatal(err)
		}
	}
	raise("the first")
	other.WriteString(`{"signals":[{"kind":"canary","detail":"no room on the di`)
	raise("after a torn one")
	other.WriteString("\n") // след закрытого обрывка, который на деле не обрывок
	raise("the last")
	waitFor(t, "three alerts", func() bool { return len(h.calls()) >= 3 })
	got := strings.Join(h.texts(), "\n")
	for _, want := range []string{"the first", "after a torn one", "the last"} {
		if !strings.Contains(got, want) {
			t.Errorf("%q was not sent:\n%s", want, got)
		}
	}
	logs.mu.Lock()
	defer logs.mu.Unlock()
	if n := strings.Count(logs.b.String(), "is not an alert: skipped"); n != 1 { // обрывок — да, пустая строка — нет
		t.Errorf("%d warnings: %s", n, logs.b.String())
	}
}

// Тревогу, которую дописал другой процесс и о которой этого никто не разбудил,
// выход видит: до следующего взгляда в файл доставка не дожила бы.
func TestCloseLooksOnceMore(t *testing.T) {
	h := newHook(t)
	path := filepath.Join(t.TempDir(), "alerts.jsonl")
	q, err := OpenShared(path)
	if err != nil {
		t.Fatal(err)
	}
	defer q.Close()
	n, err := Start(Options{File: path, Dir: filepath.Dir(path), Targets: []Target{{Name: "slack", Type: TypeSlack, URL: h.srv.URL}}, Poll: time.Hour}, nil)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond) // доставка уже ждёт
	for i := range 2 {
		e := Event{}
		e.Add(KindCanary, fmt.Sprint("alert ", i))
		if err := q.Append(e); err != nil {
			t.Fatal(err)
		}
	}
	n.Close()
	if got := h.texts(); len(got) != 2 || !strings.Contains(got[1], "alert 1") {
		t.Errorf("sent before the exit: %q", got)
	}
}

// Получатель, ответивший 101, — не принял: вместо тела net/http отдаёт
// соединение, и срок клиента на его чтение не действует.
func TestTargetThatSwitchesProtocols(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				conn.Read(make([]byte, 64<<10))
				io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
				io.Copy(io.Discard, conn)
			}()
		}
	}()
	target := Target{Name: "json", Type: TypeJSON, URL: "http://" + ln.Addr().String() + "/hook"}
	done := make(chan error, 1)
	go func() {
		done <- target.send(context.Background(), &http.Client{Timeout: time.Second}, "text", "title", nil)
	}()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "the target answered 101") {
			t.Errorf("%v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the delivery hangs")
	}
}

// Сводка называет действия, у которых нет транзакции: иначе того, что ждёт
// решения человека, из неё не найти. Где лежат все — говорит тот, кто шлёт.
func TestDigestNamesTheActions(t *testing.T) {
	var events []Event
	for i := range 25 {
		e := Event{Time: "2026-12-23T00:00:00Z", Action: &Action{ID: fmt.Sprintf("a-%02d", i)}}
		e.Add(map[bool]string{true: KindNeedsApproval, false: KindRefused}[i == 3], "x")
		events = append(events, e)
	}
	tx := Event{XID: 7, Action: &Action{ID: "in-a-transaction"}}
	tx.Add(KindCanary, "x")
	text := Digest(append(events, tx), TextOptions{Where: "alerts.jsonl on the host of the MCP server"})
	if !strings.Contains(text, "\nactions: a-00 ("+KindRefused+"), ") || !strings.Contains(text, "a-03 ("+KindNeedsApproval+")") ||
		!strings.Contains(text, "a-19 ("+KindRefused+"), …") || strings.Contains(text, "a-20") || strings.Contains(text, "in-a-transaction") || !strings.Contains(text, "transactions: 7") ||
		!strings.HasSuffix(text, "each of them is in alerts.jsonl on the host of the MCP server; the latest ones follow") {
		t.Errorf("%s", text)
	}
	if text := Digest(events[:1], TextOptions{}); !strings.HasSuffix(text, "each of them is in alerts.jsonl on the collector host; the latest ones follow") {
		t.Errorf("%s", text)
	}
	if text := (TextOptions{Where: "a.jsonl on this host"}).clip(strings.Repeat("ы", 100), 80); len([]rune(text)) != 80 || !strings.HasSuffix(text, "ы\n… (cut: the whole alert is in a.jsonl on this host)") {
		t.Errorf("%q", text)
	}
}
