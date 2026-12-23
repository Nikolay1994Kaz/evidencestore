package main

// esview целиком, отдельным процессом: с верными настройками он поднимается и
// отвечает API. Без этого теста fail(nil) после проверки файлов (P-429…P-432)
// останавливал любой запуск, и ни один тест этого не видел.

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
	"github.com/Nikolay1994Kaz/evidencestore/internal/view"
)

// TestHelperRunMain — не тест: так дочерний процесс становится esview.
func TestHelperRunMain(t *testing.T) {
	cfg := os.Getenv("ESVIEW_TEST_CONFIG")
	if cfg == "" {
		t.Skip("helper process only")
	}
	os.Args = []string{"esview", "-config", cfg}
	main()
}

func TestMainServes(t *testing.T) {
	dir := t.TempDir()
	pub, err := gateway.GenerateKey(filepath.Join(dir, "gate.key"))
	if err != nil {
		t.Fatal(err)
	}
	tok, sum, err := view.NewToken()
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	// Сервер esmcp со своим ключом и одним действием: вкладка действий в
	// базах читает его квитанции тем же процессом (п. 95).
	if err := os.MkdirAll(filepath.Join(dir, "mcp-key"), 0o700); err != nil {
		t.Fatal(err)
	}
	mcpPub, err := gateway.GenerateKey(filepath.Join(dir, "mcp-key", "esmcp.key"))
	if err != nil {
		t.Fatal(err)
	}
	mcpKey, err := gateway.LoadKey(filepath.Join(dir, "mcp-key", "esmcp.key"))
	if err != nil {
		t.Fatal(err)
	}
	mcpReceipts := filepath.Join(dir, "mcp", "receipts.jsonl")
	if err := os.MkdirAll(filepath.Dir(mcpReceipts), 0o700); err != nil {
		t.Fatal(err)
	}
	head := gateway.DefaultHead(filepath.Join(dir, "mcp-key", "esmcp.key"), mcpReceipts, "esmcp")
	for _, step := range []string{"intent", "outcome"} {
		outcome := map[string]string{"intent": "pending", "outcome": "committed"}[step]
		draft := gateway.Draft{Action: "a-1", Step: step, Body: []byte(`{"action_id":"a-1","agent":"support-bot","tool":"execute","reason":"проба","outcome":"` + outcome + `","sql":"update t set a = 1","xid":"7"}`)}
		if _, err := gateway.AppendHead(mcpReceipts, head, mcpKey, "esmcp", draft); err != nil {
			t.Fatal(err)
		}
	}
	cfg := filepath.Join(dir, "view.json")
	body := fmt.Sprintf(`{"listen": %q, "receipts": ["receipts/gate.jsonl*"], "log": "log/esview.log", "gateway_key": %q, "token_sha256": %q,
		"actions": [{"name": "Склад", "receipts": ["mcp/receipts.jsonl*"], "gateway_key": %q}]}`,
		addr, hex.EncodeToString(pub), sum, hex.EncodeToString(mcpPub))
	if err := os.WriteFile(cfg, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

	deadline := startEsview(t, dir, cfg, addr, tok)
	// Действие из квитанций esmcp — в API: файлы читаются сразу после запуска.
	areq, _ := http.NewRequest("GET", "http://"+addr+"/api/actions", nil)
	areq.Header.Set("Authorization", "Bearer "+tok)
	for {
		resp, err := http.DefaultClient.Do(areq)
		if err != nil {
			t.Fatal(err)
		}
		var page struct {
			Status  view.ActionsStatus `json:"status"`
			Actions []view.Action      `json:"actions"`
		}
		err = json.NewDecoder(resp.Body).Decode(&page)
		resp.Body.Close()
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("/api/actions: %s %v", resp.Status, err)
		}
		if len(page.Actions) == 1 {
			if a := page.Actions[0]; a.ID != "a-1" || a.Source != "Склад" || a.Outcome != "committed" || !a.Intact || page.Status.NotIntact != 0 {
				t.Fatalf("the action: %+v, status %+v", a, page.Status)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("esview did not read the server's receipts in 15 s: %+v", page.Status)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// startEsview запускает esview с настройками cfg (каталог dir) отдельным
// процессом и ждёт, пока он ответит токену tok; deadline — до какого мига ждать
// остального.
func startEsview(t *testing.T, dir, cfg, addr, tok string) (deadline time.Time) {
	t.Helper()
	self, err := os.Executable() // не os.Args[0]: под Windows он бывает относительным
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(self, "-test.run=^TestHelperRunMain$")
	cmd.Env = append(os.Environ(), "ESVIEW_TEST_CONFIG="+cfg)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	// done закрывается, когда процесс вышел: читать его можно сколько угодно
	// раз — и в цикле ниже, и при уборке.
	done := make(chan struct{})
	var waitErr error
	go func() { waitErr = cmd.Wait(); close(done) }()
	t.Cleanup(func() {
		cmd.Process.Kill()
		<-done
	})

	req, _ := http.NewRequest("GET", "http://"+addr+"/api/status", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	deadline = time.Now().Add(15 * time.Second)
	for {
		select {
		case <-done:
			b, _ := os.ReadFile(filepath.Join(dir, "log", "esview.log"))
			t.Fatalf("esview exited (%v); its log:\n%s", waitErr, b)
		default:
		}
		if resp, err := http.DefaultClient.Do(req); err == nil {
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("/api/status: %s", resp.Status)
			}
			return deadline
		}
		if time.Now().After(deadline) {
			t.Fatal("esview did not answer in 15 s")
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// ⭐ Настройки пп. 133 и 134 доходят до страницы: сотрудник без доступа к ней
// открывает свой журнал, и молчание считается по имени шлюза и сроку из
// настроек.
func TestRunOwnJournalAndSilence(t *testing.T) {
	dir := t.TempDir()
	pub, err := gateway.GenerateKey(filepath.Join(dir, "gate.key"))
	if err != nil {
		t.Fatal(err)
	}
	tok, sum, err := view.NewToken()
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	if err := os.WriteFile(filepath.Join(dir, "users.json"), []byte(fmt.Sprintf(`{"users": [{"name": "ivanov", "token_sha256": %q, "access": ["models"]}]}`, sum)), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(dir, "view.json")
	body := fmt.Sprintf(`{"listen": %q, "receipts": ["receipts/gate.jsonl*"], "log": "log/esview.log", "gateway_key": %q, "users_file": "users.json",
		"gateway_service": "models", "silent_days": 30, "own_journal": true}`, addr, hex.EncodeToString(pub))
	if err := os.WriteFile(cfg, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	startEsview(t, dir, cfg, addr, tok)
	get := func(path string, v any) {
		t.Helper()
		req, _ := http.NewRequest("GET", "http://"+addr+path, nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if err := json.NewDecoder(resp.Body).Decode(v); err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: %s %v", path, resp.Status, err)
		}
	}
	var me struct {
		Viewer string `json:"viewer"`
		Own    bool   `json:"own"`
		Days   int    `json:"silent_days"`
	}
	if get("/api/me", &me); me.Viewer != "ivanov" || !me.Own || me.Days != 30 {
		t.Errorf("/api/me: %+v", me)
	}
	var list []view.UserStats
	if get("/api/users", &list); len(list) != 1 || !list[0].Silent {
		t.Errorf("/api/users: %+v", list)
	}
}
