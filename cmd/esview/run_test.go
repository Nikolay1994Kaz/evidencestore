package main

// esview целиком, отдельным процессом: с верными настройками он поднимается и
// отвечает API. Без этого теста fail(nil) после проверки файлов (P-429…P-432)
// останавливал любой запуск, и ни один тест этого не видел.

import (
	"encoding/hex"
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
	cfg := filepath.Join(dir, "view.json")
	body := fmt.Sprintf(`{"listen": %q, "receipts": ["receipts/gate.jsonl*"], "log": "log/esview.log", "gateway_key": %q, "token_sha256": %q}`,
		addr, hex.EncodeToString(pub), sum)
	if err := os.WriteFile(cfg, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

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
	deadline := time.Now().Add(15 * time.Second)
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
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("esview did not answer in 15 s")
		}
		time.Sleep(100 * time.Millisecond)
	}
}
