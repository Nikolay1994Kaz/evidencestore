package main

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
)

// TestCheck: -check говорит, чьи квитанции страница прочтёт и кто их увидит, и
// отказывает там, где служба поднялась бы и молча показывала не то: папка
// квитанций закрыта или не та, ключ в настройках не того шлюза.
func TestCheck(t *testing.T) {
	dir := t.TempDir()
	write := func(name, text string) string {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	newKey := func(name string) (path, pub string) {
		path = filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		k, err := gateway.GenerateKey(path)
		if err != nil {
			t.Fatal(err)
		}
		return path, hex.EncodeToString(k)
	}
	gateKey, gatePub := newKey("keys/gate.key")
	mcpKey, mcpPub := newKey("mcp/esmcp.key")
	append1 := func(keyPath, receipts, name string, long int) {
		t.Helper()
		key, err := gateway.LoadKey(keyPath)
		if err != nil {
			t.Fatal(err)
		}
		d := gateway.Draft{Action: "a", Step: "intent", Body: []byte(`{"action_id":"a","sql":"` + strings.Repeat("x", long) + `"}`)}
		if _, err := gateway.AppendHead(receipts, gateway.DefaultHead(keyPath, receipts, name), key, name, d); err != nil {
			t.Fatal(err)
		}
	}
	list := `{"users": [
		{"name": "director", "token_sha256": "` + strings.Repeat("a", 64) + `", "access": ["view"], "sees": ["*"]},
		{"name": "kim", "token_sha256": "` + strings.Repeat("b", 64) + `", "access": ["view", "llm"], "sees": ["Sales", "Law"]},
		{"name": "lost", "token_sha256": "` + strings.Repeat("c", 64) + `", "access": ["view"]},
		{"name": "ivanov", "token_sha256": "` + strings.Repeat("d", 64) + `", "access": ["llm"], "department": "Sales"}]}`
	write("users.json", list)
	conf := func(gate, mcp, users string) string {
		return write("view.json", fmt.Sprintf(`{"listen": "127.0.0.1:0", "receipts": ["receipts/gate.jsonl*"], "gateway_key": %q, "users_file": %q,
			"actions": [{"name": "Склад", "receipts": ["mcp/receipts/receipts.jsonl*"], "gateway_key": %q}]}`, gate, users, mcp))
	}
	run := func(path string) (string, error) {
		t.Helper()
		cfg, keys, err := loadConfig(path)
		if err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		err = checkSettings(path, cfg, keys, &out)
		return out.String(), err
	}
	want := func(out string, err error, lines ...string) {
		t.Helper()
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		for _, l := range lines {
			if !strings.Contains(out, l) {
				t.Fatalf("no %q in:\n%s", l, out)
			}
		}
	}
	refused := func(err error, about ...string) {
		t.Helper()
		if err == nil {
			t.Fatal("no refusal")
		}
		for _, a := range about {
			if !strings.Contains(err.Error(), a) {
				t.Fatalf("no %q in: %v", a, err)
			}
		}
	}

	good := conf(gatePub, mcpPub, "users.json")
	// Папок с квитанциями нет: опечатка в пути или служба ещё не стояла.
	_, err := run(good)
	refused(err, "requests to the models: the receipts cannot be read", "actions of Склад: the receipts cannot be read")

	gateFile, mcpFile := filepath.Join(dir, "receipts", "gate.jsonl"), filepath.Join(dir, "mcp", "receipts", "receipts.jsonl")
	for _, f := range []string{gateFile, mcpFile} {
		if err := os.MkdirAll(filepath.Dir(f), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	out, err := run(good)
	want(out, err, "requests to the models: no file matches "+filepath.Join(dir, "receipts", "gate.jsonl*")+" yet", "actions of Склад: no file matches",
		"director sees every department", "kim sees Sales, Law", "lost sees no department")
	if strings.Contains(out, "ivanov") {
		t.Fatalf("ivanov does not open the page:\n%s", out)
	}

	append1(gateKey, gateFile, "esgate", 0)
	append1(mcpKey, mcpFile, "esmcp", 300_000)
	// Начатый файл после ротации пуст, а недописанная строка — не последняя.
	if err := os.WriteFile(gateFile+".new", nil, 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(mcpFile, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString(`{"seq":`)
	f.Close()
	out, err = run(good)
	want(out, err, "requests to the models: files of receipts: 2, the last receipt is of 20", "actions of Склад: files of receipts: 1, the last receipt is of 20")

	// Последняя — из самого нового файла: что лежит в прежнем, неважно.
	old := write("receipts/gate.jsonl-old", "не квитанция\n")
	before := time.Now().Add(-time.Hour)
	if err := os.Chtimes(old, before, before); err != nil {
		t.Fatal(err)
	}
	out, err = run(good)
	want(out, err, "requests to the models: files of receipts: 3, the last receipt is of 20")
	if err := os.Remove(old); err != nil {
		t.Fatal(err)
	}

	// Ключи перепутаны: страница показала бы все квитанции нецелыми.
	_, err = run(conf(mcpPub, gatePub, "users.json"))
	refused(err, "requests to the models: the last receipt of "+gateFile+" is signed by a key that is not named for it", "actions of Склад: the last receipt")

	write("nobody.json", `{"users": []}`)
	out, err = run(conf(gatePub, mcpPub, "nobody.json"))
	want(out, err, "nobody opens the page yet")
	_, err = run(conf(gatePub, mcpPub, "gone.json"))
	refused(err, "gone.json")

	// Один токен на всех и список в базе: о них сказано, база не открыта.
	alone := func(more string) string {
		return write("alone.json", fmt.Sprintf(`{"listen": "127.0.0.1:0", "receipts": ["receipts/gate.jsonl*"], "gateway_key": %q, %s}`, gatePub, more))
	}
	out, err = run(alone(`"token_sha256": "` + strings.Repeat("e", 64) + `"`))
	want(out, err, "one token for everybody opens the page")
	out, err = run(alone(`"users_file": "users.json", "postgres": "host=127.0.0.1 port=1 user=esview dbname=no", "keep_days": 30`))
	want(out, err, "the list is kept in PostgreSQL for 30 days", "director sees every department")

	// Сертификат, с которым служба не поднялась бы.
	write("page.crt", "не сертификат")
	write("page.key", "не ключ")
	_, err = run(alone(`"users_file": "users.json", "tls_cert": "page.crt", "tls_key": "page.key"`))
	refused(err, "tls_cert, tls_key")
}
