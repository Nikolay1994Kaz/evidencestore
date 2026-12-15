package mcpserver

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/Nikolay1994Kaz/evidencestore/internal/mcpcore"
	"github.com/Nikolay1994Kaz/evidencestore/internal/users"
)

// Человек из списка сотрудников входит своим личным токеном, и агент в
// квитанциях — его имя; без этого сервера в access и с токеном не из списка —
// 401, как с чужим токеном. Агенты из настроек работают, как прежде (п. 71).
func TestHTTPUsersFromTheList(t *testing.T) {
	aigerim, sumA := users.NewToken()
	kim, sumK := users.NewToken()
	old, sumO := users.NewToken()
	path := filepath.Join(t.TempDir(), "users.json")
	body := `{"users": [{"name": "aigerim", "token_sha256": "` + sumA + `", "access": ["llm", "pg-shop"]},` +
		`{"name": "kim", "token_sha256": "` + sumK + `", "access": ["llm"]},` +
		`{"name": "ermek", "token_sha256": "` + sumO + `", "access": ["pg-shop"], "expires": "2020-01-01T00:00:00Z"}]}`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	list, err := users.Load(path, users.Options{Service: "pg-shop"})
	if err != nil {
		t.Fatal(err)
	}
	th := newTestHTTPWith(t, func(c *mcpcore.HTTPConfig) { c.Users = list }, "bot-a")

	call, hdr := modernCall("execute", `{"sql":"UPDATE accounts SET note = 'x' WHERE id = 1"}`)
	with := func(token string) []string {
		return append(append([]string{}, hdr...), "Authorization: Bearer "+token)
	}
	for name, token := range map[string]string{"no access to this server": kim, "not on the list": users.TokenPrefix + "nope", "a token past its term": old} {
		if w := th.post(call, with(token)...); w.Code != http.StatusUnauthorized {
			t.Errorf("%s: %d %s", name, w.Code, w.Body.String())
		}
	}
	for _, token := range []string{aigerim, "tok-bot-a"} {
		if w := th.post(call, with(token)...); w.Code != http.StatusOK {
			t.Fatalf("%d %s", w.Code, w.Body.String())
		}
	}
	var agents []string
	for _, r := range chain(t, th.receipts) {
		var b Receipt
		json.Unmarshal(r.Body, &b)
		agents = append(agents, b.Agent)
	}
	if len(agents) != 4 || agents[0] != "aigerim" || agents[1] != "aigerim" || agents[2] != "bot-a" || agents[3] != "bot-a" {
		t.Fatalf("receipts name the agents %v; want aigerim twice, then bot-a twice", agents)
	}
	if th.session("kim") {
		t.Fatal("a session for a person this server does not let in")
	}
}

// ⭐ Доверенная служба списка (vouches, Open WebUI) входит в esmcp только с
// адресов своего from (P-866): копия её токена с другой машины — 401, как
// чужой токен, а не агент «webui». С адреса из from служба входит как она
// сама (заголовок с человеком esmcp не читает).
func TestHTTPServiceTokenOnlyFromItsAddresses(t *testing.T) {
	webui, sumW := users.NewToken()
	near, sumN := users.NewToken()
	path := filepath.Join(t.TempDir(), "users.json")
	body := `{"users": [{"name": "webui", "token_sha256": "` + sumW + `", "access": ["llm", "pg-shop"], "vouches": "X-OpenWebUI-User-Email", "from": ["10.0.0.5"]},` +
		`{"name": "webui-near", "token_sha256": "` + sumN + `", "access": ["llm", "pg-shop"], "vouches": "X-OpenWebUI-User-Email", "from": ["192.0.2.0/24"]}]}`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	list, err := users.Load(path, users.Options{Service: "pg-shop"})
	if err != nil {
		t.Fatal(err)
	}
	th := newTestHTTPWith(t, func(c *mcpcore.HTTPConfig) { c.Users = list })
	call, hdr := modernCall("execute", `{"sql":"UPDATE accounts SET note = 'x' WHERE id = 1"}`)
	with := func(token string) []string {
		return append(append([]string{}, hdr...), "Authorization: Bearer "+token)
	}
	// httptest: запрос идёт с 192.0.2.1.
	if w := th.post(call, with(webui)...); w.Code != http.StatusUnauthorized {
		t.Fatalf("the service's token from 192.0.2.1, its from is 10.0.0.5: %d %s", w.Code, w.Body.String())
	}
	if th.session("webui") {
		t.Fatal("a session for the copy of a service's token")
	}
	if w := th.post(call, with(near)...); w.Code != http.StatusOK {
		t.Fatalf("the service's token from its own subnet: %d %s", w.Code, w.Body.String())
	}
	var agents []string
	for _, r := range chain(t, th.receipts) {
		var b Receipt
		json.Unmarshal(r.Body, &b)
		agents = append(agents, b.Agent)
	}
	if len(agents) == 0 || agents[0] != "webui-near" {
		t.Fatalf("receipts name the agents %v; want webui-near", agents)
	}
}
