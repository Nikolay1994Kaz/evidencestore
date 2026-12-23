package llmgate

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Nikolay1994Kaz/evidencestore/internal/users"
)

// usersFile — список сотрудников: aigerim пускают к моделям, kim — только в
// базу.
func usersFile(t *testing.T) (list *users.List, aigerim, kim string) {
	t.Helper()
	aigerim, sumA := users.NewToken()
	kim, sumK := users.NewToken()
	path := filepath.Join(t.TempDir(), "users.json")
	body := `{"users": [{"name": "aigerim", "token_sha256": "` + sumA + `", "access": ["llm", "pg-shop"]},` +
		`{"name": "kim", "token_sha256": "` + sumK + `", "access": ["pg-shop"]}]}`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	list, err := users.Load(path, users.Options{Service: "llm"})
	if err != nil {
		t.Fatal(err)
	}
	return list, aigerim, kim
}

const plainAnswer = `{"id":"msg_1","type":"message","role":"assistant","model":"claude-test","content":[{"type":"text","text":"ok"}],"stop_reason":"end_turn","usage":{"input_tokens":1,"output_tokens":1}}`

// Со списком сотрудников отправителя называет его личный токен, а не
// x-es-user: без токена, с чужим токеном или без доступа к моделям запрос не
// уходит и квитанции не оставляет; токен до модели не доходит (п. 71).
func TestTokenNamesTheSender(t *testing.T) {
	list, aigerim, kim := usersFile(t)
	var got http.Header
	b := newBench(t, func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, plainAnswer)
	}, func(c *Config) { c.Users, c.TokenHeader = list, "x-es-token" })
	body := `{"model":"claude-test","messages":[{"role":"user","content":"привет"}]}`
	for _, c := range []struct {
		name, want string
		hdr        map[string]string
	}{
		{"a name and no token", "needs your personal token in the x-es-token header: if this computer has just been set up, restart it", map[string]string{"x-es-user": "aigerim"}},
		{"a token not on the list", "not on the users list", map[string]string{"x-es-token": users.TokenPrefix + "nope"}},
		{"no access to the models", "kim may not use this gateway", map[string]string{"x-es-token": kim}},
	} {
		resp, raw := b.post(msgPath, body, c.hdr)
		var e struct {
			Error struct{ Type, Message string }
		}
		_ = json.Unmarshal(raw, &e)
		if resp.StatusCode != http.StatusForbidden || e.Error.Type != "permission_error" || !strings.Contains(e.Error.Message, c.want) {
			t.Errorf("%s: %d %s; want 403 permission_error saying %q", c.name, resp.StatusCode, raw, c.want)
		}
	}
	if n := b.hits.Load(); n != 0 {
		t.Fatalf("%d refused requests reached the model", n)
	}
	if recs := b.chain(); len(recs) != 0 {
		t.Fatalf("refused requests left %d receipts", len(recs))
	}

	// Имя из x-es-user не в счёт: kim с токеном aigerim — это aigerim.
	resp, raw := b.post(msgPath, body, map[string]string{"x-es-token": aigerim, "x-es-user": "kim"})
	if resp.StatusCode != http.StatusOK || string(raw) != plainAnswer {
		t.Fatalf("a request with a good token: %d %s", resp.StatusCode, raw)
	}
	if got.Get("x-es-token") != "" || got.Get("x-es-user") != "" {
		t.Errorf("the gateway's headers reached the model: token %q, user %q", got.Get("x-es-token"), got.Get("x-es-user"))
	}
	recs := b.chain()
	if len(recs) != 2 {
		t.Fatalf("%d receipts, want a request and a response", len(recs))
	}
	if r := recs[0]; r.Action != "aigerim" || r.Request.TokenID != users.ID(aigerim) || len(r.Request.TokenID) != 12 {
		t.Errorf("the request receipt names %q with token_id %q; want aigerim and %s", r.Action, r.Request.TokenID, users.ID(aigerim))
	}
	if strings.Contains(string(recs[0].Body), aigerim) {
		t.Error("the token itself is in the receipt")
	}
}

// Без списка имя — со слов клиента, и в квитанции нет token_id; заголовок
// токена шлюз снимает и тогда: токен, присланный по ошибке, к модели не уходит.
func TestNoUsersListKeepsTheNameHeader(t *testing.T) {
	var got http.Header
	b := newBench(t, func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, plainAnswer)
	}, func(c *Config) { c.TokenHeader = "x-es-token" })
	tok, _ := users.NewToken()
	resp, _ := b.post(msgPath, `{"model":"claude-test","messages":[{"role":"user","content":"привет"}]}`,
		map[string]string{"x-es-user": "ivanov", "x-es-token": tok})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if got.Get("x-es-token") != "" {
		t.Error("a personal token reached the model")
	}
	recs := b.chain()
	if len(recs) != 2 || recs[0].Action != "ivanov" || recs[0].Request.TokenID != "" {
		t.Fatalf("receipts: %+v", recs)
	}
}

func TestTokenHeaderIsChecked(t *testing.T) {
	list, _, _ := usersFile(t)
	base := Config{
		Routes:       DefaultRoutes(),
		UserHeader:   "x-es-user",
		ReceiptsPath: filepath.Join(t.TempDir(), "r.jsonl"),
		Key:          make([]byte, 64),
		Gateway:      "gate-test",
	}
	for _, c := range []struct {
		name  string
		token string
		users *users.List
	}{
		{"a list without a header", "", list},
		{"not a header name", "x es token", nil},
		{"a header the client owns", "Authorization", nil},
		{"the user header", "X-ES-User", nil},
	} {
		cfg := base
		cfg.TokenHeader, cfg.Users = c.token, c.users
		if _, err := New(cfg, nil); err == nil {
			t.Errorf("%s: accepted", c.name)
		}
	}
}

// Шаг 3.4: токен, чей срок вышел, не пускает — 403 со сроком, без
// квитанции; токен со сроком впереди пускает.
func TestExpiredTokenIsRefused(t *testing.T) {
	old, sumO := users.NewToken()
	fresh, sumF := users.NewToken()
	path := filepath.Join(t.TempDir(), "users.json")
	body := `{"users": [{"name": "ermek", "token_sha256": "` + sumO + `", "access": ["llm"], "expires": "2020-01-01T00:00:00Z"},` +
		`{"name": "dana", "token_sha256": "` + sumF + `", "access": ["llm"], "expires": "2999-12-31"}]}`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	list, err := users.Load(path, users.Options{Service: "llm"})
	if err != nil {
		t.Fatal(err)
	}
	b := newBench(t, plainAPI, func(c *Config) { c.Users, c.TokenHeader = list, "x-es-token" })
	resp, raw := b.post(msgPath, askBody, map[string]string{"x-es-token": old})
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(raw), "the personal token of ermek ended at 2020-01-01") {
		t.Fatalf("a token past its term: %d %s", resp.StatusCode, raw)
	}
	if resp, raw := b.post(msgPath, askBody, map[string]string{"x-es-token": fresh}); resp.StatusCode != http.StatusOK {
		t.Fatalf("a token within its term: %d %s", resp.StatusCode, raw)
	}
	if recs := b.chain(); len(recs) != 2 || recs[0].Action != "dana" {
		t.Fatalf("receipts: %+v", recs)
	}
}
