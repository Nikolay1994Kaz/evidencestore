package llmgate

// Повтор значения из запроса там, где правило само его не узнаёт (P-704):
// ответ локальной модели, текст вопроса, аргументы вызовов.

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

func echoOf(t *testing.T, body string) (*PrivateNote, *echo, *scanner) {
	t.Helper()
	p, err := newPrivacy(Private{})
	if err != nil {
		t.Fatal(err)
	}
	note, e := p.decide(&Route{}, []byte(body), "", "s-1", time.Unix(1_800_000_000, 0))
	return note, e, p.sc
}

// Пароль из строки подключения, повторённый без неё, и его начало в
// оборванном ответе; значение из результата инструмента, с кириллицей;
// кусок ИИН. Короче шести знаков значение не ищется, кусок короче восьми —
// тоже; соседи значения остаются.
func TestPrivateEchoReplacesARepeatedValue(t *testing.T) {
	body := `{"messages":[` +
		`{"role":"user","content":"не подключается postgres://app:Sup3rS3cret@db.local:5432/shop"},` +
		`{"role":"assistant","content":[{"type":"tool_use","id":"t1","name":"Read","input":{"file_path":"app.yml"}}]},` +
		`{"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","content":"db:\n  password: Кл0чSekreta9\n"}]},` +
		`{"role":"user","content":"ИИН 900101300017; ещё postgres://u:abcd@h/x и postgres://u:pa55wd@h/x"}]}`
	note, e, sc := echoOf(t, body)
	if note == nil || e == nil {
		t.Fatalf("note %+v, echo %v", note, e)
	}
	for _, c := range []struct{ in, want string }{
		{"Повторяю ваш пароль Sup3rS3cret", "Повторяю ваш пароль [secret]"},
		{"Не подключается postgres://app:Sup3rS3cr", "Не подключается postgres://app:[secret]"},
		{"пароль из файла — Кл0чSekreta9.", "пароль из файла — [secret]."},
		{"начало: Кл0чSekr", "начало: [secret]"},
		{"середина: 0чSekreta", "середина: [secret]"},
		{"первые цифры 90010130 и всё", "первые цифры [iin] и всё"},
		{"шесть знаков: pa55wd", "шесть знаков: [secret]"},
		{"pa55w, abcd и Sup3rS3 остаются", "pa55w, abcd и Sup3rS3 остаются"},
		// Кусок меряется знаками, а не байтами: шесть знаков, девять байт —
		// не кусок, и половина буквы в квитанцию не попадает.
		{"кусок Кл0чSe остаётся", "кусок Кл0чSe остаётся"},
		{"postgres://app на db.local:5432", "postgres://app на db.local:5432"},
		{"Sup3rS3cretSup3rS3cret", "[secret][secret]"},
	} {
		if got, _ := sc.redactClip(c.in, false, 1024, e); got != c.want {
			t.Errorf("%q: %q, want %q", c.in, got, c.want)
		}
		// Без значений запроса — как прежде: правило пароля без строки
		// подключения не узнаёт.
		if got, _ := sc.redactClip(c.in, false, 1024, nil); got != sc.redact(c.in) {
			t.Errorf("%q without the echo: %q", c.in, got)
		}
	}
	// Замена — до обрезки: значение на границе не оставляет начала.
	if got, cut := sc.redactClip(strings.Repeat("я", 10)+"Sup3rS3cret", false, 24, e); got != strings.Repeat("я", 10)+"[sec" || !cut {
		t.Errorf("cut after the replacement: %q %v", got, cut)
	}
}

// Запрос без находок значений не держит; у ушедшего по сеансу их нет; у
// сжатого — тоже. Значения и куски — до предела.
func TestPrivateEchoOnlyWithFindsAndBounded(t *testing.T) {
	p, err := newPrivacy(Private{})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	if note, e := p.decide(&Route{}, []byte(`{"messages":[{"role":"user","content":"привет"}]}`), "", "s-1", now); note != nil || e != nil {
		t.Errorf("nothing found: %+v %v", note, e)
	}
	if note, e := p.decide(&Route{}, []byte(`{"messages":[{"role":"user","content":"ИИН 900101300017"}]}`), "", "s-1", now); note == nil || e == nil {
		t.Errorf("an IIN: %+v %v", note, e)
	}
	if note, e := p.decide(&Route{}, []byte(`{"messages":[{"role":"user","content":"привет"}]}`), "", "s-1", now); note == nil || !note.Sticky || e != nil {
		t.Errorf("the same session: %+v %v", note, e)
	}
	if note, e := p.decide(&Route{}, []byte("\x28\xb5\x2f\xfd"), "zstd", "s-2", now); note == nil || e != nil {
		t.Errorf("compressed: %+v %v", note, e)
	}

	var e echo
	for i := 0; i < maxEcho+50; i++ {
		e.add(FindSecret, fmt.Sprintf("Pa55word-%06d", i))
	}
	if len(e.seen) != maxEcho || len(e.pieces) > maxEchoPieces {
		t.Errorf("%d values, %d pieces", len(e.seen), len(e.pieces))
	}
	// Длинное значение без повторов внутри (ключ в base64): кусков — до
	// предела.
	const alnum = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	var long strings.Builder
	for x := uint32(1); long.Len() < 3*maxEchoPieces; {
		x = x*1664525 + 1013904223
		long.WriteByte(alnum[(x>>16)%uint32(len(alnum))])
	}
	var big echo
	big.add(FindSecret, long.String())
	if len(big.pieces) != maxEchoPieces {
		t.Errorf("%d pieces of one long value", len(big.pieces))
	}
	var short echo
	short.add(FindSecret, "abcde")
	short.add(FindSecret, "pa55wd")
	short.add(FindSecret, "pa55wd")
	if len(short.whole) != 1 || short.whole[0].val != "pa55wd" || len(short.pieces) != 0 || len(short.seen) != 1 {
		t.Errorf("short values: %+v", short)
	}
}

// Сквозной: пароль из строки подключения в прошлом ходе разговора. Новый
// текст вопроса называет его без строки, локальная модель повторяет его и
// его начало в тексте и просит вызов с ним — в квитанциях его нет нигде.
func TestPrivateAnswerRepeatsThePasswordOfTheQuestion(t *testing.T) {
	const pass = "Sup3rS3cret"
	localAnswer := events(
		`{"type":"message_start","message":{"id":"msg_l","model":"local","usage":{"input_tokens":5,"output_tokens":1}}}`,
		`{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`,
		`{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Повторяю: `+pass+`. Оборвалось на Sup3rS3c"}}`,
		`{"type":"content_block_stop","index":0}`,
		`{"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"t1","name":"Bash","input":{}}}`,
		`{"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"{\"command\":\"psql -W `+pass+` -h db.local\"}"}}`,
		`{"type":"content_block_stop","index":1}`,
		`{"type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":{"output_tokens":7}}`,
		`{"type":"message_stop"}`,
	)
	priv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, localAnswer)
	}))
	t.Cleanup(priv.Close)
	privURL, _ := url.Parse(priv.URL)
	b := newBench(t, func(w http.ResponseWriter, r *http.Request) {
		t.Error("a request reached the cloud")
	}, func(c *Config) {
		c.Routes[0].Private = privURL
		c.Private = &Private{Key: "local-key"}
	})
	body := `{"model":"claude-test","max_tokens":1024,"stream":true,"messages":[` +
		`{"role":"user","content":"строка postgres://app:` + pass + `@db.local:5432/shop"},` +
		`{"role":"assistant","content":[{"type":"text","text":"Проверю."}]},` +
		`{"role":"user","content":"попробуй снова с ` + pass + `"}]}`
	b.post(msgPath, body, askHeaders)

	recs := b.chain()
	if len(recs) != 2 {
		t.Fatalf("%d receipts", len(recs))
	}
	if q := recs[0].Request; q.Prompt != "попробуй снова с [secret]" || q.Upstream != privURL.Host {
		t.Errorf("request receipt: %q to %s", q.Prompt, q.Upstream)
	}
	a := recs[1].Response
	if a.Answer != "Повторяю: [secret]. Оборвалось на [secret]" {
		t.Errorf("answer receipt: %q", a.Answer)
	}
	if len(a.ToolCalls) != 1 || a.ToolCalls[0].Args != `{"command":"psql -W [secret] -h db.local"}` {
		t.Errorf("tool calls: %+v", a.ToolCalls)
	}
	file, _ := os.ReadFile(b.receipts)
	if bytes.Contains(file, []byte("Sup3rS3c")) {
		t.Error("the receipts file holds the password")
	}
}
