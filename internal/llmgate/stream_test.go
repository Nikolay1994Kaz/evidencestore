package llmgate

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

// summary — всё, что watcher кладёт в квитанцию.
func summary(w *watcher) string {
	w.close()
	return fmt.Sprintf("text=%q cut=%v tools=%v stop=%q err=%q usage=%+v complete=%v unparsed=%v n=%d sum=%x args=%q",
		w.text.String(), w.text.cut, w.tools, w.stop, w.errType, w.usage, w.complete, w.unparsed, w.n, w.sum.Sum(nil), calls(w))
}

func watch(contentType string, chunks ...string) *watcher {
	return watchKind(kindMessages, contentType, chunks...)
}

func watchKind(k kind, contentType string, chunks ...string) *watcher {
	w := newWatcher(k, contentType, "", false, 1<<10)
	for _, c := range chunks {
		w.write([]byte(c))
	}
	w.eof = true
	return w
}

// Сеть режет поток где угодно: итог не зависит от того, как он нарезан.
func TestStreamCutAnywhereReadsTheSame(t *testing.T) {
	for name, stream := range map[string]string{
		"lf":   answerStream,
		"crlf": strings.ReplaceAll(answerStream, "\n", "\r\n"),
	} {
		want := summary(watch("text/event-stream", stream))
		if !strings.Contains(want, `text="Привет, мир"`) || !strings.Contains(want, "tools=[Bash]") || !strings.Contains(want, "complete=true unparsed=false") {
			t.Fatalf("%s: whole stream: %s", name, want)
		}
		for cut := 1; cut < len(stream); cut++ {
			if got := summary(watch("text/event-stream", stream[:cut], stream[cut:])); got != want {
				t.Fatalf("%s: cut at byte %d:\n got %s\nwant %s", name, cut, got, want)
			}
		}
		var bytewise []string
		for i := 0; i < len(stream); i++ {
			bytewise = append(bytewise, stream[i:i+1])
		}
		if got := summary(watch("text/event-stream", bytewise...)); got != want {
			t.Fatalf("%s: byte by byte:\n got %s\nwant %s", name, got, want)
		}
	}
}

func TestStreamOddities(t *testing.T) {
	for _, c := range []struct {
		name, stream string
		want         []string
	}{
		{"an error event ends the stream",
			events(`{"type":"message_start","message":{"usage":{"input_tokens":2}}}`, `{"type":"error","error":{"type":"overloaded_error","message":"Overloaded"}}`),
			[]string{`err="overloaded_error"`, "complete=false", "unparsed=false"}},
		{"the stream ends without message_stop",
			events(`{"type":"content_block_delta","delta":{"type":"text_delta","text":"полслова"}}`),
			[]string{`text="полслова"`, "complete=false"}},
		{"an event without its blank line is not an event",
			events(`{"type":"message_stop"}`)[:len(events(`{"type":"message_stop"}`))-1],
			[]string{"complete=false"}},
		{"data that is not JSON",
			"data: {не json\n\n" + events(`{"type":"message_stop"}`),
			[]string{"complete=true", "unparsed=true"}},
		{"data in several lines is one event",
			"data: {\"type\":\ndata: \"message_stop\"}\n\n",
			[]string{"complete=true", "unparsed=false"}},
		{"comments and unknown fields are passed by",
			": ping\nid: 7\nretry: 100\nevent: message_stop\ndata:{\"type\":\"message_stop\"}\n\n",
			[]string{"complete=true", "unparsed=false"}},
		{"only text deltas are the answer",
			events(`{"type":"content_block_delta","delta":{"type":"thinking_delta","thinking":"мысль","text":"не ответ"}}`, `{"type":"content_block_delta","delta":{"type":"text_delta","text":"ответ"}}`),
			[]string{`text="ответ"`}},
		{"the text is cut at the limit",
			events(`{"type":"content_block_delta","delta":{"type":"text_delta","text":"`+strings.Repeat("я", 600)+`"}}`, `{"type":"message_stop"}`),
			[]string{`text="` + strings.Repeat("я", 512) + `"`, "cut=true", "complete=true"}},
		{"many tools: the list is capped",
			strings.Repeat(events(`{"type":"content_block_start","content_block":{"type":"server_tool_use","name":"web_search"}}`), maxTools+5),
			[]string{"tools=[" + strings.TrimSuffix(strings.Repeat("web_search ", maxTools), " ") + "]"}},
	} {
		got := summary(watch("text/event-stream", c.stream))
		for _, w := range c.want {
			if !strings.Contains(got, w) {
				t.Errorf("%s: want %s in\n%s", c.name, w, got)
			}
		}
	}
}

// Строка длиннее предела: её событие пропускается, память не растёт, а
// события после неё читаются.
func TestStreamOverlongLine(t *testing.T) {
	long := `data: {"type":"content_block_delta","delta":{"type":"text_delta","text":"` + strings.Repeat("a", maxSSELine) + `"}}` + "\n\n"
	w := newWatcher(kindMessages, "text/event-stream", "", false, 1<<10)
	for i := 0; i < len(long); i += 64 << 10 {
		w.write([]byte(long[i:min(i+64<<10, len(long))]))
		if cap(w.line) > maxSSELine+(64<<10) || cap(w.data) > maxSSELine+(64<<10) {
			t.Fatalf("the buffers grew past the limit: line %d, data %d", cap(w.line), cap(w.data))
		}
	}
	w.write([]byte(events(`{"type":"content_block_delta","delta":{"type":"text_delta","text":"после"}}`, `{"type":"message_stop"}`)))
	w.eof = true
	got := summary(w)
	for _, want := range []string{`text="после"`, "complete=true", "unparsed=true"} {
		if !strings.Contains(got, want) {
			t.Errorf("want %s in %.200s", want, got)
		}
	}
}

func TestJSONBodies(t *testing.T) {
	for _, c := range []struct {
		name, contentType, body string
		want                    []string
	}{
		{"an answer with a charset", "application/json; charset=utf-8", `{"content":[{"type":"text","text":"да"}],"stop_reason":"end_turn","usage":{"output_tokens":1}}`,
			[]string{`text="да"`, `stop="end_turn"`, "complete=true", "unparsed=false"}},
		{"not JSON under a JSON type", "application/json", `<html>502</html>`, []string{"complete=true", "unparsed=true"}},
		{"another type is hashed only", "text/html", `<html>502</html>`, []string{`text=""`, "complete=true", "unparsed=true"}},
		{"an empty body", "application/json", ``, []string{"complete=true", "n=0"}},
	} {
		got := summary(watch(c.contentType, c.body))
		for _, w := range c.want {
			if !strings.Contains(got, w) {
				t.Errorf("%s: want %s in\n%s", c.name, w, got)
			}
		}
	}
	// Ответ одним JSON длиннее предела: копить его шлюз перестаёт.
	w := newWatcher(kindMessages, "application/json", "", false, 1<<10)
	chunk := []byte(strings.Repeat("x", 1<<20))
	for range maxJSONBody>>20 + 1 {
		w.write(chunk)
	}
	w.eof = true
	if got := summary(w); w.buf != nil || !strings.Contains(got, "unparsed=true") || !strings.Contains(got, "complete=true") {
		t.Errorf("an over-long JSON body: buffered %d bytes, %.120s", len(w.buf), got)
	}
}

func TestParseRequest(t *testing.T) {
	for _, c := range []struct {
		name, body string
		want       parsedRequest
	}{
		{"content as a string", `{"model":"m","stream":true,"messages":[{"role":"user","content":"вопрос"}]}`,
			parsedRequest{OK: true, Model: "m", Stream: true, Messages: 1, Text: "вопрос"}},
		{"text blocks are joined, other blocks are not text", `{"messages":[{"role":"user","content":[{"type":"text","text":"раз"},{"type":"image","source":{"data":"AAAA"}},{"type":"text","text":"два"}]}]}`,
			parsedRequest{OK: true, Messages: 1, Text: "раз\nдва"}},
		{"tool results are counted, not kept", `{"messages":[{"role":"user","content":[{"type":"tool_result","content":[{"type":"text","text":"секрет"}]},{"type":"tool_result","content":"ещё"}]}]}`,
			parsedRequest{OK: true, Messages: 1, ToolResults: 2, ToolResultBytes: int64(len(`[{"type":"text","text":"секрет"}]`) + len(`"ещё"`))}},
		{"the sender's last message, past a system one", `{"messages":[{"role":"user","content":"старое"},{"role":"user","content":"новое"},{"role":"system","content":"служебное"}]}`,
			parsedRequest{OK: true, Messages: 3, Text: "новое"}},
		{"the last message is the model's", `{"messages":[{"role":"user","content":"вопрос"},{"role":"assistant","content":"начало ответа"}]}`,
			parsedRequest{OK: true, Messages: 2, Text: "вопрос"}},
		{"no messages", `{"model":"m"}`, parsedRequest{OK: true, Model: "m"}},
		{"content of an unknown shape", `{"messages":[{"role":"user","content":7}]}`, parsedRequest{OK: true, Messages: 1}},
		{"not JSON", `nope`, parsedRequest{}},
		{"messages of another type", `{"messages":"all"}`, parsedRequest{}},
	} {
		got := parseRequest(kindMessages, []byte(c.body), 1<<10)
		got.Said = "" // TestSaid
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s:\n got %+v\nwant %+v", c.name, got, c.want)
		}
	}
	// Сообщение отправителя ищется только у конца разговора.
	old := `{"messages":[{"role":"user","content":"давно"}` + strings.Repeat(`,{"role":"assistant","content":"…"}`, lookBack) + `]}`
	if got := parseRequest(kindMessages, []byte(old), 1<<10); got.Text != "" || got.Messages != lookBack+1 {
		t.Errorf("a message %d back was taken: %+v", lookBack+1, got)
	}
}
