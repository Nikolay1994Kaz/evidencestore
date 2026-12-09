package llmgate

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"
)

// calls — вызовы, которые watcher кладёт в квитанцию: имя и аргументы до
// замены личного и обрезки (Gateway.toolCalls).
func calls(w *watcher) string {
	var out []string
	for _, c := range w.calls {
		out = append(out, c.name+" "+c.args.String())
	}
	return strings.Join(out, " | ")
}

// TestToolArgsFromEveryFormat — аргументы вызовов инструментов (шаг 2.1) из
// каждого формата ответа, потоком и одним JSON: куски одного вызова
// собираются по его месту в ответе (номер блока, вызова, элемента), даже
// вперемешку с кусками другого; аргументы целиком (событие done, элемент
// целиком) заменяют собранное. Поле аргументов не того вида, что ждали
// (объект вместо строки), разбор не ломает.
func TestToolArgsFromEveryFormat(t *testing.T) {
	for _, c := range []struct {
		name   string
		k      kind
		ct     string
		chunks []string
		want   string
	}{
		{"anthropic: two calls in parts", kindMessages, "text/event-stream", []string{events(
			`{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`,
			`{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Смотрю"}}`,
			`{"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"toolu_1","name":"Bash","input":{}}}`,
			`{"type":"content_block_start","index":2,"content_block":{"type":"server_tool_use","id":"srvtoolu_1","name":"web_search","input":{}}}`,
			`{"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"{\"command\": \"git "}}`,
			`{"type":"content_block_delta","index":2,"delta":{"type":"input_json_delta","partial_json":"{\"query\":\"курс тенге\"}"}}`,
			`{"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"push --force\"}"}}`,
			`{"type":"message_stop"}`)},
			`Bash {"command": "git push --force"} | web_search {"query":"курс тенге"}`},
		{"anthropic: one JSON", kindMessages, "application/json", []string{
			`{"content":[{"type":"text","text":"Да"},{"type":"tool_use","id":"t1","name":"Bash","input":{"command":"ls -la", "description":"files"}},` +
				`{"type":"tool_use","id":"t2","name":"TodoRead","input":{}}],"stop_reason":"tool_use"}`},
			`Bash {"command":"ls -la","description":"files"} | TodoRead `},
		{"chat: two calls in parts", kindChat, "text/event-stream", []string{
			"data: " + `{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"c1","type":"function","function":{"name":"run","arguments":""}}]}}]}` + "\n\n",
			"data: " + `{"choices":[{"index":0,"delta":{"tool_calls":[{"index":1,"id":"c2","type":"function","function":{"name":"read","arguments":"{\"path\""}}]}}]}` + "\n\n",
			"data: " + `{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"{\"cmd\":\"ls\"}"}}]}}]}` + "\n\n",
			"data: " + `{"choices":[{"index":0,"delta":{"tool_calls":[{"index":1,"function":{"arguments":":\"a.txt\"}"}}]}}]}` + "\n\n",
			"data: [DONE]\n\n"},
			`run {"cmd":"ls"} | read {"path":"a.txt"}`},
		{"chat: one JSON, arguments not a string", kindChat, "application/json", []string{
			`{"choices":[{"index":0,"message":{"content":null,"tool_calls":[{"id":"c1","type":"function","function":{"name":"delete_order","arguments":"{\"id\":15}"}},` +
				`{"id":"c2","type":"function","function":{"name":"odd","arguments":{"a": 1}}}]},"finish_reason":"tool_calls"}]}`},
			`delete_order {"id":15} | odd {"a":1}`},
		{"responses: calls in parts and whole", kindResponses, "text/event-stream", []string{events(
			`{"type":"response.output_item.added","output_index":0,"item":{"type":"function_call","id":"fc_1","name":"shell","arguments":""}}`,
			`{"type":"response.function_call_arguments.delta","output_index":0,"delta":"{\"command\":[\"git\","}`,
			`{"type":"response.output_item.added","output_index":1,"item":{"type":"custom_tool_call","id":"ctc_1","name":"apply_patch"}}`,
			`{"type":"response.custom_tool_call_input.delta","output_index":1,"delta":"*** Begin Patch\n"}`,
			`{"type":"response.function_call_arguments.delta","output_index":0,"delta":"\"status\"]}"}`,
			`{"type":"response.function_call_arguments.done","output_index":0,"arguments":"{\"command\":[\"git\",\"status\"],\"workdir\":\"C:\\\\work\"}"}`,
			`{"type":"response.custom_tool_call_input.delta","output_index":1,"delta":"*** End Patch"}`,
			`{"type":"response.output_item.done","output_index":2,"item":{"type":"local_shell_call","id":"lsh_1","action":{"type":"exec","command":["ls","-la"]}}}`,
			`{"type":"response.output_item.added","output_index":3,"item":{"type":"web_search_call","id":"ws_1","status":"in_progress"}}`,
			`{"type":"response.output_item.done","output_index":3,"item":{"type":"web_search_call","id":"ws_1","status":"completed","action":{"type":"search","query":"погода"}}}`,
			`{"type":"response.output_item.done","output_index":4,"item":{"type":"message","role":"assistant","content":[]}}`,
			`{"type":"response.completed","response":{"status":"completed","output":[]}}`)},
			`shell {"command":["git","status"],"workdir":"C:\\work"} | apply_patch *** Begin Patch` + "\n" + `*** End Patch | local_shell {"type":"exec","command":["ls","-la"]} | web_search {"type":"search","query":"погода"}`},
		{"responses: one JSON", kindResponses, "application/json", []string{
			`{"status":"completed","output":[{"type":"function_call","name":"shell","arguments":"{\"command\":[\"pwd\"]}"},` +
				`{"type":"custom_tool_call","name":"apply_patch","input":"*** Begin Patch"},{"type":"mcp_call","name":"execute","arguments":"{\"sql\":\"DELETE FROM t\"}"},` +
				`{"type":"odd_call","name":"odd","input":{"x": [1, 2]}},{"type":"message","role":"assistant","content":[{"type":"output_text","text":"Готово"}]}]}`},
			`shell {"command":["pwd"]} | apply_patch *** Begin Patch | execute {"sql":"DELETE FROM t"} | odd {"x":[1,2]}`},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := watchKind(c.k, c.ct, c.chunks...)
			w.close()
			if got := calls(w); got != c.want || w.unparsed {
				t.Fatalf("calls:\n got %q\nwant %q\nunparsed %v", got, c.want, w.unparsed)
			}
			if len(w.calls) != len(w.tools) {
				t.Fatalf("%d calls, %d tool names", len(w.calls), len(w.tools))
			}
		})
	}
}

// TestToolArgsInTheReceipt — в квитанции ответа вызовы с аргументами, где
// личное заменено видом в скобках, у любого маршрута, а не только у ушедшего
// к локальной модели: ключ, ИИН, номер карты, IBAN, слово компании.
// Аргументы обрезаны до maxToolArgs у вызова и maxToolArgsTotal у всех
// вместе, и обрезка не оставляет начала ключа на своей границе: замена идёт
// раньше. Значений в файле квитанций нет.
func TestToolArgsInTheReceipt(t *testing.T) {
	key := "sk-ant-api03-" + strings.Repeat("Ab3", 10)
	private := `{"command":"curl -H 'x-api-key: ` + key + `' https://api.example.com; echo 900101300017; echo card 4111 1111 1111 1111, KZ86125KZT5004100100 ТОО Ромашка"}`
	// Ключ ровно на границе обрезки: без замены до обрезки его начало
	// осталось бы в квитанции.
	edge := `{"command":"echo ` + strings.Repeat("x", maxToolArgs-40) + ` ` + key + ` ` + strings.Repeat("z", 200) + `"}`
	var blocks []string
	add := func(i int, name, args string) {
		in, _ := json.Marshal(args)
		blocks = append(blocks,
			fmt.Sprintf(`{"type":"content_block_start","index":%d,"content_block":{"type":"tool_use","id":"t%d","name":%q,"input":{}}}`, i, i, name),
			fmt.Sprintf(`{"type":"content_block_delta","index":%d,"delta":{"type":"input_json_delta","partial_json":%s}}`, i, in))
	}
	add(0, "Bash", private)
	add(1, "Bash", edge)
	for i := 2; i < 12; i++ {
		add(i, "Write", `{"file_path":"a.txt","content":"`+strings.Repeat("y", 3000)+`"}`)
	}
	blocks = append(blocks, `{"type":"message_stop"}`)
	stream := events(blocks...)
	b := newBench(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Write([]byte(stream))
	}, func(c *Config) { c.Private = &Private{Terms: []string{"ромашка"}} })
	b.post(msgPath, `{"model":"claude-test","stream":true,"messages":[{"role":"user","content":"почини"}]}`, map[string]string{"x-es-user": "ivanov"})
	recs := b.chain()
	if len(recs) != 2 {
		t.Fatalf("%d receipts", len(recs))
	}
	tc := recs[1].Response.ToolCalls
	if len(tc) != 12 {
		t.Fatalf("%d tool calls: %+v", len(tc), tc)
	}
	if tc[0].Args != `{"command":"curl -H 'x-api-key: [secret]' https://api.example.com; echo [iin]; echo card [card], [iban] ТОО [term]"}` || tc[0].ArgsCut {
		t.Errorf("the first call: %+v", tc[0])
	}
	if !tc[1].ArgsCut || len(tc[1].Args) > maxToolArgs || strings.Contains(tc[1].Args, "sk-ant") || strings.Contains(tc[1].Args, "api03") {
		t.Errorf("the call cut at the key: %d bytes, cut %v, ends %q", len(tc[1].Args), tc[1].ArgsCut, tc[1].Args[max(0, len(tc[1].Args)-60):])
	}
	total := 0
	for i, c := range tc {
		total += len(c.Args)
		if len(c.Args) > maxToolArgs {
			t.Errorf("call %d: %d bytes of arguments", i, len(c.Args))
		}
		if i >= 2 && (!c.ArgsCut || c.Name != "Write") {
			t.Errorf("call %d: %+v", i, c.Name)
		}
	}
	if total > maxToolArgsTotal || total < maxToolArgsTotal-maxToolArgs {
		t.Errorf("%d bytes of arguments in all, the limit is %d", total, maxToolArgsTotal)
	}
	if tc[11].Args != "" {
		t.Errorf("the last call still has arguments past the limit for all: %d bytes", len(tc[11].Args))
	}
	file, _ := os.ReadFile(b.receipts)
	for _, v := range []string{key, "api03", "900101300017", "4111 1111", "KZ86125", "Ромашка"} {
		if bytes.Contains(file, []byte(v)) {
			t.Errorf("the receipts file holds %q", v)
		}
	}
}
