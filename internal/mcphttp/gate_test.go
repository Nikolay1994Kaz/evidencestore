package mcphttp

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/Nikolay1994Kaz/evidencestore/internal/llmgate"
)

// ⭐ П. 126 и у систем с HTTP API: номер действия из ответа сервера — чем бы
// оно ни кончилось — находит шлюз перед моделью (llmgate.ActionsIn), и только
// его. Раньше шлюз узнавал ответы PostgreSQL и 1С, а изменений в CRM, трекере
// и магазинах на странице задачи и под вопросом человека не было. Поменяются
// слова ответа — упадёт здесь, а не потеряется связь.
func TestGatewayFindsTheActionNumber(t *testing.T) {
	c := newCRM(t, nil)
	s := c.server(newReceipts(t), limits, nil)
	look := func(name, mode, tool, args string, refused, own bool) {
		t.Helper()
		c.mu.Lock()
		c.mode = mode
		c.mu.Unlock()
		text, isErr := callTool(t, s, tool, args)
		raw, _ := json.Marshal(text)
		got, want := llmgate.ActionsIn(raw), []string(nil)
		if own { // номер ответа — тот, что в последней квитанции
			var list struct {
				Actions []struct {
					ID string `json:"action_id"`
				} `json:"actions"`
			}
			said, _ := callTool(t, s, "actions", `{"limit":1}`)
			if err := json.Unmarshal([]byte(said), &list); err != nil || len(list.Actions) != 1 {
				t.Fatalf("%s: the list of actions: %v %s", name, err, said)
			}
			want = []string{list.Actions[0].ID}
		}
		if isErr != refused || !slices.Equal(got, want) {
			t.Errorf("%s: error %v, the gateway finds %q, want %q\n%s", name, isErr, got, want, text)
		}
	}
	n := 0
	change := func() string {
		n++
		return fmt.Sprintf(`{"id":410,"fields":{"OPPORTUNITY":%d},"reason":"paid"}`, 5000+n)
	}
	look("made", "", "update_deal", change(), false, true)
	look("made, the answer lost", "drop after", "update_deal", change(), false, true)
	look("refused by the system", "refused", "update_deal", change(), true, true)
	look("not known", "drop before", "update_deal", change(), true, true)
	look("a field that is not there", "", "update_deal", `{"id":410,"fields":{"NOPE":1}}`, true, false)
	look("a read", "", "get_deal", `{"id":410}`, false, false)
	look("the list of actions", "", "actions", `{}`, false, false)
	if said, _ := callTool(t, s, "actions", `{}`); strings.Count(said, `"action_id"`) != 4 {
		t.Errorf("the list of actions: %s", said)
	}
}
