package mcpcore

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
)

// Unread дополняет ошибку вызова именами аргументов, которых инструмент tool
// не читает (P-909): модель прислала query вместо sql и по словам «sql is
// empty» считала пустым сам запрос. tools — инструменты адаптера: что вызов
// может нести, сказано в их inputSchema; approval показан не всегда
// (Approvable), а читается всегда. Лишнее само по себе — не ошибка: клиенты
// добавляют к вызову своё, и вызов, которому всего хватает, исполняется.
func Unread(err error, tools []map[string]any, tool string, args json.RawMessage) error {
	var given map[string]json.RawMessage
	if err == nil || json.Unmarshal(args, &given) != nil {
		return err
	}
	var takes, extra []string
	for _, t := range tools {
		if t["name"] == tool {
			schema, _ := t["inputSchema"].(map[string]any)
			props, _ := schema["properties"].(map[string]any)
			takes = slices.Sorted(maps.Keys(props))
		}
	}
	for _, k := range slices.Sorted(maps.Keys(given)) {
		if k != "approval" && !slices.Contains(takes, k) {
			extra = append(extra, fmt.Sprintf("%.60q", k))
		}
	}
	if len(extra) == 0 || len(takes) == 0 {
		return err
	}
	if len(extra) > 5 {
		extra = append(extra[:5], "…")
	}
	return fmt.Errorf("%w. The call has %s, and `%s` has no such argument: it takes %s", err, strings.Join(extra, ", "), tool, strings.Join(takes, ", "))
}
