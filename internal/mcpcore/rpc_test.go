package mcpcore

import (
	"encoding/json"
	"strings"
	"testing"
)

// Сведения о клиенте — имя и версия, не длиннее 200 байт каждое: их шлёт
// агент, и в 17 МБ они делали тревогу dropped вместо настоящей (R1, R2, T
// заход 3). Оба пути, которыми их шлёт клиент, до квитанций — в тесте того же
// имени у internal/mcpserver.
func TestClientInfoIsCut(t *testing.T) {
	got := clientInfo(json.RawMessage(`{"name":"` + strings.Repeat("я", 5000) + `","version":"1","extra":"` + strings.Repeat("x", 9000) + `"}`))
	var c map[string]string
	if json.Unmarshal(got, &c) != nil || len(c["name"]) > 200 || !strings.HasPrefix(c["name"], "яя") || c["version"] != "1" || len(got) > 300 {
		t.Fatalf("%d bytes: %.120s", len(got), got)
	}
}
