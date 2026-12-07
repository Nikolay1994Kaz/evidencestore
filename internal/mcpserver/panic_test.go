package mcpserver

import (
	"fmt"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/pgwire"
)

// TestAPanicInTheAgentsSQLLeavesNoWatcher — паника посреди SQL агента при
// пределе времени (ядро её гасит, P-610): сторож таймера (timed) не остаётся
// ждать навсегда — таймер остановлен, а по stdio отказа клиента нет. Раньше
// на каждую такую панику оставалась висеть горутина.
func TestAPanicInTheAgentsSQLLeavesNoWatcher(t *testing.T) {
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	db := &fakeDB{}
	s := serverOn(t, db, path, func(c *Config) { c.StatementTimeout = time.Minute })
	db.answers = func(sql string) ([]pgwire.Result, bool) {
		if strings.HasPrefix(sql, "UPDATE accounts") {
			panic("a bug in the reading of the answer")
		}
		return nil, false
	}
	watchers := func() int {
		buf := make([]byte, 1<<20)
		return strings.Count(string(buf[:runtime.Stack(buf, true)]), "(*Server).timed.func")
	}
	before := watchers()
	for i := range 3 {
		m := ask(t, s, `{"jsonrpc":"2.0","id":`+fmt.Sprint(i+1)+`,"method":"tools/call","params":{"name":"execute","arguments":{"sql":"UPDATE accounts SET note = 'x' WHERE id = 1"}}}`)
		if e, _ := m["error"].(map[string]any); e["code"] != float64(-32603) {
			t.Fatalf("the answer to an action cut off by a panic: %v", m)
		}
	}
	for wait := time.Now().Add(2 * time.Second); watchers() > before; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(wait) {
			t.Fatalf("%d watchers of the statement timeout are left waiting after the panics", watchers()-before)
		}
	}
}
