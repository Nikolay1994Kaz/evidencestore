package mcpcore

// Замок действий под Windows (ledger_windows.go). Узнавание файла квитанций
// теперь у шлюза (gateway.fileKey) и его тесты — там.

import (
	"path/filepath"
	"testing"
)

// Второй дескриптор того же файла замка замок не берёт, пока первый его
// держит, и берёт сразу после; закрытый дескриптор замок отпускает.
func TestWindowsActionLock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "receipts.jsonl.lock")
	a, err := openLock(path)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := openLock(path)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if ok, err := tryLock(a); !ok || err != nil {
		t.Fatalf("first lock: %v %v", ok, err)
	}
	if ok, err := tryLock(b); ok || err != nil {
		t.Fatalf("second lock while the first holds it: %v %v", ok, err)
	}
	unlock(a)
	if ok, err := tryLock(b); !ok || err != nil {
		t.Fatalf("second lock after unlock: %v %v", ok, err)
	}
	b.Close()
	if ok, err := tryLock(a); !ok || err != nil {
		t.Fatalf("lock after the holder closed: %v %v", ok, err)
	}
	unlock(a)
}
