// Package approvaltest — подставная служба одобрений для тестов: свой ключ,
// свой файл решений, решения — теми же квитанциями, что пишет esapprove.
package approvaltest

import (
	"crypto/ed25519"
	"crypto/rand"
	"path/filepath"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/approval"
	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
)

// Desk — служба одобрений теста.
type Desk struct {
	Key  ed25519.PrivateKey
	Path string
}

// New — служба с новым ключом и ещё не созданным файлом решений.
func New(t testing.TB) *Desk {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &Desk{Key: key, Path: filepath.Join(t.TempDir(), "decisions.jsonl")}
}

// Source — чему верит esmcp: файл, ключ и имя цепочки этой службы.
func (d *Desk) Source() approval.Source {
	return approval.Source{Path: d.Path, Keys: gateway.OneKey(d.Key.Public().(ed25519.PublicKey)), Gateway: approval.DefaultGateway}
}

// Decide дописывает решение x о действии action в миг at.
func (d *Desk) Decide(t testing.TB, action string, x approval.Decision, allow bool, at time.Time) {
	t.Helper()
	c := gateway.Chain{Path: d.Path, Head: d.Path + ".head", Key: d.Key, Name: approval.DefaultGateway}
	if _, err := c.Append(x.Draft(action, allow, at)); err != nil {
		t.Fatal(err)
	}
}

// Stop останавливает агентов (on) или пускает их снова от имени by в миг at.
func (d *Desk) Stop(t testing.TB, by, comment string, on bool, at time.Time) {
	t.Helper()
	c := gateway.Chain{Path: d.Path, Head: d.Path + ".head", Key: d.Key, Name: approval.DefaultGateway}
	if _, err := c.Append(approval.Stop{By: by, Comment: comment, On: on}.Draft(at)); err != nil {
		t.Fatal(err)
	}
}
