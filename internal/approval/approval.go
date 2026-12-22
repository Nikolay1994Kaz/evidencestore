// Package approval — одобрение действия агента человеком (DECISIONS, п. 127):
// то, о чём сервер MCP (esmcp) и служба одобрений (esapprove) договорились.
//
// Правило базы говорит, сколько строк агент меняет сам (approve_over). Больше —
// esmcp откатывает действие и отвечает агенту «нужно одобрение, номер X».
// Человек открывает страницу esapprove, видит точный текст и решает; решение
// esapprove пишет квитанцией в свою цепочку (receipt/v2, шаги allow и deny).
// Агент повторяет вызов с номером X, и esmcp сверяет решение сам: подпись
// esapprove, что решено именно это (Sum) и этому агенту, что решил не он сам,
// что прошло не больше Valid и что решение ещё не потрачено.
//
// Транзакцию между двумя вызовами никто не держит: пока человек думает, строки
// не заблокированы.
package approval

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
)

const (
	// StepAllow, StepDeny — шаги квитанции решения; её действие — номер
	// действия esmcp, о котором оно.
	StepAllow = "allow"
	StepDeny  = "deny"
	// Format — вид решения в поле approval намерения esmcp: строка квитанции
	// esapprove как есть, проверяется её ключом.
	Format = "receipt.v2"
	// DefaultGateway — имя цепочки esapprove, когда его не назвали.
	DefaultGateway = "esapprove"
	// Valid — сколько решение годно; Wait — сколько действие ждёт решения.
	Valid = 15 * time.Minute
	Wait  = 24 * time.Hour
	// Skew — на сколько часы esapprove могут уйти вперёд часов esmcp.
	Skew = time.Minute
	// MaxComment — слов человека агенту при отказе, байт.
	MaxComment = 500
	// tail — сколько последних байт файла решений читать: решение, которое ещё
	// годно, — в его конце.
	tail = 4 << 20
)

// Decision — решение человека: тело его квитанции и то, что говорит о нём её
// конверт (Allow, Time, Line).
type Decision struct {
	// Server — цепочка сервера, чьё это действие (gateway его квитанций);
	// Agent, Owner, Tool — чьё оно и какое.
	Server string `json:"server"`
	Agent  string `json:"agent"`
	Owner  string `json:"owner,omitempty"`
	Tool   string `json:"tool"`
	// Sum, Rows, More — что человек видел: gateway.Ask.
	Sum  string `json:"sum"`
	Rows int    `json:"rows"`
	More bool   `json:"more,omitempty"`
	// By — кто решил (имя из списка сотрудников); TokenID — чьим токеном.
	By      string `json:"by"`
	TokenID string `json:"token_id,omitempty"`
	Comment string `json:"comment,omitempty"`

	Allow bool      `json:"-"`
	Time  time.Time `json:"-"`
	Line  string    `json:"-"`
}

// Draft — квитанция этого решения о действии action в миг at: разрешил
// (allow) или запретил. Подписывает и пишет её esapprove своей цепочкой.
func (d Decision) Draft(action string, allow bool, at time.Time) gateway.Draft {
	body, _ := json.Marshal(d) // строки и числа: ошибки не бывает
	step := StepDeny
	if allow {
		step = StepAllow
	}
	return gateway.Draft{Time: at, Action: action, Step: step, Body: body}
}

// Sum — отпечаток того, что агент просит выполнить, по телу квитанции его
// действия: инструмент и команды SQL по порядку, или операции 1С, или изменение
// записи в системе с HTTP API, или номер откатываемого действия. Его считают обе стороны из одного и того же вида —
// тела квитанции: esapprove — из намерения, которое показывает человеку, esmcp —
// из того, что агент прислал сейчас. Причина (reason) в него не идёт: это
// слова агента, а не то, что выполнится.
//
// Операции 1С берутся как записаны, без пробелов между ними: порядок ключей и
// повтор ключа — тоже их часть, иначе одобренное и посланное в 1С могли бы
// прочесться по-разному. Изменение записи (gateway.Change) — так же, и прежние
// значения — его часть: человек решает по «было → станет», и у записи, которую
// с тех пор поправили, это уже другое изменение (п. 130).
func Sum(body json.RawMessage) (string, error) {
	var b struct {
		Tool       string          `json:"tool"`
		SQL        string          `json:"sql"`
		Statements []string        `json:"statements"`
		Ops        json.RawMessage `json:"ops"`
		Change     json.RawMessage `json:"change"`
		Undoes     string          `json:"undoes"`
	}
	if err := json.Unmarshal(body, &b); err != nil {
		return "", fmt.Errorf("approval: the body of the action: %w", err)
	}
	what := struct {
		Tool       string   `json:"tool"`
		Statements []string `json:"statements,omitempty"`
		Ops        string   `json:"ops,omitempty"`
		Change     string   `json:"change,omitempty"`
		Undoes     string   `json:"undoes,omitempty"`
	}{Tool: b.Tool, Statements: b.Statements, Undoes: b.Undoes}
	if len(b.Statements) == 0 && b.SQL != "" {
		what.Statements = []string{b.SQL}
	}
	if len(b.Ops) > 0 && string(b.Ops) != "null" {
		var ops bytes.Buffer
		if err := json.Compact(&ops, b.Ops); err != nil {
			return "", fmt.Errorf("approval: the operations of the action: %w", err)
		}
		what.Ops = ops.String()
	}
	if len(b.Change) > 0 && string(b.Change) != "null" {
		var change bytes.Buffer
		if err := json.Compact(&change, b.Change); err != nil {
			return "", fmt.Errorf("approval: the change of the action: %w", err)
		}
		what.Change = change.String()
	}
	if what.Tool == "" || len(what.Statements) == 0 && what.Ops == "" && what.Change == "" && what.Undoes == "" {
		return "", errors.New("approval: the receipt does not say what the action does")
	}
	raw, err := json.Marshal(what)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// Source — где esmcp берёт решения: файл квитанций esapprove, его ключи и имя
// его цепочки.
type Source struct {
	Path    string
	Keys    *gateway.KeySet
	Gateway string
}

// Parse — решение из строки line, если это квитанция решения, подписанная
// ключом этой службы; ok false — не она.
func (s *Source) Parse(line []byte) (d Decision, action string, ok bool) {
	r, err := gateway.ParseReceipt(line)
	if err != nil || r.Gateway != s.Gateway || (r.Step != StepAllow && r.Step != StepDeny) || s.Keys.Verify(r, r.Time) != nil {
		return Decision{}, "", false
	}
	if json.Unmarshal(r.Body, &d) != nil {
		return Decision{}, "", false
	}
	d.Allow, d.Time, d.Line = r.Step == StepAllow, r.Time, string(line)
	return d, r.Action, true
}

// Find — последнее решение о действии action; nil — никто не решал (или файла
// решений ещё нет). Последнее: человек может отозвать своё «разрешить», пока
// агент им не воспользовался. Строка, подписанная не esapprove, — не решение,
// кто бы её в файл ни дописал.
func (s *Source) Find(action string) (*Decision, error) {
	f, err := gateway.OpenReceipts(s.Path, os.O_RDONLY, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	var last *Decision
	_, err = gateway.ReadLines(f, max(0, fi.Size()-tail), fi.Size(), func(line []byte, _ int64, long bool) {
		if long || !bytes.Contains(line, []byte(action)) {
			return
		}
		if d, about, ok := s.Parse(line); ok && about == action {
			last = &d
		}
	})
	if err != nil {
		return nil, err
	}
	return last, nil
}

// All — последнее решение о каждом действии файла: esapprove читает так свои,
// начиная работу. Файла нет — пусто.
func (s *Source) All() (map[string]Decision, error) {
	out := map[string]Decision{}
	f, err := gateway.OpenReceipts(s.Path, os.O_RDONLY, 0)
	if errors.Is(err, os.ErrNotExist) {
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	_, err = gateway.ReadLines(f, 0, fi.Size(), func(line []byte, _ int64, long bool) {
		if long {
			return
		}
		if d, about, ok := s.Parse(line); ok {
			d.Line = "" // память: строка нужна только тому, кто кладёт её в намерение
			out[about] = d
		}
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}
