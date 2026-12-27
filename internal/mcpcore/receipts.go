package mcpcore

// Свои квитанции шлюза (receipt/v2, DECISIONS, п. 42–43, 47): на каждое
// действие агента — намерение до изменений в системе, со ссылкой на то, что
// они изменят (у PostgreSQL — транзакция), и исход после. По намерению
// сборщик берёт изменение целиком как действие агента; по файлу же действие
// находится после перезапуска (actions, откат). Выяснение исходов и пределы
// идут по состоянию шлюза (state.go), которое меняет каждая своя квитанция.
//
// Ядро знает общие поля тела (gateway.Action); поля системы пишет и читает
// адаптер: тело он отдаёт ядру сам (Body), а своё из тела квитанции (Entry)
// разбирает сам.

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/alert"
	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
)

// OutcomePending — исход в теле намерения: действия ещё не было.
const OutcomePending = "pending"

// Body — тело квитанции действия у адаптера: общие поля (gateway.Action
// встроен, Common даёт он сам) и поля системы рядом.
type Body interface {
	// Common — общие поля: их ставит и читает ядро.
	Common() *gateway.Action
	// JSON — тело в квитанцию: целиком (outcome = false: намерение, память
	// сеанса) или для квитанции исхода (outcome = true): что в теле длинное,
	// знает адаптер, и укорачивает сам (у PostgreSQL — текст SQL заменяется
	// его SHA-256). Подробности отказа (Common().Info) — рядом с полями
	// (BodyOf).
	JSON(outcome bool) json.RawMessage
}

// Entry — своя квитанция: общие поля тела, её шаг, ссылки (у намерения — на
// что действие изменит в системе) и тело как есть. Свои поля адаптер
// разбирает из Body сам. Written — когда квитанция подписана (её время в
// строке, не время действия в теле): у исхода, выясненного позже (Settle),
// они расходятся.
type Entry struct {
	gateway.Action
	Step    string
	Refs    []gateway.Ref
	Body    json.RawMessage
	Written time.Time
}

// BodyOf — тело квитанции: поля v (JSON-объект) и подробности отказа info
// рядом с ними, не поверх. Сами поля остаются как были, байт в байт: через any
// числа операций 1С и значений записи округлялись бы до float64, а отпечаток
// для одобрения, посчитанный по такому телу, был бы другим (P-950).
func BodyOf(v any, info map[string]any) json.RawMessage {
	data, _ := json.Marshal(v)
	if len(info) == 0 {
		return data
	}
	var m map[string]json.RawMessage
	json.Unmarshal(data, &m)
	for k, v := range info {
		if _, taken := m[k]; !taken {
			m[k], _ = json.Marshal(v)
		}
	}
	data, _ = json.Marshal(m)
	return data
}

// History отдаёт each по порядку квитанции агента из файла квитанций:
// квитанция исхода идёт после намерения того же действия. file = false —
// файла нет (не задан или ещё не создан): действия — в памяти сеанса.
//
// Файл квитанций может быть общим у нескольких агентов и шлюзов: свои —
// только квитанции этого шлюза, подписанные его ключом, и этого агента
// (P-247). Чужое действие агент не видит и не откатывает. Читается кусками:
// файл дописывает и тот, у кого ключа нет (P-351 у сервера), и звавшие держат
// в памяти не все квитанции файла, а те, что ищут: квитанция несёт текст
// агента, и все разом — память размером с файл на каждый вызов (P-470). Файл,
// который не прочитался, — ошибка, а не «таких действий нет».
func (c *Core) History(each func(Entry)) (file bool, err error) {
	agent := c.adapter.Settings().Agent
	return c.scan(func(e Entry) {
		if e.Agent == agent {
			each(e)
		}
	})
}

// scan отдаёт each по порядку свои квитанции шлюза из файла квитанций — всех
// его агентов (History — одного).
func (c *Core) scan(each func(Entry)) (file bool, err error) {
	st := c.adapter.Settings()
	if st.Receipts.Path == "" {
		return false, nil
	}
	f, err := gateway.OpenReceipts(st.Receipts.Path, os.O_RDONLY, 0)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err == nil {
		defer f.Close()
		var fi os.FileInfo
		if fi, err = f.Stat(); err == nil {
			_, err = readLines(f, 0, fi.Size(), func(line []byte, _ int64, long bool) {
				if long {
					return
				}
				if e, ok := c.Own(line); ok {
					each(e)
				}
			})
		}
	}
	if err != nil {
		return true, fmt.Errorf("the receipts of this server could not be read: %w", err)
	}
	return true, nil
}

// readLines — чтение файла квитанций; тесты подменяют его отказом.
var readLines = gateway.ReadLines

// gave — квитанция чтения, которое отдало ответ или не удалось: действием оно
// не считается, и в списке действий агента его нет.
func (e Entry) gave() bool { return e.Read != nil && e.Outcome != "refused" }

// Latest — последние n действий агента, по порядку: место действия — по
// первой его квитанции, вид — по последней.
func (c *Core) Latest(n int) ([]Entry, error) {
	var out []Entry           // последние n действий
	first := map[string]int{} // действие → каким по счёту оно появилось
	file, err := c.History(func(e Entry) {
		if e.gave() {
			return
		}
		i, seen := first[e.ActionID]
		if !seen {
			first[e.ActionID] = len(first)
			if len(out) == n {
				copy(out, out[1:])
				out = out[:n-1]
			}
			out = append(out, e)
			return
		}
		// out держит действия с номерами от len(first)-len(out); квитанция
		// действия, которое из последних n уже ушло, списка не меняет.
		if at := i - (len(first) - len(out)); at >= 0 {
			out[at] = e
		}
	})
	if err != nil {
		return nil, err
	}
	if !file {
		out = slices.DeleteFunc(slices.Clone(c.recent), Entry.gave)
		if len(out) > n {
			out = out[len(out)-n:]
		}
	}
	return out, nil
}

// ReceiptOf — последняя квитанция действия id агента; nil — такого действия
// у сервера нет.
func (c *Core) ReceiptOf(id string) (*Entry, error) {
	var target *Entry
	file, err := c.History(func(e Entry) {
		if e.ActionID == id {
			target = &e
		}
	})
	if err != nil {
		return nil, err
	}
	if !file {
		for _, e := range c.recent {
			if e.ActionID == id {
				target = &e
			}
		}
	}
	return target, nil
}

// Own — строка line — своя квитанция шлюза: его цепочки, подписана его
// ключом, тело читается общими полями, и номер действия в теле — тот же, что
// у квитанции. Чужие строки, подделки и строки не по формату — не свои.
func (c *Core) Own(line []byte) (Entry, bool) {
	r := c.adapter.Settings().Receipts
	if len(line) == 0 || len(r.Key) == 0 {
		return Entry{}, false
	}
	rc, err := gateway.ParseReceipt(line)
	if err != nil || rc.Gateway != r.Gateway || rc.Verify(r.Key.Public().(ed25519.PublicKey)) != nil {
		return Entry{}, false
	}
	var e Entry
	if json.Unmarshal(rc.Body, &e.Action) != nil || e.ActionID != rc.Action {
		return Entry{}, false
	}
	e.Step, e.Refs, e.Body, e.Written = rc.Step, rc.Refs, rc.Body, rc.Time
	return e, true
}

// Intent пишет квитанцию-намерение действия b (шаг step — alert.StepIntent
// или alert.StepUndo) со ссылками refs на то, что действие изменит в системе.
// Тело — тело действия с исходом pending. Без файла квитанций — ничего:
// сборщику брать нечего, тесты без системы.
func (c *Core) Intent(b Body, step string, refs ...gateway.Ref) error {
	return c.intent(b, step, nil, refs...)
}

// intent — Intent с одобрением by в конверте квитанции; nil — без него.
func (c *Core) intent(b Body, step string, by *gateway.Approval, refs ...gateway.Ref) error {
	r := c.adapter.Settings().Receipts
	if r.Path == "" {
		return nil
	}
	a := b.Common()
	outcome := a.Outcome
	a.Outcome = OutcomePending
	body := b.JSON(false)
	a.Outcome = outcome
	app, err := c.chain().Append(gateway.Draft{Time: c.now(), Action: a.ActionID, Step: step, Refs: refs, Approval: by, Body: body})
	c.appended(app, r.Path)
	return err
}

// Keep — исход действия b: в память сеанса (последние 50) и квитанцией
// исхода в файл. Исход — отдельной квитанцией после действия: что было,
// видно по намерению и без неё (оборвался сервер между ними — исхода нет).
// Без файла квитанций — только в память.
func (c *Core) Keep(b Body) error {
	a := b.Common()
	c.recent = append(c.recent, Entry{Action: *a, Step: alert.StepOutcome, Body: b.JSON(false)})
	if len(c.recent) > 50 {
		c.recent = c.recent[len(c.recent)-50:]
	}
	r := c.adapter.Settings().Receipts
	if r.Path == "" {
		c.cfg.Stats.kept(b, true)
		return nil
	}
	app, err := c.chain().Append(gateway.Draft{Time: c.now(), Action: a.ActionID, Step: alert.StepOutcome, Body: b.JSON(true)})
	c.appended(app, r.Path)
	c.cfg.Stats.kept(b, err == nil)
	if err == nil && c.cfg.Kept != nil {
		c.cfg.Kept(Entry{Action: *a, Step: alert.StepOutcome, Body: app.Receipt.Body, Written: app.Receipt.Time}, app.Receipt)
	}
	return err
}

// appended — в журнал сервера то, что Append сказал о файле квитанций path.
func (c *Core) appended(a gateway.Appended, path string) {
	if r := a.Rewritten; r != nil {
		if a.MaybeCopy {
			c.log.Warn("the server stopped in the middle of a receipt, and the receipts file was rotated before the next one: the receipt is written again into the new file, "+
				"and if it had reached the rotated file, the store shows it as a repeat", "file", path, "seq", r.Seq, "action", r.Action)
		} else {
			c.log.Warn("the server stopped in the middle of a receipt, and it had not reached the receipts file: it is written now", "file", path, "seq", r.Seq, "action", r.Action)
		}
	}
	if a.Dropped > 0 {
		c.log.Warn("a receipt that the server was writing when it stopped is not written: the chain went on without it", "file", path, "seq", a.Dropped)
	}
	if a.Rebuilt {
		c.rebuiltWarn()
	}
	if a.Unconfirmed {
		c.log.Warn("the receipt is written, but the head of the chain could not be saved after it: the next receipt finds it in the file", "file", path, "seq", a.Receipt.Seq)
	}
	if a.TornOwn {
		c.log.Warn("the last receipt of the file had lost its newline (a write cut short): it is closed, and the chain goes on from it", "file", path)
	}
	if a.Torn {
		c.log.Warn("the last line of the receipts file was torn (a writer died in the middle of it): it is closed and stays as a broken line", "file", path)
	}
	switch {
	case a.Claimed > 0 && a.Receipt.Seq == 1:
		c.log.Warn("lines of the receipts file claim this gateway, and none is signed with its key: a wrong key, or lines written without it; a new chain is started", "file", path, "lines", a.Claimed)
	case a.Skipped > 0:
		c.log.Warn("lines of the receipts file are not this gateway's receipts signed with its key: the chain goes on past them", "file", path, "lines", a.Skipped)
	}
	if a.Stale > 0 {
		c.log.Warn("lines of the receipts file are copies of this gateway's earlier receipts or a second branch of its chain: someone who can write the file wrote them; the chain does not go on from them", "file", path, "lines", a.Stale)
	}
	if a.Glued {
		c.log.Warn("the receipt was glued to bytes that someone wrote into the receipts file without its lock: it is written once more on a line of its own", "file", path)
	}
	if a.KeyChanged {
		c.log.Warn("the gateway signs with a new key, and its chain goes on: the store's source and the collector must list the new key (gateway_keys), or its receipts count as not the gateway's", "file", path, "key", a.Receipt.Kid, "seq", a.Receipt.Seq)
	}
}
