package mcphttp

// ОБОРВАННОЕ ИЗМЕНЕНИЕ (mcpcore.Settler): сервер убит между намерением и
// исходом или не записал квитанцию исхода. Транзакции у системы нет, номера
// действия она не знает и сказать «его не было и не будет» не может. Говорит
// только запись: новые значения на месте — изменение сделано. Нет их и тогда,
// когда система кончила бы с запросом, — исхода не узнать никому: запрос мог и
// не дойти, и дойти, а значение с тех пор поправили. Такое действие получает
// исход unknown, и проверяет его человек.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
	"github.com/Nikolay1994Kaz/evidencestore/internal/mcpcore"
)

var (
	_ mcpcore.Settler  = (*Server)(nil)
	_ mcpcore.Repeater = (*Server)(nil)
)

// settleKey — что нужно из намерения, чтобы потом спросить о записи: у какой
// системы (отпечаток адреса) и каким описанием она названа, её аргументы и
// отпечатки новых значений. Самих значений нет: состояние шлюза переписывается
// на каждую квитанцию и держит его, пока действие открыто.
type settleKey struct {
	Where       string            `json:"w"`
	Description string            `json:"d"`
	Record      map[string]any    `json:"r"`
	After       map[string]string `json:"a"`
}

// SettleKey — ключ выяснения (mcpcore.Settler).
func (s *Server) SettleKey(intent mcpcore.Entry) json.RawMessage {
	var b struct {
		Change json.RawMessage `json:"change"`
	}
	t := s.d.tools[intent.Tool]
	if json.Unmarshal(intent.Body, &b) != nil || t == nil || t.kind != kindUpdate {
		return nil
	}
	c, err := gateway.ParseChange(b.Change)
	if err != nil {
		return nil
	}
	return s.key(t, c)
}

// key — ключ изменения c инструментом t: по нему его и выясняют, и узнают
// повтор (mcpcore.Step.Repeated).
func (s *Server) key(t *tool, c *gateway.Change) json.RawMessage {
	k := settleKey{Where: s.where, Description: c.Description, Record: map[string]any{}, After: map[string]string{}}
	for name, v := range c.Record {
		if _, reads := t.read.args[name]; reads {
			k.Record[name] = v
		}
	}
	for name, v := range c.After {
		if f := t.fields[name]; f != nil {
			k.After[name] = f.fingerprint(v)
		}
	}
	out, _ := json.Marshal(k)
	return out
}

// Doubtful — такое же изменение, как в исходе e, в ближайшие минуты второй раз
// не посылается (mcpcore.Repeater): чем оно кончилось, неизвестно; или
// неизвестно агенту; или в записи после него стоит иное — робот или человек уже
// двинули её дальше, и повтор вернул бы назад.
func (s *Server) Doubtful(e mcpcore.Entry) bool {
	var b struct {
		Seen string `json:"seen"`
	}
	_ = json.Unmarshal(e.Body, &b)
	return e.Outcome == "unknown" || e.Outcome == "committed" && (e.Unheard || b.Seen == seenOther)
}

// fingerprint — отпечаток значения: один у значений, которые для этого типа
// одно и то же.
func (q *param) fingerprint(v any) string {
	sum := sha256.Sum256([]byte(q.canon(v)))
	return hex.EncodeToString(sum[:16])
}

// OutcomeOf — тело исхода действия cut (mcpcore.Settler): общие поля и чем
// названа запись; самого изменения нет — оно в намерении.
func (s *Server) OutcomeOf(cut mcpcore.Cut) mcpcore.Body {
	rc := &Receipt{Action: cut.Common()}
	if k, ok := settleKeyOf(cut); ok {
		rc.Record = short((&gateway.Change{Record: k.Record}).RecordText(), maxRecord)
	}
	return rc
}

// settleKeyOf — ключ выяснения действия cut; числа — как записаны: номер
// записи длиннее 2^53 — тот же номер.
func settleKeyOf(cut mcpcore.Cut) (k settleKey, ok bool) {
	dec := json.NewDecoder(bytes.NewReader(cut.Key))
	dec.UseNumber()
	return k, dec.Decode(&k) == nil && len(k.After) > 0
}

// Settle — исходы изменений агента, оборвавшихся без квитанции исхода
// (mcpcore.Core.Settle; у системы — Fate). Отдаёт, сколько исходов дописано.
func (s *Server) Settle(ctx context.Context) (int, error) { return s.core.Settle(ctx) }

// awaited — сколько ещё ждать изменения cut: система получила запрос и работает
// над ним, хоть сервер и убит. Поднимается он через полсекунды (P-1049) и раньше
// спрашивал один раз — исход выходил unknown, а изменение появлялось секундой
// позже (P-1059). Ждут столько, сколько ждал бы неубитый: ответа и новых
// значений в записи, от начала действия. Часы перевели назад — не дольше того же
// от этой минуты.
func (s *Server) awaited(cut mcpcore.Cut) time.Duration {
	most := s.cfg.ActionTimeout + s.cfg.SettleWait
	began, err := time.Parse(time.RFC3339Nano, cut.Time)
	if err != nil {
		return most
	}
	return min(max(most-s.now().Sub(began), 0), most)
}

// made — в записи rec стоят новые значения after (отпечатки, settleKey).
func (t *tool) made(rec map[string]any, after map[string]string) bool {
	for name, want := range after {
		v, _ := at(rec, t.read.show[name])
		if t.fields[name] == nil || t.fields[name].fingerprint(v) != want {
			return false
		}
	}
	return true
}

// Fate — исход оборванного изменения cut (mcpcore.Settler) по записи: пока в ней
// нового нет, а система ещё может его сделать (awaited), её читают снова. Замок
// действий агента занят всё это время, как при самом изменении: следующее его
// изменение ждёт, чем кончится это.
func (s *Server) Fate(ctx context.Context, cut mcpcore.Cut) (mcpcore.Body, error) {
	k, ok := settleKeyOf(cut)
	t := s.d.tools[cut.Tool]
	if ok && k.Where != s.where {
		return nil, fmt.Errorf("the address of the system in the server's settings has changed since: %w", mcpcore.ErrCannotTell)
	}
	if !ok || t == nil || t.kind != kindUpdate || k.Description != s.d.sum {
		return nil, fmt.Errorf("the description of the system has changed since, and the record cannot be looked up as it was named: %w", mcpcore.ErrCannotTell)
	}
	for until := time.Now().Add(s.awaited(cut)); ; {
		rec, err := s.record(ctx, t.read, input{args: k.Record})
		var why *readError
		switch {
		case errors.As(err, &why) && why.final:
			return nil, fmt.Errorf("%v: %w", err, mcpcore.ErrCannotTell)
		case err != nil:
			return nil, err
		}
		if t.made(rec, k.After) {
			break
		}
		left := time.Until(until)
		if left <= 0 {
			return nil, fmt.Errorf("the record does not show the change, and %s cannot say whether it was made: %w", s.d.Name, mcpcore.ErrCannotTell)
		}
		time.Sleep(min(s.cfg.SettleEvery, left))
	}
	rc := s.OutcomeOf(cut).(*Receipt)
	rc.Outcome, rc.Rows, rc.Seen = "committed", 1, seenNew
	rc.Info = map[string]any{"settled": "by reading the record back, after the action ended without its outcome receipt"}
	return rc, nil
}
