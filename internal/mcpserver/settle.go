package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
	"github.com/Nikolay1994Kaz/evidencestore/internal/mcpcore"
	"github.com/Nikolay1994Kaz/evidencestore/internal/pgundo"
	"github.com/Nikolay1994Kaz/evidencestore/internal/pgwire"
)

// settledBy — пометка settled у исхода, выясненного по базе.
const settledBy = "by the status of its transaction in PostgreSQL, after the action ended without its outcome receipt"

var _ mcpcore.Settler = (*Server)(nil)

// settleKey — что выяснению исхода нужно из намерения (mcpcore.Settler):
// номер транзакции (32 бита и с эпохой), запуск базы и линия времени. Пока
// действие открыто, ключ лежит в состоянии шлюза, а SQL — только в намерении.
type settleKey struct {
	XID        string `json:"xid,omitempty"`
	FullXID    string `json:"xid8,omitempty"`
	DBStarted  string `json:"db_started,omitempty"`
	DBTimeline string `json:"db_timeline,omitempty"`
}

// SettleKey — ключ выяснения намерения e (mcpcore.Settler); nil — в нём нет
// транзакции (не действие в базе).
func (s *Server) SettleKey(e mcpcore.Entry) json.RawMessage {
	var rc Receipt
	if json.Unmarshal(e.Body, &rc) != nil || rc.XID == "" {
		return nil
	}
	data, _ := json.Marshal(settleKey{XID: rc.XID, FullXID: rc.FullXID, DBStarted: rc.DBStarted, DBTimeline: rc.DBTimeline})
	return data
}

// OutcomeOf — тело исхода действия cut (mcpcore.Settler): общие поля и поля
// транзакции из ключа; SQL нет — он в намерении.
func (s *Server) OutcomeOf(cut mcpcore.Cut) mcpcore.Body {
	rc := Receipt{Action: cut.Common()}
	var k settleKey
	json.Unmarshal(cut.Key, &k)
	rc.XID, rc.FullXID, rc.DBStarted, rc.DBTimeline = k.XID, k.FullXID, k.DBStarted, k.DBTimeline
	return &rc
}

// Fate — исход действия, оборвавшегося без квитанции исхода
// (mcpcore.Settler, P-621): сервер убит или упал посреди действия, паника,
// квитанция не записалась. Чем кончилась транзакция действия, знает база —
// по номеру из намерения (pg_xact_status): committed — исход committed,
// aborted — failed. Сколько строк она изменила, база не помнит: у
// зафиксированного — rows_unknown, в счёте окна худший случай. Номер
// называет ту же транзакцию, только пока база не перезапускалась и не
// сменила линию времени с намерения: поднятая из копии или после падения,
// она могла отдать его другой транзакции. Тогда, как и без запуска базы в
// намерении, у номера, которого база ещё не давала, и у транзакции, чей
// статус она уже не хранит, исход не выяснится и потом
// (mcpcore.ErrCannotTell): исход — unknown с причиной cannot-tell, и
// транзакцию проверяет человек по тревоге сборщика (P-631). Транзакция ещё идёт (база не заметила, что соединение
// оборвалось) — ошибка: спросит следующее действие. Намерение не этой базы
// (ссылается на другой источник: файл квитанций общий) — nil.
func (s *Server) Fate(ctx context.Context, cut mcpcore.Cut) (mcpcore.Body, error) {
	rc := s.OutcomeOf(cut).(*Receipt)
	if rc.XID == "" || !slices.Contains(cut.Refs, gateway.Ref{Source: s.cfg.PGSource, Subject: rc.XID}) {
		return nil, nil
	}
	xid8 := rc.FullXID
	if xid8 == "" {
		xid8 = rc.XID // в квитанциях до 22.11 номер — с эпохой (xid8)
	}
	if _, err := strconv.ParseUint(xid8, 10, 64); err != nil {
		return nil, fmt.Errorf("its transaction id %q is not a number; %w", xid8, mcpcore.ErrCannotTell)
	}
	if rc.DBStarted == "" {
		return nil, fmt.Errorf("its intent does not say when the database was started, so a transaction with its id cannot be told for its own; %w", mcpcore.ErrCannotTell)
	}
	// Свой запрос сервера — в своей транзакции и со своими настройками (own:
	// search_path — только pg_catalog): сеанс после прошлого вызова и
	// умолчания роли мог настроить агент, а подменённая функция сказала бы
	// за базу «зафиксировано» (P-242).
	if err := s.fresh(); err != nil {
		return nil, fmt.Errorf("the status of its transaction %s: %w", rc.XID, err)
	}
	q := append([]string{"BEGIN"}, s.ownSettings()...)
	q = append(q, "SELECT pg_xact_status('"+xid8+"'::xid8)::text, "+pgundo.StartedSQL+", "+pgundo.TimelineSQL, "COMMIT")
	res, err := s.run(strings.Join(q, "; "))
	if err != nil {
		if s.db != nil {
			s.run("ROLLBACK")
		}
		// «transaction ID … is in the future» (22023): такого номера база ещё
		// не давала — намерение не её истории. Граница — следующий номер
		// базы, а не xmax снимка: тот ниже идущей транзакции, пока ни одна
		// позже неё не кончилась, и идущая сошла бы за неизвестную (P-625).
		var pg *pgwire.PgError
		if errors.As(err, &pg) && pg.Code == "22023" {
			return nil, fmt.Errorf("the database has not given the transaction id %s yet: it was put back from a copy older than the action, or the intent is not of its history; %w", xid8, mcpcore.ErrCannotTell)
		}
		return nil, fmt.Errorf("the status of its transaction %s: %w", rc.XID, err)
	}
	var row []*string
	for i := len(res) - 1; i >= 0 && row == nil; i-- {
		if len(res[i].Columns) == 3 && len(res[i].Rows) == 1 {
			row = res[i].Rows[0]
		}
	}
	if len(row) != 3 || row[1] == nil || row[2] == nil {
		return nil, fmt.Errorf("the status of its transaction %s: an unexpected answer of the database", rc.XID)
	}
	if started := *row[1]; started != rc.DBStarted {
		return nil, fmt.Errorf("the database was started again since the action (at %s µs, now at %s µs): put back from a copy or after a crash, it may have given the transaction id %s to another transaction; %w",
			rc.DBStarted, started, rc.XID, mcpcore.ErrCannotTell)
	}
	if tl := *row[2]; rc.DBTimeline != "" && tl != rc.DBTimeline {
		return nil, fmt.Errorf("the database writes timeline %s, and the action was on timeline %s: put back from a copy or promoted, it may have given the transaction id %s to another transaction; %w",
			tl, rc.DBTimeline, rc.XID, mcpcore.ErrCannotTell)
	}
	if row[0] == nil {
		return nil, fmt.Errorf("its transaction %s is too old: the database no longer keeps its status; %w", rc.XID, mcpcore.ErrCannotTell)
	}
	switch status := *row[0]; status {
	case "committed":
		rc.Outcome, rc.Rows, rc.RowsUnknown, rc.Error = "committed", 0, true, ""
	case "aborted":
		rc.Outcome, rc.Rows, rc.Error = "failed", 0, "the action ended without its outcome receipt (the server stopped or failed in the middle of it, or could not write the receipt); "+
			"PostgreSQL says its transaction "+rc.XID+" was rolled back: nothing changed"
	default:
		return nil, fmt.Errorf("its transaction %s is %s: it is asked again before the next action", rc.XID, status)
	}
	rc.Info = map[string]any{"settled": settledBy}
	return rc, nil
}
