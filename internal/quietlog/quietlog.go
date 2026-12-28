// Package quietlog — строки журнала по слову того, кого служба не знает: запрос
// без токена, с чужим токеном, с человеком, которого нет в списке. Квитанций о них
// нет намеренно — писать на диск по слову любого, кто дотянулся до порта, значит
// дать ему заполнить диск; но строка в журнале на каждый такой запрос — то же
// самое: 6000 отказов в секунду с одной машины — 0,9 МБ журнала в секунду, а
// журнал лежит на одном томе с квитанциями (P-734). Первые First строк за Every
// пишутся как есть — по ним чинят клиента с неверными настройками; остальные —
// одной строкой со счётом.
package quietlog

import (
	"bytes"
	"context"
	"log"
	"log/slog"
	"strings"
	"sync"
	"time"
)

const (
	// Every — на сколько хватает First строк.
	Every = time.Minute
	// First — сколько строк за Every пишется как есть.
	First = 20
)

// Log — счёт строк. Нулевое значение готово к работе, и звать его можно разом из
// многих запросов.
type Log struct {
	mu     sync.Mutex
	since  time.Time
	said   int
	silent int
}

// Line пишет в log строку msg — или, если за Every их было уже First, только
// считает её. Сколько строк не записано, говорит more — раз в Every, вместе с
// первой строкой следующей минуты.
func (q *Log) Line(log *slog.Logger, now time.Time, level slog.Level, more, msg string, args ...any) {
	q.mu.Lock()
	if now.Sub(q.since) >= Every {
		if q.silent > 0 {
			log.Warn(more, "requests", q.silent, "since", q.since.Format(time.RFC3339), "written_per_minute", First)
		}
		q.since, q.said, q.silent = now, 0, 0
	}
	say := q.said < First
	if say {
		q.said++
	} else {
		q.silent++
	}
	q.mu.Unlock()
	if say {
		log.Log(context.Background(), level, msg, args...)
	}
}

// ErrorLog — http.Server.ErrorLog, который пишет в to. О каждом соединении, где
// рукопожатие TLS не вышло, net/http пишет строку, а сорвать его может любой, кто
// дотянулся до порта, — такие строки считает q. Прочие (паника обработчика, отказ
// принять соединение) пишутся как есть: их говорит сам сервер.
func (q *Log) ErrorLog(to *slog.Logger, now func() time.Time) *log.Logger {
	return log.New(errorLog{q: q, to: to, now: now}, "", 0)
}

type errorLog struct {
	q   *Log
	to  *slog.Logger
	now func() time.Time
}

func (e errorLog) Write(p []byte) (int, error) {
	line := string(bytes.TrimSpace(p))
	if strings.HasPrefix(line, "http: TLS handshake error") {
		e.q.Line(e.to, e.now(), slog.LevelWarn, "more connections broke off before the TLS handshake was over; their lines are not written", line)
	} else {
		e.to.Warn(line)
	}
	return len(p), nil
}
