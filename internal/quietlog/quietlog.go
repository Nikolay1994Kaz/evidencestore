// Package quietlog — строки журнала по слову того, кого служба не пустила: запрос
// без токена, с чужим токеном, с человеком, которого нет в списке, соединение, где до
// запроса не дошло. Квитанций о них нет намеренно — писать на диск по слову любого, кто
// дотянулся до порта, значит дать ему заполнить диск; но строка в журнале на каждый
// такой запрос — то же самое: 6000 отказов в секунду с одной машины — 0,9 МБ журнала в
// секунду, а журнал лежит на одном томе с квитанциями (P-734). Первые First строк за
// Every пишутся как есть — по ним чинят клиента с неверными настройками; остальные —
// одной строкой со счётом. Длинный текст обрезается: путь запроса к странице бывает в
// мегабайт, и двадцати строк в минуту с ним хватает на 120 ГБ в сутки (P-1174).
package quietlog

import (
	"bytes"
	"cmp"
	"context"
	"log"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	// Every — на сколько хватает First строк.
	Every = time.Minute
	// First — сколько строк за Every пишется как есть.
	First = 20
	// MaxText — сколько байт одного текста идёт в строку.
	MaxText = 400
	// maxOwn — то же, когда сервер HTTP говорит о себе: паника — вместе со стеком.
	maxOwn = 8 << 10
)

// Log — счёт строк. Нулевое значение готово к работе, и звать его можно разом из
// многих запросов.
type Log struct {
	mu     sync.Mutex
	since  time.Time
	said   int
	silent int
	max    int // байт одного текста в строке; 0 — MaxText
}

// Line пишет в log строку msg — или, если за Every их было уже First, только
// считает её. Сколько строк не записано, говорит more — раз в Every, вместе с
// первой строкой следующей минуты. Текст длиннее MaxText обрезается.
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
		log.Log(context.Background(), level, q.cut(msg), q.short(args)...)
	}
}

// short — args, где каждый текст не длиннее, чем можно.
func (q *Log) short(args []any) []any {
	args = slices.Clone(args)
	for i, a := range args {
		switch v := a.(type) {
		case string:
			args[i] = q.cut(v)
		case error:
			args[i] = q.cut(v.Error())
		}
	}
	return args
}

func (q *Log) cut(s string) string {
	n := cmp.Or(q.max, MaxText)
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "…"
}

// Server — ErrorLog со своим счётом: сорванные соединения отдельно от отказов запросам.
func Server(to *slog.Logger) *log.Logger { return new(Log).ErrorLog(to, time.Now) }

// ErrorLog — http.Server.ErrorLog, который пишет в to. Почти всё, что net/http говорит
// сам, он говорит по слову того, кто пришёл, ещё до запроса и токена (byStranger): такие
// строки считает q. У остальных — паники обработчика, отказа принять соединение — счёт
// свой: чужие их не прячут, но и ими диск не заполнить.
func (q *Log) ErrorLog(to *slog.Logger, now func() time.Time) *log.Logger {
	return log.New(&errorLog{q: q, own: Log{max: maxOwn}, to: to, now: now}, "", 0)
}

type errorLog struct {
	q   *Log
	own Log // что сервер говорит о себе
	to  *slog.Logger
	now func() time.Time
}

func (e *errorLog) Write(p []byte) (int, error) {
	line := string(bytes.TrimSpace(p))
	if byStranger(line) {
		e.q.Line(e.to, e.now(), slog.LevelWarn, "more connections broke off before a request or broke the protocol; their lines are not written", line)
	} else {
		e.own.Line(e.to, e.now(), slog.LevelWarn, "more lines of the HTTP server about itself are not written", line)
	}
	return len(p), nil
}

// byStranger — строка net/http, которую вызывает любой, кто дотянулся до порта: рукопожатие
// TLS не вышло; вместо начала HTTP/2 — мусор или молчание; кадр не к месту; GOAWAY с
// ошибкой — их одно соединение шлёт сколько угодно, и строка на каждый — это два десятка
// мегабайт журнала в секунду (P-1173).
func byStranger(line string) bool {
	return strings.HasPrefix(line, "http: TLS handshake error") ||
		strings.HasPrefix(line, "timeout waiting for ") ||
		strings.HasPrefix(line, "http2: ") && !strings.HasPrefix(line, "http2: panic serving ")
}
