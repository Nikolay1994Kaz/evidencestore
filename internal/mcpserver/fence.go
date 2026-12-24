package mcpserver

import (
	"errors"
	"fmt"
	"io"

	"github.com/Nikolay1994Kaz/evidencestore/internal/pgundo"
	"github.com/Nikolay1994Kaz/evidencestore/internal/pgwire"
)

// fence ставит забор номера транзакции действия xid8 (pgundo.Fence, P-626)
// по второму соединению сервера (fdb): на первом идёт сама транзакция
// действия. Зовут после того, как номер выдан, и до намерения: без забора
// после падения базы номер мог достаться чужой транзакции, а намерение
// назвало бы её действием агента.
//
// Соединение держится между действиями. Умершее в простое (idle_session_timeout,
// обрыв сети) открывается заново — раз за вызов; база, не ответившая за
// ReplyTimeout, второй попытки не получает. Свои настройки транзакции забора
// — те же, что у своих запросов сервера (ownSettings). Роль на нём не
// проверяется: SQL агента по нему не идёт, а роль проверяет первое
// соединение.
func (s *Server) fence(xid8 string) error {
	for try := 0; ; try++ {
		if s.fdb == nil {
			db, err := s.cfg.Dial(s.sessionParams())
			if err != nil {
				return fmt.Errorf("%w: the database is unreachable: %w", pgundo.ErrFence, err)
			}
			s.fdb = db
		}
		err := pgundo.Fence(fenceDB{s}, s.ownSettings(), xid8)
		if err == nil {
			return nil
		}
		// Транзакция забора на соединении могла остаться открытой или
		// сломанной: следующий забор — по новому.
		s.dropFence()
		var pg *pgwire.PgError
		if try > 0 || errors.As(err, &pg) || errors.Is(err, errNoReply) {
			return err
		}
	}
}

// fenceDB — второе соединение сервера для забора: тот же предел ожидания
// ответа, что у своих запросов сервера (ask).
type fenceDB struct{ s *Server }

func (f fenceDB) Query(sql string) ([]pgwire.Result, error) {
	if s := f.s; !s.cfg.Pooler || s.cfg.ReplyTimeout > 0 && s.cfg.ReplyTimeout < fenceWait {
		return s.ask(s.fdb, sql)
	}
	// Через пулер забор ждёт меньше: молчит, скорее всего, не база, а пул, в
	// котором нет соединения, — и пока забор ждёт, действие держит своё (P-1016).
	late := watchFor(f.s.fdb, fenceWait)
	res, err := f.s.fdb.Query(sql)
	if late() {
		return nil, fmt.Errorf("%w within %s: the connection pooler has most likely no free connection for it. The pool of the server's role (default_pool_size of PgBouncer) must be larger than pooler_actions of esmcp, %d now", errNoReply, fenceWait, cap(f.s.cfg.Slots))
	}
	return res, err
}

// dropFence закрывает второе соединение (забора).
func (s *Server) dropFence() {
	if c, ok := s.fdb.(io.Closer); ok {
		c.Close()
	}
	s.fdb = nil
}
