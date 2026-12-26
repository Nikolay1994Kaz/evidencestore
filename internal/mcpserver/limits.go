package mcpserver

// Пределы для агента, которые не зависят от прав его роли в базе: сколько
// может идти один запрос (здесь), сколько действий в минуту и сколько строк
// за окно (счёт по файлу квитанций и замок действий агента — в ядре,
// mcpcore, ledger.go: числа пределов адаптер отдаёт ему в Settings).
//
// ПОЧЕМУ ТАЙМЕР ЗДЕСЬ, А НЕ ТОЛЬКО В БАЗЕ. statement_timeout и lock_timeout
// роли — значения по умолчанию: сессия их меняет, и SQL агента тоже может —
// SET ему не дают (PREPARE), но SELECT set_config(…) — обычный SELECT. Таймер
// сервера агенту недоступен: время вышло — запрос отменяется на сервере базы
// (CancelRequest), соединение закрывается, транзакция откатывается.

import (
	"errors"
	"fmt"
	"io"
	"maps"
	"strconv"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/mcpcore"
	"github.com/Nikolay1994Kaz/evidencestore/internal/pgrole"
	"github.com/Nikolay1994Kaz/evidencestore/internal/pgwire"
)

// Причины отказа и срыва действия (Receipt.Cause, в квитанции исхода): общие
// — у ядра (mcpcore), escaped — своя у PostgreSQL.
const (
	CauseRowLimit   = mcpcore.CauseRowLimit   // действие меняет больше строк, чем можно одному
	CauseWindowRows = mcpcore.CauseWindowRows // с ним агент превысил бы предел строк за окно
	CauseRate       = mcpcore.CauseRate       // слишком много действий за минуту
	CauseTimeout    = mcpcore.CauseTimeout    // запрос шёл дольше предела и отменён
	CauseEscaped    = "escaped"               // SQL агента закрыл транзакцию сервера (COMMIT, ROLLBACK в тексте)
	CauseUnknown    = mcpcore.CauseUnknown    // связь с базой оборвалась на COMMIT: действие могло зафиксироваться
	CauseCancelled  = mcpcore.CauseCancelled  // клиент отказался от вызова до COMMIT: откачено, тревоги нет
	CauseRole       = mcpcore.CauseRole       // роль сервера не своя (checkRole): вызов не пошёл, и не пойдёт ни один, пока лишнее не уберут
)

// canceler — соединение, запрос по которому можно прервать с другого потока
// (*pgwire.Conn).
type canceler interface{ Cancel() error }

// errTimeout — запрос агента шёл дольше предела.
var errTimeout = errors.New("the statement timed out")

// errCancelled — клиент отказался от вызова (mcpcore.ErrCancelled): оборвал
// соединение или прислал notifications/cancelled. Вызов остановлен там, где
// это ещё ничего не фиксирует, и ответа на него нет.
var errCancelled = mcpcore.ErrCancelled

// stopped — клиент отказался от вызова, который идёт (и как, mcpcore.Stopped);
// nil — нет (и у вызова без HandleContext).
func (s *Server) stopped() error {
	return mcpcore.Stopped(s.ctx)
}

// errNoReply — база не ответила на свой запрос сервера за ReplyTimeout:
// соединение закрыто. Это не ответ базы (*pgwire.PgError), а обрыв: что
// стало с запросом, отсюда не узнать.
var errNoReply = errors.New("the database did not answer")

// watch стережёт ответ базы на свой запрос сервера (P-394). Таймер запроса
// агента (timed) своих запросов не касался, а основная, которая замерла, не
// закрыв соединения, держала вызов на COMMIT, пока обрыв не заметит TCP — на
// стенде 268 с. За ReplyTimeout ответа нет — соединение db закрывается, и
// чтение ответа возвращается с ошибкой. Позванная после запроса, late
// отвечает, сработал ли предел. Сработал — ответа нет, даже если он пришёл
// в тот же миг: соединение уже закрыто, и то, что сервер делал бы дальше в
// «той же» транзакции, шло бы по новому — вне её.
func (s *Server) watch(db DB) (late func() bool) { return watchFor(db, s.cfg.ReplyTimeout) }

// watchFor — watch с пределом limit; 0 — ждать без предела.
func watchFor(db DB, limit time.Duration) (late func() bool) {
	if limit <= 0 {
		return func() bool { return false }
	}
	fired := make(chan struct{})
	t := time.AfterFunc(limit, func() {
		defer close(fired)
		if c, ok := db.(io.Closer); ok {
			c.Close()
		}
	})
	return func() bool {
		if t.Stop() {
			return false
		}
		<-fired
		return true
	}
}

// ask — свой запрос сервера по соединению db, под пределом ожидания ответа.
func (s *Server) ask(db DB, sql string) ([]pgwire.Result, error) {
	late := s.watch(db)
	res, err := db.Query(sql)
	if late() {
		return nil, fmt.Errorf("%w within %s, and the connection to it is closed", errNoReply, s.cfg.ReplyTimeout)
	}
	return res, err
}

// connect открывает соединение с базой, если его нет. Отказ по роли — в
// журнал сервера, но не на каждый вызов: когда отказ начался или сменилась
// его причина, и когда роль снова своя (P-522). Агенту отказ говорит каждый
// вызов, людям — тревога сборщика по квитанции (refusedRole).
func (s *Server) connect() error {
	err := s.dial()
	switch {
	case errors.Is(err, ErrSharedRole):
		if why := err.Error(); why != s.roleWhy {
			s.roleWhy = why
			s.log.Warn("the role of the MCP server is not its own: every call of the agent is refused until the extra rights are revoked",
				"agent", s.cfg.Agent, "err", err)
		}
	case err == nil && s.roleWhy != "":
		s.roleWhy = ""
		s.log.Info("the role of the MCP server is its own again: the agent's calls go on", "agent", s.cfg.Agent)
	}
	return err
}

// dial открывает соединение с базой, если его нет, и проверяет роль.
func (s *Server) dial() error {
	if s.db != nil {
		return nil
	}
	db, err := s.cfg.Dial(s.sessionParams())
	if err != nil {
		return fmt.Errorf("the database is unreachable: %w", err)
	}
	// Роль проверяется на каждом новом соединении, а не только при запуске:
	// база могла быть недоступна на старте (её занял или рвал агент — R1-4,
	// R2-5, T-2), а права выдают и после (DECISIONS, п. 39).
	late := s.watch(db)
	err = checkRole(db)
	if late() {
		// База приняла вход и замолчала на проверке роли.
		return fmt.Errorf("the database is unreachable: %w within %s", errNoReply, s.cfg.ReplyTimeout)
	}
	if err != nil {
		if c, ok := db.(io.Closer); ok {
			c.Close()
		}
		var pg *pgwire.PgError
		if errors.Is(err, ErrSharedRole) || errors.As(err, &pg) {
			return err
		}
		return fmt.Errorf("the database is unreachable: %w", err)
	}
	s.db = db
	return nil
}

// Close закрывает соединения с базой: и второе, забора номера (fence).
// Следующий вызов откроет новое — и снова проверит роль.
func (s *Server) Close() {
	s.drop()
	s.dropFence()
}

// ErrSharedRole — роль сервера не только его: суперпользователь, состоит в
// другой роли, ею может стать другая роль со входом, или ей дано то, чем SQL
// агента достал бы до чужих сеансов, журнала базы и файлов сервера.
var ErrSharedRole = errors.New("the role of the MCP server is not its own")

// RoleCheck — запрос проверки роли (checkRole); метка в начале — чтобы
// поддельная база в тестах узнала его.
const RoleCheck = "/* evidencestore: the role of the MCP server */ "

// CheckRole подключается и проверяет роль сервера (checkRole). esmcp зовёт
// её при запуске, чтобы не начинать работу с чужой ролью; та же проверка
// идёт на каждом новом соединении. В журнал она не пишет: отказ при запуске
// esmcp говорит сам и выходит.
func (s *Server) CheckRole() error { return s.dial() }

// checkRole проверяет, что роль, которой сервер вошёл, — только его. SQL
// агента идёт этой ролью, поэтому:
//   - не суперпользователь;
//   - никакая другая роль со входом, кроме суперпользователей, не может ею
//     стать: иначе её умолчания и сеансы — в руках той роли, и таблицы она
//     пишет в обход шлюза;
//   - может только выданное ей самой — то же, что проверяет
//     escollect -setup-sql (pgrole.Rights, pgrole.Params): ни членств, ни
//     pg_terminate_backend, ни чужих SECURITY DEFINER, ни того, что initdb или
//     расширение оставили суперпользователям, ни сторонних серверов, ни
//     параметров уровня суперпользователя (P-276, P-277, P-280; заход 2).
//
// Права выдают и после настройки (DECISIONS, пп. 39, 40). Чего здесь нет —
// владения и CREATE: SQL агента в PREPARE не исполняет DDL (SELECT … INTO —
// исполняет, и execute его не фиксирует: P-724); их проверяет -setup-sql.
func checkRole(db DB) error {
	res, err := db.Query("BEGIN; SET LOCAL search_path = pg_catalog, pg_temp; " + RoleCheck +
		"SELECT current_user::text, r.rolsuper::text, " +
		"(SELECT string_agg(x.rolname::text, ', ' ORDER BY x.rolname) FROM pg_roles x " +
		"WHERE x.oid <> r.oid AND x.rolcanlogin AND NOT x.rolsuper AND pg_has_role(x.oid, r.oid, 'MEMBER')), " +
		"(SELECT string_agg(DISTINCT w.x, ', ') FROM (" + pgrole.Rights("current_user") + ") AS w), " +
		"current_setting('server_version_num') " +
		"FROM pg_roles r WHERE r.rolname = current_user; COMMIT")
	if err != nil {
		rollback(db)
		return err
	}
	row := roleRow(res, 5)
	switch {
	case row == nil:
		return fmt.Errorf("%w: the check of the role gave no answer", ErrSharedRole)
	case row[1] != nil && *row[1] == "true":
		return fmt.Errorf("%w: %s is a superuser. Give the MCP server a role of its own (mcp_roles in the collector config; escollect -setup-sql creates it)", ErrSharedRole, *row[0])
	case row[2] != nil:
		return fmt.Errorf("%w: %s can become %s. Revoke the membership: whoever can become the role of the server sets its defaults, ends its sessions and writes the tables past the gateway", ErrSharedRole, *row[2], *row[0])
	case row[3] != nil:
		return fmt.Errorf("%w: %s. %s", ErrSharedRole, *row[3], pgrole.Hint)
	}
	if v, _ := strconv.Atoi(deref(row[4])); v < 150000 {
		return nil
	}
	res, err = db.Query("BEGIN; SET LOCAL search_path = pg_catalog, pg_temp; " + RoleCheck +
		"SELECT string_agg(DISTINCT w.x, ', ') FROM (" + pgrole.Params("current_user") + ") AS w; COMMIT")
	if err != nil {
		rollback(db)
		return err
	}
	if row := roleRow(res, 1); row == nil {
		return fmt.Errorf("%w: the check of the parameters gave no answer", ErrSharedRole)
	} else if row[0] != nil {
		return fmt.Errorf("%w: %s. %s", ErrSharedRole, *row[0], pgrole.Hint)
	}
	return nil
}

// roleRow — единственная строка ответа с n колонками; nil — её нет.
func roleRow(res []pgwire.Result, n int) []*string {
	for _, r := range res {
		if len(r.Rows) == 1 && len(r.Rows[0]) == n {
			return r.Rows[0]
		}
	}
	return nil
}

func rollback(db DB) {
	if db.TxStatus() != pgwire.TxIdle {
		db.Query("ROLLBACK")
	}
}

func deref(v *string) string {
	if v == nil {
		return ""
	}
	return *v
}

// sessionParams — параметры входа соединения сервера. Умолчания своей роли
// агент ставит себе сам (ALTER ROLE … SET в своей сессии мимо сервера), и
// DISCARD ALL возвращает сеанс к ним; параметры входа сильнее их, и
// DISCARD ALL возвращает к параметрам. Вне транзакции действия — отказ по
// частоте, по таймауту, отказы отката, обрыв на COMMIT — сервер шёл с
// умолчаниями агента: statement_timeout = 1 мс (и jit_above_cost = 0, чтобы
// не успеть) или role = чужая группа — и тревоги не было ни одной (отказ
// был тогда отметкой в журнале базы). Откат же шёл без таймаутов вовсе (агент снимает их у своей роли) и
// висел на замке строки под замком агента (R2 заход 2). Роль — та, которой
// сервер вошёл; таймауты — те же, что ставит guards.
//
// Через пулер (Config.Pooler) параметров входа нет: пулер их не пропускает.
// Те же значения транзакция ставит себе сама (ownSettings).
func (s *Server) sessionParams() map[string]string {
	if s.cfg.Pooler {
		return nil
	}
	p := s.loginParams()
	maps.Copy(p, lostClient)
	return p
}

// lostClient — за сколько база замечает, что машина сервера пропала: питание,
// сеть. Убитая служба и перезагрузка закрывают соединение сами, а здесь
// прощаться некому: база ждала до idle_in_transaction_session_timeout, и все
// эти пять минут строки действия были заняты для всех (P-1062). Нужны оба
// таймера: tcp_keepalives_* закрывают сеанс, который молчит, а у сеанса с
// неподтверждённым ответом keepalive не идёт — его закрывает
// tcp_user_timeout. Полминуты, а не секунды: короткий обрыв сети действия
// прерывать не должен.
//
// client_connection_check_interval здесь нет: база на Windows отказывает с ним
// во входе. Запрос, который в этот миг идёт, база доведёт до конца
// (или до statement_timeout) и только потом заметит. Через пулер параметров
// нет: у него с базой своё соединение.
var lostClient = map[string]string{
	"tcp_keepalives_idle":     "15",
	"tcp_keepalives_interval": "5",
	"tcp_keepalives_count":    "3",
	"tcp_user_timeout":        "30000",
}

// loginParams — значения, с которыми идут свои запросы сервера: параметрами
// входа прямого соединения или, через пулер, в начале каждой транзакции.
func (s *Server) loginParams() map[string]string {
	ms := func(d time.Duration) string { return strconv.FormatInt(d.Milliseconds(), 10) }
	p := map[string]string{"role": "none", "statement_timeout": "0", "lock_timeout": "0", "idle_in_transaction_session_timeout": "300000"}
	if s.cfg.StatementTimeout > 0 {
		p["statement_timeout"] = ms(s.cfg.StatementTimeout + dbBackstop)
	}
	if s.cfg.LockTimeout > 0 {
		p["lock_timeout"] = ms(s.cfg.LockTimeout)
	}
	return p
}

// drop закрывает соединение: открытая в нём транзакция на сервере откатится.
func (s *Server) drop() {
	if c, ok := s.db.(io.Closer); ok {
		c.Close()
	}
	s.db = nil
}

// timed выполняет SQL агента (run) не дольше StatementTimeout и не дольше, чем
// он нужен клиенту (stopped). Время вышло или клиент отказался от вызова —
// запрос отменяется на сервере базы, а соединение закрывается: просьба об
// отмене не должна догнать следующий запрос, и транзакция должна откатиться,
// что бы агент в ней ни выставил.
//
// Просьба об отмене может уйти и в никуда: база, которая замерла, не закрыв
// соединений, новое соединение для отмены примет (его принимает ядро), а на
// запрос не ответит. Поэтому после отмены ответа ждут ещё cancelGrace и
// закрывают соединение сами (P-394): иначе вызов висел бы, пока обрыв не
// заметит TCP.
func (s *Server) timed(run func() ([]pgwire.Result, error)) ([]pgwire.Result, error) {
	if err := s.stopped(); err != nil {
		// Клиент отказался раньше, чем SQL агента ушёл в базу: и не слать.
		// Соединение цело — транзакцию закроет тот, кто звал (ROLLBACK).
		return nil, err
	}
	limit, ctx := s.cfg.StatementTimeout, s.ctx
	var stop <-chan struct{}
	if ctx != nil {
		stop = ctx.Done()
	}
	if limit <= 0 && stop == nil {
		return run()
	}
	if err := s.connect(); err != nil {
		return nil, err
	}
	db := s.db
	var expired <-chan time.Time
	if limit > 0 {
		t := time.NewTimer(limit)
		defer t.Stop()
		expired = t.C
	}
	answered, why := make(chan struct{}), make(chan error, 1)
	go func() {
		var err error
		select {
		case <-answered:
			why <- nil // ответ раньше предела и отказа: отмены не было
			return
		case <-expired:
			// Совет — как у прочих пределов: агент, получивший таймаут, повторял бы
			// запрос в цикле, каждый раз до предела (T-F2 захода 08.12).
			err = fmt.Errorf("%w: it ran longer than %s and was cancelled. Do not retry it in a loop: if it needs more time, ask a person to raise the limit", errTimeout, limit)
		case <-stop:
			err = mcpcore.Stopped(ctx)
		}
		c, ok := db.(canceler)
		if ok && c.Cancel() == nil {
			select {
			case <-answered:
				why <- err
				return
			case <-time.After(s.cancelGrace):
			}
		}
		// Отменить нечем, отмена не дошла или база на неё не ответила: закрыть
		// соединение, чтобы хотя бы сервер агента не ждал ответа.
		if cl, ok := db.(io.Closer); ok {
			cl.Close()
		}
		why <- err
	}()
	// Паника в run (ядро её гасит, P-610): сторож не ждёт ответа вечно —
	// таймер остановлен, а по stdio отказа клиента нет.
	closed := false
	defer func() {
		if !closed {
			close(answered)
		}
	}()
	res, err := run()
	closed = true
	close(answered)
	if cut := <-why; cut != nil {
		s.drop()
		return nil, cut
	}
	return res, err
}

// dbBackstop — на столько таймаут в самой базе длиннее таймера сервера: первым
// срабатывает таймер, а база подстраховывает, если просьба об отмене до неё не
// дошла.
const dbBackstop = 5 * time.Second

// guards — таймауты базы на одну транзакцию агента (SET LOCAL): страховка под
// таймером сервера и срок ожидания чужой блокировки. Это значения по
// умолчанию — SQL агента может их сменить (set_config); таймер сервера
// (timed) ему недоступен, а после команд агента сервер ставит их снова.
func (s *Server) guards() []string {
	var out []string
	if s.cfg.StatementTimeout > 0 {
		out = append(out, fmt.Sprintf("SET LOCAL statement_timeout = %d", (s.cfg.StatementTimeout+dbBackstop).Milliseconds()))
	}
	if s.cfg.LockTimeout > 0 {
		out = append(out, fmt.Sprintf("SET LOCAL lock_timeout = %d", s.cfg.LockTimeout.Milliseconds()))
	}
	return out
}

// usage — расход агента (mcpcore.Core.Usage).
func (s *Server) usage(now time.Time, self string) (actions, rows int, alerted map[string]time.Time, err error) {
	return s.core.Usage(now, self)
}

// markRefused — подробности отказа в квитанцию исхода rc
// (mcpcore.Core.MarkRefused); true — тревога будет.
func (s *Server) markRefused(rc *Receipt, info map[string]any) bool {
	return s.core.MarkRefused(rc, info)
}
