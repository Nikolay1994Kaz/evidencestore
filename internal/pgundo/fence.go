package pgundo

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// ErrFence — забор номера транзакции (Fence) не вышел: действие не идёт.
var ErrFence = errors.New("the transaction id could not be fenced (a committed transaction after it, so that the database never gives the id to another transaction after a crash)")

// FenceMark — метка запроса забора: по ней поддельные базы тестов узнают его.
const FenceMark = "/* evidencestore: the fence of a transaction id */ "

// fenceSQL — что забор спрашивает у базы: номер своей транзакции и запись в
// журнал (сообщение не транзакционное: в поток сборщика оно не идёт, а
// транзакция без изменений не идёт в поток вовсе).
const fenceSQL = "SELECT pg_catalog.pg_current_xact_id()::text, pg_catalog.pg_logical_emit_message(false, 'evidencestore', '')::text"

// Fence — номер транзакции xid8 база не отдаст другой транзакции и после
// падения (P-626). Номер база выдаёт, не записывая его в журнал: упади её
// сервер раньше, чем журнал с этим номером ляжет на диск (убит один процесс
// сервера, и база поднялась сама, без перезапуска: pg_postmaster_start_time
// прежний), она отдаст тот же номер следующей транзакции. Намерение шлюза
// назвало бы чужую транзакцию: сборщик взял бы её целиком как действие
// агента, хранилище подтвердило бы, откат откатил бы правку человека, а исход
// по базе (Fate) прочёл бы её статус.
//
// Забор — своя транзакция по db, другому соединению, чем у транзакции xid8:
// номер у неё больше xid8, она пишет в журнал и фиксируется, дождавшись
// журнала на диске (synchronous_commit = local: умолчание роли off сделало
// бы фиксацию без ожидания, а on ждало бы синхронную реплику). Без записи в
// журнал фиксация шла бы без ожидания при любом synchronous_commit. Поднимаясь
// после падения, база дочитывает журнал до фиксации забора и дальше даёт
// номера только больше его. Зовут после того, как номер xid8 выдан, и до
// намерения; settings — свои настройки транзакции шлюза.
func Fence(db DB, settings []string, xid8 string) error {
	x, err := strconv.ParseUint(xid8, 10, 64)
	if err != nil {
		return fmt.Errorf("%w: the transaction id %q is not a number", ErrFence, xid8)
	}
	q := append([]string{"BEGIN READ WRITE"}, settings...)
	q = append(q, "SET LOCAL synchronous_commit = local", FenceMark+fenceSQL, "COMMIT")
	res, err := db.Query(strings.Join(q, "; "))
	if err != nil {
		return fmt.Errorf("%w: %w", ErrFence, err)
	}
	var got *string
	for _, r := range res {
		if len(r.Columns) == 2 && len(r.Rows) == 1 {
			got = r.Rows[0][0]
		}
	}
	if got == nil {
		return fmt.Errorf("%w: the database gave no answer", ErrFence)
	}
	if f, err := strconv.ParseUint(*got, 10, 64); err != nil || f <= x {
		return fmt.Errorf("%w: the fence transaction %s is not after transaction %s: the two connections lead to different databases", ErrFence, *got, xid8)
	}
	return nil
}
