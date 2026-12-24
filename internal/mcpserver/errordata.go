package mcpserver

// ДАННЫЕ В ОТВЕТЕ НА ДЕЙСТВИЕ (DECISIONS, п. 144; P-1056).
//
// Строк execute не отдаёт, но PostgreSQL пересказывает данные в ошибке, а число
// строк команды агент считает по данным сам. Что из этого уходит агенту и в
// квитанцию, решает СТАДИЯ, на которой команда упала, а не код ошибки:
//
//   - PREPARE всех команд — только разбор. В ошибке — слова самого агента и имена
//     из справочника: таблиц никто ещё не читал. Она идёт как есть, и агент видит,
//     где опечатался;
//   - EXECUTE и дальше (отложенные ограничения, COMMIT, откат) — данные прочитаны,
//     и они могут быть в любой ошибке. По коду их не отсеять: динамический SQL
//     (query_to_xml) кладёт их и в «relation "…" does not exist». Поэтому от
//     ошибки остаются код, его имя и имена таблицы, колонки и ограничения.

import (
	"errors"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/Nikolay1994Kaz/evidencestore/internal/mcpcore"
	"github.com/Nikolay1994Kaz/evidencestore/internal/pgwire"
)

// told — коды, у которых агенту нужны слова, а значений таблиц в них своими
// силами агенту не написать: отказ функции или триггера компании («the order is
// shipped already»), нехватка прав (имя таблицы), прерванный запрос и занятая
// строка («canceling statement due to lock timeout» — подождать, а не менять SQL).
// Функция может повторить в своём отказе то, что ей дали, поэтому слова короткие
// и идут в счёт чтений (mcpcore.Words), а в квитанцию не идут.
var told = []string{"P0001", "42501", "57014", "55P03"}

// maxSaid — сколько байт таких слов уходит агенту.
const maxSaid = 300

// noData — ошибка команды, которая уже исполнялась, без слов базы. Не ошибка базы
// (связь, таймаут) — как есть.
func noData(err error) error {
	var pg *pgwire.PgError
	var w *mcpcore.Words
	if !errors.As(err, &pg) || errors.As(err, &w) {
		return err
	}
	kind := pg.Kind()
	if kind == "" {
		kind = "an error with a code of its own"
	}
	bare := &pgwire.PgError{Severity: pg.Severity, Code: pg.Code, Message: kind + about(pg)}
	said := ""
	if slices.Contains(told, pg.Code) {
		said = cutTo(pg.Message, maxSaid)
		if len(said) < len(pg.Message) {
			said += "…"
		}
	}
	return &mcpcore.Words{Err: bare, Said: said}
}

// about — о какой таблице, колонке и ограничении ошибка: имена из справочника
// базы, которые она шлёт отдельно от текста.
func about(pg *pgwire.PgError) string {
	table := pg.Table
	if table != "" && pg.Schema != "" {
		table = pg.Schema + "." + table
	}
	var parts []string
	for _, it := range [][2]string{{"constraint", pg.Constraint}, {"column", pg.Column}, {"table", table}} {
		if it[1] != "" {
			parts = append(parts, it[0]+" "+quoted(it[1]))
		}
	}
	if len(parts) == 0 {
		return ""
	}
	return " (" + strings.Join(parts, ", ") + ")"
}

// quoted — имя в кавычках, без управляющих символов.
func quoted(name string) string {
	return `"` + strings.Map(func(r rune) rune {
		if r < ' ' || r == utf8.RuneError || r == '"' {
			return -1
		}
		return r
	}, name) + `"`
}

// tagOf — тег ответа базы на команду агента. У SELECT — без числа строк: команда
// ничего не меняла, а число агент подбирает сам — «SELECT 7010000001», чужой
// телефон.
func tagOf(tag string) string {
	if strings.HasPrefix(tag, "SELECT ") {
		return "SELECT"
	}
	return tag
}

// shown — квитанция действия для инструмента actions: числа строк — только те,
// что агенту уже говорили. У действия, которое не зафиксировано, их в ответе нет.
func shown(rc Receipt) Receipt {
	if rc.Untold {
		rc.Rows = 0
	}
	if rc.Untold || rc.Outcome != "committed" {
		rc.Tags = nil
	}
	return rc
}
