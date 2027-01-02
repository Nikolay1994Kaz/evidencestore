package view

// Список в Postgres (DECISIONS, п. 56): история без предела памяти, поиск по
// всему тексту с русской морфологией, перезапуск с места чтения, отчёты
// SQL-ом. База — копия для чтения, а не доказательство. В ней лежат сами
// подписанные строки квитанций, и то, что видит руководитель, собирается из
// них после проверки подписи открытым ключом шлюза; столбцы для отбора и
// отчётов сверяются с квитанциями. Строку, поправленную в базе, видно
// (Problem). Чего база не покажет — строки, которую из неё удалили: полноту
// доказывает хранилище.
//
// Пишет один поток (Poll): квитанции куском файла, место в файле, счётчики и
// состояние цепочек — одной транзакцией, поэтому после перезапуска чтение
// идёт с места, и ничего не считается дважды. Читают API несколько соединений.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
	"github.com/Nikolay1994Kaz/evidencestore/internal/pgwire"
)

const (
	// pgSchemaVersion — версия таблиц esview в базе. 2 — столбец local
	// (куда и почему ушёл запрос): по нему отбор и счёт. 3 (13.12, п. 106) —
	// столбец refused (правила шлюза не пустили запрос) и local = route у
	// маршрута к модели на своём сервере. 4 (13.12, п. 108) — local = task у
	// служебного запроса чата, который шлюз отправил к локальной модели
	// маршрута. 5 (22.12, пп. 124–126) — столбцы client, agent_id, ticket,
	// actions и tokens_cache: страница задачи. 6 (23.12, п. 132) — столбцы
	// exposed и exposed_after: личное, ушедшее в облако, по квитанции запроса и
	// ответа, и seen_model — модель вопроса мимо шлюза из квитанции ответа; ветка, где они появились, тоже звала себя пятой, поэтому и у
	// таблиц версии 5 заполняются все столбцы. 7 (27.12, п. 148) — local = down
	// у запроса, который ушёл к локальной модели потому, что облако не отвечало. 8
	// (01.01, пп. 163 и 165) — столбец labelled: личное, ушедшее в облако метками, и refused =
	// private у запроса, которому с личным некуда идти; таблица settings — смены правил и людей.
	// Таблицы версий 1–7 переносятся при запуске (migrate).
	pgSchemaVersion = 8
	// migrateBatch — по сколько строк переносятся таблицы прежних версий.
	migrateBatch = 1000
	// pgChunk — сколько байт файла квитанций пишется одной транзакцией.
	pgChunk = 4 << 20
	// pgReaders — соединений для API.
	pgReaders = 4
	// pgKeepProblems — сколько последних сбоев целости держать в базе.
	pgKeepProblems = 1000
	// searchChars — сколько знаков вопроса и ответа идёт в поиск: tsvector не
	// больше 1 МиБ.
	searchChars = 256 << 10
	// pgKey — имя запроса или модели длиннее в базу не идёт: они лежат в
	// индексах, а строка индекса btree — не больше 2704 байт (в одном индексе
	// — сотрудник, время и запрос разом). Шлюз пишет имена короче (модель —
	// до 256 байт); имя сотрудника длиннее 256 байт — уже не квитанция
	// (gateway.ParseReceipt).
	pgKey = 1024
)

// PGConfig — что читать, чем сверять и куда писать.
// MaxKeepDays — сто лет: больший срок в днях переполнил бы time.Duration, и
// граница чистки ушла бы в будущее — база удалила бы все запросы.
const MaxKeepDays = 36500

type PGConfig struct {
	Files []string
	Keys  *gateway.KeySet
	DB    pgwire.Config
	// Schema — схема таблиц esview; "" — esview.
	Schema string
	// KeepDays — сколько дней держать запросы, не больше MaxKeepDays; 0 —
	// всегда (esview так не запускается: keep_days у него обязателен).
	// Сводка по сотрудникам — за всё время.
	KeepDays int
	Now      func() time.Time
	Log      *slog.Logger
}

// PG — список запросов в Postgres. Poll дочитывает файлы и пишет в базу.
type PG struct {
	cfg PGConfig
	s   string // схема, в кавычках

	pollMu  sync.Mutex // Poll — по одному
	w       *pgwire.Conn
	tracker *gateway.ReceiptTracker
	files   []*fileState
	pruned  time.Time

	mu    sync.Mutex // то, что Summary берёт не из базы
	read  time.Time
	paths []string

	idle  chan *pgwire.Conn
	slots chan struct{}
}

// dbError — отказ базы: после него состояние чтения берётся из базы заново.
type dbError struct{ err error }

func (e dbError) Error() string { return "view: the database: " + e.err.Error() }
func (e dbError) Unwrap() error { return e.err }

// NewPG — список в базе. Соединяется при первом Poll: база может подняться
// позже esview.
func NewPG(cfg PGConfig) (*PG, error) {
	if len(cfg.Files) == 0 {
		return nil, errors.New("view: no receipts files")
	}
	if cfg.Keys == nil {
		return nil, errors.New("view: no gateway key: without it the receipts' signatures are not checked")
	}
	if cfg.Schema == "" {
		cfg.Schema = "esview"
	}
	if cfg.KeepDays < 0 || cfg.KeepDays > MaxKeepDays {
		return nil, fmt.Errorf("view: keep_days %d: from 0 to %d", cfg.KeepDays, MaxKeepDays)
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.DiscardHandler)
	}
	return &PG{cfg: cfg, s: pgwire.Ident(cfg.Schema), idle: make(chan *pgwire.Conn, pgReaders), slots: make(chan struct{}, pgReaders)}, nil
}

// Close закрывает соединения.
func (p *PG) Close() {
	p.pollMu.Lock()
	p.drop()
	p.pollMu.Unlock()
	for {
		select {
		case c := <-p.idle:
			c.Close()
			<-p.slots
		default:
			return
		}
	}
}

// dial — соединение с базой: свой путь поиска (только системный), предел
// времени на команду.
func (p *PG) dial(timeout string) (*pgwire.Conn, error) {
	c := p.cfg.DB
	c.Params = map[string]string{"search_path": "pg_catalog, pg_temp", "statement_timeout": timeout}
	if c.AppName == "" {
		c.AppName = "esview"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return pgwire.Dial(ctx, c)
}

// Poll дочитывает файлы квитанций в базу.
func (p *PG) Poll() error {
	p.pollMu.Lock()
	defer p.pollMu.Unlock()
	err := p.poll()
	if errors.As(err, new(dbError)) {
		p.drop()
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.files != nil {
		p.paths = p.paths[:0]
		for _, f := range p.files {
			p.paths = append(p.paths, f.Path)
		}
	}
	if err == nil {
		p.read = p.cfg.Now()
	}
	return err
}

func (p *PG) poll() error {
	if err := p.open(); err != nil {
		return err
	}
	paths, err := listFiles(p.cfg.Files)
	if err != nil {
		return err
	}
	var errs []error
	for _, path := range paths {
		err := p.pollFile(path)
		if errors.As(err, new(dbError)) {
			return err
		}
		if err != nil {
			errs = append(errs, err)
		}
	}
	if err := p.prune(); err != nil {
		return err
	}
	return errors.Join(errs...)
}

// open — соединение для записи, таблицы и состояние чтения из базы: место в
// каждом файле и последняя квитанция каждой цепочки.
func (p *PG) open() error {
	if p.w != nil {
		return nil
	}
	c, err := p.dial("300s")
	if err != nil {
		return dbError{err}
	}
	files, chains, err := p.setup(c)
	if err != nil {
		c.Close()
		return dbError{err}
	}
	p.w, p.files = c, files
	p.tracker = gateway.NewReceiptTracker(p.cfg.Keys)
	for _, v := range chains {
		p.tracker.Resume(v)
	}
	return nil
}

// drop — после отказа базы: в памяти не остаётся ничего, что база могла не
// принять.
func (p *PG) drop() {
	if p.w != nil {
		p.w.Close()
	}
	p.w, p.files, p.tracker = nil, nil, nil
}

func (p *PG) setup(c *pgwire.Conn) ([]*fileState, []gateway.Verdict, error) {
	// CREATE SCHEMA IF NOT EXISTS Postgres проверяет на право CREATE в базе
	// раньше, чем смотрит, есть ли схема: роль, которой администратор сделал
	// схему (CREATE SCHEMA esview AUTHORIZATION esview), без этого права
	// получала «permission denied for database». Есть схема — её не создаём.
	have, err := c.Query("SELECT 1 FROM pg_catalog.pg_namespace WHERE nspname = " + lit(p.cfg.Schema))
	if err != nil {
		return nil, nil, fmt.Errorf("looking for schema %s: %w", p.cfg.Schema, err)
	}
	create := ""
	if len(have) == 0 || len(have[0].Rows) == 0 {
		create = "CREATE SCHEMA " + p.s + ";\n"
	}
	res, err := c.Query(create + fmt.Sprintf(schemaSQL, p.s, pgSchemaVersion, searchChars))
	if err != nil {
		return nil, nil, fmt.Errorf("creating the tables: %w", err)
	}
	last := res[len(res)-1]
	version := -1
	if len(last.Rows) == 1 && last.Rows[0][0] != nil {
		version, _ = strconv.Atoi(*last.Rows[0][0])
	}
	switch version {
	case pgSchemaVersion:
	case 1, 2, 3, 4, 5, 6, 7:
		if err := p.migrate(c, version); err != nil {
			return nil, nil, fmt.Errorf("moving the tables in schema %s to version %d: %w", p.cfg.Schema, pgSchemaVersion, err)
		}
	default:
		return nil, nil, fmt.Errorf("the tables in schema %s are not of version %d", p.cfg.Schema, pgSchemaVersion)
	}
	res, err = c.Query(fmt.Sprintf(`SELECT id, head, path, read_to FROM %[1]s.files; SELECT verdict::text FROM %[1]s.chains`, p.s))
	if err != nil {
		return nil, nil, err
	}
	var files []*fileState
	for _, r := range res[0].Rows {
		files = append(files, &fileState{ID: str(r[0]), Head: str(r[1]), Path: str(r[2]), Off: num(r[3])})
	}
	chains, err := p.verdicts(res[1].Rows)
	if err != nil {
		return nil, nil, err
	}
	return files, chains, nil
}

// migrate — таблицы версий 1–7 в версию 8. Столбцы, которых в них не было
// (local — у версии 1, refused — у 1 и 2, client, agent_id, ticket, actions и
// tokens_cache — у 1–4, exposed, exposed_after и seen_model — у 1–5, labelled — у
// 1–7), schemaSQL уже
// добавил, пустыми; здесь они заполняются из квитанций
// запросов, что лежат в базе, тем же разбором, что при чтении файла
// (setRequest), — иначе каждая строка, ушедшая к локальной модели или не
// пропущенная правилами, разошлась бы с квитанцией (differs) и была бы «не
// цела». У версии 2 это и строки квитанций шлюза с правилами, прочитанные
// прежним esview: он не знал local маршрута и refused, а отказ по правилам
// считал ошибкой сотрудника (users.errors) — отказы, что ещё в базе,
// вычитаются. Прерванный перенос при следующем запуске идёт заново:
// заполнение даёт то же, а вычитание идёт одним запросом с версией.
//
// У версии 3 (from) расходиться могут только строки служебных запросов чата,
// которые прежний esview прочёл из квитанций нового шлюза (task, п. 108):
// local у них пуст. Перечитываются строки, где в квитанции есть "task":true
// (лишняя — не беда: разбор даст то, что в ней и есть); отказы версия 3 уже
// не считала ошибками — вычитать нечего.
//
// У версии 6 расходиться могут только строки с down (п. 148), которые прежний
// esview прочёл из квитанций нового шлюза: до этого дня их не было, и смотреть
// старые строки незачем. У версии 7 — так же строки с метками и с отказом по личному
// (п. 163).
//
// Столбцы версий 5 и 6 пусты у всех прежних: перечитываются строки, где в
// квитанции запроса есть слова о субагенте, программе, задаче, действии или
// личном (ушедшее мимо шлюза лежало в квитанциях и до версии 6: seen.found,
// п. 119), а в квитанции ответа — о кэше, личном или вопросе мимо шлюза (seen).
// У больших таблиц это минуты при первом запуске.
func (p *PG) migrate(c *pgwire.Conn, from int) error {
	only := ""
	switch {
	case from == 7:
		only = " AND asked_at >= '" + firstLabels + "'::timestamptz AND " + hasAny("request", `"labelled":`, `"refused":true`)
	case from == 6:
		only = " AND asked_at >= '" + firstDown + "'::timestamptz AND " + hasAny("request", `"down":`, `"labelled":`, `"refused":true`)
	case from >= 3:
		fresh := []string{`"agent_id":`, `"client":`, `"ticket":`, `"actions":`, `"found":`, `"exposed":`, `"down":`, `"labelled":`}
		if from == 3 {
			fresh = append(fresh, `"task":true`)
		}
		only = " AND " + hasAny("request", fresh...)
	}
	if err := p.refill(c, "request", only, "local = v.local, refused = v.refused, client = v.client, agent_id = v.agent_id, ticket = v.ticket, actions = v.actions, exposed = v.exposed, labelled = v.labelled",
		"local, refused, client, agent_id, ticket, actions, exposed, labelled", func(line string) string {
			r, err := gateway.ParseReceipt([]byte(line))
			b, ok := requestOf(r)
			if err != nil || !ok {
				return "" // строка не цела и так (rebuild), столбцы у неё пусты
			}
			var e Entry
			e.setRequest(r, b)
			if e.Local == "" && e.refusedBy() == "" && e.Client == "" && e.AgentID == "" && e.ticketID() == "" && len(e.Actions) == 0 && e.exposedAsk == "" && e.Labelled == "" {
				return ""
			}
			return strings.Join([]string{lit(e.Local), lit(e.refusedBy()), lit(e.Client), lit(e.AgentID), lit(e.ticketID()), textArray(e.Actions), lit(e.exposedAsk), lit(e.Labelled)}, ", ")
		}); err != nil {
		return err
	}
	only = " AND " + hasAny("response", `"cache_`, `"seen":`, `"exposed":`)
	if from >= 6 { // столбцы ответа у них те же
		only = " AND false"
	}
	if err := p.refill(c, "response", only, "tokens_cache = v.tokens_cache, exposed_after = v.exposed_after, seen_model = v.seen_model",
		"tokens_cache, exposed_after, seen_model", func(line string) string {
			r, err := gateway.ParseReceipt([]byte(line))
			b, ok := responseOf(r)
			if err != nil || !ok {
				return ""
			}
			var e Entry
			e.setResponse(r, b)
			if e.TokensCache == 0 && e.exposedAll == "" && e.SeenModel == "" {
				return ""
			}
			return strconv.FormatInt(e.TokensCache, 10) + ", " + lit(e.exposedAll) + ", " + lit(e.SeenModel)
		}); err != nil {
		return err
	}
	// Несколько команд одного простого запроса Postgres исполняет одной
	// транзакцией: вычтено — значит, и версия поставлена.
	sub := ""
	if from < 3 {
		sub = fmt.Sprintf(`UPDATE %[1]s.users AS u SET errors = GREATEST(u.errors - r.n, 0)
	FROM (SELECT user_name, count(*) AS n FROM %[1]s.requests WHERE error = %[2]s GROUP BY user_name) AS r WHERE u.user_name = r.user_name;
`, p.s, lit(refusedError))
	}
	_, err := c.Query(sub + fmt.Sprintf("UPDATE %s.state SET version = %d", p.s, pgSchemaVersion))
	return err
}

// firstDown — раньше этого дня шлюз down в квитанции не писал (п. 148; с запасом
// на его часы).
const firstDown = "2026-12-20T00:00:00Z"

// firstLabels — раньше этого дня шлюз меток не ставил (п. 163).
const firstLabels = "2026-12-30T00:00:00Z"

// hasAny — условие: в квитанции из столбца line есть хоть одно из слов words.
func hasAny(line string, words ...string) string {
	has := make([]string, len(words))
	for i, w := range words {
		has[i] = "strpos(" + line + ", " + lit(w) + ") > 0"
	}
	return "(" + strings.Join(has, " OR ") + ")"
}

// refill заполняет столбцы cols строк, у которых есть квитанция в столбце
// line (и подходит only), по migrateBatch строк за раз: vals — их значения из
// этой квитанции через запятую, "" — строка остаётся как есть.
func (p *PG) refill(c *pgwire.Conn, line, only, set, cols string, vals func(line string) string) error {
	for after := ""; ; {
		res, err := c.Query(fmt.Sprintf("SELECT req, %[2]s FROM %[1]s.requests WHERE %[2]s IS NOT NULL%[3]s AND req > %[4]s ORDER BY req LIMIT %[5]d",
			p.s, line, only, lit(after), migrateBatch))
		if err != nil {
			return err
		}
		if len(res[0].Rows) == 0 {
			return nil
		}
		var rows []string
		for _, row := range res[0].Rows {
			after = str(row[0])
			if v := vals(str(row[1])); v != "" {
				rows = append(rows, "("+lit(after)+", "+v+")")
			}
		}
		if len(rows) > 0 {
			if _, err := c.Query(fmt.Sprintf("UPDATE %s.requests AS t SET %s FROM (VALUES %s) AS v(req, %s) WHERE t.req = v.req",
				p.s, set, strings.Join(rows, ", "), cols)); err != nil {
				return err
			}
		}
	}
}

// verdicts — последние квитанции цепочек из строк таблицы chains.
func (p *PG) verdicts(rows [][]*string) ([]gateway.Verdict, error) {
	var chains []gateway.Verdict
	for _, r := range rows {
		var v gateway.Verdict
		if err := json.Unmarshal([]byte(str(r[0])), &v); err != nil {
			return nil, fmt.Errorf("a chain in %s.chains: %w", p.cfg.Schema, err)
		}
		chains = append(chains, v)
	}
	return chains, nil
}

// rechain — состояние цепочек снова из базы: сверка куска подвинула их в
// памяти, а база кусок не приняла.
func (p *PG) rechain() error {
	res, err := p.w.Query(fmt.Sprintf("SELECT verdict::text FROM %s.chains", p.s))
	if err != nil {
		return dbError{err}
	}
	chains, err := p.verdicts(res[0].Rows)
	if err != nil {
		return dbError{err}
	}
	p.tracker = gateway.NewReceiptTracker(p.cfg.Keys)
	for _, v := range chains {
		p.tracker.Resume(v)
	}
	return nil
}

// schemaSQL — таблицы esview (схему создаёт setup, если её нет). %[1]s — схема, %[2]d — версия, %[3]d —
// сколько знаков вопроса и ответа идёт в поиск.
const schemaSQL = `CREATE TABLE IF NOT EXISTS %[1]s.state (
	one boolean PRIMARY KEY DEFAULT true CHECK (one),
	version integer NOT NULL,
	receipts bigint NOT NULL DEFAULT 0,
	requests bigint NOT NULL DEFAULT 0,
	not_intact bigint NOT NULL DEFAULT 0,
	last_at timestamptz
);
INSERT INTO %[1]s.state (version) VALUES (%[2]d) ON CONFLICT (one) DO NOTHING;
ALTER TABLE %[1]s.state ADD COLUMN IF NOT EXISTS restored jsonb;
CREATE TABLE IF NOT EXISTS %[1]s.requests (
	req text PRIMARY KEY,
	user_name text NOT NULL,
	asked_at timestamptz NOT NULL,
	gateway text NOT NULL DEFAULT '',
	api text NOT NULL DEFAULT '',
	path text NOT NULL DEFAULT '',
	model text NOT NULL DEFAULT '',
	session text NOT NULL DEFAULT '',
	class text NOT NULL DEFAULT '',
	question text NOT NULL DEFAULT '',
	question_len integer NOT NULL DEFAULT 0,
	prompt_cut boolean NOT NULL DEFAULT false,
	tool_results integer NOT NULL DEFAULT 0,
	messages integer NOT NULL DEFAULT 0,
	unparsed boolean NOT NULL DEFAULT false,
	encoding text NOT NULL DEFAULT '',
	answered boolean NOT NULL DEFAULT false,
	answered_at timestamptz,
	status integer NOT NULL DEFAULT 0,
	error text NOT NULL DEFAULT '',
	answer text NOT NULL DEFAULT '',
	answer_len integer NOT NULL DEFAULT 0,
	tool_uses text[] NOT NULL DEFAULT '{}',
	stop text NOT NULL DEFAULT '',
	tokens_in bigint NOT NULL DEFAULT 0,
	tokens_out bigint NOT NULL DEFAULT 0,
	ms bigint NOT NULL DEFAULT 0,
	complete boolean NOT NULL DEFAULT false,
	request text,
	request_hash text,
	request_problem text NOT NULL DEFAULT '',
	response text,
	response_hash text,
	response_problem text NOT NULL DEFAULT '',
	local text NOT NULL DEFAULT '',
	refused text NOT NULL DEFAULT '',
	client text NOT NULL DEFAULT '',
	agent_id text NOT NULL DEFAULT '',
	ticket text NOT NULL DEFAULT '',
	actions text[] NOT NULL DEFAULT '{}',
	tokens_cache bigint NOT NULL DEFAULT 0,
	exposed text NOT NULL DEFAULT '',
	exposed_after text NOT NULL DEFAULT '',
	seen_model text NOT NULL DEFAULT '',
	labelled text NOT NULL DEFAULT '',
	search tsvector GENERATED ALWAYS AS (to_tsvector('pg_catalog.russian'::regconfig, left(question, %[3]d) || ' ' || left(answer, %[3]d))) STORED
);
CREATE INDEX IF NOT EXISTS requests_asked ON %[1]s.requests (asked_at DESC, req DESC);
CREATE INDEX IF NOT EXISTS requests_user ON %[1]s.requests (user_name, asked_at DESC, req DESC);
CREATE INDEX IF NOT EXISTS requests_search ON %[1]s.requests USING gin (search);
ALTER TABLE %[1]s.requests ADD COLUMN IF NOT EXISTS local text NOT NULL DEFAULT '';
ALTER TABLE %[1]s.requests ADD COLUMN IF NOT EXISTS refused text NOT NULL DEFAULT '';
ALTER TABLE %[1]s.requests ADD COLUMN IF NOT EXISTS client text NOT NULL DEFAULT '';
ALTER TABLE %[1]s.requests ADD COLUMN IF NOT EXISTS agent_id text NOT NULL DEFAULT '';
ALTER TABLE %[1]s.requests ADD COLUMN IF NOT EXISTS ticket text NOT NULL DEFAULT '';
ALTER TABLE %[1]s.requests ADD COLUMN IF NOT EXISTS actions text[] NOT NULL DEFAULT '{}';
ALTER TABLE %[1]s.requests ADD COLUMN IF NOT EXISTS tokens_cache bigint NOT NULL DEFAULT 0;
CREATE INDEX IF NOT EXISTS requests_local ON %[1]s.requests (asked_at DESC, req DESC) WHERE local <> '';
ALTER TABLE %[1]s.requests ADD COLUMN IF NOT EXISTS exposed text NOT NULL DEFAULT '';
ALTER TABLE %[1]s.requests ADD COLUMN IF NOT EXISTS exposed_after text NOT NULL DEFAULT '';
ALTER TABLE %[1]s.requests ADD COLUMN IF NOT EXISTS seen_model text NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS requests_exposed ON %[1]s.requests (asked_at DESC, req DESC) WHERE exposed <> '' OR exposed_after <> '';
ALTER TABLE %[1]s.requests ADD COLUMN IF NOT EXISTS labelled text NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS requests_labelled ON %[1]s.requests (asked_at DESC, req DESC) WHERE labelled <> '';
CREATE TABLE IF NOT EXISTS %[1]s.settings (
	hash text PRIMARY KEY,
	at timestamptz NOT NULL,
	receipt text NOT NULL,
	problem text NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS requests_ticket ON %[1]s.requests (ticket, asked_at DESC, req DESC) WHERE ticket <> '';
CREATE INDEX IF NOT EXISTS requests_session ON %[1]s.requests (session, asked_at DESC, req DESC) WHERE session <> '';
CREATE INDEX IF NOT EXISTS requests_actions ON %[1]s.requests USING gin (actions) WHERE actions <> '{}';
CREATE TABLE IF NOT EXISTS %[1]s.users (
	user_name text PRIMARY KEY,
	requests bigint NOT NULL DEFAULT 0,
	errors bigint NOT NULL DEFAULT 0,
	tokens_in bigint NOT NULL DEFAULT 0,
	tokens_out bigint NOT NULL DEFAULT 0,
	first_at timestamptz,
	last_at timestamptz
);
CREATE TABLE IF NOT EXISTS %[1]s.user_models (
	user_name text NOT NULL,
	model text NOT NULL,
	n bigint NOT NULL DEFAULT 0,
	PRIMARY KEY (user_name, model)
);
CREATE TABLE IF NOT EXISTS %[1]s.files (
	id text PRIMARY KEY,
	head text NOT NULL DEFAULT '',
	path text NOT NULL,
	read_to bigint NOT NULL,
	seen timestamptz NOT NULL
);
CREATE TABLE IF NOT EXISTS %[1]s.chains (
	gateway text PRIMARY KEY,
	verdict jsonb NOT NULL
);
CREATE TABLE IF NOT EXISTS %[1]s.problems (
	id bigserial PRIMARY KEY,
	file text NOT NULL DEFAULT '',
	seq bigint NOT NULL DEFAULT 0,
	gateway text NOT NULL DEFAULT '',
	seen timestamptz NOT NULL,
	what text NOT NULL
);
SELECT version FROM %[1]s.state`

// pollFile дочитывает один файл кусками по pgChunk: кусок — одна транзакция.
func (p *PG) pollFile(path string) error {
	f, id, head, size, err := openReceipts(path)
	if err != nil {
		return fmt.Errorf("view: %w", err)
	}
	defer f.Close()
	st := match(p.files, id, head)
	if st == nil {
		st = &fileState{ID: id, Head: head}
		p.files = append(p.files, st)
	}
	st.Path = path
	if size < st.Off { // файл обрезан: дальше — с начала
		st.Off = 0
	}
	for st.Off < size {
		b, done, err := p.chunk(f, path, st.Off, size)
		if err != nil {
			return fmt.Errorf("view: %s: %w", path, err)
		}
		if done == st.Off {
			return nil // дальше — строка без перевода строки: её дописывают
		}
		err = p.flush(b, st, done)
		if refused(err) {
			err = p.slowly(f, path, st, done)
		}
		if err != nil {
			return err
		}
		st.Off = done
	}
	return nil
}

// chunk — следующий кусок файла от off: целые строки, не больше pgChunk байт;
// done — место за последней из них. Строка длиннее куска идёт одна: окно
// растёт вдвое, пока она не кончится, и из окна берётся только она, а что за
// ней — прочтут следующие куски. Раньше за такой строкой весь остаток файла,
// сколько бы его ни было, читался в память и шёл одной транзакцией (P-472).
func (p *PG) chunk(f *os.File, path string, off, size int64) (b *pgBatch, done int64, err error) {
	b = p.batch(path)
	done, err = gateway.ReadLines(f, off, min(size, off+pgChunk), b.add)
	for span := int64(2 * pgChunk); err == nil && done == off && span/2 < size-off; span *= 2 {
		first := off
		_, err = gateway.ReadLines(f, off, off+min(size-off, span), func(line []byte, end int64, long bool) {
			if first == off {
				first = end
				b.add(line, end, long)
			}
		})
		done = first
	}
	return b, done, err
}

// refused — база отказала из-за самих данных: значение не влезло в столбец
// или в индекс, нарушено ограничение (классы SQLSTATE 22, 23 и 54). Отказ
// по другой причине — место, права, связь, предел времени — к строкам файла
// отношения не имеет: кусок читается заново при следующем опросе.
func refused(err error) bool {
	var pe *pgwire.PgError
	if !errors.As(err, &pe) || len(pe.Code) != 5 {
		return false
	}
	switch pe.Code[:2] {
	case "22", "23", "54":
		return true
	}
	return false
}

// slowly пишет строки файла от st.Off до to по одной транзакции на строку:
// так читается кусок, который база не приняла из-за данных. Строка, которую
// база не берёт и одну, в список не идёт: вместо неё — сбой целости с ответом
// базы, а место в файле и цепочка идут дальше. Раньше такой кусок читался
// заново при каждом опросе, и чтение файла на нём останавливалось навсегда
// (P-454).
func (p *PG) slowly(f *os.File, path string, st *fileState, to int64) error {
	if err := p.rechain(); err != nil {
		return err
	}
	var failed error
	_, err := gateway.ReadLines(f, st.Off, to, func(line []byte, end int64, long bool) {
		if failed != nil {
			return
		}
		b := p.batch(path)
		b.add(line, end, long)
		err := p.flush(b, st, end)
		if refused(err) {
			p.cfg.Log.Warn("the database does not take a receipt: it is left out of the list", "file", path, "end", end, "err", err)
			err = p.flush(b.skipped(err), st, end)
		}
		if err != nil {
			failed = err
		}
	})
	if failed != nil {
		return failed
	}
	if err != nil {
		return fmt.Errorf("view: %s: %w", path, err)
	}
	return nil
}

// pgRow — квитанция запроса или ответа для записи.
type pgRow struct {
	e       Entry
	line    string
	hash    string
	problem string
}

// pgBatch — кусок файла для одной транзакции.
type pgBatch struct {
	p         *PG
	path      string
	reqs      []pgRow
	resps     []pgRow
	settings  []pgRow
	reqAt     map[string]int
	respAt    map[string]int
	receipts  int
	notIntact int
	problems  []Problem
	restored  *Restore
	chains    map[string]gateway.Verdict
	last      time.Time
	v         gateway.Verdict // вердикт последней строки куска (skipped)
}

func (p *PG) batch(path string) *pgBatch {
	return &pgBatch{p: p, path: path, reqAt: map[string]int{}, respAt: map[string]int{}, chains: map[string]gateway.Verdict{}}
}

// add — строка файла: сверка и запись в кусок. Цепочка сверяется здесь же,
// по порядку строк, поэтому кусок, который база не приняла, читается заново
// с новым состоянием цепочек из базы (drop).
func (b *pgBatch) add(line []byte, _ int64, long bool) {
	now := b.p.cfg.Now()
	if long {
		b.receipts++
		b.notIntact++
		b.problems = append(b.problems, Problem{File: b.path, Seen: now, What: longLine})
		return
	}
	if len(bytes.TrimSpace(line)) == 0 {
		return
	}
	c := check(b.p.tracker, line)
	b.receipts++
	b.v = c.v
	if !c.intact {
		b.notIntact++
		b.problems = append(b.problems, Problem{File: b.path, Seq: c.v.Seq, Gateway: c.v.Writer, Seen: now, What: c.problem})
	}
	if gateway.MovesChain(c.v) {
		b.chains[c.v.Writer] = c.v
	}
	if !c.parsed {
		return
	}
	if c.restored != nil {
		b.restored = c.restored
	}
	if c.r.Time.After(b.last) {
		b.last = c.r.Time
	}
	row := pgRow{line: string(line), hash: c.r.Hash, problem: c.problem}
	if rb, ok := requestOf(c.r); ok {
		row.e.setRequest(c.r, rb)
		if b.fits(c, row.e, now) {
			put(&b.reqs, b.reqAt, row)
		}
	} else if sb, ok := responseOf(c.r); ok {
		row.e.Req, row.e.User, row.e.Gateway, row.e.Time = sb.Req, c.r.Action, c.r.Gateway, c.r.Time
		row.e.setResponse(c.r, sb)
		if b.fits(c, row.e, now) {
			put(&b.resps, b.respAt, row)
		}
	} else if s, ok := settingsOf(c.r); ok {
		if row.e.Time = s.Time; b.fits(c, row.e, now) {
			b.settings = append(b.settings, row)
		}
	}
}

// fits — база возьмёт эту квитанцию. Нет — в список она не идёт: вместо неё
// сбой целости, а кусок с остальными строками база примет (P-454).
func (b *pgBatch) fits(c checked, e Entry, now time.Time) bool {
	why := unfit(e)
	if why == "" {
		return true
	}
	what := "the database cannot hold this receipt (" + why + "): it is not in the list"
	if c.intact {
		b.notIntact++
		b.problems = append(b.problems, Problem{File: b.path, Seq: c.v.Seq, Gateway: c.v.Writer, Seen: now, What: what})
	} else { // сбой этой строки add уже записал
		b.problems[len(b.problems)-1].What += "; " + what
	}
	return false
}

// unfit — почему базе не взять квитанцию; "" — взять. Шлюз таких не пишет:
// это строка, дописанная в файл мимо него, и её одной хватало, чтобы база
// отказала всему куску.
func unfit(e Entry) string {
	switch {
	case len(e.Req) > pgKey:
		return fmt.Sprintf("the request's name is longer than %d bytes", pgKey)
	case len(e.Model) > pgKey:
		return fmt.Sprintf("the model's name is longer than %d bytes", pgKey)
	case len(e.Session) > pgKey: // сеанс — в индексе с 22.12 (версия 5)
		return fmt.Sprintf("the session's name is longer than %d bytes", pgKey)
	case !pgTime(e.Time): // у квитанции ответа время ответа — оно же
		return "it has no time, or a time before year 1"
	}
	// Длины текстов считает esview, и они не больше строки файла.
	for _, n := range []int{e.ToolResults, e.Messages, e.Status} {
		if n < math.MinInt32 || n > math.MaxInt32 {
			return "a number in it does not fit a 32-bit column"
		}
	}
	return ""
}

// pgTime — время, которое база хранит: нулевое идёт в неё как NULL, а
// столбец времени запроса NULL не держит; года 0 у неё нет. Года после 9999
// нет в квитанции (RFC 3339).
func pgTime(t time.Time) bool {
	return !t.IsZero() && t.UTC().Year() >= 1
}

// skipped — кусок из одной строки без самой квитанции: одну её база не
// взяла (err). Остаются счёт, сбой целости с ответом базы, цепочка и место в
// файле. Из строки в сбой идёт только её номер: её тексты — то, от чего
// база могла отказаться.
func (b *pgBatch) skipped(err error) *pgBatch {
	what := "the database does not take this receipt: it is not in the list"
	var pe *pgwire.PgError
	if errors.As(err, &pe) {
		what = fmt.Sprintf("the database does not take this receipt (%s, SQLSTATE %s): it is not in the list", clip(pe.Message, 300), pe.Code)
	}
	s := b.p.batch(b.path)
	s.receipts, s.notIntact, s.chains = b.receipts, b.receipts, b.chains
	s.problems = []Problem{{File: b.path, Seq: b.v.Seq, Seen: b.p.cfg.Now(), What: what}}
	return s
}

// put — в кусок одна квитанция на запрос: одна команда INSERT … ON CONFLICT
// не трогает строку дважды. Копия той же квитанции не нужна вовсе.
func put(rows *[]pgRow, at map[string]int, row pgRow) {
	if i, ok := at[row.e.Req]; ok {
		if (*rows)[i].hash != row.hash {
			(*rows)[i] = row
		}
		return
	}
	at[row.e.Req] = len(*rows)
	*rows = append(*rows, row)
}

// flush пишет кусок одной транзакцией, одним обращением к базе: квитанции,
// сводку по сотрудникам, счётчики, сбои, состояние цепочек и место в файле.
// Квитанция, которая уже лежит в строке (тот же хэш), не пишется и не
// считается второй раз.
func (p *PG) flush(b *pgBatch, st *fileState, done int64) error {
	var q strings.Builder
	q.WriteString("BEGIN;\n")
	if len(b.reqs) > 0 {
		p.requestsSQL(&q, b.reqs)
	}
	if len(b.resps) > 0 {
		p.responsesSQL(&q, b.resps)
	}
	if len(b.settings) > 0 {
		p.settingsSQL(&q, b.settings)
	}
	restored := ""
	if b.restored != nil {
		raw, err := json.Marshal(b.restored)
		if err != nil {
			return err
		}
		restored = ", restored = " + lit(string(raw)) + "::jsonb"
	}
	fmt.Fprintf(&q, "UPDATE %s.state SET receipts = receipts + %d, not_intact = not_intact + %d, last_at = GREATEST(last_at, %s)%s;\n",
		p.s, b.receipts, b.notIntact, ts(b.last), restored)
	if len(b.problems) > 0 {
		fmt.Fprintf(&q, "INSERT INTO %s.problems (file, seq, gateway, seen, what) VALUES ", p.s)
		for i, pr := range b.problems {
			if i > 0 {
				q.WriteString(",\n")
			}
			fmt.Fprintf(&q, "(%s, %d, %s, %s, %s)", lit(pr.File), pr.Seq, lit(pr.Gateway), ts(pr.Seen), lit(pr.What))
		}
		fmt.Fprintf(&q, ";\nDELETE FROM %[1]s.problems WHERE id <= (SELECT max(id) FROM %[1]s.problems) - %[2]d;\n", p.s, pgKeepProblems)
	}
	if len(b.chains) > 0 {
		fmt.Fprintf(&q, "INSERT INTO %s.chains (gateway, verdict) VALUES ", p.s)
		i := 0
		for gw, v := range b.chains {
			raw, err := json.Marshal(v)
			if err != nil {
				return err
			}
			if i > 0 {
				q.WriteString(", ")
			}
			fmt.Fprintf(&q, "(%s, %s::jsonb)", lit(gw), lit(string(raw)))
			i++
		}
		q.WriteString(" ON CONFLICT (gateway) DO UPDATE SET verdict = EXCLUDED.verdict;\n")
	}
	fmt.Fprintf(&q, `INSERT INTO %s.files (id, head, path, read_to, seen) VALUES (%s, %s, %s, %d, %s)
ON CONFLICT (id) DO UPDATE SET head = EXCLUDED.head, path = EXCLUDED.path, read_to = EXCLUDED.read_to, seen = EXCLUDED.seen;
COMMIT;`, p.s, lit(st.ID), lit(st.Head), lit(st.Path), done, ts(p.cfg.Now()))
	if _, err := p.w.Query(q.String()); err != nil {
		if p.w.TxStatus() != 'I' {
			_, _ = p.w.Query("ROLLBACK")
		}
		return dbError{err}
	}
	return nil
}

// requestsSQL — квитанции запросов, сводка по сотрудникам и моделям.
func (p *PG) requestsSQL(q *strings.Builder, rows []pgRow) {
	fmt.Fprintf(q, `WITH up AS (
INSERT INTO %s.requests AS t (req, user_name, asked_at, gateway, api, path, model, session, class, question, question_len, prompt_cut,
	tool_results, messages, unparsed, encoding, request, request_hash, request_problem, local, refused, client, agent_id, ticket, actions, exposed, labelled)
VALUES `, p.s)
	for i, r := range rows {
		if i > 0 {
			q.WriteString(",\n")
		}
		e := r.e
		fmt.Fprintf(q, "(%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %d, %t, %d, %d, %t, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
			lit(e.Req), lit(e.User), ts(e.Time), lit(e.Gateway), lit(e.API), lit(e.Path), lit(e.Model), lit(e.Session), lit(e.Class),
			lit(e.Text), e.TextLen, e.PromptCut, e.ToolResults, e.Messages, e.Unparsed, lit(e.Encoding), lit(r.line), lit(r.hash), lit(r.problem),
			lit(e.Local), lit(e.refusedBy()), lit(e.Client), lit(e.AgentID), lit(e.ticketID()), textArray(e.Actions), lit(e.exposedAsk), lit(e.Labelled))
	}
	fmt.Fprintf(q, `
ON CONFLICT (req) DO UPDATE SET user_name = EXCLUDED.user_name, asked_at = EXCLUDED.asked_at, gateway = EXCLUDED.gateway,
	api = EXCLUDED.api, path = EXCLUDED.path, model = EXCLUDED.model, session = EXCLUDED.session, class = EXCLUDED.class,
	question = EXCLUDED.question, question_len = EXCLUDED.question_len, prompt_cut = EXCLUDED.prompt_cut,
	tool_results = EXCLUDED.tool_results, messages = EXCLUDED.messages, unparsed = EXCLUDED.unparsed, encoding = EXCLUDED.encoding,
	request = EXCLUDED.request, request_hash = EXCLUDED.request_hash, request_problem = EXCLUDED.request_problem, local = EXCLUDED.local,
	refused = EXCLUDED.refused, client = EXCLUDED.client, agent_id = EXCLUDED.agent_id, ticket = EXCLUDED.ticket, actions = EXCLUDED.actions,
	exposed = EXCLUDED.exposed, labelled = EXCLUDED.labelled
WHERE t.request_hash IS DISTINCT FROM EXCLUDED.request_hash
RETURNING t.user_name, t.asked_at, t.model, (t.xmax = 0) AS inserted
), us AS (
INSERT INTO %[1]s.users AS u (user_name, requests, first_at, last_at)
SELECT user_name, count(*), min(asked_at), max(asked_at) FROM up GROUP BY user_name
ON CONFLICT (user_name) DO UPDATE SET requests = u.requests + EXCLUDED.requests,
	first_at = LEAST(u.first_at, EXCLUDED.first_at), last_at = GREATEST(u.last_at, EXCLUDED.last_at)
), um AS (
INSERT INTO %[1]s.user_models AS m (user_name, model, n)
SELECT user_name, model, count(*) FROM up WHERE model <> '' GROUP BY user_name, model
ON CONFLICT (user_name, model) DO UPDATE SET n = m.n + EXCLUDED.n
)
UPDATE %[1]s.state SET requests = requests + (SELECT count(*) FROM up WHERE inserted);
`, p.s)
}

// responsesSQL — квитанции ответов. Ответ без прочитанного запроса — своя
// строка: сотрудник и время — из квитанции ответа.
func (p *PG) responsesSQL(q *strings.Builder, rows []pgRow) {
	fmt.Fprintf(q, `WITH up AS (
INSERT INTO %s.requests AS t (req, user_name, asked_at, gateway, answered, answered_at, status, error, answer, answer_len, tool_uses,
	stop, tokens_in, tokens_out, tokens_cache, ms, complete, response, response_hash, response_problem, exposed_after, seen_model)
VALUES `, p.s)
	for i, r := range rows {
		if i > 0 {
			q.WriteString(",\n")
		}
		e := r.e
		fmt.Fprintf(q, "(%s, %s, %s, %s, true, %s, %d, %s, %s, %d, %s, %s, %d, %d, %d, %d, %t, %s, %s, %s, %s, %s)",
			lit(e.Req), lit(e.User), ts(e.Time), lit(e.Gateway), ts(e.AnswerTime), e.Status, lit(e.Error), lit(e.Answer), e.AnswerLen,
			textArray(e.ToolUses), lit(e.Stop), e.TokensIn, e.TokensOut, e.TokensCache, e.Millis, e.Complete, lit(r.line), lit(r.hash), lit(r.problem),
			lit(e.exposedAll), lit(e.SeenModel))
	}
	fmt.Fprintf(q, `
ON CONFLICT (req) DO UPDATE SET answered = true, answered_at = EXCLUDED.answered_at, status = EXCLUDED.status, error = EXCLUDED.error,
	answer = EXCLUDED.answer, answer_len = EXCLUDED.answer_len, tool_uses = EXCLUDED.tool_uses, stop = EXCLUDED.stop,
	tokens_in = EXCLUDED.tokens_in, tokens_out = EXCLUDED.tokens_out, tokens_cache = EXCLUDED.tokens_cache, ms = EXCLUDED.ms, complete = EXCLUDED.complete,
	response = EXCLUDED.response, response_hash = EXCLUDED.response_hash, response_problem = EXCLUDED.response_problem,
	exposed_after = EXCLUDED.exposed_after, seen_model = EXCLUDED.seen_model
WHERE t.response_hash IS DISTINCT FROM EXCLUDED.response_hash
RETURNING t.user_name, t.answered_at, t.tokens_in, t.tokens_out, (t.error <> %[2]s AND (t.error <> '' OR t.status >= 400)) AS failed, (t.xmax = 0) AS inserted
), us AS (
INSERT INTO %[1]s.users AS u (user_name, errors, tokens_in, tokens_out, first_at, last_at)
SELECT user_name, count(*) FILTER (WHERE failed), sum(tokens_in), sum(tokens_out), min(answered_at), max(answered_at) FROM up GROUP BY user_name
ON CONFLICT (user_name) DO UPDATE SET errors = u.errors + EXCLUDED.errors, tokens_in = u.tokens_in + EXCLUDED.tokens_in,
	tokens_out = u.tokens_out + EXCLUDED.tokens_out, first_at = LEAST(u.first_at, EXCLUDED.first_at), last_at = GREATEST(u.last_at, EXCLUDED.last_at)
)
UPDATE %[1]s.state SET requests = requests + (SELECT count(*) FROM up WHERE inserted);
`, p.s, lit(refusedError))
}

// prune — запросы старше keep_days уходят из базы, раз в час, по 5000 за
// команду.
func (p *PG) prune() error {
	now := p.cfg.Now()
	if p.cfg.KeepDays == 0 || now.Sub(p.pruned) < time.Hour {
		return nil
	}
	cut := ts(now.Add(-time.Duration(p.cfg.KeepDays) * 24 * time.Hour))
	for {
		res, err := p.w.Query(fmt.Sprintf(`WITH d AS (
DELETE FROM %[1]s.requests WHERE req IN (SELECT req FROM %[1]s.requests WHERE asked_at < %[2]s ORDER BY asked_at LIMIT 5000) RETURNING 1)
UPDATE %[1]s.state SET requests = requests - (SELECT count(*) FROM d) RETURNING (SELECT count(*) FROM d)`, p.s, cut))
		if err != nil {
			return dbError{err}
		}
		if len(res) != 1 || len(res[0].Rows) != 1 || num(res[0].Rows[0][0]) == 0 {
			break
		}
	}
	if _, err := p.w.Query(fmt.Sprintf("DELETE FROM %[1]s.problems WHERE seen < %[2]s; DELETE FROM %[1]s.settings WHERE at < %[2]s", p.s, cut)); err != nil {
		return dbError{err}
	}
	p.pruned = now
	return nil
}

// Чтение для API: соединения из запаса, не больше pgReaders.

// reader — соединение из запаса (pooled) или новое.
func (p *PG) reader() (c *pgwire.Conn, pooled bool, err error) {
	select {
	case c := <-p.idle:
		return c, true, nil
	default:
	}
	select {
	case c := <-p.idle:
		return c, true, nil
	case p.slots <- struct{}{}:
		c, err := p.dial("15s")
		if err != nil {
			<-p.slots
			return nil, false, err
		}
		return c, false, nil
	case <-time.After(30 * time.Second):
		return nil, false, errors.New("view: all database connections are busy")
	}
}

// query — команды на соединении из запаса. Соединение после ошибки базы
// (синтаксис, предел времени) возвращается в запас, после обрыва —
// закрывается; обрыв соединения из запаса (база перезапускалась, пока оно
// ждало) — ещё одна попытка с новым.
func (p *PG) query(sql string) ([]pgwire.Result, error) {
	for try := 0; ; try++ {
		c, pooled, err := p.reader()
		if err != nil {
			return nil, err
		}
		res, err := c.Query(sql)
		var pe *pgwire.PgError
		if (err == nil || errors.As(err, &pe)) && c.TxStatus() == 'I' {
			select {
			case p.idle <- c:
				return res, err
			default:
			}
			c.Close()
			<-p.slots
			return res, err
		}
		c.Close()
		<-p.slots
		if err == nil || !pooled || try > 0 {
			return res, err
		}
	}
}

// rowCols — столбцы строки списка; порядок — как в rebuild.
const rowCols = `req, user_name, (extract(epoch from asked_at)*1000000)::bigint, gateway, api, path, model, session, class,
	question, question_len, prompt_cut, tool_results, messages, unparsed, encoding,
	answered, (extract(epoch from answered_at)*1000000)::bigint, status, error, answer, answer_len, array_to_json(tool_uses)::text,
	stop, tokens_in, tokens_out, ms, complete, request, response, request_problem, response_problem, local, refused,
	client, agent_id, ticket, array_to_json(actions)::text, tokens_cache, exposed, exposed_after, seen_model, labelled`

// ListRequests — запросы по отбору, новые первыми. Text — слова вопроса или
// ответа с русской морфологией (websearch_to_tsquery: «договор» найдёт и
// «договора», "в кавычках" — фраза, -слово — без него).
func (p *PG) ListRequests(q Query) ([]Entry, error) {
	if q.Limit <= 0 || q.Limit > 500 {
		q.Limit = 100
	}
	where := p.where(q, true)
	if q.Before != "" {
		where = append(where, fmt.Sprintf("(asked_at, req) < (SELECT asked_at, req FROM %s.requests WHERE req = %s)", p.s, lit(q.Before)))
	}
	sql := "SELECT " + rowCols + " FROM " + p.s + ".requests"
	if len(where) > 0 {
		sql += " WHERE " + strings.Join(where, " AND ")
	}
	sql += " ORDER BY asked_at DESC, req DESC LIMIT " + strconv.Itoa(q.Limit)
	res, err := p.query(sql)
	if err != nil {
		return nil, dbError{err}
	}
	out := []Entry{}
	for _, row := range res[0].Rows {
		e, _ := p.rebuild(row)
		e.Text, e.Answer = clip(e.Text, previewLen), clip(e.Answer, previewLen)
		e.ToolCalls = previewCalls(e.ToolCalls, previewLen)
		out = append(out, e)
	}
	return out, nil
}

// where — условия отбора q, кроме страницы; route — и куда ушёл запрос
// (Route, Why). Ушедший в облако — с квитанцией запроса и без local: у
// строки из одного ответа маршрут неизвестен.
func (p *PG) where(q Query, route bool) []string {
	var where []string
	if q.Only != nil {
		if len(q.Only) == 0 {
			where = append(where, "false")
		} else {
			names := make([]string, 0, len(q.Only))
			for n := range q.Only {
				names = append(names, lit(n))
			}
			slices.Sort(names)
			where = append(where, "user_name = ANY(ARRAY["+strings.Join(names, ", ")+"]::text[])")
		}
	}
	if q.User != "" {
		where = append(where, "user_name = "+lit(q.User))
	}
	if q.Session != "" {
		where = append(where, "session <> '' AND session = "+lit(q.Session)) // первое — ради индекса: он — по непустым
	}
	if q.Ticket != "" {
		where = append(where, "ticket <> '' AND ticket = "+lit(q.Ticket))
	}
	if !q.From.IsZero() {
		where = append(where, "asked_at >= "+ts(q.From))
	}
	if !q.To.IsZero() {
		where = append(where, "asked_at < "+ts(q.To))
	}
	if strings.TrimSpace(q.Text) != "" {
		where = append(where, "search @@ websearch_to_tsquery('pg_catalog.russian'::regconfig, "+lit(q.Text)+")")
	}
	if route {
		switch q.Route {
		case "local":
			where = append(where, localSQL)
		case "cloud":
			where = append(where, cloudSQL)
		case "refused": // как RouteOf: по квитанции запроса или по исходу
			where = append(where, "(refused <> '' OR error = "+lit(refusedError)+")")
		case routeExposed:
			where = append(where, exposedSQL)
		case routeLabelled:
			where = append(where, labelledSQL)
		}
		switch {
		case q.Why == "":
		case q.Route == routeExposed:
			where = append(where, "string_to_array(exposed || ',' || exposed_after, ',') @> ARRAY["+lit(q.Why)+"]")
		case q.Route == routeLabelled:
			where = append(where, "string_to_array(labelled, ',') @> ARRAY["+lit(q.Why)+"]")
		default:
			where = append(where, "string_to_array(local, ',') @> ARRAY["+lit(q.Why)+"]")
		}
	}
	return where
}

// cloudSQL, localSQL — куда запрос ушёл, как RouteOf: отказ — никуда, и на маршруте к своей модели
// тоже (P-1210).
const (
	cloudSQL = `local = '' AND request IS NOT NULL AND refused = '' AND error <> 'refused'`
	localSQL = `local <> '' AND refused = '' AND error <> 'refused'`
)

// exposedSQL — запрос ушёл в облако с личным или мог уйти: то же, что Entry.leaked.
const exposedSQL = `(exposed <> '' OR exposed_after <> '') AND ` + leftSQL

// labelledSQL — запрос ушёл в облако с метками вместо личного.
const labelledSQL = `labelled <> '' AND ` + leftSQL

// leftSQL — запрос ушёл в облако или мог уйти: то же, что Entry.left.
const leftSQL = `local = '' AND request IS NOT NULL AND refused = '' AND error NOT IN ('refused', 'upstream-unreachable', 'not-forwarded')`

// ListRoutes — куда ушли запросы отбора q (без Route и Why) и почему.
func (p *PG) ListRoutes(q Query) (Routes, error) {
	cond := ""
	if w := p.where(q, false); len(w) > 0 {
		cond = " AND " + strings.Join(w, " AND ")
	}
	res, err := p.query(fmt.Sprintf(`SELECT count(*) FILTER (WHERE %[5]s), count(*) FILTER (WHERE %[6]s),
	count(*) FILTER (WHERE refused <> '' OR error = 'refused'), count(*) FILTER (WHERE %[3]s), count(*) FILTER (WHERE %[4]s)
FROM %[1]s.requests WHERE true%[2]s;
SELECT k, count(*) FROM %[1]s.requests, unnest(string_to_array(local, ',')) AS k WHERE %[6]s%[2]s GROUP BY k;
SELECT k, count(DISTINCT req) FROM %[1]s.requests, unnest(string_to_array(exposed || ',' || exposed_after, ',')) AS k WHERE k <> '' AND %[3]s%[2]s GROUP BY k;
SELECT k, count(*) FROM %[1]s.requests, unnest(string_to_array(labelled, ',')) AS k WHERE %[4]s%[2]s GROUP BY k`, p.s, cond, exposedSQL, labelledSQL, cloudSQL, localSQL))
	if err != nil {
		return Routes{}, dbError{err}
	}
	if len(res) != 4 || len(res[0].Rows) != 1 {
		return Routes{}, dbError{errors.New("the count of routes came back without its row")}
	}
	all := res[0].Rows[0]
	r := Routes{Cloud: int(num(all[0])), Local: int(num(all[1])), Refused: int(num(all[2])), Exposed: int(num(all[3])), Labelled: int(num(all[4]))}
	kinds := func(rows [][]*string) []Find {
		m := map[string]int{}
		for _, row := range rows {
			m[str(row[0])] = int(num(row[1]))
		}
		return sortedFinds(m)
	}
	r.Why, r.ExposedWhy = kinds(res[1].Rows), kinds(res[2].Rows)
	if r.Labelled > 0 {
		r.LabelledWhy = kinds(res[3].Rows)
	}
	return r, nil
}

// Open — запрос с целыми текстами.
func (p *PG) Open(req string) (Detail, bool, error) {
	res, err := p.query("SELECT " + rowCols + " FROM " + p.s + ".requests WHERE req = " + lit(req))
	if err != nil {
		return Detail{}, false, dbError{err}
	}
	if len(res[0].Rows) == 0 {
		return Detail{}, false, nil
	}
	e, prompt := p.rebuild(res[0].Rows[0])
	d := Detail{Entry: e, Prompt: prompt, Full: e.Answer}
	if str(res[0].Rows[0][28]) == "" {
		d.Note = "the request's receipt was not read: only its answer is known"
	}
	// Связанные запросы — по столбцам; каждый открывается своей строкой, со
	// сверкой квитанций (rebuild). Что они значат — Detail и ix.cause.
	linked := func(where, order string) (*Cause, error) {
		res, err := p.query(fmt.Sprintf(`SELECT req, (extract(epoch from asked_at)*1000000)::bigint, local, question FROM %s.requests
WHERE user_name = %s AND %s ORDER BY %s LIMIT 1`, p.s, lit(d.User), where, order))
		if err != nil {
			return nil, dbError{err}
		}
		rows := res[0].Rows
		if len(rows) == 0 {
			return nil, nil
		}
		return &Cause{Req: str(rows[0][0]), Time: micros(rows[0][1]), Local: str(rows[0][2]), Text: clip(str(rows[0][3]), causeLen)}, nil
	}
	const last = "asked_at DESC, req DESC"
	switch {
	case d.Down != nil && d.Down.Of != "":
		d.Cause, err = linked("req = "+lit(d.Down.Of), last)
	case d.stuck():
		sticks := "local <> '' AND local NOT IN ('sticky', 'route', 'task', 'down')"
		if d.Down != nil { // как sticks: облако не отвечало, а не «уже у локальной модели»
			sticks = "local = 'down' AND strpos(request, '\"down\":{\"sticky\":true') = 0"
		}
		d.Cause, err = linked(fmt.Sprintf("session = %s AND req <> %s AND asked_at <= %s AND %s", lit(d.Session), lit(d.Req), ts(d.Time), sticks), last)
	case d.unanswered():
		// Замена идёт сразу за попыткой: дальше суток её не искать.
		d.Instead, err = linked(fmt.Sprintf("asked_at >= %s AND asked_at < %s AND local = 'down' AND strpos(request, %s) > 0",
			ts(d.Time), ts(d.Time.Add(24*time.Hour)), lit(`"of":"`+d.Req+`"`)), last)
	}
	if err != nil {
		return Detail{}, false, err
	}
	return d, true, nil
}

// rebuild — строка списка из подписанных квитанций строки базы. Подпись
// каждой проверяется ключом шлюза; столбцы, по которым ищут и считают,
// сверяются с тем, что в квитанциях. Не сошлось — строка не цела. prompt —
// весь текст запроса, как его записал шлюз.
func (p *PG) rebuild(row []*string) (e Entry, prompt string) {
	cols := columns(row)
	var problems []string
	for _, s := range []string{str(row[30]), str(row[31])} {
		if s != "" {
			problems = append(problems, s)
		}
	}
	reqLine, respLine := str(row[28]), str(row[29])
	if reqLine != "" {
		r, err := gateway.ParseReceipt([]byte(reqLine))
		b, ok := requestOf(r)
		switch {
		case err != nil || !ok:
			problems = append(problems, "the request's receipt in the database is not a receipt of the gateway")
		default:
			if err := p.cfg.Keys.Verify(r, time.Time{}); err != nil {
				problems = append(problems, "the request's receipt in the database fails the gateway's signature: it was changed in the database")
			}
			e.setRequest(r, b)
			prompt = b.Prompt
		}
	}
	if respLine != "" {
		r, err := gateway.ParseReceipt([]byte(respLine))
		b, ok := responseOf(r)
		switch {
		case err != nil || !ok:
			problems = append(problems, "the answer's receipt in the database is not a receipt of the gateway")
		default:
			if err := p.cfg.Keys.Verify(r, time.Time{}); err != nil {
				problems = append(problems, "the answer's receipt in the database fails the gateway's signature: it was changed in the database")
			}
			if reqLine == "" {
				e.Req, e.User, e.Gateway, e.Time = b.Req, r.Action, r.Gateway, r.Time
			}
			e.setResponse(r, b)
		}
	}
	if e.Req == "" { // квитанций нет или ни одна не разобрана: что есть в столбцах
		e = cols
	} else if d := differs(cols, e); d != "" {
		problems = append(problems, "the row in the database differs from the gateway's receipts ("+d+"): it was changed in the database")
	}
	e.Intact = len(problems) == 0
	if !e.Intact {
		e.Problem = strings.Join(problems, "; ")
	}
	return e, prompt
}

// columns — строка списка из столбцов базы (rowCols).
func columns(row []*string) Entry {
	e := Entry{Req: str(row[0]), User: str(row[1]), Time: micros(row[2]), Gateway: str(row[3]), API: str(row[4]), Path: str(row[5]),
		Model: str(row[6]), Session: str(row[7]), Class: str(row[8]), Text: str(row[9]), TextLen: int(num(row[10])),
		PromptCut: flag(row[11]), ToolResults: int(num(row[12])), Messages: int(num(row[13])), Unparsed: flag(row[14]),
		Encoding: str(row[15]), Answered: flag(row[16]), AnswerTime: micros(row[17]), Status: int(num(row[18])), Error: str(row[19]),
		Answer: str(row[20]), AnswerLen: int(num(row[21])), Stop: str(row[23]), TokensIn: num(row[24]), TokensOut: num(row[25]),
		Millis: num(row[26]), Complete: flag(row[27]), Local: str(row[32]), exposedAsk: str(row[39]), exposedAll: str(row[40]), SeenModel: str(row[41]), Labelled: str(row[42])}
	e.setExposed()
	switch r := str(row[33]); r {
	case "":
	case refusedPrivate:
		e.Withheld = true
	default:
		e.Policy = &Policy{Refused: r}
	}
	e.Client, e.AgentID, e.TokensCache = str(row[34]), str(row[35]), num(row[38])
	if id := str(row[36]); id != "" {
		e.Ticket = &Ticket{ID: id}
	}
	_ = json.Unmarshal([]byte(str(row[37])), &e.Actions)
	_ = json.Unmarshal([]byte(str(row[22])), &e.ToolUses)
	switch { // как отбор where: по столбцу local и квитанции запроса
	case e.Local != "":
		e.Route = "local"
	case row[28] != nil:
		e.Route = "cloud"
	}
	return e
}

// differs — первый столбец, в котором база расходится с квитанциями; "" —
// сходится. Время — до микросекунды (так хранит база), строки — без нулевых
// знаков (их база не хранит).
func differs(cols, e Entry) string {
	same := func(a, b time.Time) bool {
		return a.IsZero() && b.IsZero() || a.Equal(b.Truncate(time.Microsecond))
	}
	for _, c := range []struct {
		name string
		ok   bool
	}{
		{"req", cols.Req == pgText(e.Req)},
		{"user_name", cols.User == pgText(e.User)},
		{"asked_at", same(cols.Time, e.Time)},
		{"gateway", cols.Gateway == pgText(e.Gateway)},
		{"api", cols.API == pgText(e.API)},
		{"path", cols.Path == pgText(e.Path)},
		{"model", cols.Model == pgText(e.Model)},
		{"session", cols.Session == pgText(e.Session)},
		{"class", cols.Class == pgText(e.Class)},
		{"question", cols.Text == pgText(e.Text)},
		{"question_len", cols.TextLen == e.TextLen},
		{"prompt_cut", cols.PromptCut == e.PromptCut},
		{"tool_results", cols.ToolResults == e.ToolResults},
		{"messages", cols.Messages == e.Messages},
		{"unparsed", cols.Unparsed == e.Unparsed},
		{"encoding", cols.Encoding == pgText(e.Encoding)},
		{"answered", cols.Answered == e.Answered},
		{"answered_at", same(cols.AnswerTime, e.AnswerTime)},
		{"status", cols.Status == e.Status},
		{"error", cols.Error == pgText(e.Error)},
		{"answer", cols.Answer == pgText(e.Answer)},
		{"answer_len", cols.AnswerLen == e.AnswerLen},
		{"tool_uses", sameStrings(cols.ToolUses, e.ToolUses)},
		{"stop", cols.Stop == pgText(e.Stop)},
		{"tokens_in", cols.TokensIn == e.TokensIn},
		{"tokens_out", cols.TokensOut == e.TokensOut},
		{"ms", cols.Millis == e.Millis},
		{"complete", cols.Complete == e.Complete},
		{"local", cols.Local == pgText(e.Local)},
		{"refused", cols.refusedBy() == pgText(e.refusedBy())},
		{"client", cols.Client == pgText(e.Client)},
		{"agent_id", cols.AgentID == pgText(e.AgentID)},
		{"ticket", cols.ticketID() == pgText(e.ticketID())},
		{"actions", sameStrings(cols.Actions, e.Actions)},
		{"tokens_cache", cols.TokensCache == e.TokensCache},
		{"exposed", cols.exposedAsk == pgText(e.exposedAsk)},
		{"exposed_after", cols.exposedAll == pgText(e.exposedAll)},
		{"seen_model", cols.SeenModel == pgText(e.SeenModel)},
		{"labelled", cols.Labelled == pgText(e.Labelled)},
	} {
		if !c.ok {
			return c.name
		}
	}
	return ""
}

func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != pgText(b[i]) {
			return false
		}
	}
	return true
}

// ListUsers — сводка по сотрудникам, последние по времени первыми.
func (p *PG) ListUsers() ([]UserStats, error) {
	res, err := p.query(fmt.Sprintf(`SELECT u.user_name, u.requests, u.errors, u.tokens_in, u.tokens_out,
	(extract(epoch from u.first_at)*1000000)::bigint, (extract(epoch from u.last_at)*1000000)::bigint,
	coalesce((SELECT json_object_agg(m.model, m.n) FROM %[1]s.user_models m WHERE m.user_name = u.user_name)::text, '{}')
FROM %[1]s.users u ORDER BY u.last_at DESC NULLS LAST, u.user_name`, p.s))
	if err != nil {
		return nil, dbError{err}
	}
	out := make([]UserStats, 0, len(res[0].Rows))
	for _, r := range res[0].Rows {
		u := UserStats{User: str(r[0]), Requests: int(num(r[1])), Errors: int(num(r[2])), TokensIn: num(r[3]), TokensOut: num(r[4]),
			First: micros(r[5]), Last: micros(r[6]), Models: map[string]int{}}
		_ = json.Unmarshal([]byte(str(r[7])), &u.Models)
		out = append(out, u)
	}
	return out, nil
}

// Summary — сводка из базы: сколько прочитано, сколько не цело, последние
// сбои.
func (p *PG) Summary() (Status, error) {
	res, err := p.query(fmt.Sprintf(`SELECT receipts, requests, not_intact, (extract(epoch from last_at)*1000000)::bigint, EXISTS (SELECT 1 FROM %[1]s.requests WHERE ticket <> ''),
	(SELECT (extract(epoch from min(first_at))*1000000)::bigint FROM %[1]s.users), restored::text, EXISTS (SELECT 1 FROM %[1]s.settings) FROM %[1]s.state;
SELECT file, seq, gateway, (extract(epoch from seen)*1000000)::bigint, what
FROM (SELECT * FROM %[1]s.problems ORDER BY id DESC LIMIT %[2]d) x ORDER BY id`, p.s, maxProblems))
	if err != nil {
		return Status{}, dbError{err}
	}
	if len(res) != 2 || len(res[0].Rows) != 1 {
		return Status{}, dbError{errors.New("no state row: esview has not written to this database yet")}
	}
	r := res[0].Rows[0]
	s := Status{Receipts: int(num(r[0])), Requests: int(num(r[1])), NotIntact: int(num(r[2])), Last: micros(r[3]), Tickets: flag(r[4]), Since: micros(r[5]), Settings: flag(r[7]), Store: "postgres"}
	if raw := str(r[6]); raw != "" {
		_ = json.Unmarshal([]byte(raw), &s.Restored)
	}
	for _, r := range res[1].Rows {
		s.Problems = append(s.Problems, Problem{File: str(r[0]), Seq: uint64(num(r[1])), Gateway: str(r[2]), Seen: micros(r[3]), What: str(r[4])})
	}
	p.mu.Lock()
	s.Files, s.Read = append([]string(nil), p.paths...), p.read
	p.mu.Unlock()
	return s, nil
}

// Значения в тексте SQL и обратно.

// pgText — строка, как её хранит база: ни нулевого знака, ни байтов не из
// UTF-8 (имя файла под Unix — любые байты) текст Postgres не держит.
func pgText(s string) string {
	return strings.ReplaceAll(strings.ToValidUTF8(s, "�"), "\x00", "�")
}

func lit(s string) string { return pgwire.Literal(pgText(s)) }

// ts — время до микросекунды, как его хранит база; нулевое — NULL.
func ts(t time.Time) string {
	if t.IsZero() {
		return "NULL"
	}
	return "'" + t.UTC().Format("2006-01-02T15:04:05.000000Z") + "'::timestamptz"
}

func textArray(a []string) string {
	if len(a) == 0 {
		return "'{}'::text[]"
	}
	parts := make([]string, len(a))
	for i, s := range a {
		parts[i] = lit(s)
	}
	return "ARRAY[" + strings.Join(parts, ", ") + "]::text[]"
}

func str(v *string) string {
	if v == nil {
		return ""
	}
	return *v
}

func num(v *string) int64 {
	n, _ := strconv.ParseInt(str(v), 10, 64)
	return n
}

func flag(v *string) bool { return str(v) == "t" }

func micros(v *string) time.Time {
	if v == nil {
		return time.Time{}
	}
	return time.UnixMicro(num(v)).UTC()
}
