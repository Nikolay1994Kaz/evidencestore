package gateway

import "encoding/json"

// Action — общие поля тела квитанции действия агента (receipt/v2, поле
// body): одни и те же у любого шлюза MCP, в какую бы систему агент ни ходил.
// Тело читают по именам полей трое: учёт расхода агента и свои квитанции
// сервера MCP (internal/mcpserver) и сборщик (internal/pginput). Раньше
// каждый описывал эти поля сам, и разойтись им было не на чем держаться.
//
// Поля системы (у PostgreSQL — текст SQL, номер транзакции, запуск базы)
// лежат в том же теле рядом: их описывает тот, кто их пишет или читает, и
// встраивает Action в свою структуру. Имена, типы и omitempty — те, что были
// у квитанции сервера MCP до выноса (DECISIONS, п. 72); порядок полей в JSON
// не важен: читают по именам.
type Action struct {
	ActionID string `json:"action_id"`
	// Time — когда действие пошло: у квитанций сервера MCP — после замка
	// действий агента (по нему считается частота). Не время записи строки:
	// оно — у конверта квитанции (Receipt.Time).
	Time  string `json:"time"`
	Agent string `json:"agent"`
	// Owner — у агента без человека (ночной скрипт): кто за него отвечает по
	// списку сотрудников или по настройкам сервера (DECISIONS, п. 124). Нет —
	// за агентом человек, чей это токен, или ответственного не назвали.
	Owner string `json:"owner,omitempty"`
	// Via — доверенная служба, назвавшая человека Agent: вызов пришёл из чата, с
	// её токеном (DECISIONS, п. 156). Нет — со своим токеном агента.
	Via string `json:"via,omitempty"`
	// Session — разговор, в котором шёл вызов: у чата (Open WebUI) его номер, тот же,
	// что session в квитанции запроса к модели (DECISIONS, п. 157). Нет — клиент его
	// не назвал.
	Session string `json:"session,omitempty"`
	// Turn — какой ответ чата делал действие. Нет — вызов не из чата.
	Turn   *Turn  `json:"turn,omitempty"`
	Tool   string `json:"tool"`
	Reason string `json:"reason,omitempty"`
	// Outcome — committed, failed, refused (остановлено пределом), unknown
	// (связь оборвалась на фиксации: зафиксировано ли, неизвестно) и исходы
	// системы (у PostgreSQL — escaped). У намерения — pending: исхода ещё
	// нет; без квитанции исхода (сервер упал между ними) так и остаётся.
	Outcome string `json:"outcome"`
	Rows    int    `json:"rows,omitempty"` // изменений строк (считается, когда задан предел)
	// Read — у чтения с квитанцией (правило: log_reads или предел чтений,
	// DECISIONS, п. 141): сколько ушло агенту. У отказа по пределу чтений —
	// сколько ушло бы. nil — не чтение.
	Read *ReadSize `json:"read,omitempty"`
	// Told — у действия агента, чьи чтения считаются (log_reads или предел): байты
	// ответа, в которых могут быть данные системы, — её слова в ошибке и числа
	// строк. Они в том же счёте, что чтения (DECISIONS, п. 144).
	Told int64 `json:"told,omitempty"`
	// Untold — их агенту не отдали: предел чтений выбран.
	Untold bool `json:"untold,omitempty"`
	// RowsUnknown — исход известен, а сколько строк изменилось — нет: сервер
	// остановился посреди действия, и исход выяснен по системе, которая счёта
	// не держит (PostgreSQL по статусу транзакции, mcpcore.Settle). В счёте
	// окна — худший случай, как у намерения без исхода.
	RowsUnknown bool `json:"rows_unknown,omitempty"`
	// Cause — почему действие остановлено сервером: row-limit, window-rows,
	// rate (отказы), timeout, unknown, cancelled, role и причины системы.
	Cause string `json:"cause,omitempty"`
	// By — у отказа, за которым стоит человек, — кто он: остановил агентов (stopped, п. 164)
	// или запретил это изменение (denied).
	By string `json:"by,omitempty"`
	// Alerted — об этом отказе за частоту или по роли людям ушла тревога (об
	// остальных в ту же минуту — нет).
	Alerted bool   `json:"alerted,omitempty"`
	Error   string `json:"error,omitempty"`
	Undoes  string `json:"undoes,omitempty"` // у отката: какое действие он возвращает
	// Unheard — агент мог не узнать исхода: клиент MCP перестал ждать, когда
	// действие уже шло, ответ шёл дольше, чем иные клиенты ждут, или исход
	// выяснен уже после остановки сервера. Только у систем, где повтор опасен
	// (mcpcore.Repeater).
	Unheard bool `json:"unheard,omitempty"`
	// Repeats — у отказа с причиной repeated: номер действия, которым то же
	// самое уже послано.
	Repeats string          `json:"repeats,omitempty"`
	Client  json.RawMessage `json:"client,omitempty"` // клиент MCP: имя и версия (clientInfo)
	// Policy — по какому правилу шёл вызов (internal/policy, DECISIONS,
	// п. 118): отпечаток файла правил и номер правила; у отказа без правила —
	// только отпечаток. Нет поля — сервер без правил.
	Policy *PolicyRef `json:"policy,omitempty"`
	// Ask — действие остановлено до фиксации: строк в нём больше, чем правило
	// даёт без человека (approve_over, DECISIONS, п. 127). Что одобрять.
	Ask *Ask `json:"ask,omitempty"`
	// Approved — действие пошло по одобрению человека. Само решение, строка
	// квитанции esapprove, — в поле approval конверта намерения.
	Approved *Approved `json:"approved,omitempty"`
	// Info — подробности отказа для тревоги людям (предел, окно, таймаут):
	// своего поля в теле у них нет, они лежат в нём рядом с полями выше, не
	// поверх (mcpcore.BodyOf). По ним сборщик поднимает тревогу (pginput
	// читает их своими полями). Здесь — пока тело собирается.
	Info map[string]any `json:"-"`
}

// Turn — место действия в разговоре чата (DECISIONS, п. 157): ответ, который его
// делал, и сообщение, после которого стоит вопрос человека. Ответ, данный на тот же
// вопрос заново, и ответ на вопрос, который человек исправил, стоят там же, где
// прежний, а номер у них свой.
type Turn struct {
	// After — сообщение, после которого стоит вопрос; "" — вопрос первый в
	// разговоре.
	After string `json:"after,omitempty"`
	// Answer — номер ответа.
	Answer string `json:"answer"`
}

// ReadSize — сколько данных в ответе на чтение: строк (записей) и байт ответа.
// Байты считаются и у отказа системы: её ошибка пересказывает данные.
type ReadSize struct {
	Rows  int   `json:"rows"`
	Bytes int64 `json:"bytes"`
}

// Ask — что человеку одобрить, чтобы действие прошло: отпечаток того, что
// агент просил выполнить (approval.Sum), и сколько строк оно меняет. More —
// не меньше Rows: 1С считает строки только до предела и дальше не идёт. Over —
// approve_over правила. Same — то же самое уже ждёт решения под этим номером:
// решать — о нём, это действие отдельного решения не просит.
type Ask struct {
	Sum  string `json:"sum"`
	Rows int    `json:"rows"`
	More bool   `json:"more,omitempty"`
	Over int    `json:"over"`
	Same string `json:"same,omitempty"`
	// Call — отпечаток вызова, каким его сделал агент, — когда по вызову Sum не
	// сосчитать: в него входит и то, что сервер прочёл у системы сам (прежние
	// значения записи, internal/mcphttp). По нему вызов с номером одобрения
	// узнаёт свой запрос и ждёт решения (mcpcore, await.go). Пусто — Sum.
	Call string `json:"call,omitempty"`
}

// Approved — по какому решению пошло действие: номер действия, которое
// человек одобрил (Ask), и кто он.
type Approved struct {
	ID string `json:"id"`
	By string `json:"by"`
}

// PolicyRef — правило вызова в квитанции: версия файла правил (SHA-256 его
// байтов, hex — по ней файл той версии узнаётся sha256sum) и номер правила
// в нём; 0 (нет поля) — ни одно правило не подошло.
type PolicyRef struct {
	Version string `json:"version"`
	Rule    int    `json:"rule,omitempty"`
}

// Common — сами общие поля: через него их видит тот, кому тело известно
// только интерфейсом (ядро MCP ставит их у квитанции адаптера, mcpcore.Body).
func (a *Action) Common() *Action { return a }
