package onecinput

// Запись журнала — в тело записи хранилища: одна запись журнала — одна
// запись хранилища (JSON), с именами из словаря, временем в UTC, исходом
// транзакции и самой записью как она была в файле (raw).

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

// Поля записи .lgp по порядку.
const (
	fTime        = 0
	fStatus      = 1
	fTx          = 2 // {дата, номер} в шестнадцатеричном виде; {0,0} — вне транзакции
	fUser        = 3
	fComputer    = 4
	fApp         = 5
	fConnection  = 6
	fEvent       = 7
	fLevel       = 8
	fComment     = 9
	fMeta        = 10
	fData        = 11
	fPresent     = 12
	fServer      = 13
	fMainPort    = 14
	fAddPort     = 15
	fSession     = 16
	minRecFields = 13
)

// События, которыми 1С кончает транзакцию.
const (
	eventBegin    = "_$Transaction$_.Begin"
	eventCommit   = "_$Transaction$_.Commit"
	eventRollback = "_$Transaction$_.Rollback"
)

// Исходы транзакции в записи.
const (
	OutcomeCommitted  = "committed"
	OutcomeRolledBack = "rolled_back"
	// OutcomeUnfinished — конца транзакции в журнале нет: прошло hold_for
	// времени журнала без её записей, или журнал перешёл в следующий файл.
	OutcomeUnfinished = "unfinished"
	// OutcomeOpen — транзакция ещё шла, а держать её записи дальше вход не
	// может (их слишком много): они ушли раньше конца; запись конца придёт
	// со своим исходом.
	OutcomeOpen = "open"
)

// Виды записей входа (поле type).
const (
	TypeEvent    = "1c-event"
	TypeStart    = "1c-start"
	TypePart     = "1c-part"
	TypeUnparsed = "1c-unparsed"
	// TypeSkipped — значение длиннее того, что вход разбирает: место, длина
	// и SHA-256 его байт.
	TypeSkipped = "1c-skipped"
)

// Event — запись хранилища о событии журнала.
type Event struct {
	Type   string `json:"type"`
	Log    string `json:"log,omitempty"` // номер журнала (UUID из заголовка)
	File   string `json:"file"`
	Offset int64  `json:"offset"`
	// Time — UTC; LocalTime — как в журнале: 1С пишет местное время без пояса.
	Time             string `json:"time,omitempty"`
	LocalTime        string `json:"local_time,omitempty"`
	Event            string `json:"event,omitempty"`
	Level            string `json:"level,omitempty"`
	User             string `json:"user,omitempty"`
	UserID           string `json:"user_id,omitempty"`
	Computer         string `json:"computer,omitempty"`
	Application      string `json:"application,omitempty"`
	Connection       string `json:"connection,omitempty"`
	Session          string `json:"session,omitempty"`
	Server           string `json:"server,omitempty"`
	Comment          string `json:"comment,omitempty"`
	Metadata         string `json:"metadata,omitempty"`
	MetadataID       string `json:"metadata_id,omitempty"`
	Data             any    `json:"data,omitempty"`
	DataPresentation string `json:"data_presentation,omitempty"`
	Transaction      *Tx    `json:"transaction,omitempty"`
	// Action — номер действия агента, когда событие — из транзакции, в
	// которой расширение записало событие действия (action_event) с этим
	// номером: метка субъекта (subject_field "action"), та же, что у
	// квитанций шлюза.
	Action string `json:"action,omitempty"`
	// ClaimedAction — номер действия из события действия, которое записал не
	// агент (не agent_user, не HTTP-сервис): метки нет, притязание видно.
	ClaimedAction string `json:"claimed_action,omitempty"`
	Note          string `json:"note,omitempty"`
	Raw           string `json:"raw,omitempty"`
	// RawBase64 — запись не в UTF-8 (оборвана посреди символа, мусор): её
	// байты как есть, вместо raw — в строке JSON они не уместились бы.
	RawBase64 string `json:"raw_base64,omitempty"`
	// RawParts — запись длиннее того, что берёт хранилище: её текст (raw) —
	// в стольких записях 1c-part, а здесь — без raw и без длинных полей.
	RawParts int `json:"raw_parts,omitempty"`
	// Length, SHA256 — у 1c-skipped: длина и отпечаток пропущенных байт.
	Length int64  `json:"length,omitempty"`
	SHA256 string `json:"sha256,omitempty"`
}

// Tx — транзакция события: номер и исход.
type Tx struct {
	ID      string `json:"id"`
	Outcome string `json:"outcome"`
}

// Part — кусок записи, которая длиннее предела тела хранилища: её текст
// в файле журнала (raw) по кускам, по порядку.
type Part struct {
	Type          string `json:"type"`
	File          string `json:"file"`
	Offset        int64  `json:"offset"`
	Part          int    `json:"part"`
	Parts         int    `json:"parts"`
	Action        string `json:"action,omitempty"`
	ClaimedAction string `json:"claimed_action,omitempty"`
	Text          string `json:"text,omitempty"`
	// TextBase64 — кусок не в UTF-8 (запись с мусором): байты как есть.
	TextBase64 string `json:"text_base64,omitempty"`
}

// isTx — значение поля транзакции говорит, что запись в транзакции.
func isTx(v value) bool {
	return v.isList && len(v.list) == 2 && !(v.list[0].s == "0" && v.list[1].s == "0")
}

// txID — номер транзакции: «дата:номер».
func txID(v value) string { return v.field(0).str() + ":" + v.field(1).str() }

// localTime — время записи (ГГГГММДДЧЧММСС) в поясе loc; ok == false — не
// время.
func localTime(s string, loc *time.Location) (time.Time, bool) {
	if len(s) != 14 {
		return time.Time{}, false
	}
	var d [14]int
	for i := range 14 {
		c := s[i]
		if c < '0' || c > '9' {
			return time.Time{}, false
		}
		d[i] = int(c - '0')
	}
	num := func(from, n int) int {
		v := 0
		for _, x := range d[from : from+n] {
			v = v*10 + x
		}
		return v
	}
	y, mo, day, h, mi, sec := num(0, 4), num(4, 2), num(6, 2), num(8, 2), num(10, 2), num(12, 2)
	if mo < 1 || mo > 12 || day < 1 || day > 31 || h > 23 || mi > 59 || sec > 59 {
		return time.Time{}, false
	}
	t := time.Date(y, time.Month(mo), day, h, mi, sec, 0, loc)
	if t.Day() != day { // 31 февраля
		return time.Time{}, false
	}
	return t, true
}

// level — важность по-английски.
func level(s string) string {
	switch s {
	case "I":
		return "information"
	case "E":
		return "error"
	case "W":
		return "warning"
	case "N":
		return "note"
	}
	return s
}

// decodeData — значение поля «данные»: {"U"} — ничего, {"S", …} — строка,
// {"N", …} — число, {"B", …} — да/нет, {"D", …} — дата, {"R", …} — ссылка;
// иное — дерево значений как есть.
func decodeData(v value, loc *time.Location) any {
	if !v.isList || len(v.list) == 0 {
		return nil
	}
	arg := v.field(1)
	switch v.field(0).str() {
	case "U":
		if len(v.list) == 1 {
			return nil
		}
	case "S":
		if len(v.list) == 2 && !arg.isList {
			return arg.s
		}
	case "N":
		if len(v.list) == 2 && !arg.isList && number.MatchString(arg.s) {
			return json.Number(arg.s)
		}
	case "B":
		if len(v.list) == 2 && (arg.s == "0" || arg.s == "1") {
			return arg.s == "1"
		}
	case "D":
		if t, ok := localTime(arg.s, loc); ok && len(v.list) == 2 {
			return t.Format("2006-01-02T15:04:05")
		}
	case "R":
		if len(v.list) == 2 && !arg.isList {
			return ref(arg.s)
		}
	}
	return tree(v)
}

// number — число по грамматике JSON: только такое уходит числом.
var number = regexp.MustCompile(`^-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?$`)

// ref — ссылка журнала «53:hex32»: номер таблицы и UUID объекта. 1С пишет
// UUID с переставленными частями: 9605baeebf668edf 11f1ebcb 67f19f5c ↔
// 67f19f5c-ebcb-11f1-9605-baeebf668edf.
func ref(s string) any {
	table, h, ok := strings.Cut(s, ":")
	if !ok || len(h) != 32 || strings.Trim(h, "0123456789abcdefABCDEF") != "" {
		return map[string]string{"ref": s}
	}
	a, b, c := h[0:16], h[16:24], h[24:32]
	return map[string]string{"table": table, "ref": c + "-" + b[4:8] + "-" + b[0:4] + "-" + a[0:4] + "-" + a[4:16]}
}

func tree(v value) any {
	if !v.isList {
		return v.s
	}
	out := make([]any, len(v.list))
	for i, e := range v.list {
		out[i] = tree(e)
	}
	return out
}

// marshal — JSON без замены <, > и & на <: текст события — как есть.
func marshal(v any) ([]byte, error) {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	if err := e.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), nil
}

// rawParts режет текст записи журнала на куски 1c-part, у каждого JSON не
// длиннее max: байт текста в строке JSON — не больше шести (\u00XX у
// управляющих и \ufffd у байт не UTF-8), запас — на поля куска.
func rawParts(raw []byte, file string, off int64, l label, max int) ([][]byte, error) {
	chunk := (max - 1024) / 6
	var pieces [][]byte
	for rest := raw; len(rest) > 0; {
		n := min(chunk, len(rest))
		for n < len(rest) && n > 1 && !utf8.RuneStart(rest[n]) {
			n--
		}
		pieces = append(pieces, rest[:n])
		rest = rest[n:]
	}
	out := make([][]byte, len(pieces))
	for i, p := range pieces {
		part := Part{Type: TypePart, File: file, Offset: off, Part: i + 1, Parts: len(pieces), Action: l.action, ClaimedAction: l.claimed}
		if utf8.Valid(p) {
			part.Text = string(p)
		} else {
			part.TextBase64 = base64.StdEncoding.EncodeToString(p)
		}
		b, err := marshal(part)
		if err != nil {
			return nil, err
		}
		out[i] = b
	}
	return out, nil
}
