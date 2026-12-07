package pginput

import (
	"encoding/json"
	"reflect"
	"testing"
)

// bodyBeforeAction — тело квитанции, как его разбирал line до общего типа
// gateway.Action (безымянная структура, personal-tokens 57e7f0f): копия, чтобы
// было с чем сравнить.
type bodyBeforeAction struct {
	Agent  string `json:"agent"`
	Tool   string `json:"tool"`
	Reason string `json:"reason"`
	Undoes string `json:"undoes"`
	// Исход (step outcome).
	Outcome    string `json:"outcome"`
	Cause      string `json:"cause"`
	Rows       int    `json:"rows"`
	Limit      int    `json:"limit"`
	WindowRows int    `json:"window_rows"`
	Window     string `json:"window"`
	Actions    int    `json:"actions"`
	Timeout    string `json:"timeout"`
	XID        string `json:"xid"`
	XID8       string `json:"xid8"`
	DBStarted  string `json:"db_started"`
	DBTimeline string `json:"db_timeline"`
	Alerted    bool   `json:"alerted"`
	Error      string `json:"error"`
}

// Общие поля тела — один тип на сервер и сборщик (DECISIONS, п. 72).
// Квитанции, записанные до того, лежат в файлах и в цепях хранилища: сборщик
// обязан брать из них то же, что брал. Тела — из тестов сборщика и сервера
// и как их писал сервер MCP до общего типа (все поля, порядок прежнего
// Receipt; с подробностями отказа — ключи по алфавиту, как у bodyOf через map).
func TestCollectorReadsBodiesAsBeforeTheCommonType(t *testing.T) {
	bodies := []string{
		`{"agent":"bot","tool":"execute","reason":"tidy"}`,
		`{"undoes":"a-1"}`,
		`{"outcome":"committed","xid":"751","rows":1}`,
		`{"outcome":"failed","xid":"751","error":"division by zero"}`,
		`{"outcome":"refused","cause":"row-limit","rows":5000,"limit":100}`,
		`{"outcome":"escaped","cause":"escaped","xid":"202","tool":"execute"}`,
		`{"outcome":"unknown","cause":"unknown","xid":"203","rows":7}`,
		`{"action_id":"act-9","agent":"bot","outcome":"refused","cause":"row-limit","rows":20,"limit":5}`,
		`{"action_id":"a-3","time":"2026-11-20T10:00:00.123456789Z","agent":"support-bot","tool":"execute",` +
			`"sql":"UPDATE accounts SET note = 'a';\nUPDATE accounts SET note = 'b'","statements":["UPDATE accounts SET note = 'a'","UPDATE accounts SET note = 'b'"],` +
			`"reason":"tidy the notes","xid":"752","xid8":"4294968048","db_started":"1763632800123456","db_timeline":"2","outcome":"pending",` +
			`"client":{"name":"claude-code","version":"2.1.3"}}`,
		`{"action_id":"a-4","time":"2026-11-20T10:00:01Z","agent":"support-bot","tool":"execute",` +
			`"sql":"","sql_sha256":"5f0c1b2a8c1e0a6f4b8a1d3e9c7b5a4f2e1d0c9b8a7f6e5d4c3b2a1f0e9d8c7b","reason":"tidy","xid":"753","xid8":"4294968049",` +
			`"db_started":"1763632800123456","db_timeline":"2","outcome":"failed","tags":["UPDATE 9"],"rows":9,"cause":"timeout",` +
			`"error":"the statement timed out: it ran longer than 5s and was cancelled","client":{"name":"c","version":"1"},"timeout":"5s"}`,
		`{"action_id":"u-1","agent":"support-bot","alerted":true,"cause":"rate","actions":4,"client":{"name":"c","version":"1"},` +
			`"error":"4 actions in the last minute, and the limit is 4.","limit":4,"outcome":"refused","reason":"r","sql":"",` +
			`"time":"2026-11-20T10:00:02Z","tool":"undo_apply","undoes":"a-1"}`,
		`{"action_id":"a-5","agent":"support-bot","cause":"window-rows","limit":10,"outcome":"refused","rows":9,"sql":"DELETE FROM t",` +
			`"time":"2026-11-20T10:00:03Z","tool":"execute","window":"1h0m0s","window_rows":3}`,
		`{"action_id":"a-6","agent":"support-bot","cause":"unknown","outcome":"unknown","rows":3,"sql":"UPDATE t SET v = 1",` +
			`"time":"2026-11-20T10:00:04Z","tool":"execute","xid":"777"}`,
		// Полей, которых прежний разбор не знал, другого типа: остальное —
		// как было (ошибку разбора line не смотрит).
		`{"action_id":7,"time":5,"client":"x","agent":"bot","outcome":"committed","rows":3,"xid":"1"}`,
	}
	for _, b := range bodies {
		var was bodyBeforeAction
		json.Unmarshal([]byte(b), &was)
		var now receiptBody
		json.Unmarshal([]byte(b), &now)
		sameFields(t, b, was, now)
	}
}

// sameFields — у now каждое поле was (по имени, в том числе встроенное)
// с тем же значением.
func sameFields(t *testing.T, what string, was, now any) {
	t.Helper()
	w, n := reflect.ValueOf(was), reflect.ValueOf(now)
	for i := range w.NumField() {
		f := w.Type().Field(i)
		got := n.FieldByName(f.Name)
		if !got.IsValid() {
			t.Fatalf("the field %s is gone", f.Name)
		}
		if !reflect.DeepEqual(got.Interface(), w.Field(i).Interface()) {
			t.Errorf("%s: %s is %#v, and before it was %#v", what, f.Name, got.Interface(), w.Field(i).Interface())
		}
	}
}
