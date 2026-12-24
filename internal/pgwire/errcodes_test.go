package pgwire

import (
	"regexp"
	"strings"
	"testing"
)

// Имена из справочника — отдельными полями ошибки; длиннее, чем имена бывают, —
// не имя. Вид ошибки — по коду.
func TestErrorNames(t *testing.T) {
	msg := func(fields ...string) []byte { return []byte(strings.Join(fields, "\x00") + "\x00\x00") }
	e := parseError(msg("SERROR", "VERROR", "C23505", "Mduplicate key", "DKey (phone)=(1)", "spublic", "tclients", "cphone", "nclients_phone_key"))
	if e.Schema != "public" || e.Table != "clients" || e.Column != "phone" || e.Constraint != "clients_phone_key" || e.Kind() != "unique_violation" {
		t.Errorf("%+v %s", e, e.Kind())
	}
	if e = parseError(msg("C22P02", "n"+strings.Repeat("7", 64), "t"+strings.Repeat("7", 63))); e.Constraint != "" || len(e.Table) != 63 || e.Kind() != "invalid_text_representation" {
		t.Errorf("%+v %s", e, e.Kind())
	}
	if k := (&PgError{Code: "ZZ001"}).Kind(); k != "" {
		t.Errorf("a code out of the list: %q", k)
	}
	name := regexp.MustCompile(`^[a-z_]+$`)
	for code, kind := range kinds {
		if len(code) != 5 || !name.MatchString(kind) {
			t.Errorf("%q: %q", code, kind)
		}
	}
	if len(kinds) < 240 {
		t.Errorf("%d codes", len(kinds))
	}
}
