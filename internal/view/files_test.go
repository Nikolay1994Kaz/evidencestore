package view

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// change — квитанция esme об изменении файлов.
func (m *mcp) change(n int, command string, undoes int, did *FilesDid) {
	m.t.Helper()
	body := map[string]any{"agent": "me", "tool": "Bash", "outcome": "committed", "command": command, "did": did, "session": "s1",
		"time": m.at.Add(500 * time.Millisecond).Format(time.RFC3339Nano), "client": map[string]string{"name": "claude-code"}}
	if undoes != 0 {
		body["undoes"], body["tool"] = fmt.Sprintf("change-%d", undoes), "undo"
	}
	m.write(fmt.Sprintf("change-%d", n), stepOutcome, body)
}

func gone(names ...string) *FilesDid {
	d := &FilesDid{Dir: "/home/me/shop", Deleted: len(names), How: "esme undo"}
	for _, n := range names {
		d.Files = append(d.Files, ActionFile{Op: "deleted", Path: n, Size: 7, SHA256: strings.Repeat("a", 64)})
	}
	return d
}

// ⭐ Изменения файлов (esme, п. 135): что стёрто, найдётся по имени файла и
// папке, длинный список — в карточке, возврат отмечен, а возврат возврата
// снимает отметку.
func TestActionsOfFiles(t *testing.T) {
	m := newMCP(t, t.TempDir(), "files", "esme-files", 3)
	m.change(1, "rm -rf src Notes.txt", 0, gone("Notes.txt", "src/main.go"))
	var many []string
	for i := range maxFilesCard + 5 {
		many = append(many, fmt.Sprintf("f%04d", i))
	}
	big := gone(many...)
	big.Files[3].NoCopy, big.More = "over the size limit of one file", 2
	m.change(2, "git clean -fdx", 0, big)
	m.change(3, "", 1, &FilesDid{Dir: "/home/me/shop", Created: 2, Files: []ActionFile{{Op: "created", Path: "Notes.txt"}, {Op: "created", Path: "src/main.go"}}})
	a := actionsOf(t, m.source())
	all := a.List(ActionQuery{})
	if ids(all) != "change-3 change-2 change-1" {
		t.Fatalf("the list: %s", ids(all))
	}
	one := all[2]
	if one.Kind != "files" || one.What != "rm -rf src Notes.txt" || one.Session != "s1" || one.Did == nil || one.Did.Deleted != 2 || one.Did.Files[0] != (ActionFile{Op: "deleted", Path: "Notes.txt", Size: 7, SHA256: strings.Repeat("a", 64)}) || one.Did.Dir != "/home/me/shop" {
		t.Errorf("the change: %+v %+v", one, one.Did)
	}
	if one.Undo == nil || one.Undo.ID != "change-3" || all[1].Undo != nil || all[0].UndoesRef != one.Ref {
		t.Errorf("undone: %+v, %+v, %q", one.Undo, all[1].Undo, all[0].UndoesRef)
	}
	if d := all[1].Did; len(d.Files) != maxActionChanges || d.More != 2+maxFilesCard+5-maxActionChanges || d.Deleted != maxFilesCard+5 {
		t.Errorf("a row of many files: %d, and %d more", len(d.Files), d.More)
	}
	card, ok := a.Detail(all[1].Ref)
	if !ok || len(card.Did.Files) != maxFilesCard || card.Did.More != 7 || card.Did.Files[3].NoCopy == "" || card.Full != "git clean -fdx" {
		t.Errorf("the card: %v, %d files, %d more, %q", ok, len(card.Did.Files), card.Did.More, card.Full)
	}
	for q, want := range map[string]string{"notes.TXT": "change-3 change-1", "me/shop": "change-3 change-2 change-1", "git clean": "change-2", "nothing": ""} {
		if got := ids(a.List(ActionQuery{Text: q})); got != want {
			t.Errorf("search %q: %s, want %s", q, got, want)
		}
	}
	// Возврат вернули: стёртое снова стёрто.
	m.change(4, "", 3, gone("Notes.txt", "src/main.go"))
	if err := a.Poll(); err != nil {
		t.Fatal(err)
	}
	all = a.List(ActionQuery{})
	if all[3].Undo != nil || all[1].Undo == nil || all[1].Undo.ID != "change-4" {
		t.Errorf("an undo taken back: %+v, %+v", all[3].Undo, all[1].Undo)
	}
	m.change(5, "", 1, &FilesDid{Dir: "/home/me/shop", Created: 1, Files: []ActionFile{{Op: "created", Path: "Notes.txt"}}})
	if err := a.Poll(); err != nil {
		t.Fatal(err)
	}
	if all = a.List(ActionQuery{}); all[4].Undo == nil || all[4].Undo.ID != "change-5" {
		t.Errorf("taken back anew: %+v", all[4].Undo)
	}
}

// Две записи, каждая из которых возвращает другую, страницу не вешают.
func TestActionsOfFilesInACircle(t *testing.T) {
	m := newMCP(t, t.TempDir(), "files", "esme-files", 3)
	m.change(1, "", 2, gone("a"))
	m.change(2, "", 1, gone("a"))
	m.change(3, "", 3, gone("a"))
	all := actionsOf(t, m.source()).List(ActionQuery{})
	if ids(all) != "change-3 change-2 change-1" || all[0].Undo != nil || all[1].Undo != nil || all[2].Undo == nil {
		t.Errorf("%s: %+v %+v %+v", ids(all), all[0].Undo, all[1].Undo, all[2].Undo)
	}
}

// ⭐ Журнал одного человека (Personal): страница знает, что она такая, и не
// вошедшему называет команду, а не администратора.
func TestPersonalPage(t *testing.T) {
	g, people, _ := ownOffice(t)
	for _, personal := range []bool{true, false} {
		ts := httptest.NewServer(quietServer(t, g.index(), people, ownNow, ServerConfig{Personal: personal}))
		defer ts.Close()
		var who struct {
			Viewer        string
			Own, Personal bool
		}
		if code := apiGet(t, ts.URL+"/api/me", "tok-petrova", &who); code != http.StatusOK || who.Viewer != "petrova" || !who.Own || who.Personal != personal {
			t.Errorf("personal %v: %d %+v", personal, code, who)
		}
		resp, err := http.Get(ts.URL + "/api/me")
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized || strings.Contains(string(raw), "command esme") != personal {
			t.Errorf("personal %v, without a token: %d %s", personal, resp.StatusCode, raw)
		}
	}
}
