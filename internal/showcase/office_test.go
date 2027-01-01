package showcase

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/view"
)

// site открывает витрину с часами, которые переводит тест.
func site(t *testing.T, now time.Time, english bool) (*Site, func(time.Duration)) {
	t.Helper()
	clock := now
	s, err := NewSite(t.TempDir(), func() time.Time { return clock }, english)
	if err != nil {
		t.Fatal(err)
	}
	return s, func(d time.Duration) { clock = clock.Add(d) }
}

func get(t *testing.T, s *Site, token, path string, v any) int {
	t.Helper()
	r := httptest.NewRequest("GET", path, nil)
	r.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code == http.StatusOK && v != nil {
		if err := json.Unmarshal(w.Body.Bytes(), v); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
	}
	return w.Code
}

// Журнал офиса цел и полон, в какой бы день его ни открыли: прошлый месяц и месяц до него —
// целиком, с отменой, запретом и остановкой, и ничего из будущего.
func TestOfficeOnAnyDay(t *testing.T) {
	zone := time.FixedZone("", 5*3600)
	for _, now := range []time.Time{
		time.Date(2027, 1, 1, 0, 10, 0, 0, zone), time.Date(2027, 1, 31, 23, 50, 0, 0, zone), time.Date(2027, 3, 1, 12, 0, 0, 0, zone),
		time.Date(2027, 5, 31, 9, 0, 0, 0, time.UTC), time.Date(2028, 2, 29, 15, 0, 0, 0, time.FixedZone("", -8*3600)),
	} {
		s, _ := site(t, now, false)
		st, as := s.index.Status(), s.acts.Status()
		if st.NotIntact != 0 || as.NotIntact != 0 || st.Requests < 400 || as.Actions < 100 {
			t.Errorf("%s: %d requests, %d of receipts not intact; %d actions, %d not intact", now, st.Requests, st.NotIntact, as.Actions, as.NotIntact)
		}
		if st.Last.After(now) || as.Last.After(now) {
			t.Errorf("%s: a receipt of the future: %s, %s", now, st.Last, as.Last)
		}
		last := time.Date(now.Year(), now.Month()-1, 1, 0, 0, 0, 0, now.Location())
		if first := last.AddDate(0, -1, 0); st.Since.Before(first) || st.Since.After(first.AddDate(0, 0, 4)) {
			t.Errorf("%s: the journal begins on %s, want %s", now, st.Since, first)
		}
		for _, from := range []time.Time{last, last.AddDate(0, -1, 0)} {
			to := from.AddDate(0, 1, 0)
			r := s.acts.Report(view.ActionQuery{From: from, To: to})
			done := 0
			for _, x := range r.Systems {
				done += x.Done
			}
			if len(r.Systems) != 3 || done < 30 {
				t.Errorf("%s: in the month of %s: %d systems, %d changes", now, from.Format("2006-01"), len(r.Systems), done)
			}
			if !from.Equal(last) {
				continue
			}
			pg := r.Systems[0]
			if pg.Undone != 1 || pg.Denied != 1 || pg.Allowed < 3 || len(r.Stops) != 1 || r.Stops[0].By != "akhmetova" || r.Stops[0].Calls != 5 || pg.Unknown != 0 {
				t.Errorf("%s: the last month: %+v, stops %+v", now, pg, r.Stops)
			}
		}
	}
}

// По-английски офис говорит по-английски: русских слов в его журнале нет, кроме перевода на
// казахский, о котором просили.
func TestOfficeInEnglish(t *testing.T) {
	now := time.Date(2027, 1, 20, 15, 0, 0, 0, time.UTC)
	s, _ := site(t, now, true)
	files, err := filepath.Glob(filepath.Join(s.office.dir, "*"))
	if err != nil || len(files) < 20 {
		t.Fatalf("%d files: %v", len(files), err)
	}
	russian := regexp.MustCompile(`.{0,40}[А-Яа-яЁё]{2,}.{0,40}`)
	for _, f := range files {
		raw, _ := os.ReadFile(f)
		for _, m := range russian.FindAllString(strings.ReplaceAll(string(raw), "Тапсырысыңыз дайын, оны бүгін сағат 18:00-ге дейін алып кетуге болады.", ""), 3) {
			t.Errorf("%s: %q", filepath.Base(f), m)
		}
	}
}

// Пока страница открыта, в офисе работают: новое приходит само и не раньше своего часа.
func TestOfficeGoesOn(t *testing.T) {
	s, pass := site(t, time.Date(2027, 1, 20, 15, 0, 0, 0, time.UTC), false)
	var was, is struct {
		Requests, Receipts, NotIntact int
		Last                          time.Time
	}
	get(t, s, DirectorToken, "/api/status", &was)
	pass(10 * time.Minute)
	get(t, s, DirectorToken, "/api/status", &is)
	if is.Requests < was.Requests+8 || !is.Last.After(was.Last) || is.NotIntact != 0 {
		t.Errorf("after ten minutes: %+v, was %+v", is, was)
	}
	pass(ahead)
	get(t, s, DirectorToken, "/api/status", &is)
	before := is.Requests
	pass(time.Hour)
	if get(t, s, DirectorToken, "/api/status", &is); is.Requests != before {
		t.Errorf("the office has no end: %d requests, and then %d", before, is.Requests)
	}
}

// Трое смотрят на один журнал, и каждый видит своё.
func TestWhoSeesWhat(t *testing.T) {
	s, _ := site(t, time.Date(2027, 1, 20, 15, 0, 0, 0, time.UTC), false)
	type people []struct{ User, Department string }
	type me struct {
		Viewer              string
		All, Own            bool
		Departments, Agents []string
	}
	for _, c := range []struct {
		token, viewer, sees string
		all, own            bool
		report              int
	}{{DirectorToken, "akhmetova", "", true, false, 200}, {ManagerToken, "petrova", "Продажи", false, false, 200}, {EmployeeToken, "ivanov", "ivanov", false, true, 403}} {
		var m me
		var p people
		if get(t, s, c.token, "/api/me", &m) != 200 || m.Viewer != c.viewer || m.All != c.all || m.Own != c.own {
			t.Errorf("%s: %+v", c.viewer, m)
		}
		if code := get(t, s, c.token, "/api/report?from=2026-12-01T00:00:00Z&to=2027-01-01T00:00:00Z", nil); code != c.report {
			t.Errorf("%s: the report answers %d, want %d", c.viewer, code, c.report)
		}
		get(t, s, c.token, "/api/users", &p)
		if c.all && len(p) < 10 || !c.all && len(p) == 0 {
			t.Errorf("%s sees %d people", c.viewer, len(p))
		}
		for _, u := range p {
			if c.sees != "" && u.Department != c.sees && u.User != c.sees {
				t.Errorf("%s sees %s of %s", c.viewer, u.User, u.Department)
			}
		}
	}
	if code := get(t, s, "showcase novikova", "/api/me", nil); code != 200 {
		t.Errorf("a person of the office cannot open their own journal: %d", code)
	}
	if code := get(t, s, "nobody", "/api/me", nil); code != 401 {
		t.Errorf("an unknown token: %d", code)
	}
}

// Подменённая запись видна: она не цела, и сказано почему, а прежние целы.
func TestForgedRecordIsSeen(t *testing.T) {
	s, pass := site(t, time.Date(2027, 1, 20, 15, 0, 0, 0, time.UTC), false)
	req, err := s.Forge()
	if err != nil {
		t.Fatal(err)
	}
	var d struct {
		User, Text, Problem string
		Intact              bool
	}
	if code := get(t, s, DirectorToken, "/api/requests/"+req, &d); code != 200 || d.Intact || !strings.Contains(d.Problem, "signature") || d.User != "ivanov" || !strings.Contains(d.Text, "50 %") {
		t.Errorf("the forged record: %d %+v", code, d)
	}
	pass(5 * time.Minute)
	var st struct{ NotIntact, Requests int }
	var raw map[string]any
	get(t, s, DirectorToken, "/api/status", &raw)
	n, _ := raw["not_intact"].(float64)
	if st.NotIntact = int(n); st.NotIntact < 1 || st.NotIntact > 2 {
		t.Errorf("%d records are not intact after one was forged", st.NotIntact)
	}
}
