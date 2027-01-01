package view

// СМЕНЫ ПРАВИЛ И ЛЮДЕЙ (DECISIONS, п. 165). Шлюз пишет их в ту же цепочку, что запросы
// (internal/setlog): кого добавили и убрали, кому что открыли, какое правило стало другим, — и
// кто это сделал, когда команда о том сказала. Видит их тот, кто видит все отделы: в записи —
// имена и права всех.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
	"github.com/Nikolay1994Kaz/evidencestore/internal/setlog"
)

// maxSettings — сколько последних смен показывает страница и держит память.
const maxSettings = 500

// Settings — смена правил или списка людей, как её записал шлюз.
type Settings struct {
	Time time.Time `json:"time"`
	Seq  uint64    `json:"seq"`
	setlog.Body
	Intact  bool   `json:"intact"`
	Problem string `json:"problem,omitempty"`

	hash string
}

// settingsOf — смена из квитанции r; ok false — она о другом.
func settingsOf(r gateway.Receipt) (s Settings, ok bool) {
	if r.Step != setlog.Step || r.Action != setlog.ActionPeople && r.Action != setlog.ActionRules || json.Unmarshal(r.Body, &s.Body) != nil {
		return Settings{}, false
	}
	s.Time, s.Seq, s.hash, s.Intact = r.Time, r.Seq, r.Hash, true
	return s, true
}

// takeSettings — смена в память: копия строки второй раз не нужна, лишние уходят с начала.
func (ix *Index) takeSettings(s Settings, c checked) {
	if slices.ContainsFunc(ix.settings, func(x Settings) bool { return x.hash == s.hash }) {
		return
	}
	s.Intact, s.Problem = c.intact, c.problem
	ix.settings = append(ix.settings, s)
	if n := len(ix.settings) - maxSettings; n > 0 {
		ix.settings = slices.Delete(ix.settings, 0, n)
	}
}

// ListSettings — смены, новые сверху.
func (ix *Index) ListSettings() ([]Settings, error) {
	ix.mu.RLock()
	out := append([]Settings{}, ix.settings...)
	ix.mu.RUnlock()
	slices.SortStableFunc(out, func(a, b Settings) int { return b.Time.Compare(a.Time) })
	return out, nil
}

// settingsSQL — строки смен: сама квитанция, её время и чем она не цела.
func (p *PG) settingsSQL(q *strings.Builder, rows []pgRow) {
	fmt.Fprintf(q, "INSERT INTO %s.settings (hash, at, receipt, problem) VALUES ", p.s)
	for i, r := range rows {
		if i > 0 {
			q.WriteString(",\n")
		}
		fmt.Fprintf(q, "(%s, %s, %s, %s)", lit(r.hash), ts(r.e.Time), lit(r.line), lit(r.problem))
	}
	q.WriteString("\nON CONFLICT (hash) DO NOTHING;\n")
}

// ListSettings — смены из базы, новые сверху: подпись каждой сверяется заново, как у запроса
// (rebuild).
func (p *PG) ListSettings() ([]Settings, error) {
	res, err := p.query(fmt.Sprintf("SELECT receipt, problem FROM %s.settings ORDER BY at DESC, hash LIMIT %d", p.s, maxSettings))
	if err != nil {
		return nil, dbError{err}
	}
	out := []Settings{}
	for _, row := range res[0].Rows {
		r, err := gateway.ParseReceipt([]byte(str(row[0])))
		s, ok := settingsOf(r)
		if err != nil || !ok {
			out = append(out, Settings{Problem: "the receipt in the database is not a receipt of the gateway"})
			continue
		}
		s.Problem = str(row[1])
		if p.cfg.Keys.Verify(r, time.Time{}) != nil && s.Problem == "" {
			s.Problem = "the receipt in the database fails the gateway's signature: it was changed in the database"
		}
		s.Intact = s.Problem == ""
		out = append(out, s)
	}
	return out, nil
}

// settings — GET /api/settings: смены правил и людей — тому, кто видит всех.
func (s *Server) settings(w http.ResponseWriter, r *http.Request) {
	v := viewerOf(r.Context())
	if !v.all {
		s.fail(w, http.StatusForbidden, "the changes of the rules and of the people are shown to those who see every department")
		return
	}
	if !s.viewed(w, ViewEvent{Viewer: v.name, What: "settings"}, true) {
		return
	}
	list, err := s.src.ListSettings()
	s.answer(w, list, err)
}
