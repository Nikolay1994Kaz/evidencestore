package approver

// КНОПКА «ОСТАНОВИТЬ АГЕНТОВ» (DECISIONS, п. 164). Остановка — запись в той же цепочке, что
// решения (approval.Stop): серверы esmcp читают её сами, и ни один агент через них больше
// ничего не читает и не меняет, пока его не пустят снова.
//
// Остановить может каждый, кто здесь решает, и причину писать не обязан: лишняя остановка
// стоит минут, а несделанная — данных, и чья она, в журнале видно. Пустить снова — тот, кто
// остановил, или тот, кто видит всех: иначе начальник одного отдела отменил бы остановку
// директора, не зная, из-за чего она.

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/approval"
)

// Halt — остановка, которая идёт, как её видит смотрящий.
type Halt struct {
	By      string    `json:"by"`
	At      time.Time `json:"at"`
	Comment string    `json:"comment,omitempty"`
	// Resume — смотрящий может пустить агентов снова.
	Resume bool `json:"resume"`
}

// halted — остановка для смотрящего p; nil — агенты работают.
func (s *Server) halted(p *person) (*Halt, error) {
	st, err := s.stops.Now()
	if st == nil || err != nil {
		return nil, err
	}
	return &Halt{By: st.By, At: st.Time, Comment: st.Comment, Resume: p.all || p.name == st.By}, nil
}

// stop — {"stop": true|false, "comment": почему}: остановить агентов или пустить их снова.
func (s *Server) stop(w http.ResponseWriter, r *http.Request, p *person) {
	var ask struct {
		Stop    *bool  `json:"stop"`
		Comment string `json:"comment"`
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, 16<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&ask); err != nil || ask.Stop == nil {
		s.fail(w, http.StatusBadRequest, `the request is {"stop": true or false, "comment": "…"}`)
		return
	}
	comment := oneLine(ask.Comment)
	if len(comment) > approval.MaxComment {
		s.fail(w, http.StatusBadRequest, fmt.Sprintf("the comment is longer than %d bytes", approval.MaxComment))
		return
	}
	s.mu.Lock() // что сейчас и запись — одно целое: нажать могли двое
	defer s.mu.Unlock()
	h, err := s.halted(p)
	switch {
	case err != nil:
		s.cfg.Log.Error("whether the agents are stopped could not be read", "err", err)
		s.fail(w, http.StatusServiceUnavailable, "whether the agents are stopped could not be read; the reason is in esapprove's log")
		return
	case *ask.Stop && h != nil:
		s.fail(w, http.StatusConflict, "the agents are already stopped, by "+h.By)
		return
	case !*ask.Stop && h == nil:
		s.fail(w, http.StatusConflict, "the agents are not stopped")
		return
	case !*ask.Stop && !h.Resume:
		s.stats.refuse(whyNotAll)
		s.fail(w, http.StatusForbidden, h.By+" has stopped the agents: they, or a person who sees all departments, let them go on")
		return
	}
	st := approval.Stop{By: p.name, TokenID: p.tokenID, Comment: comment, On: *ask.Stop}
	if _, err := s.cfg.Chain.Append(st.Draft(s.cfg.Now())); err != nil {
		s.cfg.Log.Error("the stop of the agents could not be written", "stop", st.On, "by", p.name, "err", err)
		s.fail(w, http.StatusServiceUnavailable, "it could not be written, so nothing has changed; the reason is in esapprove's log")
		return
	}
	if st.On {
		s.cfg.Log.Warn("all agents are stopped", "by", p.name, "comment", comment)
	} else {
		s.cfg.Log.Info("the agents go on", "by", p.name, "comment", comment)
	}
	s.json(w, map[string]any{"ok": true})
}
