package view

// HTTP руководителя: страница и API над списком (Source). Данные — только тому,
// у кого токен доступа (заголовок Authorization: Bearer); сама страница —
// без токена: она его спрашивает и держит в sessionStorage вкладки.

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed ui
var ui embed.FS

// Server — страница и API.
type Server struct {
	src   Source
	token [sha256.Size]byte
	log   *slog.Logger
	mux   *http.ServeMux

	failMu   sync.Mutex
	failText string
	failAt   time.Time
}

// NewToken — новый токен доступа и его SHA-256 (hex) для настроек: в
// настройках лежит только хэш.
func NewToken() (token, sum string, err error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", "", err
	}
	token = base64.RawURLEncoding.EncodeToString(b)
	h := sha256.Sum256([]byte(token))
	return token, hex.EncodeToString(h[:]), nil
}

// NewServer — сервер над списком src; tokenSHA256 — SHA-256 токена (hex).
func NewServer(src Source, tokenSHA256 string, log *slog.Logger) (*Server, error) {
	h, err := hex.DecodeString(strings.TrimSpace(tokenSHA256))
	if err != nil || len(h) != sha256.Size {
		return nil, errors.New("view: token_sha256 must be 64 hex characters (esview -new-token prints one)")
	}
	s := &Server{src: src, log: log, mux: http.NewServeMux()}
	copy(s.token[:], h)
	static, err := fs.Sub(ui, "ui")
	if err != nil {
		return nil, err
	}
	s.mux.Handle("GET /", http.FileServerFS(static))
	s.mux.HandleFunc("GET /api/status", s.auth(func(w http.ResponseWriter, r *http.Request) {
		st, err := s.src.Summary()
		s.answer(w, st, err)
	}))
	s.mux.HandleFunc("GET /api/users", s.auth(func(w http.ResponseWriter, r *http.Request) {
		users, err := s.src.ListUsers()
		s.answer(w, users, err)
	}))
	s.mux.HandleFunc("GET /api/requests", s.auth(s.requests))
	s.mux.HandleFunc("GET /api/routes", s.auth(s.routes))
	s.mux.HandleFunc("GET /api/requests/{req}", s.auth(s.detail))
	return s, nil
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	s.mux.ServeHTTP(w, r)
}

// auth пускает к данным только с токеном.
func (s *Server) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		sum := sha256.Sum256([]byte(strings.TrimSpace(tok)))
		if !ok || subtle.ConstantTimeCompare(sum[:], s.token[:]) != 1 {
			w.Header().Set("WWW-Authenticate", `Bearer realm="esview"`)
			s.log.Warn("a request without a valid token", "remote", r.RemoteAddr, "path", r.URL.Path)
			s.fail(w, http.StatusUnauthorized, "a valid access token is required")
			return
		}
		next(w, r)
	}
}

func (s *Server) requests(w http.ResponseWriter, r *http.Request) {
	q, ok := s.query(w, r)
	if !ok {
		return
	}
	rows, err := s.src.ListRequests(q)
	s.answer(w, rows, err)
}

// routes — куда ушли запросы отбора: в облако, к локальной модели и почему.
// route и why проверяются, как у списка, но не отбирают: счёт показывает, из
// чего выбирать (ListRoutes их не смотрит).
func (s *Server) routes(w http.ResponseWriter, r *http.Request) {
	q, ok := s.query(w, r)
	if !ok {
		return
	}
	routes, err := s.src.ListRoutes(q)
	s.answer(w, routes, err)
}

// reasonWord — вид находки или причины в отборе why: латинские строчные.
var reasonWord = regexp.MustCompile(`^[a-z]{1,32}$`)

// query — отбор из параметров адреса; ok false — ответ 400 уже ушёл.
func (s *Server) query(w http.ResponseWriter, r *http.Request) (q Query, ok bool) {
	v := r.URL.Query()
	q = Query{User: v.Get("user"), Text: v.Get("q"), Before: v.Get("before"), Route: v.Get("route"), Why: v.Get("why")}
	var err error
	if q.From, err = parseTime(v.Get("from"), false); err != nil {
		s.fail(w, http.StatusBadRequest, "from: "+err.Error())
		return q, false
	}
	if q.To, err = parseTime(v.Get("to"), true); err != nil {
		s.fail(w, http.StatusBadRequest, "to: "+err.Error())
		return q, false
	}
	if l := v.Get("limit"); l != "" {
		if q.Limit, err = strconv.Atoi(l); err != nil {
			s.fail(w, http.StatusBadRequest, "limit: not a number")
			return q, false
		}
	}
	if q.Route != "" && q.Route != "local" && q.Route != "cloud" {
		s.fail(w, http.StatusBadRequest, "route: local or cloud")
		return q, false
	}
	if q.Why != "" && !reasonWord.MatchString(q.Why) {
		s.fail(w, http.StatusBadRequest, "why: a kind of find, such as iin, or sticky")
		return q, false
	}
	return q, true
}

func (s *Server) detail(w http.ResponseWriter, r *http.Request) {
	d, ok, err := s.src.Open(r.PathValue("req"))
	if err != nil {
		s.answer(w, nil, err)
		return
	}
	if !ok {
		s.fail(w, http.StatusNotFound, "no such request among those read")
		return
	}
	s.json(w, d)
}

// parseTime — время RFC 3339 или дата (YYYY-MM-DD, по UTC); end — дата
// значит конец дня.
func parseTime(s string, end bool) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, nil
	}
	t, err := time.Parse("2006-01-02", s)
	if err != nil {
		return time.Time{}, errors.New("neither RFC 3339 nor YYYY-MM-DD")
	}
	if end {
		t = t.Add(24 * time.Hour)
	}
	return t, nil
}

// answer — v или, если список не ответил (база недоступна), 503: причина —
// в журнал esview, наружу — без подробностей.
func (s *Server) answer(w http.ResponseWriter, v any, err error) {
	if err != nil {
		s.logFailure(err)
		s.fail(w, http.StatusServiceUnavailable, "the database is not available; the reason is in esview's log")
		return
	}
	s.json(w, v)
}

// logFailure — отказ списка в журнал: новый — сразу, тот же — не чаще раза в
// минуту. Страница спрашивает каждые 5 с, а база может лежать час (сквозной
// прогон 01.12: строка на каждый вопрос страницы).
func (s *Server) logFailure(err error) {
	s.failMu.Lock()
	defer s.failMu.Unlock()
	now := time.Now()
	if text := err.Error(); text != s.failText || now.Sub(s.failAt) >= time.Minute {
		s.log.Error("the list did not answer", "err", err)
		s.failText, s.failAt = text, now
	}
}

func (s *Server) json(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

func (s *Server) fail(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}
