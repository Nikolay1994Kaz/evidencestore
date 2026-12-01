package view

// HTTP руководителя: страница и API над индексом. Данные — только тому,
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
	"strconv"
	"strings"
	"time"
)

//go:embed ui
var ui embed.FS

// Server — страница и API.
type Server struct {
	ix    *Index
	token [sha256.Size]byte
	log   *slog.Logger
	mux   *http.ServeMux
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

// NewServer — сервер над индексом; tokenSHA256 — SHA-256 токена (hex).
func NewServer(ix *Index, tokenSHA256 string, log *slog.Logger) (*Server, error) {
	h, err := hex.DecodeString(strings.TrimSpace(tokenSHA256))
	if err != nil || len(h) != sha256.Size {
		return nil, errors.New("view: token_sha256 must be 64 hex characters (esview -new-token prints one)")
	}
	s := &Server{ix: ix, log: log, mux: http.NewServeMux()}
	copy(s.token[:], h)
	static, err := fs.Sub(ui, "ui")
	if err != nil {
		return nil, err
	}
	s.mux.Handle("GET /", http.FileServerFS(static))
	s.mux.HandleFunc("GET /api/status", s.auth(func(w http.ResponseWriter, r *http.Request) { s.json(w, s.ix.Status()) }))
	s.mux.HandleFunc("GET /api/users", s.auth(func(w http.ResponseWriter, r *http.Request) { s.json(w, s.ix.Users()) }))
	s.mux.HandleFunc("GET /api/requests", s.auth(s.requests))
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
	v := r.URL.Query()
	q := Query{User: v.Get("user"), Text: v.Get("q"), Before: v.Get("before")}
	var err error
	if q.From, err = parseTime(v.Get("from"), false); err != nil {
		s.fail(w, http.StatusBadRequest, "from: "+err.Error())
		return
	}
	if q.To, err = parseTime(v.Get("to"), true); err != nil {
		s.fail(w, http.StatusBadRequest, "to: "+err.Error())
		return
	}
	if l := v.Get("limit"); l != "" {
		if q.Limit, err = strconv.Atoi(l); err != nil {
			s.fail(w, http.StatusBadRequest, "limit: not a number")
			return
		}
	}
	s.json(w, s.ix.Requests(q))
}

func (s *Server) detail(w http.ResponseWriter, r *http.Request) {
	d, ok := s.ix.Detail(r.PathValue("req"))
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
