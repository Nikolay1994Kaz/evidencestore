package openurl

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"
)

// ErrNotLetIn — страница этот токен не пускает.
var ErrNotLetIn = errors.New("the page does not let this person in: the page's own_journal is off (view.json on the server), or the token was replaced or is past its term")

// Ticket — одноразовый билет входа на страницу esview по адресу base для
// личного токена token (internal/view/own.go): ссылка с ним открывает страницу
// со входом, и токена в ней нет.
func Ticket(base, token string) (string, error) {
	req, err := http.NewRequest(http.MethodPost, base+"/api/tickets", nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	// Токен — только названной странице: за перенаправлением он не идёт.
	c := &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := c.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized:
		return "", ErrNotLetIn
	case http.StatusNotFound, http.StatusMethodNotAllowed:
		return "", errors.New("this is not the page of evidencestore, or it is older than this program")
	default:
		return "", fmt.Errorf("the page answered %d %s", resp.StatusCode, bytes.TrimSpace(body))
	}
	var v struct {
		Ticket string `json:"ticket"`
	}
	if err := json.Unmarshal(body, &v); err != nil || v.Ticket == "" {
		return "", errors.New("the page gave no ticket")
	}
	return v.Ticket, nil
}
