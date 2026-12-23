package main

// Папка esme: ключ, токен, список из одного человека, настройки, журнал и копии
// файлов. Всё — только владельцу: в журнале его вопросы, в копиях его файлы.

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/fileundo"
	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
	"github.com/Nikolay1994Kaz/evidencestore/internal/users"
	"github.com/Nikolay1994Kaz/evidencestore/internal/view"
)

const (
	// defaultPort — порт журнала; занят — берётся любой свободный.
	defaultPort = 4790
	// gateName, filesName — имена цепочек квитанций: журнал клиентов и
	// изменения файлов.
	gateName  = "esme"
	filesName = "esme-files"
	// filesInReceipt — файлов в одной квитанции: остальные — в самой записи
	// esme undo.
	filesInReceipt = 200
	maxLog         = 5 << 20
)

// config — esme.json.
type config struct {
	Port int    `json:"port"`
	Name string `json:"name"` // как человека зовёт журнал
	// Files — сохранять файлы.
	Files bool `json:"files"`
	// Without — клиенты, которых человек просил не трогать.
	Without []string `json:"without,omitempty"`
	// Off — выключен. Клиент, открытый до esme off, зовёт хуки и после: службы
	// они тогда не поднимают и файлов не копируют.
	Off bool `json:"off,omitempty"`
}

// me — папка esme, открытая для работы.
type me struct {
	dir   string
	cfg   config
	token string
}

func (m *me) path(parts ...string) string {
	return filepath.Join(append([]string{m.dir}, parts...)...)
}

func (m *me) address() string { return fmt.Sprintf("http://127.0.0.1:%d", m.cfg.Port) }

// errOff — esme на этой машине не включён.
var errOff = errors.New("it is not on yet: run esme")

// load — папка esme, какой её оставило включение.
func load(dir string) (*me, error) {
	m := &me{dir: dir}
	raw, err := os.ReadFile(m.path("esme.json"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, errOff
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(raw, &m.cfg); err != nil {
		return nil, fmt.Errorf("%s: %w", m.path("esme.json"), err)
	}
	if raw, err = os.ReadFile(m.path("token")); err != nil {
		return nil, err
	}
	m.token = strings.TrimSpace(string(raw))
	return m, nil
}

// create заводит недостающее: папку, ключ и токен; настройки и список
// записывает save. Что есть, остаётся: журнал продолжается тем же ключом.
func create(dir string, port int) (*me, error) {
	m := &me{dir: dir}
	for _, d := range []string{"", "receipts", "bin"} {
		if err := os.MkdirAll(m.path(d), 0o700); err != nil {
			return nil, err
		}
	}
	if old, err := load(dir); err == nil {
		m = old
	} else if !errors.Is(err, errOff) && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	if m.cfg.Port == 0 {
		m.cfg = config{Port: port, Name: personName(), Files: true}
	}
	if _, err := os.Lstat(m.path("key")); errors.Is(err, fs.ErrNotExist) {
		if _, err := gateway.GenerateKey(m.path("key")); err != nil {
			return nil, err
		}
	}
	if m.token == "" {
		m.token, _ = users.NewToken()
		if err := writePrivate(m.path("token"), []byte(m.token+"\n")); err != nil {
			return nil, err
		}
	}
	return m, nil
}

// save записывает настройки и список сотрудников из одного человека.
func (m *me) save() error {
	raw, _ := json.MarshalIndent(m.cfg, "", "  ")
	if err := writePrivate(m.path("esme.json"), append(raw, '\n')); err != nil {
		return err
	}
	sum := sha256.Sum256([]byte(m.token))
	list, _ := json.MarshalIndent(map[string]any{"users": []map[string]any{
		{"name": m.cfg.Name, "token_sha256": hex.EncodeToString(sum[:]), "access": []string{"llm", "view"}},
	}}, "", "  ")
	return writePrivate(m.path("users.json"), append(list, '\n'))
}

// personName — имя человека в журнале: его имя в системе, если оно годится.
func personName() string {
	if u, err := user.Current(); err == nil {
		name := u.Username
		if i := strings.LastIndexAny(name, `\/`); i >= 0 {
			name = name[i+1:]
		}
		if users.ValidName(name) {
			return name
		}
	}
	return "me"
}

// writePrivate пишет файл целиком или не пишет; читает его только владелец.
func writePrivate(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".new-*")
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		os.Remove(f.Name())
	}
	return err
}

// logTo — журнал самой программы: службы и хуков. Разросшийся начинается заново.
func (m *me) logTo() (*slog.Logger, func(), error) {
	path := m.path("esme.log")
	if fi, err := os.Stat(path); err == nil && fi.Size() > maxLog {
		_ = os.Remove(path)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, nil, err
	}
	return slog.New(slog.NewTextHandler(f, nil)), func() { f.Close() }, nil
}

// store — копии файлов. Каждое изменение ложится ещё и квитанцией: по ним его
// показывает страница, и по подписи видно, что запись не правили.
func (m *me) store(home string) (*fileundo.Store, error) {
	key, err := gateway.LoadKey(m.path("key"))
	if err != nil {
		return nil, err
	}
	s := fileundo.Open(m.path("files"), home, fileundo.Limits{})
	s.OnChange = func(c *fileundo.Change) error { return m.receipt(key, c) }
	return s, nil
}

// changeID — номер изменения в квитанциях.
func changeID(n int) string { return fmt.Sprintf("change-%d", n) }

// receipt — квитанция изменения c. Сделанное вне вызовов — не дело агента: оно
// есть только в esme undo -all.
func (m *me) receipt(key ed25519.PrivateKey, c *fileundo.Change) error {
	if c.Outside {
		return nil
	}
	deleted, modified, created, _ := c.Counts()
	did := view.FilesDid{Dir: c.Cwd, Deleted: deleted, Modified: modified, Created: created, Files: []view.ActionFile{}, How: fmt.Sprintf("esme undo %d", c.N)}
	total := 0
	for i, g := range c.Groups {
		if i == 0 {
			did.Dir = g.Root
		}
		for _, f := range g.Files {
			total++
			if len(did.Files) == filesInReceipt {
				continue
			}
			a := view.ActionFile{Op: f.Op, Path: f.Path}
			if i > 0 {
				a.Path = filepath.Join(g.Root, filepath.FromSlash(f.Path))
			}
			if f.Before != nil {
				a.Size, a.SHA256 = f.Before.Size, f.Before.Hash
				if f.Before.Kind == fileundo.Lost {
					a.NoCopy = f.Before.Why
				}
			}
			did.Files = append(did.Files, a)
		}
	}
	did.More = total - len(did.Files)
	body := map[string]any{"time": c.Began.Format(time.RFC3339Nano), "agent": m.cfg.Name, "tool": c.Tool, "outcome": "committed", "command": clip(c.Command, 64<<10), "did": did}
	if c.Client != "" {
		body["client"] = map[string]string{"name": c.Client}
	}
	if c.Session != "" {
		body["session"] = clip(c.Session, 200)
	}
	if c.Unfinished {
		body["outcome"], body["cause"] = "unknown", "no-end"
	}
	if c.Undoes != 0 {
		body["undoes"] = changeID(c.Undoes)
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
	path := m.path("receipts", "files.jsonl")
	_, err = gateway.AppendHead(path, gateway.DefaultHead(m.path("key"), path, filesName), key, filesName,
		gateway.Draft{Time: c.Ended, Action: changeID(c.N), Step: "outcome", Body: raw})
	return err
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "") + " …"
}
