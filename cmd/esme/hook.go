package main

// Хук клиента: Claude Code и Codex зовут его до вызова инструмента и после него,
// с описанием вызова на входе. Что бы здесь ни вышло, агенту это не мешает: код
// — всегда 0, на выходе — ничего, причина — в esme.log. Одно слово человеку
// бывает только в начале разговора: когда разговор в журнал не попадёт.

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/fileundo"
)

// maxHook — предел описания вызова: запись файла инструментом несёт его целиком.
const maxHook = 64 << 20

// hookInput — что клиент говорит хуку. Поля у клиентов одни; где разные — оба.
type hookInput struct {
	Event   string `json:"hook_event_name"`
	Session string `json:"session_id"`
	Prompt  string `json:"prompt_id"` // Claude Code: вопрос человека
	Turn    string `json:"turn_id"`   // Codex: то же
	Cwd     string `json:"cwd"`
	Tool    string `json:"tool_name"`
	Input   struct {
		Command    string `json:"command"`
		File       string `json:"file_path"`
		Notebook   string `json:"notebook_path"`
		Background bool   `json:"run_in_background"`
	} `json:"tool_input"`
	ID     string `json:"tool_use_id"`
	Parent string `json:"parent_tool_use_id"`
	// Codex: где идёт правка; правка только показана человеку и не выполняется;
	// правка — на другой машине.
	Workspace string `json:"workspace_cwd"`
	Review    bool   `json:"review_only"`
	Remote    bool   `json:"tool_target_is_remote"`
}

// call — вызов инструмента для хранилища копий; ok false — файлов он не меняет.
func (h *hookInput) call(client string) (c fileundo.Call, ok bool) {
	c = fileundo.Call{ID: h.ID, Parent: h.Parent, Client: client, Session: h.Session, Turn: h.Prompt + h.Turn, Tool: h.Tool, Cwd: h.Cwd}
	switch {
	case h.ID == "" || h.Review || h.Remote || !filepath.IsAbs(h.Cwd):
		return c, false
	case h.Tool == "apply_patch":
		if h.Workspace != "" {
			c.Cwd = h.Workspace
		}
		c.Files = patched(h.Input.Command)
	case h.Input.Command != "":
		c.Command = h.Input.Command
	case h.Input.File != "":
		c.Files = []string{h.Input.File}
	case h.Input.Notebook != "":
		c.Files = []string{h.Input.Notebook}
	}
	return c, c.Command != "" || len(c.Files) > 0
}

// patched — файлы, которых касается правка apply_patch.
func patched(patch string) []string {
	var out []string
	for line := range strings.Lines(patch) {
		for _, head := range []string{"*** Add File: ", "*** Update File: ", "*** Delete File: ", "*** Move to: "} {
			if name, ok := strings.CutPrefix(line, head); ok {
				out = append(out, strings.TrimRight(name, "\r\n"))
			}
		}
	}
	return out
}

// cmdHook — esme hook КЛИЕНТ. Папка esme — та, где лежит сама программа (её
// копию зовёт хук): настроек клиента хватает одной строки.
func cmdHook(args []string, e env) (err error) {
	if bin := filepath.Dir(e.exe); e.dir == "" && filepath.Base(bin) == "bin" {
		if _, err := os.Lstat(filepath.Join(filepath.Dir(bin), "esme.json")); err == nil {
			e.dir = filepath.Dir(bin)
		}
	}
	words, err := flags("hook", &e, args, nil)
	if err != nil || len(words) != 1 {
		return nil // настройка от другой версии: молча
	}
	m, err := load(e.dir)
	if err != nil || m.cfg.Off {
		return nil
	}
	log, done, err := m.logTo()
	if err != nil {
		return nil
	}
	defer done()
	defer func() {
		if r := recover(); r != nil {
			log.Error("a hook broke off", "client", words[0], "panic", r)
		}
		err = nil
	}()
	raw, rerr := io.ReadAll(io.LimitReader(e.stdin, maxHook))
	var in hookInput
	if rerr == nil {
		rerr = json.Unmarshal(raw, &in)
	}
	if rerr != nil {
		log.Warn("a hook was called without its description", "client", words[0], "err", rerr)
		return nil
	}
	if err := m.hook(e, &in, words[0], log); err != nil {
		log.Warn("a hook did not do all of its work", "client", words[0], "event", in.Event, "tool", in.Tool, "call", in.ID, "err", err)
	}
	return nil
}

func (m *me) hook(e env, in *hookInput, client string, log *slog.Logger) error {
	switch in.Event {
	case "SessionStart":
		if _, _, err := m.running(); err != nil {
			// systemMessage оба клиента показывают человеку, а не модели.
			say, _ := json.Marshal(map[string]string{"systemMessage": fmt.Sprintf("esme: %v (%d), and this conversation is not in the journal. Run esme: it moves to another port.", err, m.cfg.Port)})
			fmt.Fprintln(e.stdout, string(say))
			return err
		}
		return m.awake(e)
	case "PreToolUse", "PostToolUse", "PostToolUseFailure":
	default:
		return nil
	}
	c, ok := in.call(client)
	if !ok {
		return nil
	}
	s, err := m.store(e.home)
	if err != nil {
		return err
	}
	began := time.Now()
	if in.Event == "PreToolUse" {
		if err := m.awake(e); err != nil {
			log.Warn("the journal is not running", "err", err)
		}
		if !m.cfg.Files {
			return nil // клиент открыт до esme -no-files
		}
		err = s.Before(c)
	} else {
		// Команда, ушедшая в фон, ещё работает: что она сделает, запишется за
		// ней, когда в разговоре начнётся другой вопрос.
		if in.Input.Background {
			return nil
		}
		_, err = s.After(c.ID)
	}
	if took := time.Since(began); took > 2*time.Second {
		log.Info("copies of the files took long", "folder", c.Cwd, "event", in.Event, "took", took.Round(time.Millisecond))
	}
	return err
}

// awake — служба работает: не отвечает (компьютер перезагрузили) — хук её
// запускает и не ждёт.
func (m *me) awake(e env) error {
	if !free(m.cfg.Port) {
		return nil
	}
	if err := e.spawn(e.exe, []string{"run", "-dir", m.dir}, m.path("esme.log")); err != nil {
		return fmt.Errorf("starting the journal: %w", err)
	}
	return nil
}
