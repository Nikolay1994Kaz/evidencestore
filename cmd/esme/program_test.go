package main

import (
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// TestMain: с ESME_TEST_MAIN эта же программа — esme, со своим main: так
// проверяется то, что в одном процессе не проверить, — служба, которая
// переживает и команду, и хук.
func TestMain(m *testing.M) {
	if os.Getenv("ESME_TEST_MAIN") != "" {
		main()
	}
	os.Exit(m.Run())
}

// ⭐ Настоящие процессы: команда включает журнал и уходит, служба остаётся; хук
// зовётся ровно той строкой, что записана в настройках клиента, и папку esme —
// здесь не обычную — узнаёт по своей программе; после остановки службу
// поднимает хук начала разговора.
func TestWholeProgram(t *testing.T) {
	home := t.TempDir()
	proj := filepath.Join(home, "it's a project")
	for _, d := range []string{proj, filepath.Join(home, ".claude"), filepath.Join(home, ".codex")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	environ := append(os.Environ(), "ESME_TEST_MAIN=1", "HOME="+home, "USERPROFILE="+home, "LOCALAPPDATA="+filepath.Join(home, "local"), "XDG_DATA_HOME=", "CODEX_HOME=", "CLAUDE_CONFIG_DIR=", "CLAUDE_PROJECT_DIR=")
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	start := func(stdin, name string, args ...string) string {
		t.Helper()
		cmd := exec.Command(name, args...)
		cmd.Env, cmd.Dir, cmd.Stdin = environ, proj, strings.NewReader(stdin)
		began := time.Now()
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%s %q: %v\n%s", name, args, err, out)
		}
		if took := time.Since(began); took > 20*time.Second {
			t.Errorf("%q took %s: it waits for the journal it has started", args, took)
		}
		return string(out)
	}
	dir := filepath.Join(home, "my esme")
	esme := func(args ...string) string { t.Helper(); return start("", self, append(args, "-dir", dir)...) }
	if out := esme("-no-browser"); !strings.Contains(out, "esme is on for Claude Code and Codex") {
		t.Fatalf("esme: %s", out)
	}
	m, err := load(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.stop() })
	if _, ok, err := m.running(); !ok {
		t.Fatalf("the journal went away with the command: %v", err)
	}

	// Строка хука — из настроек, и зовёт её то же, что у клиента: оболочка.
	type line struct {
		name string
		args []string
	}
	lineOf := func(event string) line {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(home, ".claude", "settings.json"))
		if err != nil {
			t.Fatal(err)
		}
		var set struct {
			Hooks map[string][]struct {
				Hooks []struct {
					Command string
					Args    []string
				}
			}
		}
		if err := json.Unmarshal(raw, &set); err != nil || len(set.Hooks[event]) != 1 {
			t.Fatalf("no hook %s in %s: %v", event, raw, err)
		}
		h := set.Hooks[event][0].Hooks[0]
		if runtime.GOOS == "windows" {
			return line{h.Command, h.Args}
		}
		return line{"sh", []string{"-c", h.Command}}
	}
	call := func(l line, event, tool string) {
		t.Helper()
		in, _ := json.Marshal(map[string]any{"hook_event_name": event, "session_id": "s", "prompt_id": "p", "cwd": proj, "tool_name": "Bash", "tool_use_id": tool, "tool_input": map[string]any{"command": "rm *.txt"}})
		if out := start(string(in), l.name, l.args...); out != "" {
			t.Errorf("the hook %s said: %s", event, out)
		}
	}
	hook := func(event, tool string) { t.Helper(); call(lineOf(event), event, tool) }
	file := filepath.Join(proj, "notes.txt")
	if err := os.WriteFile(file, []byte("заметки"), 0o644); err != nil {
		t.Fatal(err)
	}
	hook("SessionStart", "")
	hook("PreToolUse", "t1")
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	hook("PostToolUse", "t1")
	if out := esme("undo"); !strings.Contains(out, "rm *.txt") || !strings.Contains(out, "notes.txt") {
		t.Errorf("esme undo: %s", out)
	}
	esme("undo", "1", "-yes")
	if got, err := os.ReadFile(file); err != nil || string(got) != "заметки" {
		t.Errorf("the file came back as %q, %v", got, err)
	}

	if err := m.stop(); err != nil {
		t.Fatal(err)
	}
	hook("SessionStart", "")
	eventually(t, "the hook has started the journal", func() bool { _, ok, _ := m.running(); return ok })
	req, _ := http.NewRequest("GET", m.address()+"/api/actions", nil)
	req.Header.Set("Authorization", "Bearer "+m.token)
	eventually(t, "the change and its undo on the page", func() bool {
		resp, err := local.Do(req)
		if err != nil {
			return false
		}
		defer resp.Body.Close()
		var v struct {
			Actions []struct{ Intact bool }
		}
		return json.NewDecoder(resp.Body).Decode(&v) == nil && len(v.Actions) == 2 && v.Actions[0].Intact && v.Actions[1].Intact
	})
	open := lineOf("PreToolUse")
	if out := esme("off"); !strings.Contains(out, "esme is off") || !free(m.cfg.Port) {
		t.Errorf("esme off: %s", out)
	}
	// Клиент, открытый до этого, помнит строку хука: службы она не поднимает.
	call(open, "PreToolUse", "t2")
	for range 10 {
		if time.Sleep(50 * time.Millisecond); !free(m.cfg.Port) {
			t.Fatal("a hook of an open client has started the journal again")
		}
	}
	if _, err := os.Stat(filepath.Join(home, ".codex", "hooks.json")); !os.IsNotExist(err) {
		t.Errorf("the hooks of Codex stay: %v", err)
	}
	if log, _ := os.ReadFile(m.path("esme.log")); strings.Contains(string(log), "level=ERROR") || strings.Contains(string(log), "level=WARN") {
		t.Errorf("the program's own log:\n%s", log)
	}
}
