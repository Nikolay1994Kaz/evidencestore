package main

// esme undo — что агенты сделали с файлами и возврат. Без номера — список, с
// номером — сначала план, и только на согласие — дело: файл, который после
// команды изменил кто-то ещё, остаётся, пока не сказано -force.

import (
	"bufio"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Nikolay1994Kaz/evidencestore/internal/clientsetup"
	"github.com/Nikolay1994Kaz/evidencestore/internal/fileundo"
)

// settleAfter — вызов моложе этого, о конце которого не сказано, может ещё идти.
const settleAfter = 10 * time.Second

func cmdUndo(args []string, e env) error {
	var yes, force, created, all bool
	var last int
	words, err := flags("undo", &e, args, func(f *flag.FlagSet) {
		f.BoolVar(&yes, "yes", false, "take the change back without asking")
		f.BoolVar(&force, "force", false, "bring back the files that somebody changed since, too: what is there now is kept as another change")
		f.BoolVar(&created, "created", false, "remove the files the change created")
		f.BoolVar(&all, "all", false, "list every change: also those that only created files or touched .git, and what was changed between the commands, by you or in the background")
		f.IntVar(&last, "n", 20, "how many changes to list")
	})
	if err != nil {
		return err
	}
	m, err := load(e.dir)
	if err != nil {
		return err
	}
	s, err := m.store(e.home)
	if err != nil {
		return err
	}
	if err := s.Settle(settleAfter); err != nil {
		fmt.Fprintln(e.stderr, "esme: some calls without an end were not looked at:", err)
	}
	if len(words) == 0 {
		return m.listChanges(s, e, all, last)
	}
	n, err := strconv.Atoi(words[0])
	if err != nil || n < 1 || len(words) > 1 {
		return fmt.Errorf("%w: esme undo takes one number, of a change on its list", errUsage)
	}
	o := fileundo.Options{Force: force, Created: created}
	c, steps, err := s.Plan(n, o)
	if err != nil {
		return err
	}
	fmt.Fprintf(e.stdout, "Change %d, %s, %s in %s:\n  %s\n", c.N, when(c.Began, e.now()), who(c), c.Cwd, what(c, 300))
	todo := tell(e.stdout, c, steps)
	if todo == 0 {
		return nil
	}
	if !yes {
		if !e.ask {
			return fmt.Errorf("nothing is changed yet: run it again with -yes")
		}
		fmt.Fprintf(e.stdout, "Go ahead? [y/N] ")
		answer, _ := bufio.NewReader(e.stdin).ReadString('\n')
		if !slices.Contains([]string{"y", "yes", "д", "да"}, strings.ToLower(strings.TrimSpace(answer))) {
			fmt.Fprintln(e.stdout, "Nothing is changed.")
			return nil
		}
	}
	steps, undo, err := s.Apply(n, o)
	if steps == nil {
		return err
	}
	done, failed := 0, 0
	for _, st := range steps {
		switch st.Do {
		case fileundo.Back, fileundo.Remove:
			if !st.IsDir() {
				done++
			}
		case fileundo.Failed:
			failed++
			fmt.Fprintf(e.stderr, "esme: %s: %s\n", name(&st, c), st.Why)
		}
	}
	switch {
	case undo != nil:
		fmt.Fprintf(e.stdout, "Done: %s. `esme undo %d` takes this back.\n", files(done), undo.N)
	case done > 0:
		fmt.Fprintf(e.stdout, "Done: %s.\n", files(done))
	}
	switch {
	case failed > 0:
		return fmt.Errorf("%s did not come back", files(failed))
	case err != nil:
		return fmt.Errorf("the files are back, but it was not written down in full: %w", err)
	}
	return nil
}

func files(n int) string { return count(n, "file") }

// name — файл для человека: от папки команды, а вне её — целиком.
func name(st *fileundo.Step, c *fileundo.Change) string {
	full := filepath.Join(st.Root, filepath.FromSlash(st.Path))
	if rel, err := filepath.Rel(c.Cwd, full); err == nil && filepath.IsLocal(rel) {
		return printable(rel)
	}
	return printable(full)
}

// printable — имя файла и команда — чужие слова: управляющие знаки терминал
// исполнил бы.
func printable(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\n':
			b.WriteString("⏎ ")
		case r == '\t':
			b.WriteByte(' ')
		case r < ' ' || r >= 0x7f && r < 0xa0 || r == utf8.RuneError || r >= 0x202a && r <= 0x202e || r >= 0x2066 && r <= 0x2069 || r == 0x200e || r == 0x200f:
			fmt.Fprintf(&b, "\\u%04x", r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// tell печатает план: что вернётся, что останется и почему; todo — сколько
// файлов изменится.
func tell(w io.Writer, c *fileundo.Change, steps []fileundo.Step) (todo int) {
	const most = 40
	part := func(title string, do ...string) int {
		n, git := 0, 0
		for i := range steps {
			st := &steps[i]
			if !slices.Contains(do, st.Do) || st.IsDir() && st.Do != fileundo.NoCopy {
				continue
			}
			if strings.HasPrefix(st.Path, ".git/") || strings.Contains(st.Path, "/.git/") {
				git++
				continue
			}
			if n++; n == 1 {
				fmt.Fprintln(w, title)
			}
			if n > most {
				continue
			}
			line := "  " + name(st, c)
			if b := st.Before; b != nil && st.Do == fileundo.Back {
				switch b.Kind {
				case fileundo.File:
					line += "  " + size(b.Size)
				case fileundo.Dir:
					line += "  a folder again, instead of the file"
				}
			}
			if st.Why != "" {
				line += ": " + st.Why
			}
			fmt.Fprintln(w, line)
		}
		if n > most {
			fmt.Fprintf(w, "  … and %d more\n", n-most)
		}
		if git > 0 {
			if n == 0 {
				fmt.Fprintln(w, title)
			}
			fmt.Fprintf(w, "  %s of the git repository (.git)\n", files(git))
		}
		return n + git
	}
	back := part("Comes back as it was:", fileundo.Back)
	gone := part("Is removed (the change created it):", fileundo.Remove)
	part("Stays as it is now:", fileundo.Moved)
	part("Cannot come back, there is no copy:", fileundo.NoCopy)
	left := part("Stays (the change created it; -created removes it):", fileundo.Left)
	if c.Partial != "" {
		fmt.Fprintf(w, "The folder is not copied as a whole (%s): what else the command did in it is not known.\n", c.Partial)
	}
	if back+gone == 0 {
		if left == 0 {
			fmt.Fprintln(w, "There is nothing to take back: the files are as they were before it.")
		} else {
			fmt.Fprintln(w, "There is nothing to bring back.")
		}
		// Папки: вернуть могут и одни только их.
		for i := range steps {
			if steps[i].Do == fileundo.Back && steps[i].IsDir() {
				return 1
			}
		}
	}
	return back + gone
}

// listChanges печатает список изменений, новые первыми.
func (m *me) listChanges(s *fileundo.Store, e env, all bool, last int) error {
	list, err := s.Changes(0)
	if err != nil {
		return err
	}
	undone := map[int]int{} // изменение → откат, который в силе
	for _, c := range list {
		if c.Undoes != 0 && undone[c.N] == 0 {
			undone[c.Undoes] = c.N
		}
	}
	shown, hidden := 0, 0
	for _, c := range list {
		d, mod, cr, git := c.Counts()
		if !all && (c.Outside || d+mod == 0 && c.Undoes == 0) {
			hidden++
			continue
		}
		if shown == last {
			fmt.Fprintf(e.stdout, "… older ones: esme undo -n %d\n", last*5)
			break
		}
		if shown++; shown == 1 {
			fmt.Fprintln(e.stdout, "What was done to files, the newest first. `esme undo N` shows what of change N comes back, and asks.")
			fmt.Fprintln(e.stdout)
		}
		var counts []string
		for _, x := range []struct {
			sign string
			n    int
		}{{"-", d}, {"~", mod}, {"+", cr}} {
			if x.n > 0 {
				counts = append(counts, fmt.Sprintf("%s%d", x.sign, x.n))
			}
		}
		if d+mod+cr == 0 && git > 0 {
			counts = append(counts, ".git")
		}
		note := ""
		if by := undone[c.N]; by != 0 {
			note = fmt.Sprintf("  (taken back by %d)", by)
		} else if c.Unfinished {
			note = "  (its end is not known)"
		}
		fmt.Fprintf(e.stdout, "%5d  %-13s %-12s %-10s %s%s\n", c.N, when(c.Began, e.now()), who(c), strings.Join(counts, " "), what(c, 70), note)
		fmt.Fprintf(e.stdout, "%5s  %s\n", "", strings.Join(sample(c, 4), ", "))
	}
	if shown == 0 {
		if hidden > 0 {
			fmt.Fprintln(e.stdout, "The agents have deleted and changed nothing so far (-all lists the rest).")
		} else {
			fmt.Fprintln(e.stdout, "The agents have done nothing to files since esme is on.")
		}
	}
	return nil
}

// sample — несколько файлов изменения: сначала стёртые и изменённые.
func sample(c *fileundo.Change, most int) []string {
	var out []string
	more := 0
	for _, op := range []string{fileundo.Deleted, fileundo.Modified, fileundo.Created} {
		for _, g := range c.Groups {
			for _, f := range g.Files {
				st := fileundo.Step{Root: g.Root, FileChange: f}
				if f.Op != op || f.IsDir() {
					continue
				}
				if len(out) == most {
					more++
					continue
				}
				out = append(out, name(&st, c))
			}
		}
	}
	if more > 0 {
		out = append(out, fmt.Sprintf("%d more", more))
	}
	return out
}

// who — кто это сделал.
func who(c *fileundo.Change) string {
	switch {
	case c.Undoes != 0:
		return "you"
	case c.Outside:
		return "between"
	case c.Client == clientsetup.ClaudeCode:
		return "Claude Code"
	case c.Client == clientsetup.Codex:
		return "Codex"
	}
	return "an agent"
}

// what — что было сделано, одной строкой не длиннее n знаков.
func what(c *fileundo.Change, n int) string {
	text := ""
	switch {
	case c.Undoes != 0:
		text = fmt.Sprintf("took change %d back", c.Undoes)
	case c.Outside:
		text = "changed between the commands, by you or in the background"
	case c.Command != "":
		text = printable(strings.TrimSpace(c.Command))
	default:
		text = "edited with " + printable(c.Tool)
	}
	if rs := []rune(text); len(rs) > n {
		text = string(rs[:n-1]) + "…"
	}
	return text
}

// when — время коротко: сегодня — часы, раньше — и день.
func when(t, now time.Time) string {
	t, now = t.Local(), now.Local()
	if t.Year() == now.Year() && t.YearDay() == now.YearDay() {
		return "today " + t.Format("15:04")
	}
	if t.Year() == now.Year() {
		return t.Format("02 Jan 15:04")
	}
	return t.Format("2006-01-02")
}
