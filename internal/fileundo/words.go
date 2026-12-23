package fileundo

// Что может задеть команда: папка проекта — целиком, а вне её — пути, которые
// названы в самой команде. Разбор — не оболочка: переменные, подстановки и
// скрипты он не раскрывает, и о файле, до которого команда дошла так, хранилище
// не знает.

import (
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
)

// maxNamed — путей из одной команды не больше: шаблон называет их сотнями.
const maxNamed = 1000

// rootOf — папка проекта вызова: репозиторий git, в котором он идёт, а без него
// — сама папка. why — почему она целиком не сохраняется.
func (s *Store) rootOf(cwd string) (root, why string) {
	cwd = filepath.Clean(cwd)
	if !filepath.IsAbs(cwd) {
		return "", "the program did not say in which folder it works"
	}
	root = cwd
	for d := cwd; d != s.home; d = filepath.Dir(d) {
		if _, err := os.Lstat(filepath.Join(d, ".git")); err == nil {
			root = d
			break
		}
		if filepath.Dir(d) == d {
			break
		}
	}
	switch {
	case filepath.Dir(root) == root:
		return root, "a whole disk is not copied"
	case within(root, s.home):
		return root, "the whole home folder is not copied"
	case system(root) && !system(filepath.Dir(root)), kernel(root):
		return root, "a folder of the system is not copied"
	}
	return root, ""
}

// kernel — не файлы диска, а окна в ядро: читать их нечего.
func kernel(p string) bool {
	return runtime.GOOS == "linux" && (within("/proc", p) || within("/sys", p) || within("/dev", p))
}

// startsIn — папка, в которой команда начинает работать: «cd ../other && make»
// работает не там, где сам агент, и снимать надо её проект.
func (s *Store) startsIn(command, cwd string) string {
	ws := words(command)
	if len(ws) < 3 || !isCd(ws[0].text) || ws[1].end || !ws[2].end {
		return cwd
	}
	p, glob := s.expand(ws[1].text)
	if p == "" || glob {
		return cwd
	}
	p = absIn(cwd, p)
	if fi, err := os.Stat(p); err != nil || !fi.IsDir() {
		return cwd
	}
	return p
}

func isCd(program string) bool {
	return program == "cd" || program == "pushd" || program == "Set-Location"
}

// within — путь p лежит в папке dir (или это она сама).
func within(dir, p string) bool {
	if dir == p {
		return true
	}
	if !strings.HasSuffix(dir, string(filepath.Separator)) {
		dir += string(filepath.Separator)
	}
	return strings.HasPrefix(p, dir)
}

// systemDirs — папки системы: команды называют их на каждом шагу, а правят
// редко. Отдельный файл в них (/etc/hosts) сохраняется, и проект, который в них
// лежит (/var/www/site, /opt/app), — тоже.
var systemDirs = map[string][]string{
	"windows": {`C:\Windows`, `C:\Program Files`, `C:\Program Files (x86)`, `C:\ProgramData`},
	"darwin":  {"/Applications", "/Library", "/System", "/bin", "/dev", "/etc", "/opt", "/private/etc", "/private/var/db", "/sbin", "/usr", "/var/db"},
	"":        {"/bin", "/boot", "/dev", "/etc", "/lib", "/lib32", "/lib64", "/nix", "/opt", "/proc", "/run", "/sbin", "/snap", "/sys", "/usr", "/var"},
}

func system(p string) bool {
	dirs, ok := systemDirs[runtime.GOOS]
	if !ok {
		dirs = systemDirs[""]
	}
	return slices.ContainsFunc(dirs, func(d string) bool {
		if runtime.GOOS == "windows" {
			return within(strings.ToLower(d), strings.ToLower(p))
		}
		return within(d, p)
	})
}

// absIn — путь p от папки cwd.
func absIn(cwd, p string) string {
	if filepath.IsAbs(p) {
		return filepath.Clean(p)
	}
	return filepath.Join(cwd, p)
}

// namedIn — пути, названные в команде, которые сейчас есть. bare — и слова без
// разделителя: файлы самой папки cwd, когда она целиком не сохраняется. Путь
// внутри другого названного не повторяется.
func (s *Store) namedIn(command, cwd string, bare bool) []string {
	var out []string
	add := func(p string) {
		if p == s.home || within(p, s.home) || filepath.Dir(p) == p || within(s.dir, p) {
			return // домашняя папка целиком, корень, само хранилище
		}
		fi, err := os.Lstat(p)
		if err != nil || fi.IsDir() && system(p) || !fi.IsDir() && !fi.Mode().IsRegular() && fi.Mode()&os.ModeSymlink == 0 {
			return
		}
		out = append(out, p)
	}
	at, moved := cwd, false
	first := true // слово — имя программы
	cd := false
	for _, w := range words(command) {
		if w.end {
			first, cd = true, false
			continue
		}
		if first {
			first, cd = false, isCd(w.text)
			if !strings.ContainsAny(w.text, `/\`) {
				continue // программа из PATH; путь — может быть и скрипт рядом
			}
		}
		for _, t := range w.paths() {
			p, glob := s.expand(t)
			if p == "" || !filepath.IsAbs(p) && !bare && !moved && !strings.ContainsAny(p, `/\`) && p != ".." {
				continue
			}
			p = absIn(at, p)
			switch {
			case cd: // дальше пути — от этой папки, и команда работает в ней
				at, moved, cd = p, true, false
				if !within(p, cwd) { // папка над проектом — не вся: в ней и он
					add(p)
				}
			case glob:
				found, _ := filepath.Glob(p)
				for _, f := range found[:min(len(found), maxNamed)] {
					add(f)
				}
			default:
				add(p)
			}
		}
	}
	slices.Sort(out)
	out = slices.Compact(out)
	var top []string
	for _, p := range out {
		if len(top) == 0 || !slices.ContainsFunc(top, func(d string) bool { return within(d, p) }) {
			top = append(top, p)
		}
	}
	if len(top) > maxNamed {
		top = top[:maxNamed]
	}
	return top
}

// expand — путь из слова: домашняя папка вместо ~ и $HOME. glob — в нём шаблон.
// До первой подстановки, которой здесь не раскрыть, — папка, где она стоит. "" —
// пути нет.
func (s *Store) expand(t string) (p string, glob bool) {
	for _, h := range []string{"~", "$HOME", "${HOME}", "$env:USERPROFILE", "%USERPROFILE%"} {
		if t == h {
			return s.home, false
		}
		if rest, ok := strings.CutPrefix(t, h); ok && (rest[0] == '/' || rest[0] == '\\') {
			t = s.home + rest
			break
		}
	}
	if i := strings.IndexAny(t, "{$`%"); i >= 0 {
		j := strings.LastIndexAny(t[:i], `/\`)
		if j < 0 {
			if t[i] != '{' {
				return "", false // начинается с подстановки
			}
			t = "." // {a,b}.txt — где-то здесь
		} else {
			t = t[:max(j, 1)]
		}
	}
	if runtime.GOOS == "windows" {
		// Git Bash: /c/Users/… — диск C.
		if len(t) >= 2 && t[0] == '/' && (len(t) == 2 || t[2] == '/') && (t[1]|0x20 >= 'a' && t[1]|0x20 <= 'z') {
			t = strings.ToUpper(t[1:2]) + ":" + t[2:]
			if len(t) == 2 {
				t += `\`
			}
		}
	} else if strings.ContainsRune(t, 0) {
		return "", false
	}
	return filepath.FromSlash(t), strings.ContainsAny(t, "*?[")
}

// word — слово команды; end — конец простой команды (; | && и перевод строки).
type word struct {
	text string
	end  bool
}

// paths — где в слове может быть путь: само слово и то, что после «=»
// (--output=…, OUT=…).
func (w word) paths() []string {
	if w.text == "" || w.text == "-" {
		return nil
	}
	if i := strings.IndexByte(w.text, '='); i > 0 {
		out := []string{w.text[i+1:]}
		if w.text[0] != '-' && strings.ContainsAny(w.text[:i], `/\`) {
			out = append(out, w.text) // «=» внутри имени файла
		}
		return slices.DeleteFunc(out, func(s string) bool { return s == "" })
	}
	if w.text[0] == '-' {
		return nil
	}
	return []string{w.text}
}

// words — слова команды оболочки: кавычки сняты, перенаправления отделены.
func words(command string) []word {
	var out []word
	var b strings.Builder
	in := false // слово начато (и пустое в кавычках — слово)
	flush := func() {
		if in {
			out = append(out, word{text: b.String()})
			b.Reset()
			in = false
		}
	}
	end := func() {
		flush()
		if len(out) > 0 && !out[len(out)-1].end {
			out = append(out, word{end: true})
		}
	}
	var quote rune
	rs := []rune(command)
	for i := 0; i < len(rs); i++ {
		r := rs[i]
		switch {
		case quote == '\'':
			if r == quote {
				quote = 0
			} else {
				b.WriteRune(r)
			}
		case quote == '"':
			switch {
			case r == quote:
				quote = 0
			case r == '\\' && i+1 < len(rs) && strings.ContainsRune("\\\"$`", rs[i+1]) && runtime.GOOS != "windows":
				i++
				b.WriteRune(rs[i])
			default:
				b.WriteRune(r)
			}
		case r == '\'' || r == '"':
			quote, in = r, true
		case r == '\\' && runtime.GOOS != "windows" && i+1 < len(rs):
			i++
			if rs[i] != '\n' { // перенос строки команды — не знак
				b.WriteRune(rs[i])
				in = true
			}
		case r == ';' || r == '|' || r == '\n' || r == '(' || r == ')' || r == '`':
			end()
		case r == '&':
			// «&>файл» и «2>&1» — перенаправления, прочее — конец команды.
			if i+1 < len(rs) && rs[i+1] == '>' || i > 0 && rs[i-1] == '>' {
				flush()
			} else {
				end()
			}
		case r == '>' || r == '<' || r == ' ' || r == '\t' || r == '\r':
			flush()
		case r == '#' && !in && (len(out) == 0 || out[len(out)-1].end || i > 0 && (rs[i-1] == ' ' || rs[i-1] == '\t')):
			for i+1 < len(rs) && rs[i+1] != '\n' {
				i++ // комментарий
			}
		default:
			b.WriteRune(r)
			in = true
		}
	}
	end()
	return out
}

// reading — программы, которые файлов не меняют, что им ни скажи.
var reading = map[string]bool{
	"cat": true, "ls": true, "dir": true, "head": true, "tail": true, "grep": true, "egrep": true, "fgrep": true, "wc": true, "stat": true, "file": true,
	"du": true, "df": true, "pwd": true, "which": true, "whoami": true, "id": true, "uname": true, "hostname": true, "ps": true, "cut": true, "tr": true,
	"nl": true, "basename": true, "dirname": true, "realpath": true, "readlink": true, "echo": true, "printf": true, "true": true, "false": true,
	"cd": true, "sleep": true, "test": true, "[": true, "diff": true, "cmp": true, "md5sum": true, "sha256sum": true, "jq": true,
}

// readingGit — команды git, которые ничего не меняют (без --output).
var readingGit = map[string]bool{"status": true, "log": true, "diff": true, "show": true, "rev-parse": true, "ls-files": true, "blame": true, "grep": true, "describe": true}

var writes = regexp.MustCompile("[>`]|\\$\\(|<\\(|--output")

// readOnly — команда только читает: снимать ради неё нечего. Сомнение — в пользу
// снимка.
func readOnly(command string) bool {
	if writes.MatchString(command) {
		return false
	}
	first, git, some := true, false, false
	for _, w := range words(command) {
		switch {
		case w.end:
			if git {
				return false // «git» без команды или с ключами перед ней
			}
			first = true
		case first:
			first, some = false, true
			if git = w.text == "git"; !git && !reading[w.text] {
				return false
			}
		case git:
			if !readingGit[w.text] {
				return false
			}
			git = false
		}
	}
	return some
}
