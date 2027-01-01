package setlog

// ЗАПИСКА О ТОМ, КТО ПОМЕНЯЛ ФАЙЛ. Команда, которая пишет список сотрудников или правила,
// дописывает строку в файл рядом (<файл>.by): отпечаток того, что было и что стало, кто её
// запустил и чем. Шлюз находит записки между прежним отпечатком и нынешним и называет их в
// квитанции. Правка руками записки не оставляет, и отпечатки не сходятся — это и видно.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/user"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// By — кто и чем поменял файл, по слову команды.
type By struct {
	Name string    `json:"name"`
	With string    `json:"with,omitempty"`
	Time time.Time `json:"time"`
}

// note — строка файла записок.
type note struct {
	By
	Was string `json:"was,omitempty"` // пусто — команда не знает, каким файл был
	Now string `json:"now"`
}

// maxNotes — сколько последних записок держит файл: шлюз читает их за секунды.
const maxNotes = 50

// maxWord — предел имени и команды в записке.
const maxWord = 200

// notesPath — где записки о файле path.
func notesPath(path string) string { return path + ".by" }

// clock — часы записок; тесты ставят свои.
var clock = time.Now

// Note оставляет записку: файл path, в котором было was (nil — неизвестно), стал now, сделал
// это тот, кто запустил команду with. Права у записок те же, что у самого файла: читает их
// тот же шлюз. Звать до записи файла или сразу после неё.
func Note(path string, was, now []byte, with string) error {
	n := note{By: By{Name: clean(runner()), With: clean(with), Time: clock().UTC()}, Now: sumOf(now)}
	if was != nil {
		n.Was = sumOf(was)
	}
	line, err := json.Marshal(n)
	if err != nil {
		return err
	}
	at := notesPath(path)
	f, err := os.OpenFile(at, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	old, err := readAll(f)
	if err == nil {
		lines := append(bytes.Split(bytes.TrimSpace(old), []byte("\n")), line)
		if len(bytes.TrimSpace(old)) == 0 {
			lines = [][]byte{line}
		}
		lines = lines[max(0, len(lines)-maxNotes):]
		out := append(bytes.Join(lines, []byte("\n")), '\n')
		// На месте, а не заменой: под Windows права файлу даёт установщик, и новый их
		// потерял бы.
		if _, err = f.WriteAt(out, 0); err == nil {
			err = f.Truncate(int64(len(out)))
		}
	}
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		return fmt.Errorf("%s: %w", at, err)
	}
	return like(at, path)
}

func readAll(f *os.File) ([]byte, error) {
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if fi.Size() > maxFile {
		return nil, nil // не записки: начать заново
	}
	b := make([]byte, fi.Size())
	n, err := f.ReadAt(b, 0)
	if err != nil && n < len(b) {
		return nil, err
	}
	return b, nil
}

// authors — кто поменял файл path, который шлюз записал с отпечатком was в миг since, а теперь
// видит с отпечатком now: записки по порядку. hand — правил его и тот, кто записки не оставил:
// отпечатки записок не складываются в дорогу от was до now. err — записки есть, а прочесть их
// нельзя: кто правил, неизвестно.
func authors(path, was, now string, since time.Time) (by []By, hand bool, err error) {
	raw, err := os.ReadFile(notesPath(path))
	if errors.Is(err, os.ErrNotExist) {
		return nil, true, nil
	}
	if err != nil {
		return nil, true, err
	}
	var notes []note
	for line := range bytes.Lines(raw) {
		var n note
		if json.Unmarshal(line, &n) == nil && n.Now != "" {
			notes = append(notes, n)
		}
	}
	from := len(notes)
	for from > 0 && notes[from-1].Now != was && notes[from-1].Time.After(since) {
		from--
	}
	at := was
	for _, n := range notes[from:] {
		hand = hand || n.Was != "" && n.Was != at
		by = append(by, By{Name: clean(n.Name), With: clean(n.With), Time: n.Time})
		at = n.Now
	}
	return by, hand || at != now, nil
}

// runner — кто запустил команду: тот, кто позвал её через sudo, или пользователь системы.
func runner() string {
	if s := os.Getenv("SUDO_USER"); s != "" && s != "root" {
		return s
	}
	if u, err := user.Current(); err == nil {
		return u.Username
	}
	return "unknown"
}

// clean — слово записки одной строкой: записку может поправить и тот, кто не должен.
func clean(s string) string {
	s = strings.Map(func(r rune) rune {
		if r == utf8.RuneError || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.IsSpace(r) && r != ' ' {
			return ' '
		}
		return r
	}, s)
	for len(s) > maxWord {
		_, n := utf8.DecodeLastRuneInString(s)
		s = s[:len(s)-n]
	}
	return strings.TrimSpace(s)
}
