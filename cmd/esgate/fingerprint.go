package main

// esgate fingerprint — файл отпечатков списков и шаблонов компании для
// проверки личного (DECISIONS, п. 122): значения из CSV (выгрузка 1С, таблица
// Excel) или из текста по одному в строке и тексты шаблонов — в хэши с солью
// файла (internal/fingerprint). Самих значений в файле нет.

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/Nikolay1994Kaz/evidencestore/internal/fingerprint"
)

const fingerprintUsage = `esgate fingerprint — fingerprints of the company's lists and templates, for the private check

  esgate fingerprint -values customers.csv [-column NAME]... [-values contracts.txt] [-template tkp.txt] -out fingerprints.json

-values: a CSV as Excel or 1C saves it (UTF-8, UTF-16 or Windows-1251; a
comma, a semicolon or a tab between cells), where every cell is a value, or,
with -column, every cell of the columns with those headings in the first line
(-column may be given several times, and goes for every CSV); a .txt file
holds one value a line. A value is a name or a number of 1 to 12
words: "Romashka LLP", "Contract No. 45/2024-K", a BIN. A value with a legal
form as its first or last word (LLP, LLC, ТОО, ООО, ИП…) is found without it
too; a value of one word with letters is found where it is written with a
capital letter. Values shorter than 4 letters and numbers shorter than 6
digits are not taken: they would be found in any text.

-template: a text file of a template (a commercial offer, a price list),
UTF-8 or Windows-1251. A request is found to hold it when it has enough of the
template's runs of 8 words.

The file holds salted hashes, not the values; whoever has it can check a
guess, so keep it as closed as the gateway's settings. In gate.json:

  "private": {"fingerprints": "fingerprints.json"}

The gateway reads the file when it starts: restart it after a new one.

`

// many — параметр, который можно назвать несколько раз.
type many []string

func (m *many) String() string     { return strings.Join(*m, ",") }
func (m *many) Set(v string) error { *m = append(*m, v); return nil }

func fingerprintCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("esgate fingerprint", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, fingerprintUsage); fs.PrintDefaults() }
	var values, templates many
	fs.Var(&values, "values", "a CSV or a .txt of values (names, numbers); may be given several times")
	var columns many
	fs.Var(&columns, "column", "with -values of a CSV: only the cells of the column with this heading in the first line; may be given several times")
	fs.Var(&templates, "template", "a text file of a template; may be given several times")
	out := fs.String("out", "", "the file to write (replaced if it is there)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 || *out == "" || len(values)+len(templates) == 0 {
		fmt.Fprintln(stderr, "esgate fingerprint: -out and at least one -values or -template (esgate fingerprint -h)")
		return 2
	}
	if err := fingerprintRun(values, columns, templates, *out, stdout); err != nil {
		fmt.Fprintln(stderr, "esgate fingerprint:", err)
		return 1
	}
	return 0
}

func fingerprintRun(values, columns, templates []string, out string, stdout io.Writer) error {
	b, err := fingerprint.NewBuilder()
	if err != nil {
		return err
	}
	for _, path := range values {
		cells, err := valueCells(path, columns)
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		taken, skipped := 0, []string{}
		for _, c := range cells {
			if strings.TrimSpace(c.text) == "" {
				continue
			}
			if why := b.AddValue(c.text); why != "" {
				skipped = append(skipped, fmt.Sprintf("line %d %q: %s", c.line, c.text, why))
				continue
			}
			taken++
		}
		fmt.Fprintf(stdout, "%s: %d values", path, taken)
		if len(skipped) > 0 {
			fmt.Fprintf(stdout, ", %d not taken", len(skipped))
			for i, s := range skipped {
				if i == 5 {
					fmt.Fprintf(stdout, "\n  … and %d more", len(skipped)-i)
					break
				}
				fmt.Fprintf(stdout, "\n  %s", s)
			}
		}
		fmt.Fprintln(stdout)
	}
	for _, path := range templates {
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if len(raw) > peopleMax {
			return fmt.Errorf("%s: larger than %d MiB", path, peopleMax>>20)
		}
		text, _, err := csvText(raw)
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		pieces, need, err := b.AddDocument(filepath.Base(path), text)
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "%s: %d runs of %d words; a request holds the template with %d of them\n", path, pieces, fingerprint.Shingle, need)
	}
	data, err := b.Marshal()
	if err != nil {
		return err
	}
	if err := writeReplace(out, data, 0o640); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "wrote %s: %d hashes of values (a name with a legal form counts with and without it), %s; no value is in it as text\n", out, b.Values(), count(len(templates), "template"))
	return nil
}

type cell struct {
	text string
	line int
}

// valueCells — значения файла: строки .txt или ячейки CSV (с columns — только
// этих колонок, первая строка — заголовки).
func valueCells(path string, columns []string) ([]cell, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if strings.EqualFold(filepath.Ext(path), ".txt") {
		if len(columns) > 0 {
			return nil, errors.New("-column goes with a CSV; a .txt holds one value a line")
		}
		if len(raw) > peopleMax {
			return nil, fmt.Errorf("larger than %d MiB", peopleMax>>20)
		}
		text, _, err := csvText(raw)
		if err != nil {
			return nil, err
		}
		var out []cell
		for i, l := range strings.Split(text, "\n") {
			out = append(out, cell{strings.TrimSpace(l), i + 1})
		}
		return out, nil
	}
	sheet, err := readPeople(raw)
	if err != nil {
		return nil, err
	}
	var out []cell
	rows, lines := sheet.rows, sheet.lines
	cols := map[int]bool{}
	if len(columns) > 0 {
		if len(rows) == 0 {
			return nil, errors.New("empty")
		}
		for _, column := range columns {
			found := false
			for i, h := range rows[0] {
				if strings.EqualFold(strings.TrimSpace(h), strings.TrimSpace(column)) {
					cols[i], found = true, true
				}
			}
			if !found {
				return nil, fmt.Errorf("no column %q in the first line (%s)", column, strings.Join(rows[0], ", "))
			}
		}
		rows, lines = rows[1:], lines[1:]
	}
	for i, r := range rows {
		for j, c := range r {
			if len(cols) > 0 && !cols[j] {
				continue
			}
			out = append(out, cell{strings.TrimSpace(c), lines[i]})
		}
	}
	return out, nil
}

// writeReplace пишет файл целиком: рядом и переименованием на место.
func writeReplace(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	_, err = tmp.Write(data)
	if err == nil {
		err = tmp.Chmod(mode)
	}
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(name, path)
	}
	if err != nil {
		os.Remove(name)
	}
	return err
}
