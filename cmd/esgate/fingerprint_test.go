package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Nikolay1994Kaz/evidencestore/internal/llmgate"
)

// cp1251 — русский текст в Windows-1251, как его сохраняет Excel.
func cp1251(s string) []byte {
	var out []byte
	for _, r := range s {
		switch {
		case r < 0x80:
			out = append(out, byte(r))
		case r >= 'А' && r <= 'я':
			out = append(out, byte(0xC0+r-'А'))
		case r == '«':
			out = append(out, 0xAB)
		case r == '»':
			out = append(out, 0xBB)
		default:
			out = append(out, '?')
		}
	}
	return out
}

// ⭐ Выгрузка клиентов из 1С (Windows-1251, точка с запятой) и шаблон ТКП —
// в файл отпечатков, в котором нет ни одного имени; шлюз с ним находит
// клиента и БИН в запросе, -check называет файл.
func TestFingerprint(t *testing.T) {
	dir, path := checkBench(t, func(body string) string {
		return strings.Replace(body, `"listen"`, `"routes": [{"path": "/anthropic", "api": "anthropic", "upstream": "https://api.anthropic.com", "private": "http://127.0.0.1:4000"}], "private": {"fingerprints": "fingerprints.json"}, "listen"`, 1)
	})
	csv := filepath.Join(dir, "customers.csv")
	os.WriteFile(csv, cp1251("Наименование;БИН;Город\nТОО «Ромашка»;040340005678;Алматы\nИП Сидоров;12;Караганда\n"), 0o600)
	tkp := filepath.Join(dir, "tkp.txt")
	os.WriteFile(tkp, []byte("Коммерческое предложение. Настоящим предлагаем поставку оборудования на следующих условиях: цена включает доставку до склада покупателя, монтаж и пусконаладочные работы."), 0o600)
	var out, errb bytes.Buffer
	fp := filepath.Join(dir, "fingerprints.json")
	if code := fingerprintCmd([]string{"-values", csv, "-column", "наименование", "-column", "БИН", "-template", tkp, "-out", fp}, &out, &errb); code != 0 {
		t.Fatalf("exit %d\n%s\n%s", code, out.String(), errb.String())
	}
	raw, err := os.ReadFile(fp)
	if err != nil {
		t.Fatal(err)
	}
	for _, plain := range []string{"омашк", "Сидоров", "040340005678", "Алматы", "предложение"} {
		if strings.Contains(string(raw), plain) {
			t.Fatalf("%q is in the file:\n%s", plain, raw)
		}
	}
	if fi, _ := os.Stat(fp); fi.Mode().Perm()&0o007 != 0 && os.PathSeparator == '/' {
		t.Fatalf("the file is open to all: %v", fi.Mode())
	}
	cfg, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	body := []byte(`{"messages":[{"role":"user","content":"ТКП для ТОО Ромашка на 12 млн, БИН 040340005678; Сидоров в курсе"}]}`)
	found, _, err := llmgate.ScanFindings(*cfg.private, body)
	if err != nil || len(found) != 1 || found[0] != (llmgate.FindCount{Kind: llmgate.FindListed, N: 3}) {
		t.Fatalf("found %v, %v", found, err)
	}
	_, lines, err := check(cfg, path)
	if err != nil || !strings.Contains(strings.Join(lines, "\n"), "private: fingerprints "+fp+": 5 values of the company's lists, 1 template") {
		t.Fatalf("check: %v\n%s", err, strings.Join(lines, "\n"))
	}

	// Без колонки: значения — все ячейки; «12» и короткое — не берутся, и
	// команда это говорит. Строка заголовков — не значения (P-930): иначе
	// «Наименование» с заглавной находилось бы в каждой таблице.
	out.Reset()
	if code := fingerprintCmd([]string{"-values", csv, "-out", fp}, &out, &errb); code != 0 || !strings.Contains(out.String(), `"12": a number shorter than 6 digits`) ||
		!strings.Contains(out.String(), "the first line is headings (Наименование, БИН, Город)") {
		t.Fatalf("exit %d\n%s", code, out.String())
	}
	cfg, err = loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	table := []byte(`{"messages":[{"role":"user","content":"Наименование товара;Город;Цена"}]}`)
	if found, _, err := llmgate.ScanFindings(*cfg.private, table); err != nil || len(found) != 0 {
		t.Fatalf("the headings are values: %v %v", found, err)
	}
	// Первая строка — данные, а не заголовки: берётся.
	plain := filepath.Join(dir, "plain.csv")
	os.WriteFile(plain, []byte("ТОО Компания Альфа;Караганда\nТОО Бета;Алматы\n"), 0o600)
	out.Reset()
	if code := fingerprintCmd([]string{"-values", plain, "-out", fp}, &out, &errb); code != 0 || strings.Contains(out.String(), "headings") || !strings.Contains(out.String(), "4 values") {
		t.Fatalf("a CSV without headings: exit %d\n%s", code, out.String())
	}
	// Файла нет или он чужой — шлюз не запускается.
	os.WriteFile(fp, []byte(`{"format": "x"}`), 0o600)
	if _, err := loadConfig(path); err == nil || !strings.Contains(err.Error(), "private: fingerprints") {
		t.Fatalf("a broken file: %v", err)
	}
	for _, bad := range [][]string{{"-out", fp}, {"-values", csv}, {"-values", filepath.Join(dir, "x.txt"), "-column", "a", "-out", fp}} {
		if code := fingerprintCmd(bad, &out, &errb); code == 0 {
			t.Errorf("%v is taken", bad)
		}
	}
}
