package llmgate

// ЧТЕНИЕ СВОИХ КВИТАНЦИЙ ПРИ ЗАПУСКЕ (DECISIONS, п. 153). Счёт пределов (rules.go) и
// номера задач (ticket.go) шлюз держит в памяти, а после перезапуска берёт из квитанций:
// в большой день это десятки тысяч строк, и пока они не прочитаны, никому не отвечено.
// Дорог здесь разбор квитанции — строго, со всей её проверкой: он в сотни раз дольше, чем
// найти в строке слово. Поэтому строка без нужных слов отбрасывается неразобранной, а
// остальные разбирают все ядра разом. Кто берёт разобранное, видит то же и в том же
// порядке, что при чтении строка за строкой.

import (
	"bytes"
	"errors"
	"os"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
)

// restoreBatch — сколько байт строк держится в памяти и разбирается разом; тест ставит
// и по одной строке.
var restoreBatch = 1 << 20

// restoreLines отдаёт take, что parse достал из строк файла квитанций path, начиная с
// байта from: из тех, где есть хоть одно из words. ok == false — в строке ничего нужного.
// parse зовётся сразу из нескольких горутин, take — из одной, по порядку строк. Файла
// нет — это не отказ: квитанций ещё нет, или повёрнутый файл уже удалён.
func restoreLines[T any](path string, from int64, words [][]byte, parse func(line []byte) (v T, ok bool), take func(T)) error {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	var lines [][]byte
	held := 0
	parseHeld := func() {
		type parsed struct {
			v  T
			ok bool
		}
		out := make([]parsed, len(lines))
		var next atomic.Int64
		var wg sync.WaitGroup
		for range min(runtime.GOMAXPROCS(0), len(lines)) {
			wg.Go(func() {
				for i := next.Add(1) - 1; i < int64(len(lines)); i = next.Add(1) - 1 {
					out[i].v, out[i].ok = parse(lines[i])
				}
			})
		}
		wg.Wait()
		for _, p := range out {
			if p.ok {
				take(p.v)
			}
		}
		lines, held = lines[:0], 0
	}
	// Слишком длинная строка приходит пустой: слов в ней нет.
	_, err = gateway.ReadLines(f, min(from, fi.Size()), fi.Size(), func(line []byte, _ int64, _ bool) {
		if !slices.ContainsFunc(words, func(w []byte) bool { return bytes.Contains(line, w) }) {
			return
		}
		lines, held = append(lines, bytes.Clone(line)), held+len(line)
		if held >= restoreBatch {
			parseHeld()
		}
	})
	parseHeld()
	return err
}
