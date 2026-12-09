package llmgate

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/collector/progress"
	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
)

// logLines — журнал шлюза, который читает тест.
type logLines struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *logLines) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

// count — сколько строк журнала содержат s.
func (l *logLines) count(s string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Count(l.buf.String(), s)
}

func (b *bench) logTo() *logLines {
	l := &logLines{}
	b.g.log = slog.New(slog.NewTextHandler(l, nil))
	return l
}

// ask — один запрос через шлюз: две квитанции, запроса и ответа.
func (b *bench) ask() {
	b.t.Helper()
	resp, _ := b.post(msgPath, askBody, askHeaders)
	if resp.StatusCode != http.StatusOK {
		b.t.Fatalf("status %d", resp.StatusCode)
	}
	b.g.Wait()
}

func plainAPI(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	io.WriteString(w, `{"content":[{"type":"text","text":"ok"}],"usage":{"input_tokens":1,"output_tokens":1}}`)
}

// rotatedFiles — повёрнутые файлы квитанций по порядку поворота.
func rotatedFiles(t *testing.T, receipts string) []string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Dir(receipts))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		if isRotated(filepath.Base(receipts), e.Name()) {
			out = append(out, filepath.Join(filepath.Dir(receipts), e.Name()))
		}
	}
	// В одну секунду — «-2», «-3»…: по номеру, а не по строке.
	slices.SortFunc(out, func(a, b string) int {
		if len(a) != len(b) {
			return len(a) - len(b)
		}
		return strings.Compare(a, b)
	})
	return out
}

var rotateAt = time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC)

// ⭐ Шаг 2.4: файл, доросший до предела, шлюз поворачивает сам сразу после
// квитанции. Повёрнутые файлы называются временем поворота (UTC, с номером,
// если в ту же секунду не первый), каждый кончается целой квитанцией, и
// цепочка по ним — одна, без поломок.
func TestGatewayRotatesItsReceiptsFile(t *testing.T) {
	b := newBench(t, plainAPI, func(c *Config) {
		c.RotateBytes = 1 // после каждой квитанции
		c.Now = func() time.Time { return rotateAt }
	})
	l := b.logTo()
	b.ask()
	b.ask()
	files := rotatedFiles(t, b.receipts)
	want := []string{"gate.jsonl.20261208-090000", "gate.jsonl.20261208-090000-2", "gate.jsonl.20261208-090000-3", "gate.jsonl.20261208-090000-4"}
	var names []string
	for _, f := range files {
		names = append(names, filepath.Base(f))
	}
	if !slices.Equal(names, want) {
		t.Fatalf("повёрнутые файлы %v, ждали %v", names, want)
	}
	if _, err := os.Stat(b.receipts); !os.IsNotExist(err) {
		t.Fatalf("на месте файла квитанций после поворота: %v", err)
	}
	tr := gateway.NewReceiptTracker(gateway.OneKey(b.pub))
	for i, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Count(data, []byte("\n")) != 1 || !bytes.HasSuffix(data, []byte("\n")) {
			t.Fatalf("%s: не одна целая квитанция: %q", f, data)
		}
		v := tr.Check(bytes.TrimSuffix(data, []byte("\n")), time.Now())
		wantLink := "linked"
		if i == 0 {
			wantLink = "genesis"
		}
		if v.Signature != "valid" || v.Link != wantLink || v.Seq != uint64(i+1) {
			t.Fatalf("%s: %+v", f, v)
		}
	}
	if n := l.count("the receipts file is rotated"); n != 4 {
		t.Fatalf("строк о повороте в журнале: %d", n)
	}
}

// Файл меньше предела не поворачивается; без предела (0) — никогда.
func TestGatewayDoesNotRotateASmallFile(t *testing.T) {
	for _, limit := range []int64{1 << 20, 0} {
		b := newBench(t, plainAPI, func(c *Config) { c.RotateBytes = limit })
		b.ask()
		if files := rotatedFiles(t, b.receipts); len(files) != 0 {
			t.Fatalf("предел %d: повёрнуты %v", limit, files)
		}
		if n := len(b.chain()); n != 2 {
			t.Fatalf("предел %d: квитанций в файле %d", limit, n)
		}
	}
}

// Поворот не вышел — шлюз пишет дальше в тот же файл, говорит об этом
// одной строкой и пробует снова после каждой квитанции: вышло — файл
// повёрнут, и цепочка не порвана.
func TestGatewayRetriesARotationThatFailed(t *testing.T) {
	b := newBench(t, plainAPI, func(c *Config) {
		c.RotateBytes = 1
		c.Now = func() time.Time { return rotateAt }
	})
	l := b.logTo()
	// Все имена этой секунды заняты каталогами: свободного нет.
	stamp := b.receipts + ".20261208-090000"
	os.Mkdir(stamp, 0o700)
	for n := 2; n <= 999; n++ {
		os.Mkdir(stamp+"-"+strconv.Itoa(n), 0o700)
	}
	b.ask()
	if n := l.count("could not be rotated"); n != 1 {
		t.Fatalf("строк об отказе поворота: %d, ждали одну на две квитанции", n)
	}
	if n := len(b.chain()); n != 2 {
		t.Fatalf("квитанций в файле %d", n)
	}
	os.Remove(stamp)
	b.ask()
	if l.count("the receipts file is rotated") != 1 {
		t.Fatal("поворот не повторён")
	}
	// Повёрнут после первой же записанной квитанции: в нём три, ответ —
	// уже в новом файле. Поворот нового снова не вышел (все имена заняты):
	// после удачного это новый отказ, и о нём снова строка.
	tr := gateway.NewReceiptTracker(gateway.OneKey(b.pub))
	var seqs []uint64
	for _, f := range []string{stamp, b.receipts} {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range bytes.Split(bytes.TrimSuffix(data, []byte("\n")), []byte("\n")) {
			v := tr.Check(line, time.Now())
			if v.Signature != "valid" || (v.Link != "linked" && v.Link != "genesis") {
				t.Fatalf("%s: %+v", f, v)
			}
			seqs = append(seqs, v.Seq)
		}
	}
	if !slices.Equal(seqs, []uint64{1, 2, 3, 4}) {
		t.Fatalf("seq по файлам: %v", seqs)
	}
	if n := l.count("could not be rotated"); n != 2 {
		t.Fatalf("строк об отказе поворота: %d", n)
	}
}

func TestRotationNeedsTheHead(t *testing.T) {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
	_, err := New(Config{Routes: DefaultRoutes(), UserHeader: "x-es-user", ReceiptsPath: filepath.Join(t.TempDir(), "gate.jsonl"), Key: key, Gateway: "g", RotateBytes: 1}, nil)
	if err == nil || !strings.Contains(err.Error(), "head of the chain") {
		t.Fatalf("поворот без головы: %v", err)
	}
	_, err = New(Config{Routes: DefaultRoutes(), UserHeader: "x-es-user", ReceiptsPath: filepath.Join(t.TempDir(), "gate.jsonl"), Key: key, Gateway: "g", RotateBytes: -1, HeadPath: filepath.Join(t.TempDir(), "h")}, nil)
	if err == nil || !strings.Contains(err.Error(), "negative") {
		t.Fatalf("отрицательный предел принят: %v", err)
	}
}

func TestIsRotated(t *testing.T) {
	for name, want := range map[string]bool{
		"gate.jsonl.20261208-090000":      true,
		"gate.jsonl.20261208-090000-2":    true,
		"gate.jsonl.20261208-090000-999":  true,
		"gate.jsonl.20261208-090000-1000": false,
		"gate.jsonl":                      false,
		"gate.jsonl.1":                    false,
		"gate.jsonl.20261208-090000.gz":   false,
		"gate.jsonl.20261208-0900":        false,
		"gate.jsonl-20261208-090000":      false,
		"other.jsonl.20261208-090000":     false,
		"gate.jsonl.2026120a-090000":      false,
	} {
		if got := isRotated("gate.jsonl", name); got != want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// spool — spool_dir сборщика, как его оставил бы сборщик: acked и снимок
// реестра с файлами sent (прочитаны до конца, seq выдан до acked) и read
// (прочитаны до конца, но выданное ещё не подтверждено).
func spool(t *testing.T, sent, read []string) string {
	t.Helper()
	dir := t.TempDir()
	type entry struct {
		Inode  uint64 `json:"inode"`
		Offset int64  `json:"offset"`
		Head   string `json:"head"`
		Seq    uint64 `json:"seq"`
	}
	var files []entry
	add := func(path string, seq uint64) {
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		id, head, err := progress.Identify(f)
		if err != nil {
			t.Fatal(err)
		}
		fi, _ := f.Stat()
		files = append(files, entry{Inode: id, Offset: fi.Size(), Head: head, Seq: seq})
	}
	for _, p := range sent {
		add(p, 10)
	}
	for _, p := range read {
		add(p, 11)
	}
	write := func(name string, v any) {
		data, _ := json.Marshal(v)
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("state.json", map[string]uint64{"acked": 10})
	write("files.json", files)
	return dir
}

// rotatedSet — повёрнутые файлы (их четыре: по квитанции в каждом) и
// файлы рядом, которых чистка не касается; первые три — тесту.
func rotatedSet(t *testing.T, b *bench) (a, bb, c string) {
	t.Helper()
	b.ask()
	b.ask()
	files := rotatedFiles(t, b.receipts)
	if len(files) != 4 {
		t.Fatalf("повёрнуто %d", len(files))
	}
	for _, other := range []string{".1", ".bak", ".20261208-090000.gz"} {
		os.WriteFile(b.receipts+other, []byte("чужое\n"), 0o600)
	}
	return files[0], files[1], files[2]
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// ⭐ Шаг 2.4: повёрнутый файл шлюз удаляет, когда каждый сборщик отправил
// его целиком, — не раньше. Файлы рядом, которые шлюз не поворачивал, и
// текущий файл квитанций чистка не трогает никогда.
func TestTidyDeletesWhatEveryCollectorSent(t *testing.T) {
	var spools []string
	b := newBench(t, plainAPI, func(c *Config) {
		c.RotateBytes = 1
		c.Now = func() time.Time { return rotateAt }
	})
	l := b.logTo()
	a, bb, c := rotatedSet(t, b)
	os.WriteFile(b.receipts, []byte("текущий\n"), 0o600)
	// a отправили оба сборщика; b — только первый, c — только второй.
	// Текущий файл и повёрнутый не шлюзом (.1) оба отправили тоже: их
	// чистка не трогает всё равно.
	mine := []string{b.receipts, b.receipts + ".1"}
	first := spool(t, append([]string{a, bb}, mine...), []string{c})
	second := spool(t, append([]string{a, c}, mine...), []string{bb})
	spools = []string{first, second}
	b.g.cfg.Collectors = spools
	b.g.Tidy()
	if exists(a) || !exists(bb) || !exists(c) {
		t.Fatalf("после чистки: a %v, b %v, c %v; ждали удалённым только a — его отправили оба", exists(a), exists(bb), exists(c))
	}
	for _, other := range []string{"", ".1", ".bak", ".20261208-090000.gz"} {
		if !exists(b.receipts + other) {
			t.Fatalf("удалён %s: шлюз его не поворачивал", filepath.Base(b.receipts+other))
		}
	}
	if l.count("a rotated receipts file the collector has sent is deleted") != 1 {
		t.Fatal("удаление не названо в журнале")
	}
	// Второй сборщик дослал b: теперь удаляется и он, а c ждёт первого.
	b.g.cfg.Collectors = []string{first, spool(t, append([]string{bb, c}, mine...), nil)}
	b.g.Tidy()
	if exists(bb) || !exists(c) || !exists(b.receipts) || !exists(b.receipts+".1") {
		t.Fatalf("b %v, c %v, текущий %v, .1 %v", exists(bb), exists(c), exists(b.receipts), exists(b.receipts+".1"))
	}
	// Показатель — сколько повёрнутых осталось: c и четвёртый.
	if n := metricOf(b.g.Metrics(), "esgate_rotated_files"); n != 2 {
		t.Fatalf("esgate_rotated_files %v", n)
	}
}

// Без сборщиков чистка не делает ничего: повёрнутые файлы остаются.
func TestTidyWithoutCollectorsKeepsEverything(t *testing.T) {
	b := newBench(t, plainAPI, func(c *Config) {
		c.RotateBytes = 1
		c.Now = func() time.Time { return rotateAt }
	})
	a, bb, c := rotatedSet(t, b)
	b.g.Tidy()
	if !exists(a) || !exists(bb) || !exists(c) {
		t.Fatal("удалено без сборщиков")
	}
	// Без сборщиков чистка только считает их.
	if n := metricOf(b.g.Metrics(), "esgate_rotated_files"); n != 4 {
		t.Fatalf("esgate_rotated_files %v", n)
	}
}

// Состояние хоть одного сборщика не прочитать — не удаляется ничего, и в
// журнале об этом одна строка, а не строка в минуту; прочиталось — чистка
// идёт.
func TestTidyDeletesNothingWhenACollectorCannotBeRead(t *testing.T) {
	b := newBench(t, plainAPI, func(c *Config) {
		c.RotateBytes = 1
		c.Now = func() time.Time { return rotateAt }
	})
	l := b.logTo()
	a, bb, c := rotatedSet(t, b)
	missing := filepath.Join(t.TempDir(), "spool")
	b.g.cfg.Collectors = []string{spool(t, []string{a, bb, c}, nil), missing}
	b.g.Tidy()
	b.g.Tidy()
	if !exists(a) || !exists(bb) || !exists(c) {
		t.Fatal("удалено, хотя второго сборщика не прочитать")
	}
	if n := l.count("cannot be read from its spool_dir"); n != 1 {
		t.Fatalf("строк о сборщике: %d", n)
	}
	// Каталог сборщика появился и отправил всё: чистка идёт.
	os.MkdirAll(missing, 0o700)
	os.WriteFile(filepath.Join(missing, "state.json"), []byte(`{"acked":10}`), 0o600)
	os.WriteFile(filepath.Join(missing, "files.json"), mustRead(t, filepath.Join(b.g.cfg.Collectors[0], "files.json")), 0o600)
	b.g.Tidy()
	if exists(a) || exists(bb) || exists(c) {
		t.Fatal("оба сборщика прочитаны и отправили всё, а файлы остались")
	}
	// Та же беда после того, как прошла, — снова строка.
	os.Remove(filepath.Join(missing, "state.json"))
	os.Remove(filepath.Join(missing, "files.json"))
	os.Remove(missing)
	b.g.Tidy()
	if n := l.count("cannot be read from its spool_dir"); n != 2 {
		t.Fatalf("строк о сборщике после того, как беда прошла и вернулась: %d", n)
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// Файл, который сборщик не отправил за сутки, шлюз называет в журнале —
// раз в сутки, а не каждую минуту.
func TestTidyNamesAFileWaitingForADay(t *testing.T) {
	now := rotateAt
	b := newBench(t, plainAPI, func(c *Config) {
		c.RotateBytes = 1
		c.Now = func() time.Time { return now }
	})
	l := b.logTo()
	a, _, _ := rotatedSet(t, b)
	fi, err := os.Stat(a)
	if err != nil {
		t.Fatal(err)
	}
	b.g.cfg.Collectors = []string{spool(t, nil, nil)}
	now = fi.ModTime().Add(23 * time.Hour)
	b.g.Tidy()
	if n := l.count("has waited for the collector for a day"); n != 0 {
		t.Fatalf("названо раньше суток: %d", n)
	}
	now = fi.ModTime().Add(25 * time.Hour)
	b.g.Tidy()
	b.g.Tidy()
	if n := l.count("has waited for the collector for a day"); n != 4 {
		t.Fatalf("строк о четырёх ждущих файлах за сутки: %d, ждали по одной", n)
	}
	now = now.Add(23 * time.Hour)
	b.g.Tidy()
	if n := l.count("has waited for the collector for a day"); n != 4 {
		t.Fatalf("строк до новых суток: %d", n)
	}
	now = now.Add(time.Hour)
	b.g.Tidy()
	if n := l.count("has waited for the collector for a day"); n != 8 {
		t.Fatalf("через сутки строк: %d, ждали ещё по одной", n)
	}
	if !exists(a) {
		t.Fatal("неотправленный файл удалён")
	}
}
