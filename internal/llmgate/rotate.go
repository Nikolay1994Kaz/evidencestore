package llmgate

// Поворот и чистка файла квитанций (шаг 2.4 плана для офиса, DECISIONS,
// п. 82). Файл дорос до RotateBytes — шлюз переименовывает его в
// «<файл>.<время UTC>» сразу после очередной квитанции (файл кончается
// целой строкой) и пишет дальше в новый; цепочка идёт от головы
// (gateway.RotateReceipts). Повёрнутые файлы шлюз удаляет сам, когда каждый
// сборщик из Collectors отправил их целиком: по состоянию в его spool_dir
// (internal/collector/progress), а не по времени и не по словам. Сборщиков
// не названо — повёрнутые файлы остаются, пока их не удалят руками.

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/collector/progress"
	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
)

// rotatedStamp — время поворота в имени повёрнутого файла.
const rotatedStamp = "20060102-150405"

// rotatedTail — хвост имени повёрнутого файла после «<файл>.»: время
// поворота и, если в ту же секунду файл поворачивался не раз, номер.
var rotatedTail = regexp.MustCompile(`^[0-9]{8}-[0-9]{6}(-[0-9]{1,3})?$`)

// isRotated — name — имя файла, повёрнутого шлюзом из файла base: только
// такие файлы Tidy удаляет (не копии, не сжатые, не чужие).
func isRotated(base, name string) bool {
	tail, ok := strings.CutPrefix(name, base+".")
	return ok && rotatedTail.MatchString(tail)
}

// rotatedAt — время поворота (UTC) из имени name файла, повёрнутого шлюзом
// из файла base; ok == false — файл не такой.
func rotatedAt(base, name string) (at time.Time, ok bool) {
	tail, ok := strings.CutPrefix(name, base+".")
	if !ok || !rotatedTail.MatchString(tail) {
		return time.Time{}, false
	}
	at, err := time.Parse(rotatedStamp, tail[:len(rotatedStamp)])
	return at, err == nil
}

// rotatedName — свободное имя для файла path, повёрнутого в at.
func rotatedName(path string, at time.Time) (string, error) {
	stamp := path + "." + at.UTC().Format(rotatedStamp)
	for n := 1; n <= 999; n++ {
		name := stamp
		if n > 1 {
			name = fmt.Sprintf("%s-%d", stamp, n)
		}
		if _, err := os.Lstat(name); errors.Is(err, os.ErrNotExist) {
			return name, nil
		} else if err != nil {
			return "", err
		}
	}
	return "", fmt.Errorf("no free name for the rotated receipts file: %s-999 is taken", stamp)
}

// rotateLocked поворачивает файл квитанций, если он дорос до RotateBytes.
// Зовётся после записанной квитанции, под g.mu. Не вышло (под Windows файл
// держит открытым читатель без права на удаление) — следующая квитанция
// попробует снова; в журнал — одна строка на каждую новую причину.
func (g *Gateway) rotateLocked() {
	if g.cfg.RotateBytes <= 0 {
		return
	}
	fi, err := os.Stat(g.cfg.ReceiptsPath)
	if err != nil || fi.Size() < g.cfg.RotateBytes {
		return
	}
	to, err := rotatedName(g.cfg.ReceiptsPath, g.cfg.Now())
	if err == nil {
		err = gateway.RotateReceipts(g.cfg.ReceiptsPath, g.cfg.HeadPath, to)
	}
	if errors.Is(err, gateway.ErrNotFlushed) {
		g.log.Warn("the receipts file is rotated, but its folder could not be flushed to disk", "file", g.cfg.ReceiptsPath, "to", filepath.Base(to), "err", err)
		err = nil
	}
	if err != nil {
		if msg := err.Error(); msg != g.rotateErr {
			g.rotateErr = msg
			g.log.Warn("the receipts file could not be rotated: the gateway tries again after its next receipt", "file", g.cfg.ReceiptsPath, "bytes", fi.Size(), "err", err)
		}
		return
	}
	g.rotateErr = ""
	g.log.Info("the receipts file is rotated", "file", g.cfg.ReceiptsPath, "to", filepath.Base(to), "bytes", fi.Size())
}

// tidyWait — сколько повёрнутый файл ждёт сборщиков, прежде чем шлюз
// назовёт его в журнале (и потом — раз в столько же).
const tidyWait = 24 * time.Hour

// tidyState — что Tidy уже сказал в журнал: одна строка на причину, а не
// на каждый проход.
type tidyState struct {
	mu     sync.Mutex
	said   map[string]string    // о чём (каталог сборщика, файл) → последняя причина
	waited map[string]time.Time // повёрнутый файл → когда назван ждущим
}

// Tidy удаляет повёрнутые файлы квитанций, которые каждый сборщик из
// Collectors отправил целиком, и называет в журнале те, что ждут дольше
// tidyWait. Не прочитать состояние хоть одного сборщика — не удаляется
// ничего. esgate зовёт Tidy раз в минуту; без сборщиков он только считает
// повёрнутые файлы (показатель esgate_rotated_files). Заодно — файл разговоров, которые
// остаются у своей модели (memory.go): лишнее из него уходит.
func (g *Gateway) Tidy() {
	if g.memory != nil {
		g.memory.tidy(g.cfg.Now())
	}
	t := &g.tidy
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.said == nil {
		t.said, t.waited = map[string]string{}, map[string]time.Time{}
	}
	dir, base := filepath.Dir(g.cfg.ReceiptsPath), filepath.Base(g.cfg.ReceiptsPath)
	entries, err := os.ReadDir(dir)
	if err != nil {
		g.tidySay(dir, "the folder of the receipts file cannot be read: rotated files are not deleted", err)
		return
	}
	var rotated []string
	for _, e := range entries {
		if isRotated(base, e.Name()) {
			rotated = append(rotated, filepath.Join(dir, e.Name()))
		}
	}
	// Повёрнутых до чистки — столько; удалённые вычитаются ниже.
	left := int64(len(rotated))
	defer func() { g.stats.rotated.Store(left) }()
	if len(g.cfg.Collectors) == 0 || len(rotated) == 0 {
		return
	}
	spools := make([]*progress.Spool, 0, len(g.cfg.Collectors))
	for _, d := range g.cfg.Collectors {
		s, err := progress.Read(d)
		if err != nil {
			g.tidySay(d, "what the collector has sent cannot be read from its spool_dir: rotated receipts files are kept", err)
			return
		}
		g.tidySay(d, "", nil)
		spools = append(spools, s)
	}
	// Под правилами повёрнутые в эти сутки файлы ждут их конца, хотя бы
	// сборщики их уже отправили: из них при запуске восстанавливается счёт
	// пределов (restoreCounts).
	var today time.Time
	if g.cfg.Rules != nil {
		today = g.dayStart(g.cfg.Now())
	}
	for _, path := range rotated {
		if at, _ := rotatedAt(base, filepath.Base(path)); g.cfg.Rules != nil && !at.Before(today) {
			continue
		}
		if g.tidyFile(path, spools) {
			left--
		}
	}
}

// tidyFile удаляет повёрнутый файл path, если его отправил каждый сборщик;
// true — удалён.
func (g *Gateway) tidyFile(path string, spools []*progress.Spool) bool {
	f, err := gateway.OpenReceipts(path, os.O_RDONLY, 0)
	if err != nil {
		g.tidySay(path, "a rotated receipts file cannot be opened: it is kept", err)
		return false
	}
	fi, err := f.Stat()
	sent := err == nil
	for _, s := range spools {
		if !sent {
			break
		}
		sent, err = s.Sent(f)
	}
	f.Close()
	if err != nil {
		g.tidySay(path, "whether the collector has sent a rotated receipts file is unknown: it is kept", err)
		return false
	}
	if !sent {
		if now := g.cfg.Now(); now.Sub(fi.ModTime()) >= tidyWait && now.Sub(g.tidy.waited[path]) >= tidyWait {
			g.tidy.waited[path] = now
			g.log.Warn("a rotated receipts file has waited for the collector for a day: it is kept until the collector has sent all of it (is the store reachable? was the file there before the collector's first start?)",
				"file", filepath.Base(path), "bytes", fi.Size(), "rotated", fi.ModTime().UTC().Format(time.RFC3339))
		}
		return false
	}
	if err := os.Remove(path); err != nil {
		g.tidySay(path, "a rotated receipts file the collector has sent cannot be deleted: the gateway tries again in a minute", err)
		return false
	}
	delete(g.tidy.said, path)
	delete(g.tidy.waited, path)
	g.log.Info("a rotated receipts file the collector has sent is deleted", "file", filepath.Base(path), "bytes", fi.Size())
	return true
}

// tidySay пишет в журнал причину why об about, если она новая; why "" —
// причина прошла (без строки). Под g.tidy.mu.
func (g *Gateway) tidySay(about, why string, err error) {
	msg := why
	if err != nil {
		msg += ": " + err.Error()
	}
	if g.tidy.said[about] == msg {
		return
	}
	g.tidy.said[about] = msg
	if why != "" {
		g.log.Warn(why, "about", about, "err", err)
	}
}
