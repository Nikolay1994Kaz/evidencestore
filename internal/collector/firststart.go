package collector

// ПЕРВЫЙ ЗАПУСК БЕЗ ХРАНИЛИЩА (P-1132; DECISIONS, п. 152).
//
// Номер первой записи знает только хранилище: у сборщика, поставленного заново,
// нумерация идёт дальше принятого. Раньше без него первый запуск кончался ошибкой,
// и источник сборщика, у которого их много, молчал до перезапуска руками. Теперь он
// ждёт (boot), как ждёт сервер, поднятый из копии.
//
//   - Откуда читать, решается до первого вопроса хранилищу (begin) и ложится на
//     диск: написанное, пока сборщик ждёт, — уже улики. У файлов место — в
//     start-files.json, у входа — дело входа (input.Beginner). Перезапуск посреди
//     ожидания места не двигает, а другие настройки (путь, from_start) решают
//     заново: по каким решено, говорит start.json.
//   - Ждущий не читает, но смотрит (notice): какие файлы появились и что стало с
//     прежними. Обрезанный, пока источник ждал, — потеря, и тихой она не будет.
//   - Ждёт сборщик, только когда это поможет (passing). Чужой ключ хранилища, чужая
//     установка, негодный сертификат, 401, 403 и 404 сами не пройдут, и ожидание
//     выдавало бы неверную настройку за работающую службу.

import (
	"cmp"
	"context"
	"errors"
	"io"
	"maps"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/input"
)

// startState — start.json: по каким настройкам решено, откуда читать файлы.
type startState struct {
	Path      string `json:"path"` // file или glob
	FromStart bool   `json:"from_start"`
}

func (c *Collector) startStatePath() string { return filepath.Join(c.cfg.SpoolDir, "start.json") }

func (c *Collector) startState() startState {
	// Путь не из UTF-8 вернулся бы из JSON другим.
	return startState{strings.ToValidUTF8(cmp.Or(c.cfg.Glob, c.cfg.File), "\uFFFD"), c.cfg.FromStart}
}

// begunBefore — первый запуск уже решил, откуда читать (реестр — в
// start-files.json), и настройки с тех пор те же.
func (c *Collector) begunBefore() (bool, error) {
	var was startState
	found, err := readJSON(c.startStatePath(), &was)
	return found && was == c.startState(), err
}

// begin решает, откуда источник начнёт. Зовётся перед каждым вопросом хранилищу,
// пока источник не начал: решает первый раз, а вход, который ждать не может молча
// (слот базы копит её журнал), присматривает за своим местом.
func (c *Collector) begin(ctx context.Context) error {
	if in, ok := c.input.(input.Beginner); ok {
		if err := in.Begin(ctx); err != nil && ctx.Err() == nil {
			c.log.Warn("where this source begins is not settled yet: what is written before that is not collected", "err", err)
		}
	}
	if c.input != nil {
		return nil
	}
	if c.begun {
		c.look()
		return nil
	}
	clear(c.files)
	if err := c.registerExisting(); err != nil {
		return err
	}
	if err := c.saveStart(); err != nil {
		return err
	}
	c.begun = true
	return nil
}

// giveUp — хранилище отказало на первом запуске так, что ждать незачем (passing): вход
// отпускает своё место (input.Beginner).
func (c *Collector) giveUp(ctx context.Context) {
	if in, ok := c.input.(input.Beginner); ok {
		if err := in.GiveUp(ctx); err != nil {
			c.log.Error("the place this source had taken is not released", "err", err)
		}
	}
}

// saveStart — реестр первого запуска на диск. Отдельным файлом: он нужен, если
// упасть после записи «старт», до files.json, а в запись буфера тысячи файлов под
// маской не уместились бы. start.json — последним: без него решённое не в счёт.
func (c *Collector) saveStart() error {
	if err := c.persist("start", func() error { return writeJSON(c.startPath(), c.fileList()) }); err != nil {
		return err
	}
	return c.persist("start", func() error { return writeJSON(c.startStatePath(), c.startState()) })
}

// look — notice, а не вышло — слово в журнал: ждать это не мешает.
func (c *Collector) look() {
	if err := c.notice(); err != nil {
		c.log.Warn("look at the log files while waiting for the store", "err", err)
	}
}

// cutHead — «первая строка» файла, который обрезали или заменили, пока источник ждал.
// Настоящая не длиннее 64 байт (headOf), и с этой не сойдётся никакая: первый проход
// оставит на месте пропавших строк пропуск, как у всякого обрезанного файла (replaced).
const cutHead = "(cut or replaced while the collector waited for the store: what the file held before is not known)"

// notice — что стало с файлами, пока источник ждёт хранилище. Появившийся — в реестр,
// с начала: две ротации за время ожидания иначе потеряли бы средний файл молча (как
// W-03). Обрезанный — тоже с начала, с пометкой cutHead: к первому проходу он может
// дорасти, и видно этого уже не будет. Ушедшие с пути ищет первый проход, как после
// всякого перезапуска.
//
// На диск не легло — помнит память: файл мог бы уйти с пути раньше, чем место
// освободится, а хранилище — ответить, и он пропал бы молча (P-1148).
func (c *Collector) notice() error {
	seen, err := c.list()
	if err != nil {
		return err
	}
	files, changed := maps.Clone(c.files), false
	for _, f := range seen {
		was := files[f.ino]
		if was != nil && f.size == was.lsize && f.mtime == was.mtime {
			continue
		}
		now := c.registered(f)
		switch {
		case was == nil:
			c.log.Info("a log file appeared while this source waits for the store: it is read from its first line", "file", f.path, "inode", f.ino)
			changed, was = true, now
		case redone(was, now):
			now.head = cutHead
		default:
			now.off = was.off
			if now.head == "" {
				now.head = was.head // не прочитать
			}
		}
		// По этому файл узнают после перезапуска: номер прежнего достаётся и третьему.
		changed = changed || now.birth != was.birth || now.head != was.head
		files[f.ino] = now
	}
	c.files = files
	if !changed && !c.unsaved {
		return nil
	}
	err = c.persist("start", func() error { return writeJSON(c.startPath(), c.fileList()) })
	c.unsaved = err != nil
	return err
}

// redone — в файле уже не то, что было: он обрезан, начинается иначе или под его
// номером другой файл. Первую строку не прочитать — «не знаю»: решит первый проход.
func redone(was, now *tracked) bool {
	return was.birth != 0 && now.birth != 0 && now.birth != was.birth ||
		now.lsize < max(was.lsize, was.off) ||
		was.head != "" && now.head != "" && now.head != was.head
}

// errWait — дальше без чужого слова нельзя, и выходить незачем: вышедший
// остановил бы и другие источники, а systemd бросил бы его поднимать (boot ждёт).
type errWait struct {
	what string
	err  error
}

func (e errWait) Error() string { return e.what + ": " + e.err.Error() }
func (e errWait) Unwrap() error { return e.err }

const (
	waitsToBegin  = "this source has not begun yet, and it begins when the store answers"
	waitsForStore = "the server was restored from a copy, and this collector goes on when the store says what the lost server had sent"
	standsStill   = "the server was restored from a copy, and this source stands still until escollect -restored goes through, run with the collector stopped"
)

// waitPause — самая долгая пауза между вопросами хранилищу, которого сборщик ждёт
// (boot). Переменная — для тестов.
var waitPause = time.Minute

// boot — Bootstrap, а пока сборщику есть чего ждать (errWait), — снова: хранилище
// не ответило на первом запуске, или ещё не приняло сервер, поднятый из копии.
// Выйди он, systemd через несколько попыток бросил бы его поднимать, и после
// sources bind пришлось бы идти на офисный сервер ещё раз. Так же стоит источник,
// которому Restored отказал: остальных он не держит.
func (c *Collector) boot(ctx context.Context) error {
	for pause := min(time.Second, waitPause); ; pause = min(2*pause, waitPause) {
		err := c.Bootstrap(ctx)
		var wait errWait
		if !errors.As(err, &wait) || ctx.Err() != nil {
			return err
		}
		c.publish()
		what := "waiting for the store"
		if wait.what == standsStill {
			what = "the source stands still"
		}
		c.log.Warn(what, "why", err, "retry_in", pause)
		c.idle(ctx, pause)
	}
}

// idle — пауза между вопросами хранилищу, с шагом обычного цикла: показатели говорят,
// что сборщик жив (escollect_loop_timestamp_seconds), а первый запуск смотрит на
// файлы (notice).
func (c *Collector) idle(ctx context.Context, pause time.Duration) {
	for left := pause; left > 0; {
		step := min(left, c.cfg.FlushEvery.D())
		select {
		case <-ctx.Done():
			return
		case <-time.After(step):
		}
		if left -= step; left > 0 && c.begun && c.nextSeq == 0 {
			c.look()
		}
		c.publish()
	}
}

// stateError — на вопрос о состоянии хранилище ответило отказом.
type stateError struct {
	code int
	text string
}

func (e *stateError) Error() string { return e.text }

// passing — отказ, который может пройти сам: соединения с хранилищем нет, оно не
// ответило в срок или говорит, что сейчас не может.
func passing(err error) bool {
	if refused := (*stateError)(nil); errors.As(err, &refused) {
		return refused.code >= 500 || refused.code == http.StatusTooManyRequests
	}
	if op := (*net.OpError)(nil); errors.As(err, &op) {
		return op.Op != "remote error" // отказ TLS: сертификат сборщика хранилище не приняло
	}
	var late net.Error
	return errors.As(err, &late) && late.Timeout() || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
}
