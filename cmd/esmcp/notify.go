package main

// ТРЕВОГИ ЛЮДЯМ ИЗ САМОГО СЕРВЕРА (DECISIONS, п. 130; P-636). О действиях
// агента в PostgreSQL людей зовёт сборщик: он читает квитанции esmcp ради
// самой базы. Систем с HTTP API и 1С сборщик ради тревог не читает, и о
// неизвестном исходе или о действии, которое ждёт решения, человек не узнавал,
// пока не откроет страницу. Поэтому здесь зовёт сам сервер: по каждой
// записанной квитанции исхода (mcpcore.Config.Kept), в тех же случаях, что
// сборщик, через ту же очередь и доставку (internal/alert).

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/alert"
	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
	"github.com/Nikolay1994Kaz/evidencestore/internal/mcpcore"
	"github.com/Nikolay1994Kaz/evidencestore/internal/winacl"
)

// Notify — раздел "notify": кому сказать о действии, за которым должен прийти
// человек. Имена — как в том же разделе esgate.
type Notify struct {
	// To — получатели: type telegram (token, chat), slack (url), json (url);
	// name — имя, если их несколько одного вида.
	To []alert.Target `json:"to"`
	// File — очередь тревог; по умолчанию alerts.jsonl в своём каталоге рядом с
	// файлом квитанций (receipts.jsonl → receipts.alerts). Рядом с ней — её
	// замок и курсоры получателей: у двух серверов они свои, иначе один
	// доставлял бы тревоги другого и считал их своими.
	File string `json:"file"`
}

// notify проверяет раздел и ставит умолчания.
func (c *Config) notify(dir string) []error {
	n := c.Notify
	if c.System == "postgres" {
		return []error{errors.New(`notify is for "system": "1c" and "http": about PostgreSQL the collector tells people (notify in its config), and with this one they would hear of each action twice`)}
	}
	var errs []error
	if len(n.To) == 0 {
		errs = append(errs, errors.New(`notify.to: name at least one target, such as {"type": "telegram", "token": "…", "chat": "…"}`))
	}
	if err := alert.ValidateTargets(n.To); err != nil {
		errs = append(errs, fmt.Errorf("notify: %w", err))
	}
	switch {
	case n.File == "" && c.Receipts != "":
		n.File = filepath.Join(strings.TrimSuffix(c.Receipts, filepath.Ext(c.Receipts))+".alerts", "alerts.jsonl")
		if !filepath.IsAbs(n.File) {
			n.File = filepath.Join(dir, n.File)
		}
	case n.File != "" && !filepath.IsAbs(n.File):
		n.File = filepath.Join(dir, n.File)
	}
	return errs
}

// title — чей это голос в сообщении: имя сервера, какое знают правила.
func (c *Config) title() string { return "MCP server " + c.Service }

// alerts — тревоги этого сервера: очередь и её доставка. nil — раздела notify
// нет: все методы это понимают.
type alerts struct {
	log   *slog.Logger
	queue *alert.Log
	opts  alert.Options
	now   func() time.Time

	stop, done chan struct{}
	once       sync.Once

	mu   sync.Mutex
	told map[string]time.Time // агент и предел → когда о нём сказано (limited)
}

// retake — как часто сеанс, чью очередь доставляет другой, смотрит, не
// кончился ли тот.
const retake = 5 * time.Second

// limitQuiet — о пределе, который останавливает действия агента одно за
// другим, людям говорится не чаще: агент в цикле утопил бы в этих словах
// тревогу о неизвестном исходе или о действии, которое ждёт решения.
const limitQuiet = 10 * time.Minute

// alertsWhy — чем опасен каталог тревог, открытый всем.
const alertsWhy = "whoever reads it sees what the agents asked for, and a line added there is sent as an alert"

// openAlerts открывает очередь и начинает доставку. По stdio у агента столько
// процессов esmcp, сколько сеансов: доставляет один — тот, кто держит замок
// рядом с очередью, — иначе каждое сообщение уходило бы от каждого. Остальные
// дописывают в ту же очередь, и доставляющий её дочитывает.
func openAlerts(cfg *Config, log *slog.Logger) (*alerts, error) {
	if cfg.Notify == nil {
		return nil, nil
	}
	file := cfg.Notify.File
	dir := filepath.Dir(file)
	if err := winacl.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("notify: %w", err)
	}
	if err := winacl.Check(dir, alertsWhy); err != nil {
		return nil, err
	}
	queue, err := alert.OpenShared(file)
	if err != nil {
		return nil, fmt.Errorf("notify: %w", err)
	}
	a := &alerts{log: log, queue: queue, now: time.Now, told: map[string]time.Time{}, stop: make(chan struct{}), done: make(chan struct{}),
		opts: alert.Options{File: file, Dir: dir, Targets: cfg.Notify.To,
			Text: alert.TextOptions{Title: cfg.title(), Where: filepath.Base(file) + " on the host of the MCP server"}}}
	// Первый раз — до первого вызова агента: новый получатель начинает с конца
	// очереди, и тревога, поднятая раньше, чем он завёлся, ему не ушла бы.
	n, release, err := a.take()
	if err != nil {
		queue.Close()
		return nil, fmt.Errorf("notify: %w", err)
	}
	go a.deliver(n, release)
	return a, nil
}

// take берёт доставку, если её не держит другой сеанс: nil без ошибки — держит.
func (a *alerts) take() (*alert.Notifier, func(), error) {
	release, ok, err := mcpcore.TryLock(a.opts.File + ".lock")
	if err != nil || !ok {
		return nil, nil, err
	}
	n, err := alert.Start(a.opts, a.log)
	if err != nil {
		release()
		return nil, nil, err
	}
	a.queue.OnAppend(n.Wake)
	return n, release, nil
}

// deliver держит доставку до Close; пока её держит другой, ждёт своей очереди.
// При выходе — последняя попытка: тот, другой, мог кончиться только что, и
// тревога этого сеанса ждала бы следующего запуска.
func (a *alerts) deliver(n *alert.Notifier, release func()) {
	defer close(a.done)
	for stopping := false; n == nil; {
		select {
		case <-a.stop:
			stopping = true
		case <-time.After(retake):
		}
		var err error
		if n, release, err = a.take(); err != nil {
			a.log.Error("alerts are not delivered by this session", "err", err)
		}
		if n == nil && stopping {
			return
		}
	}
	<-a.stop
	n.Close()
	release()
}

// Close досылает очередь (не дольше нескольких секунд) и закрывает файл;
// недосланное уйдёт после следующего запуска.
func (a *alerts) Close() {
	if a == nil {
		return
	}
	a.once.Do(func() {
		close(a.stop)
		<-a.done
		_ = a.queue.Close()
	})
}

// exit — выход по сигналу (serveStdio): сперва дослать тревоги.
func (a *alerts) exit(code int) {
	a.Close()
	osExit(code)
}

// osExit — os.Exit; в тестах — своё.
var osExit = os.Exit

// kept — что ядро зовёт на каждую записанную квитанцию исхода; nil — тревог
// нет.
func (a *alerts) kept(cfg *Config) keptBy {
	if a == nil {
		return nil
	}
	return func(e mcpcore.Entry, r gateway.Receipt) {
		ev, ok := alertOf(cfg, e, r)
		if !ok || a.said(e) {
			return
		}
		if err := a.queue.Append(ev); err != nil {
			a.log.Error("an alert was not written: nobody will be told of the action", "action", e.ActionID, "outcome", e.Outcome, "cause", e.Cause, "err", err)
		}
	}
}

// said — об этом пределе этого агента людям уже сказано меньше limitQuiet
// назад; нет — сказано будет сейчас.
func (a *alerts) said(e mcpcore.Entry) bool {
	if e.Outcome != "refused" || e.Cause != mcpcore.CauseWindowRows && e.Cause != mcpcore.CauseRowLimit && e.Info["nobody"] == nil {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	key, now := e.Agent+"\n"+e.Cause, a.now()
	if last, ok := a.told[key]; ok && now.Sub(last) < limitQuiet {
		return true
	}
	a.told[key] = now
	return false
}

// alertOf — тревога по исходу e; false — звать некого. Случаи — те же, что у
// сборщика (pginput.receipts.outcome и asked): действие ждёт решения; исход
// неизвестен; остановлено пределом (о частоте — раз в минуту, о прочих — said);
// вызовы не идут совсем, потому что учётная запись сервера не своя. Отказ по
// правилам, запрет человека, повтор и ошибка системы — не тревога: их знает
// тот, кто решал, а все они — в квитанциях. Значений записи в тексте нет:
// сообщение идёт через чужой мессенджер.
func alertOf(cfg *Config, e mcpcore.Entry, r gateway.Receipt) (alert.Event, bool) {
	ev := alert.Event{Action: &alert.Action{ID: e.ActionID, Gateway: r.Gateway, Seq: r.Seq, Hash: r.Hash, Step: r.Step, Time: e.Time,
		Agent: e.Agent, Via: e.Via, Tool: e.Tool, Reason: e.Reason, Undoes: e.Undoes}}
	add := func(kind, format string, args ...any) (alert.Event, bool) {
		ev.Add(kind, fmt.Sprintf(format, args...))
		return ev, true
	}
	info := func(k string) string {
		if e.Info[k] == nil {
			return ""
		}
		return alert.Field(fmt.Sprint(e.Info[k]))
	}
	where, unit, undone := "1C", "rows", "it was rolled back, nothing changed"
	if cfg.System == "http" {
		where, unit, undone = cfg.HTTP.description.Name, "records", "it was not sent, nothing changed"
		if rec := recordOf(e.Body); rec != "" {
			where += ", " + rec
		}
	}
	switch {
	case e.Cause == mcpcore.CauseRole:
		if !e.Alerted {
			return ev, false
		}
		return add(alert.KindRoleNotOwn, "the MCP server refuses every call of agent %q, reads too: %s. Nothing ran. "+
			"The calls go on by themselves once this is put right, without a restart. This is reported once a minute at most; every refusal is in the receipts", e.Agent, alert.Field(e.Error))
	case e.Outcome == "unknown" && e.Cause == mcpcore.CauseCannotTell:
		return add(alert.KindUnknown, "the server was cut off in the middle of an action (%s), and its outcome cannot be told: it may have been made. Check it there. %s", where, alert.Field(e.Error))
	case e.Outcome == "unknown":
		// Совет не повторять — слова агенту; человеку — только что случилось.
		why, _, _ := strings.Cut(e.Error, " Do not repeat it")
		return add(alert.KindUnknown, "the outcome of an action is not known (%s): check it there, it may have been made. The agent was told not to repeat it. What the server saw: %s", where, alert.Field(strings.TrimRight(why, ".")))
	case e.Outcome != "refused":
		return ev, false
	}
	switch e.Cause {
	case mcpcore.CauseNeedsApproval:
		if e.Info["nobody"] != nil {
			return add(alert.KindRefused, "the MCP server stopped an action (%s): the rules ask for a person's approval, and the server has nowhere to get one, because its config has no section approvals; %s. %s", where, undone, limitOnce)
		}
		if e.Ask == nil || e.Ask.Same != "" {
			return ev, false // о том же людей уже звали
		}
		at := ""
		if u := info("url"); u != "" {
			at = " at " + u
		}
		n := fmt.Sprint(e.Ask.Rows)
		if e.Ask.More {
			n = "at least " + n
		}
		over := "every change needs"
		if e.Ask.Over > 0 {
			over = fmt.Sprintf("a change of more than %d needs", e.Ask.Over)
		}
		return add(alert.KindNeedsApproval, "an action of agent %q%s waits for a person's decision%s (%s): it would change %s %s, and %s an approval; %s",
			e.Agent, ev.Action.Through(), at, where, n, plural(n, unit), over, undone)
	case mcpcore.CauseNotApproved, mcpcore.CauseDenied, mcpcore.CauseRepeated:
		return ev, false // о том, чем кончилось первое такое же, людям уже сказано
	case mcpcore.CauseStopped:
		return ev, false // агентов остановили люди: они об этом знают (п. 164)
	case mcpcore.CauseAskedAgain:
		return ev, false // «Попробовать снова» в чате: сказано тому, кто нажал (P-1191)
	case mcpcore.CauseRate:
		if !e.Alerted {
			return ev, false
		}
		return add(alert.KindRefused, "the MCP server refuses the agent's actions: %s in the last minute (the limit is %s). This is reported once a minute at most; every refusal is in the receipts", info("actions"), info("limit"))
	case mcpcore.CauseReadLimit:
		if !e.Alerted {
			return ev, false
		}
		return add(alert.KindRefused, "the MCP server stopped the reads of agent %q (%s): %s. This is reported once a window at most; every refusal is in the receipts", e.Agent, where, alert.Field(e.Error))
	case mcpcore.CauseRowLimit:
		return add(alert.KindRefused, "the MCP server stopped an action that would change more than %s %s, the limit for one action (%s): %s. %s", info("limit"), unit, where, undone, limitOnce)
	case mcpcore.CauseWindowRows:
		if id := info("unsettled"); id != "" {
			return add(alert.KindRefused, "the MCP server stopped an action (%s): action %s was cut off in the middle and has no outcome yet, so it counts as the most that could have changed (%s %s), and nothing more fits into the limit of %s in %s; %s. The limit is not used up: the server asks for the outcome by itself. %s",
				where, id, info("unsettled_rows"), unit, info("limit"), info("window"), undone, limitOnce)
		}
		return add(alert.KindRefused, "the MCP server stopped an action (%s): with it the agent would have changed more than %s %s in %s, and that is the limit; %s. %s", where, info("limit"), unit, info("window"), undone, limitOnce)
	}
	if mcpcore.ByRules(e.Cause) {
		return ev, false
	}
	return add(alert.KindRefused, "the MCP server stopped an action (%s, %s): %s", where, alert.Field(e.Cause), undone)
}

// limitOnce — слова тревоги о пределе (said).
const limitOnce = "This is reported once in ten minutes at most; every refusal is in the receipts"

func plural(n, unit string) string {
	if n == "1" {
		return strings.TrimSuffix(unit, "s")
	}
	return unit
}

// recordOf — чем названа запись изменения («id 410»): по ней человек найдёт её
// в системе. Длинного названия, в котором может быть что угодно, нет.
func recordOf(body json.RawMessage) string {
	var b struct {
		Change json.RawMessage `json:"change"`
		Record string          `json:"record"`
	}
	if json.Unmarshal(body, &b) != nil {
		return ""
	}
	rec := alert.Field(b.Record)
	if len(b.Change) > 0 {
		c, err := gateway.ParseChange(b.Change)
		if err != nil {
			return ""
		}
		rec = alert.Field(c.RecordText())
	}
	if len(rec) > 100 {
		return ""
	}
	return rec
}

// notifyText — строка -check о тревогах; ключей и адресов получателей в ней
// нет.
func notifyText(cfg *Config) []string {
	n := cfg.Notify
	if n == nil {
		if cfg.System == "postgres" {
			return nil
		}
		return []string{"alerts: none (no notify in the config): people learn of an unknown outcome or of an action that waits for them only from the agent and the pages"}
	}
	var to []string
	for _, t := range n.To {
		s := t.Name
		if t.Type != t.Name {
			s += " (" + t.Type + ")"
		}
		to = append(to, s)
	}
	return []string{fmt.Sprintf("alerts: to %s, the queue is %s; try them with -notify-test", strings.Join(to, ", "), n.File)}
}

// notifyTest шлёт каждому получателю сообщение проверки той же дорогой, какой
// пойдёт тревога: дошло ли — видно сразу, а не в день, когда она понадобится.
// 1 — хоть один не принял.
func notifyTest(cfg *Config, stdout, stderr io.Writer) int {
	if cfg.Notify == nil {
		fmt.Fprintln(stderr, `error: the settings have no "notify" section: there is nobody to tell`)
		return 1
	}
	code := 0
	for _, t := range cfg.Notify.To {
		if err := tryTarget(t, cfg.title()); err != nil {
			fmt.Fprintf(stderr, "%s: not delivered: %v\n", t.Name, err)
			code = 1
			continue
		}
		fmt.Fprintf(stdout, "%s: the target took the message; see that it is where the people who must know read it\n", t.Name)
	}
	return code
}

// tryTarget — одно сообщение получателю t через очередь во временном каталоге.
func tryTarget(t alert.Target, title string) error {
	dir, err := os.MkdirTemp("", "esmcp-notify-test")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	var said lastWarning
	file := filepath.Join(dir, "alerts.jsonl")
	n, err := alert.Start(alert.Options{File: file, Dir: dir, Targets: []alert.Target{t}, Text: alert.TextOptions{Title: title}, Retry: 500 * time.Millisecond}, slog.New(&said))
	if err != nil {
		return err
	}
	q, err := alert.OpenLog(file)
	if err != nil {
		n.Close()
		return err
	}
	defer q.Close()
	q.OnAppend(n.Wake)
	ev := alert.Event{}
	ev.Add("test", "this is a test of the alerts of this server (esmcp -notify-test): nothing has happened. An action that waits for a person or whose outcome is not known will be told of here")
	if err := q.Append(ev); err != nil {
		n.Close()
		return err
	}
	// Ждём, пока сообщение уйдёт или получатель откажет, но не вечно.
	for until := time.Now().Add(20 * time.Second); time.Now().Before(until); time.Sleep(50 * time.Millisecond) {
		if st := n.Stats()[0]; st.Failing || sentTo(dir, t.Name, file) {
			break
		}
	}
	n.Close()
	if !sentTo(dir, t.Name, file) {
		return errors.New(or(said.text(), "no answer in 20 seconds"))
	}
	return nil
}

// sentTo — курсор получателя name дошёл до конца очереди file.
func sentTo(dir, name, file string) bool {
	var c struct {
		Offset int64 `json:"offset"`
	}
	data, err := os.ReadFile(filepath.Join(dir, "notify-"+name+".json"))
	fi, err2 := os.Stat(file)
	return err == nil && err2 == nil && json.Unmarshal(data, &c) == nil && c.Offset == fi.Size() && fi.Size() > 0
}

func or(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

// lastWarning — последнее, что доставка сказала в журнал: почему получатель не
// принял сообщение.
type lastWarning struct {
	mu   sync.Mutex
	said string
}

func (l *lastWarning) Enabled(_ context.Context, lv slog.Level) bool { return lv >= slog.LevelWarn }
func (l *lastWarning) WithAttrs([]slog.Attr) slog.Handler            { return l }
func (l *lastWarning) WithGroup(string) slog.Handler                 { return l }
func (l *lastWarning) Handle(_ context.Context, r slog.Record) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	r.Attrs(func(a slog.Attr) bool {
		if a.Key == "err" {
			l.said = a.Value.String()
		}
		return true
	})
	return nil
}

func (l *lastWarning) text() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.said
}
