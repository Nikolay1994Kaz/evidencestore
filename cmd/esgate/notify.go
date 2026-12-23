package main

// Тревоги шлюза (DECISIONS, п. 132): личное ушло в облако — человеку в
// Telegram, в Slack-совместимый веб-хук или на свой адрес. Очередь и доставка —
// internal/alert, те же, что у сборщика: тревога сначала ложится в файл, и
// получатель, который не отвечает, получит её позже.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/alert"
	"github.com/Nikolay1994Kaz/evidencestore/internal/llmgate"
	"github.com/Nikolay1994Kaz/evidencestore/internal/metrics"
	"github.com/Nikolay1994Kaz/evidencestore/internal/winacl"
)

// NotifyConfig — раздел "notify" настроек.
type NotifyConfig struct {
	// To — получатели: type telegram (token, chat), slack (url), json (url);
	// name — имя, если их несколько одного вида.
	To []alert.Target `json:"to"`
	// Kinds — о каких видах личного тревога (iin, card, secret…); пусто — обо
	// всех, что ищет проверка.
	Kinds []string `json:"kinds"`
	// EveryMinutes — об одном человеке и виде — не чаще; 0 — 60. Пропущенные
	// разговоры называет числом следующая тревога.
	EveryMinutes float64 `json:"every_minutes"`
	// Language — язык сообщений: en (по умолчанию) или ru.
	Language string `json:"language"`
	// Page — адрес страницы руководителя (esview): в сообщении — ссылка на
	// карточку запроса. Пусто — без ссылки.
	Page string `json:"page"`
	// File — очередь тревог; по умолчанию alerts.jsonl рядом с файлом
	// квитанций. Рядом с ней — курсоры получателей.
	File string `json:"file"`
}

// maxEveryMinutes — неделя: реже — это уже не тревога.
const maxEveryMinutes = 7 * 24 * 60

// checkNotify проверяет раздел и ставит умолчания; receipts — файл квитанций.
func checkNotify(n *NotifyConfig, receipts string, rel func(*string)) error {
	var errs []error
	if len(n.To) == 0 {
		errs = append(errs, errors.New("notify.to: name at least one target, such as {\"type\": \"telegram\", \"token\": \"…\", \"chat\": \"…\"}"))
	}
	if err := alert.ValidateTargets(n.To); err != nil {
		errs = append(errs, fmt.Errorf("notify: %w", err))
	}
	if n.EveryMinutes < 0 || n.EveryMinutes > maxEveryMinutes {
		errs = append(errs, fmt.Errorf("notify.every_minutes %g: from 0 to %d; 0 is %g", n.EveryMinutes, maxEveryMinutes, llmgate.DefaultExposedEvery.Minutes()))
	}
	if n.Language != "" && !slices.Contains(alert.Languages, n.Language) {
		errs = append(errs, fmt.Errorf("notify.language %q: %s", n.Language, strings.Join(alert.Languages, " or ")))
	}
	if n.Page != "" {
		if u, err := url.Parse(n.Page); err != nil || u.Host == "" || u.Scheme != "https" && u.Scheme != "http" || u.RawQuery != "" || u.Fragment != "" {
			errs = append(errs, fmt.Errorf("notify.page %q: the address of the manager's page, such as https://view.office.example:8096/", n.Page))
		}
	}
	rel(&n.File)
	if n.File == "" && receipts != "" {
		n.File = filepath.Join(filepath.Dir(receipts), "alerts.jsonl")
	}
	return errors.Join(errs...)
}

func (n *NotifyConfig) text(gatewayName string) alert.TextOptions {
	return alert.TextOptions{Title: gatewayName, Language: n.Language, Page: n.Page}
}

// alerts — очередь тревог шлюза и её доставка; nil — раздела "notify" нет.
type alerts struct {
	log      *alert.Log
	notifier *alert.Notifier
}

// openAlerts открывает очередь и начинает доставку.
func openAlerts(cfg *Config, log *slog.Logger) (*alerts, error) {
	if cfg.Notify == nil {
		return nil, nil
	}
	dir := filepath.Dir(cfg.Notify.File)
	if err := winacl.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("notify: %w", err)
	}
	if err := winacl.Check(dir, alertsWhy); err != nil {
		return nil, err
	}
	l, err := alert.OpenLog(cfg.Notify.File)
	if err != nil {
		return nil, fmt.Errorf("notify: %w", err)
	}
	n, err := alert.Start(alert.Options{File: cfg.Notify.File, Dir: dir, Targets: cfg.Notify.To, Text: cfg.Notify.text(cfg.Gateway)}, log)
	if err != nil {
		l.Close()
		return nil, fmt.Errorf("notify: %w", err)
	}
	l.OnAppend(n.Wake)
	return &alerts{log: l, notifier: n}, nil
}

// alertsWhy — чем опасен каталог тревог, открытый всем.
const alertsWhy = "whoever reads it sees whose private data went to the cloud and when, and a line added there is sent as an alert"

// raise — тревога шлюза (llmgate.Config.Exposed): строка в файл; доставка —
// своим ходом.
func (a *alerts) raise(log *slog.Logger) func(llmgate.Exposure) {
	return func(x llmgate.Exposure) {
		r := &alert.Request{ID: x.Req, User: x.User, Department: x.Department, Owner: x.Owner, Client: x.Client, More: x.More}
		var names []string
		for _, f := range x.Found {
			r.Found = append(r.Found, alert.Found{Kind: f.Kind, N: f.N})
			names = append(names, fmt.Sprintf("%s ×%d", f.Kind, f.N))
		}
		e := alert.Event{Time: x.At.UTC().Format(time.RFC3339Nano), Request: r}
		e.Add(alert.KindPrivateToCloud, strings.Join(names, ", "))
		log.Warn("private data went to the cloud", "user", x.User, "client", x.Client, "found", strings.Join(names, ", "), "req", x.Req)
		if err := a.log.Append(e); err != nil {
			log.Error("an alert was not written: nobody will be told of it", "user", x.User, "req", x.Req, "err", err)
		}
	}
}

// Close досылает очередь (не дольше нескольких секунд) и закрывает файл.
func (a *alerts) Close() {
	if a == nil {
		return
	}
	a.notifier.Close()
	_ = a.log.Close()
}

// metrics — показатели шлюза и, с тревогами, их очередей.
func (a *alerts) metrics(collect func() []metrics.Family) func() []metrics.Family {
	if a == nil {
		return collect
	}
	return func() []metrics.Family {
		waiting := metrics.Family{Name: "esgate_alerts_waiting", Help: "alerts about private data in the cloud not yet delivered, by target", Type: metrics.Gauge}
		failing := metrics.Family{Name: "esgate_alerts_target_failing", Help: "1 while a notify target refuses or cannot be reached", Type: metrics.Gauge}
		for _, t := range a.notifier.Stats() {
			l := [][2]string{{"target", t.Name}}
			waiting.Samples = append(waiting.Samples, metrics.Sample{Labels: l, Value: float64(t.Waiting)})
			v := 0.0
			if t.Failing {
				v = 1
			}
			failing.Samples = append(failing.Samples, metrics.Sample{Labels: l, Value: v})
		}
		return append(collect(), waiting, failing)
	}
}

// notifyText — строка -check о тревогах; ключей и адресов получателей в ней
// нет.
func notifyText(cfg *Config) []string {
	n := cfg.Notify
	if n == nil {
		return nil
	}
	var to []string
	for _, t := range n.To {
		s := t.Name
		if t.Type != t.Name {
			s += " (" + t.Type + ")"
		}
		to = append(to, s)
	}
	about := "any kind of private data"
	if len(n.Kinds) > 0 {
		about = strings.Join(n.Kinds, ", ")
	}
	every := n.EveryMinutes
	if every == 0 {
		every = llmgate.DefaultExposedEvery.Minutes()
	}
	return []string{fmt.Sprintf("alerts about private data in the cloud (%s) -> %s, at most one in %g minutes about a person and a kind; try them with -notify-test", about, strings.Join(to, ", "), every)}
}

// notifyTest шлёт каждому получателю сообщение проверки: дошло ли — видно сразу,
// а не в день, когда тревога понадобится. 1 — хоть один не принял.
func notifyTest(cfg *Config, stdout, stderr io.Writer) int {
	if cfg.Notify == nil {
		fmt.Fprintln(stderr, `error: the settings have no "notify" section: there is nobody to tell`)
		return 1
	}
	code := 0
	o := cfg.Notify.text(cfg.Gateway)
	for _, t := range cfg.Notify.To {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		err := alert.Send(ctx, t, alert.TestText(o), o.Title)
		cancel()
		if err != nil {
			fmt.Fprintf(stderr, "%s: not delivered: %v\n", t.Name, err)
			code = 1
			continue
		}
		fmt.Fprintf(stdout, "%s: the target took the message; see that it is where the people who must know read it\n", t.Name)
	}
	return code
}
