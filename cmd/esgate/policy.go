package main

// esgate policy — правила (internal/policy, DECISIONS, пп. 106, 118):
// показать правила файла — шлюза и других служб (серверов баз esmcp) — и
// что по ним можно человеку. Шлюз и серверы баз читают файл правил сами и
// берут его замену без перезапуска; команды только читают — новую версию
// файла можно проверить ими до того, как она заменит старую (-file).

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/llmgate"
	"github.com/Nikolay1994Kaz/evidencestore/internal/policy"
	"github.com/Nikolay1994Kaz/evidencestore/internal/users"
	"github.com/Nikolay1994Kaz/evidencestore/internal/winacl"
)

const policyUsage = `esgate policy — the rules of the gateway and of the database servers

  esgate policy show [-config gate.json] [-file rules.json]
  esgate policy can  [-config gate.json] [-file rules.json] -name NAME [-group GROUP]...

show prints the rules of the file: its version (its SHA-256), the groups,
every rule of the gateway with its number, then the rules of each other
service of the file (a database server, esmcp), as that server reads them.
can prints what the rules let a person do on each route of the gateway and
in each database of the file, with the limits (NAME: their name or email on
the users list, or the email of a person a service such as Open WebUI names
without an entry, by its domain). -group names a group of the service the
person is in (Open WebUI's groups), once for each: those count only for the
requests that service sends to the gateway.

-file reads that file instead of the one in the config, against the same
routes and users list: check a new version before it replaces the old one.
The gateway and the database servers take a change of the rules file within
10 seconds, without a restart; a version with an error stays out of use,
and the log says why. show exits with 1 when the rules of any service have
an error.
`

// policyCmd выполняет esgate policy …; код выхода: 0 — сделано, 1 — файл
// правил с ошибкой или человеку нельзя ничего, 2 — команда не та.
func policyCmd(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, policyUsage)
		return 2
	}
	fs := flag.NewFlagSet("esgate policy "+args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)
	path := fs.String("config", "gate.json", "gateway config")
	file := fs.String("file", "", "the rules file to read instead of the one in the config: to check a new version before it replaces the old one")
	name := fs.String("name", "", "can: the person's name or email on the users list, or the email a service names them by")
	var groups []string
	fs.Func("group", "can: a group of the service the person is in (Open WebUI); once for each group", func(g string) error {
		if !users.ValidGroupName(g) {
			return fmt.Errorf("%q: 1 to 128 characters, without control characters, spaces at the ends, a comma or %%", g)
		}
		groups = append(groups, g)
		return nil
	})
	switch args[0] {
	case "show", "can":
	default:
		fmt.Fprint(stderr, policyUsage)
		return 2
	}
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "esgate policy %s: unexpected %q\n", args[0], fs.Arg(0))
		return 2
	}
	if args[0] == "can" && *name == "" {
		fmt.Fprintln(stderr, "esgate policy can: -name names the person")
		return 2
	}
	cfg, err := loadConfig(*path)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	rulesFile := cfg.Policy
	if *file != "" {
		rulesFile = *file
	}
	if rulesFile == "" {
		fmt.Fprintf(stderr, "error: %s names no rules file (policy): the gateway has no rules, and whom the users list lets in may use every route\n", *path)
		return 1
	}
	if cfg.UsersFile == "" {
		fmt.Fprintf(stderr, "error: %s names no users file (users_file): the rules speak of the people on it\n", *path)
		return 1
	}
	rules, err := loadRules(cfg, rulesFile, nil)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	rs := rules.Rules()
	others, err := otherServices(rs, rules.Path())
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	if args[0] == "show" {
		return policyShow(rs, rules.Path(), others, stdout, stderr)
	}
	people, err := users.Load(cfg.UsersFile, users.Options{Service: cfg.Service})
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	return policyCan(cfg, rs, others, people.People(), *name, groups, time.Now(), stdout)
}

// otherRules — правила другой службы файла (п. 118): rules — как их читает
// она сама, err — ошибка в них (её сервер держит версию, прочитанную до
// неё, а не запущен — не запустится).
type otherRules struct {
	service string
	rules   *policy.Rules
	err     error
}

// otherServices — правила других служб файла той же версии, что у шлюза
// (rs): каждая — как база (её читает esmcp); не годится как база, но годится
// как шлюз — второй шлюз. Ошибка — у той, что не годится ни так, ни так:
// такую, как её скажет сервер базы.
func otherServices(rs *policy.Rules, path string) ([]otherRules, error) {
	names := rs.OtherServices()
	if len(names) == 0 {
		return nil, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if sum := sha256.Sum256(raw); hex.EncodeToString(sum[:]) != rs.Version() {
		return nil, fmt.Errorf("%s changed while it was read: run the command again", path)
	}
	var out []otherRules
	for _, svc := range names {
		r, err := policy.Parse(raw, svc, policy.DB)
		if err != nil {
			if l, lerr := policy.Parse(raw, svc, policy.LLM); lerr == nil {
				r, err = l, nil
			}
		}
		out = append(out, otherRules{service: svc, rules: r, err: err})
	}
	return out, nil
}

// policyShow печатает правила шлюза, затем правила каждой другой службы
// файла; код 1 — в правилах какой-то службы ошибка.
func policyShow(rs *policy.Rules, path string, others []otherRules, stdout, stderr io.Writer) int {
	for _, line := range rs.Text(path) {
		fmt.Fprintln(stdout, line)
	}
	code := 0
	for _, o := range others {
		if o.err != nil {
			fmt.Fprintf(stderr, "error: the rules of %s (its server keeps the version it read before): %v\n", o.service, o.err)
			code = 1
			continue
		}
		what := "a database server, esmcp"
		if o.rules.Kind() == policy.LLM {
			what = "another gateway"
		}
		fmt.Fprintf(stdout, "rules of %s (%s):\n", o.service, what)
		for _, line := range o.rules.RulesText() {
			fmt.Fprintln(stdout, line)
		}
		fmt.Fprintln(stdout, o.rules.RefusedText())
	}
	return code
}

// policyCan печатает, что правила rs позволяют человеку name на каждом
// маршруте шлюза, а правила баз из others (п. 118) — в каждой базе;
// groups — группы службы, которыми его назвали бы (п. 107): они — только
// для шлюза. Нет в списке — человек без записи, если его почту назовёт
// служба со своим domain (users.Unlisted). Код 0 — можно хоть что-то.
func policyCan(cfg *Config, rs *policy.Rules, others []otherRules, people []users.Entry, name string, groups []string, now time.Time, stdout io.Writer) int {
	p, found := findPerson(people, name)
	var via users.Entry // служба, которая назовёт человека без записи
	if !found {
		var err error
		if p, via, err = unlistedPerson(people, name, rs.Service()); err != nil {
			fmt.Fprintf(stdout, "%s: the gateway refuses them before the rules\n", err)
			return 1
		}
		if via.Name == "" {
			fmt.Fprintf(stdout, "%s is not on the users list %s: the gateway refuses them before the rules\n", name, cfg.UsersFile)
			return 1
		}
	}
	// Человека без записи пускает служба: её срок и access.
	gate := p
	if via.Name != "" {
		gate = via
	}
	var dbs []otherRules
	for _, o := range others {
		if o.err != nil || o.rules.Kind() == policy.DB {
			dbs = append(dbs, o)
		}
	}
	switch {
	case p.Vouches != "":
		fmt.Fprintf(stdout, "%s is a service that names people (%s): the rules apply to the people it names, not to it\n", p.Name, p.Vouches)
		return 1
	case !gate.Expires.IsZero() && !now.Before(gate.Expires):
		fmt.Fprintf(stdout, "%s: the term of their token ended at %s: the gateway refuses them before the rules\n", gate.Name, gate.Expires.Format("2006-01-02 15:04"))
		return 1
	case !gate.Allowed && len(dbs) == 0:
		fmt.Fprintf(stdout, "%s may not use %s (access on the users list): the gateway refuses them before the rules\n", gate.Name, rs.Service())
		return 1
	}
	about := "no department"
	if p.Department != "" {
		about = "department " + p.Department
	}
	if via.Name != "" {
		about = fmt.Sprintf("%s, not on the users list: %s names them by the domain %s; %s", p.Email, via.Name, via.Domain, about)
	}
	if len(groups) > 0 {
		about += "; groups of the service " + strings.Join(groups, ", ")
	}
	fmt.Fprintf(stdout, "%s (%s), rules version %s:\n", p.Name, about, rs.Short())
	some := false
	if !gate.Allowed {
		fmt.Fprintf(stdout, "  %s: refused before the rules: %s is not in the access of %s on the users list\n", rs.Service(), rs.Service(), gate.Name)
	}
	for _, r := range cfg.routes {
		if !gate.Allowed {
			break
		}
		d := rs.Decide(policy.Person{Name: p.Name, Department: p.Department, Groups: groups}, r.Path)
		if d.Rule == 0 {
			fmt.Fprintf(stdout, "  %s: refused: no rule lets %s use it\n", r.Path, p.Name)
			continue
		}
		some = true
		line := fmt.Sprintf("  %s: rule %d", r.Path, d.Rule)
		if d.PerDay > 0 {
			line += fmt.Sprintf(", %d requests a day", d.PerDay)
		}
		// Личное проверяет и уводит маршрут, а не правило: private в
		// правиле только требует, чтобы маршрут это умел.
		switch {
		case r.Local:
			line += ", the model on the office's own server"
		case r.Private != nil:
			line += ", what is found private goes to the local model"
		}
		fmt.Fprintln(stdout, line)
	}
	for _, o := range dbs {
		if canDB(cfg.UsersFile, o, p, via, stdout) {
			some = true
		}
	}
	if !some {
		return 1
	}
	return 0
}

// canDB печатает, что правила базы o позволяют человеку p: права и
// пределы правила, которое решит. Сервер базы знает только людей из
// списка сотрудников (и своих агентов): человека без записи (via) он не
// пускает. true — можно хоть читать.
func canDB(usersFile string, o otherRules, p, via users.Entry, stdout io.Writer) bool {
	if o.err != nil {
		fmt.Fprintf(stdout, "  %s: its rules have an error (its server keeps the version it read before): %v\n", o.service, o.err)
		return false
	}
	if via.Name != "" {
		fmt.Fprintf(stdout, "  %s: refused before the rules: its server knows only the people on the users list\n", o.service)
		return false
	}
	list, err := users.Load(usersFile, users.Options{Service: o.service})
	if err != nil {
		fmt.Fprintf(stdout, "  %s: the users list: %v\n", o.service, err)
		return false
	}
	if e, _ := findPerson(list.People(), p.Name); !e.Allowed {
		fmt.Fprintf(stdout, "  %s: refused before the rules: %s is not in the access of %s on the users list\n", o.service, o.service, p.Name)
		return false
	}
	g := o.rules.Grant(policy.Person{Name: p.Name, Department: p.Department})
	if g.Rule == 0 {
		fmt.Fprintf(stdout, "  %s: refused: no rule lets %s use it\n", o.service, p.Name)
		return false
	}
	fmt.Fprintf(stdout, "  %s: rule %d, %s\n", o.service, g.Rule, policy.GrantText(g))
	return true
}

// findPerson — запись списка по имени, а нет такого имени — по почте
// (Open WebUI называет людей почтой).
func findPerson(people []users.Entry, name string) (users.Entry, bool) {
	for _, p := range people {
		if p.Name == name {
			return p, true
		}
	}
	for _, p := range people {
		if p.Vouches == "" && p.Email != "" && strings.EqualFold(p.Email, strings.TrimSpace(name)) {
			return p, true
		}
	}
	return users.Entry{}, false
}

// unlistedPerson — человек не из списка, которого назовёт служба с domain
// его почты: via.Name == "" — такой службы нет. Ошибка — служба с этим
// доменом есть, а имя из почты не годится или занято (users.Unlisted).
func unlistedPerson(people []users.Entry, email, service string) (p, via users.Entry, err error) {
	for _, svc := range people {
		if svc.Vouches == "" || svc.Domain == "" {
			continue
		}
		p, err := users.Unlisted(people, svc, email, service)
		if errors.Is(err, users.ErrForeignDomain) || errors.Is(err, users.ErrNotNamed) {
			continue
		}
		return p, svc, err
	}
	return users.Entry{}, users.Entry{}, nil
}

// loadRules — файл правил шлюза, когда он назван (file != ""): версия
// проверяется маршрутами шлюза (llmgate.RulesCheck) и правами на файл — кто
// может его менять, тот раздаёт облако (под Unix права не проверяются, как у
// файла настроек). log == nil — без журнала.
func loadRules(cfg *Config, file string, log *slog.Logger) (*policy.File, error) {
	if file == "" {
		return nil, nil
	}
	routes := llmgate.RulesCheck(cfg.routes)
	return policy.Load(file, policy.Options{
		Service: cfg.Service,
		Check: func(r *policy.Rules) error {
			if err := winacl.CheckConfig(file); err != nil {
				return err
			}
			return routes(r)
		},
		Log: log,
	})
}
