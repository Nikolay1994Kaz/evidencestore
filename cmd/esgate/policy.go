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
	"slices"
	"strings"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/approval"
	"github.com/Nikolay1994Kaz/evidencestore/internal/llmgate"
	"github.com/Nikolay1994Kaz/evidencestore/internal/policy"
	"github.com/Nikolay1994Kaz/evidencestore/internal/users"
	"github.com/Nikolay1994Kaz/evidencestore/internal/winacl"
)

const policyUsage = `esgate policy — the rules of the gateway and of the MCP servers

  esgate policy show [-config gate.json] [-file rules.json]
  esgate policy can  [-config gate.json] [-file rules.json] -name NAME [-group GROUP]...

show prints the rules of the file: its version (its SHA-256), the groups,
every rule of the gateway with its number, then the rules of each other
service of the file (an MCP server, esmcp), as that server reads them.
can prints what the rules let a person or an agent do on each route of the
gateway and at each MCP server of the file, with the limits, and who can allow
the changes that wait for a person (NAME: the name or email on the users list,
or the email of a person a service such as Open WebUI names without an entry,
by its domain). -group names a group of the service the person is in (Open
WebUI's groups), once for each: those count only for the requests that service
sends to the gateway.

-file reads that file instead of the one in the config, against the same
routes and users list: check a new version before it replaces the old one.
The gateway and the MCP servers take a change of the rules file within
10 seconds, without a restart; a version with an error stays out of use,
and the log says why. show exits with 1 when the rules of any service have
an error.

A file with rules of MCP servers only (as install-mcp.sh and
install-mcp.ps1 make it, before the chat's installer adds the gateway's) is
shown all the same: the rules of those servers, and that the gateway does
not start with it. That is an error, exit code 1, only when the config names
this file as the gateway's rules (policy).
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
	// Файл без правил шлюза (P-841) — правила баз в нём всё равно видны:
	// gate.rs == nil, а службы и версию называет ошибка разбора.
	var gate gateRules
	rules, err := loadRules(cfg, rulesFile, nil)
	var none *policy.NoRulesError
	switch {
	case errors.As(err, &none):
		if err := winacl.CheckConfig(rulesFile); err != nil { // как у шлюза и серверов баз
			fmt.Fprintln(stderr, "error:", err)
			return 1
		}
		gate = gateRules{service: none.Service, version: none.Version, others: none.Others, own: sameFile(rulesFile, cfg.Policy)}
	case err != nil:
		fmt.Fprintln(stderr, "error:", err)
		return 1
	default:
		rs := rules.Rules()
		gate = gateRules{rs: rs, service: rs.Service(), version: rs.Version(), others: rs.OtherServices()}
	}
	others, err := otherServices(gate.others, gate.version, rulesFile)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	if args[0] == "show" {
		return policyShow(gate, rulesFile, others, stdout, stderr)
	}
	people, err := users.Load(cfg.UsersFile, users.Options{Service: cfg.Service})
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	return policyCan(cfg, gate, others, people.People(), *name, groups, time.Now(), stdout, stderr)
}

// gateRules — правила шлюза из файла: rs; nil — их в файле нет (P-841), и
// шлюз с этим файлом не запустится. own — файл назван в настройках
// (policy): шлюз его и читает, тогда это ошибка. service, version, others
// — имя шлюза, SHA-256 файла и другие службы его правил.
type gateRules struct {
	rs      *policy.Rules
	service string
	version string
	others  []string
	own     bool
}

// noGateText — строка о файле без правил шлюза.
func (g gateRules) noGateText() string {
	if g.own {
		return fmt.Sprintf("no rule is for %s: the gateway keeps the rules it read before and does not start with this file", g.service)
	}
	return fmt.Sprintf("no rule is for %s: the gateway does not start with this file as its rules (policy); the MCP servers read theirs from it", g.service)
}

// sameFile — a и b — один файл (пути бывают относительными, ссылками);
// не открылся какой-то — нет.
func sameFile(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	fa, err := os.Stat(a)
	if err != nil {
		return false
	}
	fb, err := os.Stat(b)
	return err == nil && os.SameFile(fa, fb)
}

// otherRules — правила другой службы файла (п. 118): rules — как их читает
// она сама, err — ошибка в них (её сервер держит версию, прочитанную до
// неё, а не запущен — не запустится).
type otherRules struct {
	service string
	rules   *policy.Rules
	err     error
}

// otherServices — правила других служб файла (names) той же версии, что
// прочитал шлюз (version): каждая — как база (её читает esmcp); не годится
// как база, но годится как шлюз — второй шлюз. Ошибка — у той, что не
// годится ни так, ни так: такую, как её скажет сервер базы.
func otherServices(names []string, version, path string) ([]otherRules, error) {
	if len(names) == 0 {
		return nil, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if sum := sha256.Sum256(raw); hex.EncodeToString(sum[:]) != version {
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
// файла; код 1 — в правилах какой-то службы ошибка. Правил шлюза нет
// (P-841) — строка о том и группы, а код 1 — когда файл его (own) или
// других правил в нём тоже нет.
func policyShow(gate gateRules, path string, others []otherRules, stdout, stderr io.Writer) int {
	code := 0
	if rs := gate.rs; rs != nil {
		for _, line := range rs.Text(path) {
			fmt.Fprintln(stdout, line)
		}
	} else {
		n := 0
		for _, o := range others {
			if o.err == nil {
				n += len(o.rules.Own())
			}
		}
		fmt.Fprintf(stdout, "rules %s, version %s: no rule of %s (and %d of other services)\n", path, gate.version, gate.service, n)
		for _, o := range others {
			if o.err == nil { // группы — общие на файл: их знает любая служба
				for _, line := range o.rules.GroupsText() {
					fmt.Fprintln(stdout, line)
				}
				break
			}
		}
		fmt.Fprintln(stdout, gate.noGateText())
		if gate.own {
			fmt.Fprintf(stderr, "error: %s, the gateway's rules file, has no rules for %s\n", path, gate.service)
			code = 1
		}
		if len(others) == 0 {
			fmt.Fprintf(stderr, "error: %s has no rules of any service\n", path)
			code = 1
		}
	}
	for _, o := range others {
		if o.err != nil {
			fmt.Fprintf(stderr, "error: the rules of %s (its server keeps the version it read before): %v\n", o.service, o.err)
			code = 1
			continue
		}
		what := "an MCP server, esmcp"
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

// policyCan печатает, что правила шлюза позволяют человеку name на каждом
// маршруте, а правила баз из others (п. 118) — в каждой базе; groups —
// группы службы, которыми его назвали бы (п. 107): они — только для шлюза.
// Нет в списке — человек без записи, если его почту назовёт служба со
// своим domain (users.Unlisted). Код 0 — можно хоть что-то; правил шлюза в
// файле нет (P-841) — строка о том вместо маршрутов, а файл шлюза — код 1.
func policyCan(cfg *Config, gate gateRules, others []otherRules, people []users.Entry, name string, groups []string, now time.Time, stdout, stderr io.Writer) int {
	rs, service := gate.rs, gate.service
	p, found := findPerson(people, name)
	var via users.Entry // служба, которая назовёт человека без записи
	if !found {
		var err error
		if p, via, err = unlistedPerson(people, name, service); err != nil {
			fmt.Fprintf(stdout, "%s: the gateway refuses them before the rules\n", err)
			return 1
		}
		if via.Name == "" {
			fmt.Fprintf(stdout, "%s is not on the users list %s: the gateway refuses them before the rules\n", name, cfg.UsersFile)
			return 1
		}
	}
	// Человека без записи пускает служба: её срок и access.
	entry := p
	if via.Name != "" {
		entry = via
	}
	var dbs []otherRules
	for _, o := range others {
		if o.err != nil || o.rules.Kind() == policy.DB {
			dbs = append(dbs, o)
		}
	}
	switch {
	case p.Vouches != "":
		return canService(p, dbs, now, stdout)
	case p.Orphan:
		fmt.Fprintf(stdout, "nobody answers for %s: its owner %s is not a person on the users list, so every service refuses it before the rules (esgate users owner names another)\n", p.Name, p.Owner)
		return 1
	case !entry.Expires.IsZero() && !now.Before(entry.Expires):
		fmt.Fprintf(stdout, "%s: the term of their token ended at %s: the gateway refuses them before the rules\n", entry.Name, entry.Expires.Format("2006-01-02 15:04"))
		return 1
	case !entry.Allowed && len(dbs) == 0:
		fmt.Fprintf(stdout, "%s may not use %s (access on the users list): the gateway refuses them before the rules\n", entry.Name, service)
		return 1
	}
	about := "no department"
	if p.Department != "" {
		about = "department " + p.Department
	}
	if p.Owner != "" {
		about = "an agent, " + p.Owner + " answers for it; " + about
	}
	if via.Name != "" {
		about = fmt.Sprintf("%s, not on the users list: %s names them by the domain %s; %s", p.Email, via.Name, via.Domain, about)
	}
	if len(groups) > 0 {
		about += "; groups of the service " + strings.Join(groups, ", ")
	}
	fmt.Fprintf(stdout, "%s (%s), rules version %s:\n", p.Name, about, gate.version[:12])
	some := false
	switch {
	case !entry.Allowed:
		fmt.Fprintf(stdout, "  %s: refused before the rules: %s is not in the access of %s on the users list\n", service, service, entry.Name)
	case rs == nil:
		fmt.Fprintf(stdout, "  %s: %s\n", service, gate.noGateText())
	}
	for _, r := range cfg.routes {
		if !entry.Allowed || rs == nil {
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
		if d.TokensPerDay > 0 {
			line += fmt.Sprintf(", %d tokens a day", d.TokensPerDay)
		}
		// Личное проверяет и уводит маршрут, а не правило: private в
		// правиле только требует, чтобы маршрут это умел.
		switch {
		case r.Local:
			line += ", the model on the office's own server"
		case r.Labels && r.Private != nil:
			line += ", labels stand for what is found private; what they cannot stand for goes to the local model"
		case r.Labels:
			line += ", labels stand for what is found private; a request with what they cannot stand for is refused"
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
	if rs == nil && gate.own {
		fmt.Fprintf(stderr, "error: the gateway's rules file has no rules for %s\n", service)
		return 1
	}
	if !some {
		return 1
	}
	return 0
}

// canService печатает, что может служба p, которая называет людей: сама —
// ничего, а люди, которых она назовёт, — по правилам о них самих, и в базу — если
// та в access и у неё (DECISIONS, п. 156). Код 0 — ей открыта хоть одна база.
func canService(p users.Entry, dbs []otherRules, now time.Time, stdout io.Writer) int {
	fmt.Fprintf(stdout, "%s is a service that names people (%s): the rules apply to the people it names, not to it\n", p.Name, p.Vouches)
	if !p.Expires.IsZero() && !now.Before(p.Expires) {
		fmt.Fprintf(stdout, "the term of its token ended at %s: every service refuses the people it names\n", p.Expires.Format("2006-01-02 15:04"))
		return 1
	}
	code := 1
	for _, o := range dbs {
		if !slices.Contains(p.Access, o.service) {
			fmt.Fprintf(stdout, "  %s: closed to them: %s is not in the access of %s on the users list\n", o.service, o.service, p.Name)
			continue
		}
		code = 0
		fmt.Fprintf(stdout, "  %s: open to those of them who are on the users list with %s in their own access, each by the rules of their own name and department\n", o.service, o.service)
	}
	return code
}

// canDB печатает, что правила базы o позволяют человеку p: права и
// пределы правила, которое решит, кто решает о том, что оно отдаёт на
// одобрение, и через какой чат он сюда придёт. Сервер базы знает только людей из
// списка сотрудников (и своих агентов): человека без записи (via) он не пускает.
// true — можно хоть читать.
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
	people := list.People()
	if e, _ := findPerson(people, p.Name); !e.Allowed {
		fmt.Fprintf(stdout, "  %s: refused before the rules: %s is not in the access of %s on the users list\n", o.service, o.service, p.Name)
		return false
	}
	g := o.rules.Grant(policy.Person{Name: p.Name, Department: p.Department})
	if g.Rule == 0 {
		fmt.Fprintf(stdout, "  %s: refused: no rule lets %s use it\n", o.service, p.Name)
		return false
	}
	fmt.Fprintf(stdout, "  %s: rule %d, %s\n", o.service, g.Rule, policy.GrantText(g))
	if g.Approve {
		// Чьего одобрения ждать — и есть ли чьего (п. 147).
		if who, why := approval.NewDeciders(people, users.Approve).About(p.Name, p.Owner); len(who) > 0 {
			fmt.Fprintf(stdout, "    %s may be allowed by %s\n", approval.Changes(g.ApproveOver), approval.Names(who))
		} else {
			fmt.Fprintf(stdout, "    nobody can decide on %s: %s\n", approval.Changes(g.ApproveOver), why)
		}
	}
	// Чат, у которого эта база в access, называет человека по почте. Агента (Owner)
	// не называет никто.
	for _, svc := range people {
		if svc.Vouches == "" || !svc.Allowed || svc.Expired || p.Owner != "" {
			continue
		}
		if p.Email == "" {
			fmt.Fprintf(stdout, "    not through %s: it names people by email, and %s has none on the users list\n", svc.Name, p.Name)
		} else {
			fmt.Fprintf(stdout, "    through %s too, which names them by the email %s\n", svc.Name, p.Email)
		}
	}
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
