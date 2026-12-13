package main

// esgate policy — правила шлюза (internal/policy, DECISIONS, п. 106): показать
// правила файла и что по ним можно человеку. Шлюз читает файл правил сам и
// берёт его замену без перезапуска; команды только читают — новую версию
// файла можно проверить ими до того, как она заменит старую (-file).

import (
	"flag"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/llmgate"
	"github.com/Nikolay1994Kaz/evidencestore/internal/policy"
	"github.com/Nikolay1994Kaz/evidencestore/internal/users"
	"github.com/Nikolay1994Kaz/evidencestore/internal/winacl"
)

const policyUsage = `esgate policy — the rules of the gateway

  esgate policy show [-config gate.json] [-file rules.json]
  esgate policy can  [-config gate.json] [-file rules.json] -name NAME

show prints the rules the gateway reads: the version of the file (its
SHA-256), the groups and every rule of the gateway with its number. can
prints what the rules let a person on the users list do on each route of
the gateway (NAME: their name or email on the users list).

-file reads that file instead of the one in the config, against the same
routes and users list: check a new version before it replaces the old one.
The gateway takes a change of its rules file within 10 seconds, without a
restart; a version with an error stays out of use, and the log says why.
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
	name := fs.String("name", "", "can: the person's name or email on the users list")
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
	if args[0] == "show" {
		for _, line := range rulesText(rules.Rules(), rules.Path()) {
			fmt.Fprintln(stdout, line)
		}
		return 0
	}
	people, err := users.Load(cfg.UsersFile, users.Options{Service: cfg.Service})
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	return policyCan(cfg, rules.Rules(), people.People(), *name, time.Now(), stdout)
}

// policyCan печатает, что правила rs позволяют человеку name на каждом
// маршруте шлюза.
func policyCan(cfg *Config, rs *policy.Rules, people []users.Entry, name string, now time.Time, stdout io.Writer) int {
	p, found := findPerson(people, name)
	switch {
	case !found:
		fmt.Fprintf(stdout, "%s is not on the users list %s: the gateway refuses them before the rules\n", name, cfg.UsersFile)
		return 1
	case p.Vouches != "":
		fmt.Fprintf(stdout, "%s is a service that names people (%s): the rules apply to the people it names, not to it\n", p.Name, p.Vouches)
		return 1
	case !p.Expires.IsZero() && !now.Before(p.Expires):
		fmt.Fprintf(stdout, "%s: the term of their token ended at %s: the gateway refuses them before the rules\n", p.Name, p.Expires.Format("2006-01-02 15:04"))
		return 1
	case !p.Allowed:
		fmt.Fprintf(stdout, "%s may not use %s (access on the users list): the gateway refuses them before the rules\n", p.Name, rs.Service())
		return 1
	}
	dept := "no department"
	if p.Department != "" {
		dept = "department " + p.Department
	}
	fmt.Fprintf(stdout, "%s (%s), rules version %s:\n", p.Name, dept, rs.Short())
	some := false
	for _, r := range cfg.routes {
		d := rs.Decide(p.Name, p.Department, r.Path)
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
	if !some {
		return 1
	}
	return 0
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

// rulesText — правила шлюза строками: файл и версия, группы, каждое правило.
func rulesText(rs *policy.Rules, path string) []string {
	lines := []string{fmt.Sprintf("rules %s, version %s: %d rules of %s", path, rs.Version(), len(rs.Own()), rs.Service())}
	if n := rs.Others(); n > 0 {
		lines[0] += fmt.Sprintf(" (and %d of other services, which the gateway skips)", n)
	}
	for _, g := range rs.Groups() {
		var who []string
		if len(g.People) > 0 {
			who = append(who, "people "+strings.Join(g.People, ", "))
		}
		if len(g.Departments) > 0 {
			who = append(who, "departments "+strings.Join(g.Departments, ", "))
		}
		lines = append(lines, "group "+g.Name+": "+strings.Join(who, "; "))
	}
	for _, x := range rs.Own() {
		lines = append(lines, ruleText(x))
	}
	return append(lines, "a request no rule lets through is refused")
}

// ruleText — правило строкой: «rule 1: group pilots -> /cloud, 50 requests
// a day each, private -> the local model».
func ruleText(x policy.Numbered) string {
	who := "group " + x.Who
	if x.Who == policy.All {
		who = "everyone the users list lets in"
	}
	route := x.Route
	if route == policy.All {
		route = "every route"
	}
	line := fmt.Sprintf("rule %d: %s -> %s", x.N, who, route)
	if x.PerDay > 0 {
		line += fmt.Sprintf(", %d requests a day each", x.PerDay)
	}
	if x.Private == policy.PrivateLocal {
		line += ", private -> the local model"
	}
	return line
}
