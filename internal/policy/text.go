package policy

import (
	"fmt"
	"strings"
	"time"
)

// Text — правила службы строками для людей (esgate policy show, esmcp
// -check): файл и версия, группы, каждое правило своей службы, и чем
// кончается вызов, который не пустило ни одно.
func (r *Rules) Text(path string) []string {
	who := "the gateway"
	if r.kind == DB {
		who = "this server"
	}
	lines := []string{fmt.Sprintf("rules %s, version %s: %s of %s", path, r.Version(), count(len(r.own)), r.service)}
	if r.others > 0 {
		lines[0] += fmt.Sprintf(" (and %d of other services, which %s skips)", r.others, who)
	}
	lines = append(lines, r.GroupsText()...)
	lines = append(lines, r.RulesText()...)
	return append(lines, r.RefusedText())
}

// RefusedText — чем кончается запрос (у базы — вызов), который не пустило
// ни одно правило службы.
func (r *Rules) RefusedText() string {
	what := "request"
	if r.kind == DB {
		what = "call"
	}
	// Ни одного правила своей службы — чаще всего имя службы в файле не то.
	if len(r.own) == 0 {
		return fmt.Sprintf("no rule is for %s: every %s is refused (is the service named so in the file?)", r.service, what)
	}
	return fmt.Sprintf("a %s no rule lets through is refused", what)
}

// GroupsText — группы файла строками.
func (r *Rules) GroupsText() []string {
	var lines []string
	for _, g := range r.groups {
		var who []string
		if len(g.People) > 0 {
			who = append(who, "people "+strings.Join(g.People, ", "))
		}
		if len(g.Departments) > 0 {
			who = append(who, "departments "+strings.Join(g.Departments, ", "))
		}
		if len(g.ServiceGroups) > 0 {
			who = append(who, "groups of the service "+strings.Join(g.ServiceGroups, ", "))
		}
		lines = append(lines, "group "+g.Name+": "+strings.Join(who, "; "))
	}
	return lines
}

// RulesText — правила своей службы строками, по порядку.
func (r *Rules) RulesText() []string {
	var lines []string
	for _, x := range r.own {
		lines = append(lines, RuleText(x, r.kind))
	}
	return lines
}

// RuleText — правило строкой: у шлюза — «rule 1: group pilots -> /cloud, 50
// requests a day each, 200000 tokens a day each, private -> the local model»; у базы — «rule 3: group
// devs -> write: 5 rows an action, 20 rows in 30m, 3 actions a minute,
// reads of up to 200 rows».
func RuleText(x Numbered, kind Kind) string {
	who := "group " + x.Who
	if x.Who == All {
		who = "everyone the gateway lets in"
		if kind == DB {
			who = "everyone the server lets in"
		}
	}
	if kind == DB {
		return fmt.Sprintf("rule %d: %s -> %s", x.N, who, GrantText(x.Grant))
	}
	route := x.Route
	if route == All {
		route = "every route"
	}
	line := fmt.Sprintf("rule %d: %s -> %s", x.N, who, route)
	if x.PerDay > 0 {
		line += ", " + num(x.PerDay, "request") + " a day each"
	}
	if x.TokensPerDay > 0 {
		line += fmt.Sprintf(", %d tokens a day each", x.TokensPerDay)
	}
	switch x.Private {
	case PrivateLocal:
		line += ", private -> the local model"
	case PrivateLabels:
		line += ", private -> labels in the cloud"
	}
	return line
}

// GrantText — права и пределы правила базы словами: «read: reads of up to
// 200 rows»; «write: 5 rows an action, 20 rows in 30m, 3 actions a minute,
// reads of up to 200 rows, undo of their actions».
func GrantText(g Grant) string {
	if !g.Write {
		return "read: reads of up to " + num(g.MaxRows, "row") + readText(g)
	}
	approve := ""
	switch {
	case g.Approve && g.ApproveOver == 0:
		approve = " and each with a person's approval"
	case g.Approve:
		approve = fmt.Sprintf(" and more than %d with a person's approval", g.ApproveOver)
	}
	s := fmt.Sprintf("write: %s an action%s, %s in %s, %s a minute, reads of up to %s",
		num(g.RowLimit, "row"), approve, num(g.WindowRows, "row"), windowText(g), num(g.ActionsPerMinute, "action"), num(g.MaxRows, "row"))
	if g.Undo {
		s += ", undo of their actions"
	}
	return s + readText(g)
}

// readText — пределы и квитанции чтений: «, all reads up to 2000 rows and 500
// KB in 1h, a receipt for each read».
func readText(g Grant) string {
	var up []string
	if g.ReadRows > 0 {
		up = append(up, num(g.ReadRows, "row"))
	}
	if g.ReadKB > 0 {
		up = append(up, fmt.Sprintf("%d KB", g.ReadKB))
	}
	s := ""
	if len(up) > 0 {
		s = fmt.Sprintf(", all reads up to %s in %s", strings.Join(up, " and "), windowText(g))
	}
	if g.LogReads {
		s += ", a receipt for each read"
	}
	return s
}

// windowText — окно, как его пишут в файле: 1h, 30m, 1h30m.
func windowText(g Grant) string {
	d := g.Window
	if d%time.Second != 0 {
		return d.String()
	}
	var out string
	for _, u := range []struct {
		unit time.Duration
		name string
	}{{time.Hour, "h"}, {time.Minute, "m"}, {time.Second, "s"}} {
		if n := d / u.unit; n > 0 {
			out += fmt.Sprintf("%d%s", n, u.name)
			d -= n * u.unit
		}
	}
	return out
}

// count — «1 rule», «3 rules».
func count(n int) string { return num(n, "rule") }

// num — «1 row», «5 rows».
func num(n int, what string) string {
	if n == 1 {
		return "1 " + what
	}
	return fmt.Sprintf("%d %ss", n, what)
}
