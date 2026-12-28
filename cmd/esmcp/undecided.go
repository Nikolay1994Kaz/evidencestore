package main

// ЕСТЬ ЛИ КОМУ РЕШАТЬ (DECISIONS, п. 147). Изменение больше approve_over ждёт
// человека, а о своём агенте не решает никто. Если решает один директор, большое
// изменение его агента не разрешит никто: оно ждёт сутки и закрывается, и узнаёт
// об этом тот, кто работает с агентом, а не тот, кто это настроил. Поэтому
// -check и запуск смотрят заранее: у каждого агента, чьё правило просит
// одобрения, есть хоть один человек, который может решить (approval.Deciders).
// Кто может — знает страница одобрений, и спрошено у того же кода.
//
// Это предупреждение: сервер работает и с ним, а изменения, о которых решить
// некому, остаются запрещёнными.

import (
	"fmt"
	"slices"

	"github.com/Nikolay1994Kaz/evidencestore/internal/approval"
	"github.com/Nikolay1994Kaz/evidencestore/internal/policy"
	"github.com/Nikolay1994Kaz/evidencestore/internal/users"
)

// undecided — агенты, чьи большие изменения некому разрешить: по строке на
// причину и последней — чем такое изменение кончится и что сделать. Пусто — у
// всех есть кому решать, или этого не видно: списка сотрудников у сервера нет
// (people — nil).
//
// Агент здесь — всякий, кого сервер сейчас пустит: из agents настроек и из
// списка, то есть и сотрудник — со своим токеном или из чата. Страницу одобрений сервер знает
// по обычному имени (users.Approve): настроек esapprove он не читает.
func undecided(cfg *Config, rules *policy.Rules, people *users.List) []string {
	if people == nil {
		return nil
	}
	list := people.People()
	deciders := approval.NewDeciders(list, users.Approve)
	type same struct {
		over int
		why  string
	}
	var about []same
	agents := map[same][]string{}
	look := func(p policy.Person, owner string) {
		g := rules.Grant(p)
		// Один вызов к системе с HTTP API меняет одну запись: порог больше нуля
		// там не спросит никого (uselessWords).
		if !g.Approve || cfg.System == "http" && g.ApproveOver > 0 {
			return
		}
		who, why := deciders.About(p.Name, owner)
		if len(who) > 0 {
			return
		}
		k := same{g.ApproveOver, why}
		if !slices.Contains(about, k) {
			about = append(about, k)
		}
		agents[k] = append(agents[k], p.Name)
	}
	for _, a := range cfg.agents {
		look(policy.Person{Name: a.Name}, a.Owner)
	}
	for _, e := range list {
		// Служба, которая называет людей, сама здесь ничего не меняет: каждый
		// её вызов — человека, а он в списке своей строкой (п. 156).
		if e.Allowed && !e.Expired && e.Vouches == "" {
			look(policy.Person{Name: e.Name, Department: e.Department}, e.Owner)
		}
	}
	var out []string
	for _, k := range about {
		out = append(out, fmt.Sprintf("nobody can decide on %s by %s: %s", approval.Changes(k.over), approval.Names(agents[k]), k.why))
	}
	if len(out) > 0 {
		out = append(out, fmt.Sprintf("a change that nobody can decide on waits %d hours and is closed. Let one more person decide (approve and sees on the users list), or give the agent a rule without approve_over (docs/approvals.md, A small company)", int(approval.Wait.Hours())))
	}
	return out
}
