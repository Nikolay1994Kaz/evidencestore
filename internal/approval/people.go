package approval

// КТО МОЖЕТ РЕШИТЬ (DECISIONS, п. 147). Правило одно, и спрашивают его все:
// страница одобрений, когда человек решает (internal/approver); сервер MCP, когда
// сверяет решение (mcpcore); проверки при настройке, когда решать ещё нечего
// (esapprove -check, esmcp -check, esgate policy can). Разойдись они — проверка
// обещала бы человека, которого страница не послушает.
//
// О действии агента решает человек, у которого страница есть в access и срок
// токена не вышел (Decides), который этого агента видит (users.Sees) и которому
// он не свой (Own).

import (
	"fmt"
	"strings"

	"github.com/Nikolay1994Kaz/evidencestore/internal/users"
)

// Own — агент agent, за которого отвечает owner, — самого человека person: это
// вызовы с его токеном или его агент со своим. О таком решает только другой
// человек. Без учёта регистра: owner пишут руками, и «Petrova» не должна стать
// другим человеком.
func Own(person, agent, owner string) bool {
	return strings.EqualFold(agent, person) || strings.EqualFold(owner, person)
}

// Decides — решает ли p на странице, чьё имя в access — service. Агенту и
// доверенной службе её не открывает ничто (users.Entry.Can), а с токеном, чей
// срок вышел, на неё не войти. О чьих агентах — Deciders.
func Decides(p users.Entry, service string) bool { return p.Can(service) && !p.Expired }

// Deciders — люди, которым открыта страница одобрений: по ним видно заранее,
// решит ли кто-нибудь о действии агента (About).
type Deciders struct {
	service string
	who     []decider
	depts   map[string]string // отдел каждого в списке (users.Departments)
}

type decider struct {
	users.Entry
	sees func(name string) bool
}

// NewDeciders — кому из списка people открыта страница, чьё имя в access —
// service.
func NewDeciders(people []users.Entry, service string) *Deciders {
	d := &Deciders{service: service, depts: users.Departments(people)}
	for _, p := range people {
		if p.Can(service) {
			d.who = append(d.who, decider{p, users.Sees(p, people)})
		}
	}
	return d
}

// About — кто решит о действии агента agent, за которого отвечает owner. Никто —
// who пуст, а why говорит, почему не решит каждый, кому страница открыта.
func (d *Deciders) About(agent, owner string) (who []string, why string) {
	var own, ended, blind []string
	for _, p := range d.who {
		switch {
		case Own(p.Name, agent, owner):
			own = append(own, p.Name)
		case !Decides(p.Entry, d.service):
			ended = append(ended, p.Name)
		case !p.sees(agent):
			blind = append(blind, p.Name)
		default:
			who = append(who, p.Name)
		}
	}
	switch {
	case len(who) > 0:
		return who, ""
	case len(d.who) == 0:
		return nil, "nobody on the users list has " + d.service + " in access"
	}
	unseen := `the agent has no department, and "*" is not in their sees`
	if dept := d.depts[agent]; dept != "" {
		unseen = "the department " + dept + " is not in their sees"
	}
	var not []string
	for _, x := range []struct {
		who []string
		why string
	}{{own, "it is their own agent"}, {ended, "the token has ended"}, {blind, unseen}} {
		if len(x.who) > 0 {
			has := " has "
			if len(x.who) > 1 {
				has = " have "
			}
			not = append(not, Names(x.who)+has+d.service+", but "+x.why)
		}
	}
	return nil, strings.Join(not, "; ")
}

// maxNames — сколько имён называет Names: строка — для человека, а в отделе их
// бывают сотни.
const maxNames = 8

// Names — имена через запятую; длинный список — первые и число остальных.
func Names(names []string) string {
	if n := len(names) - maxNames; n > 0 {
		return strings.Join(names[:maxNames], ", ") + fmt.Sprintf(" and %d more", n)
	}
	return strings.Join(names, ", ")
}

// Changes — какие изменения ждут решения при approve_over over: «changes of more
// than 50 rows», а при нуле — любые.
func Changes(over int) string {
	switch over {
	case 0:
		return "changes"
	case 1:
		return "changes of more than 1 row"
	}
	return fmt.Sprintf("changes of more than %d rows", over)
}
