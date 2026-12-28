package main

// ЧАТ У ЭТОГО СЕРВЕРА (DECISIONS, п. 156). Служба, которая называет людей
// (vouches списка сотрудников), приходит с одним токеном на всех, а вызов идёт
// под человеком из её заголовка. Назвать его она может только по почте: у кого
// почты в списке нет, тому чат в базу не поможет, и узнаёт об этом сам человек —
// отказом. -check говорит заранее, кого служба назовёт и кого нет.

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/Nikolay1994Kaz/evidencestore/internal/approval"
	"github.com/Nikolay1994Kaz/evidencestore/internal/users"
)

// chatText — по строке на каждую службу списка, которую сервер пускает: чем и
// откуда она называет людей и кого из тех, кому сюда можно, назвать не сможет.
func chatText(people []users.Entry) []string {
	var named, mute []string
	for _, p := range people {
		switch {
		case p.Vouches != "" || p.Owner != "" || !p.Allowed || p.Expired:
			// Службу и агента не называет никто; прочих сюда не пустят и так.
		case p.Email == "":
			mute = append(mute, p.Name)
		default:
			named = append(named, p.Name)
		}
	}
	var out []string
	for _, svc := range people {
		if svc.Vouches == "" || !svc.Allowed || svc.Expired {
			continue
		}
		line := fmt.Sprintf("service %s names the person behind each call by email in %s, from %s: ", svc.Name, svc.Vouches, addresses(svc.From))
		if len(named) == 0 {
			line += "it can name nobody, because nobody who may use this server has an email on the users list"
		} else {
			line += "it can name " + approval.Names(named)
		}
		if len(mute) > 0 && len(named) > 0 {
			line += "; not " + approval.Names(mute) + ", without an email on the users list"
		}
		out = append(out, line)
	}
	return out
}

// addresses — откуда приходит служба: «10.0.0.5, 10.0.1.0/24».
func addresses(from []netip.Prefix) string {
	out := make([]string, len(from))
	for i, n := range from {
		if out[i] = n.String(); n.IsSingleIP() {
			out[i] = n.Addr().String()
		}
	}
	return strings.Join(out, ", ")
}
