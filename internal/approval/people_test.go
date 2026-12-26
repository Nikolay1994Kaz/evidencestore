package approval

import (
	"fmt"
	"strings"
	"testing"

	"github.com/Nikolay1994Kaz/evidencestore/internal/users"
)

// ⭐ Свой агент — и по токену человека, и по owner, какими бы буквами его ни
// написали; без ответственного агент ничей.
func TestOwnAgent(t *testing.T) {
	for _, c := range []struct {
		person, agent, owner string
		own                  bool
	}{
		{"petrova", "petrova", "", true},
		{"petrova", "Petrova", "", true},
		{"petrova", "petrova-agent", "petrova", true},
		{"petrova", "petrova-agent", "PETROVA", true},
		{"petrova", "petrova-agent", "", false},
		{"petrova", "ivanov", "", false},
		{"petrova", "nightly", "ivanov", false},
	} {
		if got := Own(c.person, c.agent, c.owner); got != c.own {
			t.Errorf("%s about %s of %q: own %v", c.person, c.agent, c.owner, got)
		}
	}
}

// ⭐ П. 147: решит ли кто-нибудь о действии агента. Нужны все четыре: страница в
// access, срок токена, отдел агента в sees и чтобы агент был не свой; чего не
// хватает каждому — сказано.
func TestDeciders(t *testing.T) {
	page, sales := []string{"approve"}, []string{"Продажи"}
	all := []string{users.AllDepartments}
	director := users.Entry{Name: "director", Access: []string{"view", "approve"}, Sees: all}
	ivanov := users.Entry{Name: "ivanov", Access: []string{"pg-shop"}, Department: "Продажи"}
	kim := users.Entry{Name: "kim", Access: []string{"pg-shop"}, Department: "Склад"}
	agent := users.Entry{Name: "director-agent", Access: []string{"pg-shop"}, Owner: "director"}
	petrova := users.Entry{Name: "petrova", Access: page, Department: "Продажи", Sees: sales}
	late := users.Entry{Name: "late", Access: page, Sees: all, Expired: true}
	for _, c := range []struct {
		name         string
		people       []users.Entry
		agent, owner string
		who, why     string
	}{
		{"страницы нет ни у кого", []users.Entry{ivanov, agent}, "ivanov", "", "", "nobody on the users list has approve in access"},
		{"список пуст", nil, "ivanov", "", "", "nobody on the users list has approve in access"},
		{"решает один, агент не его", []users.Entry{director, ivanov}, "ivanov", "", "director", ""},
		{"решает один, агент его", []users.Entry{director, ivanov, agent}, "director-agent", "director", "", "director has approve, but it is their own agent"},
		{"решает один, и это его собственный токен", []users.Entry{director, ivanov}, "director", "", "", "director has approve, but it is their own agent"},
		{"владелец другими буквами", []users.Entry{director}, "director-agent", "Director", "", "director has approve, but it is their own agent"},
		{"второй решает за первого", []users.Entry{director, late, users.Entry{Name: "deputy", Access: page, Sees: all}, agent}, "director-agent", "director", "deputy", ""},
		{"решают двое", []users.Entry{petrova, director, ivanov}, "ivanov", "", "petrova, director", ""},
		{"агент без отдела — отдел ответственного", []users.Entry{petrova, ivanov, {Name: "nightly", Owner: "ivanov"}}, "nightly", "ivanov", "petrova", ""},
		{"чужой отдел", []users.Entry{petrova, kim}, "kim", "", "", "petrova has approve, but the department Склад is not in their sees"},
		{"агент без отдела", []users.Entry{petrova, director, agent}, "director-agent", "director", "",
			`director has approve, but it is their own agent; petrova has approve, but the agent has no department, and "*" is not in their sees`},
		{"агента в списке нет", []users.Entry{petrova}, "ci-bot", "", "", `petrova has approve, but the agent has no department, and "*" is not in their sees`},
		{"агента в списке нет, а видит решающий всех", []users.Entry{director}, "ci-bot", "", "director", ""},
		{"срок вышел", []users.Entry{late, ivanov}, "ivanov", "", "", "late has approve, but the token has ended"},
		{"решать умеет, а не видит никого", []users.Entry{{Name: "blind", Access: page}, ivanov}, "ivanov", "", "", "blind has approve, but the department Продажи is not in their sees"},
		{"агент и служба не решают", []users.Entry{{Name: "bot", Access: page, Owner: "ivanov", Sees: all}, {Name: "chat", Access: page, Vouches: "X-User", Sees: all}, ivanov},
			"ivanov", "", "", "nobody on the users list has approve in access"},
		{"у каждого своя причина", []users.Entry{director, petrova, late, {Name: "store", Access: page, Sees: []string{"Склад"}}, {Name: "law", Access: page, Sees: []string{"Юристы"}},
			{Name: "director-agent", Department: "Руководство", Owner: "director"}}, "director-agent", "director", "",
			"director has approve, but it is their own agent; late has approve, but the token has ended; petrova, store, law have approve, but the department Руководство is not in their sees"},
	} {
		who, why := NewDeciders(c.people, users.Approve).About(c.agent, c.owner)
		if strings.Join(who, ", ") != c.who || why != c.why {
			t.Errorf("%s: %q, %q; want %q, %q", c.name, who, why, c.who, c.why)
		}
	}
	// Имя страницы — то, что назвали: у другой страницы — свои люди.
	other := NewDeciders([]users.Entry{director, {Name: "head", Access: []string{"approve-hr"}, Sees: all}}, "approve-hr")
	if who, _ := other.About("ivanov", ""); fmt.Sprint(who) != "[head]" {
		t.Errorf("another page: %q", who)
	}
	if _, why := other.About("head", ""); why != "head has approve-hr, but it is their own agent" {
		t.Errorf("another page: %q", why)
	}
}

// Решает ли человек вообще: страница в access и живой токен.
func TestDecides(t *testing.T) {
	for _, c := range []struct {
		e  users.Entry
		is bool
	}{
		{users.Entry{Name: "petrova", Access: []string{"approve"}}, true},
		{users.Entry{Name: "petrova", Access: []string{"view"}}, false},
		{users.Entry{Name: "petrova", Access: []string{"approve"}, Expired: true}, false},
		{users.Entry{Name: "bot", Access: []string{"approve"}, Owner: "petrova"}, false},
		{users.Entry{Name: "chat", Access: []string{"approve"}, Vouches: "X-User"}, false},
	} {
		if got := Decides(c.e, users.Approve); got != c.is {
			t.Errorf("%+v: %v", c.e, got)
		}
	}
}

// Слова проверок: длинный список — первые имена и число остальных, порог —
// строками.
func TestWordsOfTheChecks(t *testing.T) {
	var many []string
	for i := range 11 {
		many = append(many, fmt.Sprintf("p%d", i))
	}
	if got := Names(many[:8]); got != "p0, p1, p2, p3, p4, p5, p6, p7" {
		t.Error(got)
	}
	if got := Names(many[:9]); got != "p0, p1, p2, p3, p4, p5, p6, p7 and 1 more" {
		t.Error(got)
	}
	if got := Names(many); got != "p0, p1, p2, p3, p4, p5, p6, p7 and 3 more" {
		t.Error(got)
	}
	for over, want := range map[int]string{0: "changes", 1: "changes of more than 1 row", 50: "changes of more than 50 rows"} {
		if got := Changes(over); got != want {
			t.Error(got)
		}
	}
}
