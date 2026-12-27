package users

import (
	"slices"
	"strings"
	"testing"
)

// ⭐ Кого человек видит на страницах для людей (п. 81): себя, людей своих
// отделов и агентов этих людей; агента со своим отделом — по его отделу; «*» —
// всех, и тех, кого в списке нет. А агентов, за которых отвечает сам, — всегда, чьего
// бы отдела они ни были (п. 154). По этому же решают, о чьих действиях он может решить
// (п. 147).
func TestSees(t *testing.T) {
	people := []Entry{
		{Name: "ivanov", Department: "Разработка"}, {Name: "nightly", Owner: "ivanov"}, {Name: "stock-bot", Department: "Склад", Owner: "ivanov"},
		{Name: "kim", Department: "Склад"}, {Name: "newcomer"},
		{Name: "petrova", Department: "Продажи", Sees: []string{"Разработка"}},
		{Name: "head", Sees: []string{"Разработка", "Склад"}},
		{Name: "director", Sees: []string{AllDepartments}},
		{Name: "approver"}, {Name: "approver-agent", Owner: "approver"},
		{Name: "lost", Owner: "nobody-here"}, {Name: "ownerless"},
	}
	for _, c := range []struct{ who, sees string }{
		{"petrova", "petrova ivanov nightly"},
		{"head", "head ivanov nightly stock-bot kim"},
		{"director", "ivanov nightly stock-bot kim newcomer petrova head director approver approver-agent lost ownerless unknown"},
		{"approver", "approver approver-agent"},
		{"ivanov", "ivanov nightly stock-bot"},
		{"kim", "kim"},
		{"nightly", "nightly"},
		{"ownerless", "ownerless"},
	} {
		p := people[slices.IndexFunc(people, func(e Entry) bool { return e.Name == c.who })]
		want, sees := strings.Fields(c.sees), Sees(p, people)
		if sees("unknown") != slices.Contains(want, "unknown") {
			t.Errorf("%s sees a name that is not on the list: %v", c.who, sees("unknown"))
		}
		for _, e := range people {
			if sees(e.Name) != slices.Contains(want, e.Name) {
				t.Errorf("%s sees %s: %v", c.who, e.Name, sees(e.Name))
			}
		}
	}
}
