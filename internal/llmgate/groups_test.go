package llmgate

import (
	"net/http"
	"reflect"
	"strings"
	"testing"
)

// Группы Open WebUI и люди без записи (DECISIONS п. 107).

// groupsRules — правила по группам чата: «Сотрудники» — в облако дважды в
// сутки, найденное личное — к локальной модели; каждый — к своей модели.
const groupsRules = `{
  "groups": [{"name": "staff", "service_groups": ["Сотрудники"]}],
  "rules": [
    {"service": "llm", "who": "staff", "route": "/cloud", "limit": "2/day", "private": "local"},
    {"service": "llm", "who": "*", "route": "/local"}
  ]
}`

// webuiGroups — служба webui называет людей домена office.kz и их группы.
const webuiGroups = `, "domain": "office.kz", "groups": "X-OpenWebUI-User-Groups", "group_ids": "X-OpenWebUI-User-Group-Ids"`

// Названия групп, как их пишет Open WebUI 0.14.0 (quote, стенд P-787).
const (
	encStaff = "%D0%A1%D0%BE%D1%82%D1%80%D1%83%D0%B4%D0%BD%D0%B8%D0%BA%D0%B8"   // Сотрудники
	encStore = "%D0%A1%D0%BA%D0%BB%D0%B0%D0%B4"                                 // Склад
	encSales = "%D0%9F%D1%80%D0%BE%D0%B4%D0%B0%D0%B6%D0%B8, %D0%BE%D0%BF%D1%82" // Продажи, опт
	idStaff  = "0b6c1f2e-6e0a-4f61-9a55-3c1c7b0e2d11"
	idStore  = "7d0e9a44-2b1f-4c3e-8a6d-9e5f1b2c3d4e"
	idSales  = "c3a1e5b7-9d2f-4e6a-8b0c-1f3e5a7c9b2d"
)

// asWebUI — запрос Open WebUI за человека email с группами names (как их
// пишет Open WebUI) и их номерами ids.
func asWebUI(token, email, names, ids string) map[string]string {
	h := webUIHeaders(token, email)
	h["X-OpenWebUI-User-Groups"] = names
	h["X-OpenWebUI-User-Group-Ids"] = ids
	return h
}

// ⭐ Права по группам из чата: человек из группы «Сотрудники» — в облако,
// безгруппный — только к своей модели, и это человек без записи, которого
// служба назвала по почте своего домена; человек из списка — со своими
// группами. В квитанции — группы и номера, как назвала служба, у человека
// без записи — и почта; до облака не доходят ни группы, ни почта.
func TestGroupsFromTheChat(t *testing.T) {
	rb := newRulesBenchWebUI(t, groupsRules, webuiGroups)
	ask := func(email, names, ids, route string) (int, string) {
		resp, raw := rb.post(route+"/chat/completions", chatAsk, asWebUI(rb.tk.webui, email, names, ids))
		return resp.StatusCode, string(raw)
	}
	if c, raw := ask("friend@office.kz", encStore+","+encStaff, idStore+","+idStaff, "/cloud"); c != http.StatusOK {
		t.Fatalf("friend in Сотрудники, /cloud: %d %s", c, raw)
	}
	if h := rb.upHeaders.Load(); h == nil || h.Get("X-OpenWebUI-User-Groups") != "" || h.Get("X-OpenWebUI-User-Group-Ids") != "" || h.Get("X-OpenWebUI-User-Email") != "" {
		t.Errorf("the cloud got the groups or the email: %v", h)
	}
	if c, raw := ask("guest@office.kz", "", "", "/cloud"); c != http.StatusForbidden || !strings.Contains(raw, "no rule lets guest use /cloud") {
		t.Errorf("guest without groups, /cloud: %d %s", c, raw)
	}
	if c, raw := ask("guest@office.kz", "", "", "/local"); c != http.StatusOK {
		t.Errorf("guest without groups, /local: %d %s", c, raw)
	}
	if c, raw := ask("nikolay@office.kz", encStaff, idStaff, "/cloud"); c != http.StatusOK {
		t.Errorf("nikolay (on the list) in Сотрудники: %d %s", c, raw)
	}
	reqs := requests(rb.chain())
	if len(reqs) != 4 {
		t.Fatalf("%d request receipts", len(reqs))
	}
	friend, guest, guestLocal, nikolay := reqs[0], reqs[1], reqs[2], reqs[3]
	if friend.Action != "friend" || friend.Request.Via != "webui" || friend.Request.Email != "friend@office.kz" ||
		!reflect.DeepEqual(friend.Request.Groups, []string{"Склад", "Сотрудники"}) ||
		!reflect.DeepEqual(friend.Request.GroupIDs, []string{idStore, idStaff}) ||
		policyOf(t, friend).Rule != 1 || policyOf(t, friend).Count != 1 {
		t.Errorf("friend: %+v %+v", friend.Request, friend.Request.Policy)
	}
	if guest.Action != "guest" || guest.Request.Email != "guest@office.kz" || guest.Request.Groups != nil || guest.Request.GroupIDs != nil ||
		policyOf(t, guest).Refused != refusedNoRule || policyOf(t, guestLocal).Rule != 2 {
		t.Errorf("guest: %+v %+v", guest.Request, guest.Request.Policy)
	}
	if nikolay.Action != "nikolay" || nikolay.Request.Email != "" || !reflect.DeepEqual(nikolay.Request.Groups, []string{"Сотрудники"}) || policyOf(t, nikolay).Rule != 1 {
		t.Errorf("nikolay: %+v", nikolay.Request)
	}
}

// Группы, которые служба назвала, а шлюз не принял (запятая в названии
// видна по числу номеров, «%» в названии), — человек как без групп: облако
// закрыто, своя модель открыта, в квитанции групп нет, причина — в журнале.
func TestGroupsNotTaken(t *testing.T) {
	rb := newRulesBenchWebUI(t, groupsRules, webuiGroups)
	for _, c := range []struct{ name, names, ids, why string }{
		{"a comma", encStaff + "," + encSales, idStaff + "," + idSales, "3 names of groups for 2 numbers"},
		{"a percent", encStaff + ",R%26D", idStaff + ",x1", `a \"%\" that is not the encoding of a letter`},
		{"the numbers missing", encStaff, "", "1 names of groups for 0 numbers"},
	} {
		resp, raw := rb.post("/cloud/chat/completions", chatAsk, asWebUI(rb.tk.webui, "tkp@office.kz", c.names, c.ids))
		if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(raw), "no rule lets tkp use /cloud") {
			t.Errorf("%s: %d %s", c.name, resp.StatusCode, raw)
		}
		if rb.log.count(c.why) != 1 {
			t.Errorf("%s: the log does not say %q", c.name, c.why)
		}
	}
	if n := rb.log.count("the groups a service named are not taken: the person is as one without groups"); n != 3 {
		t.Errorf("%d log lines about the groups", n)
	}
	resp, _ := rb.post("/local/chat/completions", chatAsk, asWebUI(rb.tk.webui, "tkp@office.kz", encStaff+","+encSales, idStaff+","+idSales))
	if resp.StatusCode != http.StatusOK {
		t.Errorf("/local: %d", resp.StatusCode)
	}
	for _, r := range requests(rb.chain()) {
		if r.Request.Groups != nil || r.Request.GroupIDs != nil {
			t.Errorf("groups in the receipt: %+v", r.Request)
		}
	}
}

// Группы значат только у запроса службы: человек с личным токеном, который
// сам пришлёт заголовки групп, остаётся без групп. Служба без заголовков
// групп в списке их не читает.
func TestGroupsOnlyFromTheService(t *testing.T) {
	rb := newRulesBenchWebUI(t, groupsRules, webuiGroups)
	hdr := map[string]string{"x-es-token": rb.tk.tkp, "X-OpenWebUI-User-Groups": encStaff, "X-OpenWebUI-User-Group-Ids": idStaff}
	resp, raw := rb.post("/cloud/chat/completions", chatAsk, hdr)
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(raw), "no rule lets tkp use /cloud") {
		t.Errorf("tkp with a personal token and the headers of groups: %d %s", resp.StatusCode, raw)
	}
	plain := newRulesBenchWebUI(t, groupsRules, `, "domain": "office.kz"`)
	resp, raw = plain.post("/cloud/chat/completions", chatAsk, asWebUI(plain.tk.webui, "friend@office.kz", encStaff, idStaff))
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("a service without groups on the list: %d %s", resp.StatusCode, raw)
	}
	for _, b := range []*rulesBench{rb, plain} {
		for _, r := range requests(b.chain()) {
			if r.Request.Groups != nil {
				t.Errorf("groups in the receipt: %+v", r.Request)
			}
		}
	}
}

// Заголовки групп со своими именами (не X-OpenWebUI-*) шлюз тоже читает и
// дальше себя не пускает.
func TestGroupsHeadersOfItsOwn(t *testing.T) {
	rb := newRulesBenchWebUI(t, groupsRules, `, "domain": "office.kz", "groups": "X-Chat-Groups", "group_ids": "X-Chat-Group-Ids"`)
	h := webUIHeaders(rb.tk.webui, "friend@office.kz")
	h["X-Chat-Groups"], h["X-Chat-Group-Ids"] = encStaff, idStaff
	if resp, raw := rb.post("/cloud/chat/completions", chatAsk, h); resp.StatusCode != http.StatusOK {
		t.Fatalf("%d %s", resp.StatusCode, raw)
	}
	if up := rb.upHeaders.Load(); up == nil || up.Get("X-Chat-Groups") != "" || up.Get("X-Chat-Group-Ids") != "" {
		t.Errorf("the cloud got the groups: %v", up)
	}
	if r := requests(rb.chain()); len(r) != 1 || !reflect.DeepEqual(r[0].Request.Groups, []string{"Сотрудники"}) {
		t.Errorf("receipts: %+v", r)
	}
}

// Люди без записи — только почты домена службы; имя из почты, которое в
// списке уже есть, — отказ, а не тихое совпадение. Отказ — 403 со словами и
// строка в журнале, без квитанции, как у прочих отказов службе.
func TestPeopleOfTheDomainRefused(t *testing.T) {
	rb := newRulesBenchWebUI(t, groupsRules, webuiGroups)
	for _, c := range []struct{ email, says string }{
		{"guest@other.org", "of people not on the list webui may name only those with an email of office.kz"},
		{"webui@office.kz", "the list has webui with another email or none"},
		{"a+b@office.kz", "the part of the email before @ is not a name the list takes"},
	} {
		resp, raw := rb.post("/local/chat/completions", chatAsk, asWebUI(rb.tk.webui, c.email, encStaff, idStaff))
		if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(raw), c.says) {
			t.Errorf("%s: %d %s", c.email, resp.StatusCode, raw)
		}
		if rb.log.count(`named=`+c.email) != 1 {
			t.Errorf("%s: no log line", c.email)
		}
	}
	if n := len(requests(rb.chain())); n != 0 {
		t.Errorf("%d receipts of refused people", n)
	}
}
