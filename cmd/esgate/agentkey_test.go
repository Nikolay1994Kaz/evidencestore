package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/approval"
	"github.com/Nikolay1994Kaz/evidencestore/internal/approver"
	"github.com/Nikolay1994Kaz/evidencestore/internal/clientsetup"
	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
	"github.com/Nikolay1994Kaz/evidencestore/internal/llmgate"
	"github.com/Nikolay1994Kaz/evidencestore/internal/mcpcore"
	"github.com/Nikolay1994Kaz/evidencestore/internal/users"
	"github.com/Nikolay1994Kaz/evidencestore/internal/view"
)

// office — параметры команды, с которыми она пишет файл для машины.
var office = []string{"-gateway", "https://gate.office.example:8443", "-mcp", "pg-shop:8444"}

// listed — записи файла по имени.
func listed(t *testing.T, path string) map[string]users.Person {
	t.Helper()
	f, err := users.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]users.Person{}
	for _, p := range f.People {
		out[p.Name] = p
	}
	return out
}

// tokensOf — токены из stdout: по одному на строке, и больше там ничего нет.
func tokensOf(t *testing.T, out string) []string {
	t.Helper()
	lines := strings.Fields(out)
	if strings.Count(out, "\n") != len(lines) {
		t.Fatalf("stdout is not one token a line: %q", out)
	}
	for _, l := range lines {
		if !strings.HasPrefix(l, users.TokenPrefix) {
			t.Fatalf("stdout has something besides tokens: %q", out)
		}
	}
	return lines
}

// advised — команды, которые совет называет, по порядку: «esgate users …» до
// конца строки или до скобки; кавычки сняты, как это сделала бы оболочка.
func advised(errs string) [][]string {
	var out [][]string
	for _, line := range strings.Split(errs, "\n") {
		if cmd, ok := strings.CutPrefix(line, "  esgate users "); ok {
			var args []string
			for _, a := range regexp.MustCompile(`"[^"]*"|\S+`).FindAllString(cmd, -1) {
				args = append(args, strings.Trim(a, `"`))
			}
			out = append(out, args)
		}
	}
	return out
}

// ⭐ П. 146: одной командой — человек и его агент. В файл для машины идёт токен
// агента, а человеку печатается его собственный, со словами: в браузер, а не в
// программы. Агенту не достаётся ни страниц, ни отдела, ни почты человека, и
// сказано, что его имя нужно правилам.
func TestPersonAndAgentInOneCommand(t *testing.T) {
	dir := t.TempDir()
	path, file := filepath.Join(dir, "users.json"), filepath.Join(dir, "petrova.essetup")
	code, out, errs := usersRun(t, "", append([]string{"add", "-file", path, "-name", "petrova", "-access", "view,approve", "-sees", "Sales", "-department", "Sales",
		"-email", "petrova@office.example", "-expires", "90d", "-agent-access", "llm,pg-shop", "-setup", file}, office...)...)
	if code != 0 {
		t.Fatalf("add: %d %s", code, errs)
	}
	printed := tokensOf(t, out)
	s, err := clientsetup.Read(file)
	if err != nil || len(printed) != 1 {
		t.Fatalf("the file: %v; stdout: %q", err, out)
	}
	if s.Name != "petrova-agent" || s.Token == printed[0] || strings.Join(s.Mcp, ",") != "pg-shop:8444" {
		t.Fatalf("the file holds the token of %s, the person's is %v, servers %v", s.Name, s.Token == printed[0], s.Mcp)
	}
	raw, _ := os.ReadFile(file)
	if strings.Contains(string(raw), printed[0]) || strings.Contains(errs, s.Token) || strings.Contains(errs, printed[0]) {
		t.Fatal("the person's token is in the file, or a token is among the words")
	}
	for _, want := range []string{
		"the token of petrova (expires 2027-03-08) is shown only now: give it to the person, to type in the browser. It must not go into the settings of any program",
		"put petrova-agent into people of a group in rules.json",
		"holds the token of the agent petrova-agent (not of petrova) and the servers for their agents (pg-shop:8444): on their machine",
	} {
		if !strings.Contains(errs, want) {
			t.Errorf("not said: %q in\n%s", want, errs)
		}
	}
	if strings.Contains(errs, "has no department") {
		t.Errorf("petrova has a department: %s", errs)
	}
	p, a := listed(t, path)["petrova"], listed(t, path)["petrova-agent"]
	if !slices.Equal(p.Access, []string{"view", "approve"}) || !slices.Equal(p.Sees, []string{"Sales"}) || p.Owner != "" || p.Token != hashOf(printed[0]) || p.Expires != "2027-03-08" {
		t.Errorf("petrova: %+v", p)
	}
	want := users.Person{Name: "petrova-agent", Token: hashOf(s.Token), Access: []string{"llm", "pg-shop"}, Owner: "petrova", Expires: "2027-03-08"}
	if got, _ := json.Marshal(a); string(got) != string(must(json.Marshal(want))) {
		t.Errorf("the agent: %s", got)
	}

	// Без файла печатаются оба: первым — токен человека.
	code, out, errs = usersRun(t, "", "add", "-file", path, "-name", "kim", "-access", "view", "-sees", "*", "-agent-access", "llm")
	if printed = tokensOf(t, out); code != 0 || len(printed) != 2 {
		t.Fatalf("add without a file: %d %q %s", code, out, errs)
	}
	for i, name := range []string{"kim", "kim-agent"} {
		if got, _ := who(t, path, "llm", printed[i]); got != name {
			t.Errorf("token %d is of %q, want %s", i+1, got, name)
		}
	}
	if !strings.Contains(errs, "the token of the agent kim-agent (no term) is shown only now: put it in the agent's settings and nowhere else; kim answers for what is done with it") ||
		!strings.Contains(errs, `kim has no department, so only a person who sees every department (-sees "*") sees what kim-agent does and can decide on its changes`) {
		t.Errorf("the words about the agent: %s", errs)
	}

	// Агент без серверов баз: в файле — только шлюз, и о серверах ни слова.
	code, _, errs = usersRun(t, "", "add", "-file", path, "-name", "lee", "-access", "view", "-sees", "*", "-agent-access", "llm", "-setup", filepath.Join(dir, "lee.essetup"),
		"-gateway", "https://gate.office.example:8443")
	if code != 0 || !strings.Contains(errs, "holds the token of the agent lee-agent (not of lee): on their machine") {
		t.Errorf("an agent with the gateway alone: %d %s", code, errs)
	}
}

func hashOf(token string) string {
	h := sha256.Sum256([]byte(token))
	return hex.EncodeToString(h[:])
}

func must(b []byte, err error) []byte {
	if err != nil {
		panic(err)
	}
	return b
}

// ⭐ Обе записи или ни одной: на любом отказе список прежний, токен не
// напечатан, файла для машины нет.
func TestBothEntriesOrNeither(t *testing.T) {
	dir := t.TempDir()
	path, file := filepath.Join(dir, "users.json"), filepath.Join(dir, "x.essetup")
	for _, args := range [][]string{{"-name", "ivanov", "-access", "llm"}, {"-name", "lee-agent", "-access", "llm", "-owner", "ivanov"}} {
		if code, _, errs := usersRun(t, "", append([]string{"add", "-file", path}, args...)...); code != 0 {
			t.Fatal(errs)
		}
	}
	before, _ := os.ReadFile(path)
	for name, c := range map[string]struct {
		args []string
		want string
	}{
		"the person is on the list": {[]string{"-name", "ivanov", "-access", "view", "-agent-access", "llm,pg-shop"},
			`ivanov is already on the list, and nobody is added. Their agent is added on its own: esgate users add -name ivanov-agent -access "llm,pg-shop" -owner ivanov`},
		"the agent is on the list":     {[]string{"-name", "lee", "-access", "view", "-agent-access", "llm"}, "lee-agent is already on the list, and nobody is added"},
		"no service for the agent":     {[]string{"-name", "kim", "-access", "view", "-agent-access", ""}, "-agent-access names no service"},
		"a wrong service":              {[]string{"-name", "kim", "-access", "view", "-agent-access", "a/b"}, "the list would be wrong"},
		"a wrong service of a person":  {[]string{"-name", "kim", "-access", "a/b", "-agent-access", "llm"}, "the list would be wrong"},
		"a page for the agent":         {[]string{"-name", "kim", "-access", "view", "-agent-access", "llm,view"}, "kim-agent is an agent, and view is for people"},
		"approvals for the agent":      {[]string{"-name", "kim", "-access", "view", "-agent-access", "approve"}, "kim-agent is an agent, and approve is for people"},
		"an agent of an agent":         {[]string{"-name", "kim", "-access", "llm", "-owner", "ivanov", "-agent-access", "llm"}, "it does not go with -owner or -vouches"},
		"an agent of a service":        {[]string{"-name", "kim", "-access", "llm", "-vouches", "X-User-Email", "-from", "10.0.0.5", "-agent-access", "llm"}, "it does not go with -owner or -vouches"},
		"a name too long for an agent": {[]string{"-name", strings.Repeat("k", 125), "-access", "view", "-agent-access", "llm"}, "the list would be wrong"},
		"nobody named":                 {[]string{"-access", "view", "-agent-access", "llm"}, "-name and -access are required"},
	} {
		args := []string{"add", "-file", path}
		if !strings.Contains(name, "service of") && !slices.Contains(c.args, "-vouches") {
			args = append(append(args, "-setup", file), office...)
		}
		if code, out, errs := usersRun(t, "", append(args, c.args...)...); code != 1 || out != "" || !strings.Contains(errs, c.want) {
			t.Errorf("%s: %d %q %s; want an error saying %q", name, code, out, errs, c.want)
		}
	}
	// С другими командами параметр не молчит: человек уже в списке, и агента
	// заводят отдельно.
	for _, args := range [][]string{{"renew", "-name", "ivanov"}, {"access", "-name", "ivanov", "-access", "llm"}, {"issue", "-csv", "-"}} {
		if code, out, errs := usersRun(t, "name,access\nb,llm\n", append(args, "-file", path, "-agent-access", "llm")...); code != 1 || out != "" || !strings.Contains(errs, "-agent-access goes with add") {
			t.Errorf("%v: %d %q %s", args, code, out, errs)
		}
	}
	if after, _ := os.ReadFile(path); !bytes.Equal(before, after) {
		t.Errorf("a refused command changed the list:\n%s", after)
	}
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Error("a refused command wrote a file for a machine")
	}
	// Файл для машины не записался — обе записи уже есть, и сказано, чем его
	// получить: токена агента на экране не было.
	code, out, errs := usersRun(t, "", append([]string{"add", "-file", path, "-name", "kim", "-access", "view", "-agent-access", "llm", "-setup", filepath.Join(dir, "no", "kim.essetup")}, office...)...)
	if code != 1 || len(tokensOf(t, out)) != 1 || !strings.Contains(errs, "kim-agent is on the list, but the employee's file is not written") || !strings.Contains(errs, "esgate users renew -name kim-agent -setup ") {
		t.Errorf("a file that cannot be written: %d %q %s", code, out, errs)
	}
	if l := listed(t, path); l["kim"].Name == "" || l["kim-agent"].Owner != "kim" {
		t.Errorf("the list: %+v", l)
	}
}

// ⭐ Токен, который открывает страницу для людей, в файл для машины не идёт: add,
// renew и issue отказывают, список прежний, — и команды, которые отказ называет,
// выполнимы как есть и кончаются файлом с токеном агента.
func TestSetupRefusesPagesForPeople(t *testing.T) {
	dir := t.TempDir()
	path, file, people := filepath.Join(dir, "users.json"), filepath.Join(dir, "lee.essetup"), filepath.Join(dir, "people")
	if code, _, errs := usersRun(t, "", append([]string{"add", "-file", path, "-name", "lee", "-access", "llm,pg-shop", "-setup", file}, office...)...); code != 0 {
		t.Fatal(errs)
	}
	old, err := clientsetup.Read(file)
	if err != nil {
		t.Fatal(err)
	}
	if code, _, errs := usersRun(t, "", "access", "-file", path, "-name", "lee", "-access", "llm,pg-shop,approve", "-sees", "*"); code != 0 {
		t.Fatal(errs)
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(path)
	sheet := "name;access;department;sees;expires\nivanov;llm;Sales;;\nsmirnova;llm,view;Отдел продаж;Отдел продаж;2027-06-30\n"
	var advice string
	for _, c := range []struct {
		name, stdin string
		args        []string
		want        string
	}{
		{"add", "", []string{"add", "-name", "kim", "-access", "view,llm,pg-shop", "-setup", file}, `add: -setup: kim may use view, a page for people, and such a token must not be on a machine: the file puts it into the settings of Claude Code and Codex, where an agent can read it. Nothing is changed. Give the agent a token of its own: with -access view -agent-access "llm,pg-shop" the same command does it`},
		{"add, nothing but pages", "", []string{"add", "-name", "kim", "-access", "approve,view", "-setup", file}, `kim may use approve and view, pages for people`},
		{"issue", sheet, []string{"issue", "-csv", "-", "-setup-dir", people}, "issue: - line 3: -setup-dir: smirnova may use view"},
		{"issue -new", sheet, []string{"issue", "-new", "-csv", "-", "-setup-dir", people}, "issue: - line 3: -setup-dir: smirnova may use view"},
		{"renew", "", []string{"renew", "-name", "lee", "-setup", file}, "renew: -setup: lee may use approve, a page for people"},
	} {
		code, out, errs := usersRun(t, c.stdin, append(append(c.args, "-file", path), office...)...)
		if code != 1 || out != "" || !strings.Contains(errs, c.want) || !strings.Contains(errs, "Nothing is changed.") {
			t.Fatalf("%s: %d %q %s; want an error saying %q", c.name, code, out, errs, c.want)
		}
		if after, _ := os.ReadFile(path); !bytes.Equal(before, after) {
			t.Fatalf("%s: a refused command changed the list", c.name)
		}
		if left, _ := filepath.Glob(filepath.Join(people, "*")); len(left) > 0 {
			t.Fatalf("%s: files for machines: %v", c.name, left)
		}
		if _, err := os.Stat(file); !os.IsNotExist(err) {
			t.Fatalf("%s: a file for the machine is written", c.name)
		}
		advice += errs
	}
	// Совет исполним: строка таблицы (smirnova), потом две команды для lee.
	cmds := advised(advice)
	if len(cmds) != 4 { // issue назвал команду дважды: с -new и без
		t.Fatalf("the commands of the advice: %q", cmds)
	}
	for _, args := range cmds[1:] {
		args = append(args, "-file", path)
		if slices.Contains(args, "-setup") {
			args = append(args, office...)
		}
		if code, _, errs := usersRun(t, "", args...); code != 0 {
			t.Fatalf("the advice %q: %d %s", args, code, errs)
		}
	}
	for name, f := range map[string]string{"lee": file, "smirnova": filepath.Join(people, "smirnova.essetup")} {
		s, err := clientsetup.Read(f)
		if err != nil {
			t.Fatal(err)
		}
		if got, ok := who(t, path, "llm", s.Token); s.Name != name+"-agent" || got != name+"-agent" || !ok {
			t.Errorf("the file of %s holds the token of %q (%s), let in %v", name, got, s.Name, ok)
		}
	}
	l := listed(t, path)
	if p := l["smirnova"]; !slices.Equal(p.Access, []string{"view"}) || p.Department != "Отдел продаж" || !slices.Equal(p.Sees, []string{"Отдел продаж"}) || p.Expires != "2027-06-30" || l["smirnova-agent"].Expires != "2027-06-30" {
		t.Errorf("smirnova by the advice: %+v, %+v", p, l["smirnova-agent"])
	}
	if got, _ := who(t, path, "approve", old.Token); got != "" {
		t.Errorf("the token that was on the machine is still of %s", got)
	}
	// Человек без страниц — как раньше: один токен, он же в файле.
	code, out, errs := usersRun(t, "", append([]string{"add", "-file", path, "-name", "han", "-access", "llm,pg-shop", "-setup", filepath.Join(dir, "han.essetup")}, office...)...)
	if s, err := clientsetup.Read(filepath.Join(dir, "han.essetup")); code != 0 || err != nil || s.Token != strings.TrimSpace(out) || strings.Contains(errs, "browser") || strings.Contains(errs, "note:") {
		t.Errorf("a person without pages: %d %v %s", code, err, errs)
	}
}

// P-1139: руководитель ушёл, его убрали, а запись его агента осталась. Пришёл
// человек с тем же именем — и токен, который лежит на прежней машине, снова годится:
// отвечает за агента теперь он. Команда говорит об этом и называет, чем токен
// сменить; о том, кого завела сама, молчит.
func TestNamesakeAnswersForAgentsLeftOnTheList(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users.json")
	do := func(stdin string, args ...string) (string, string) {
		t.Helper()
		code, out, errs := usersRun(t, stdin, append(args, "-file", path)...)
		if code != 0 {
			t.Fatalf("%q: %s", args, errs)
		}
		return out, errs
	}
	out, errs := do("", "add", "-name", "smirnova", "-access", "view", "-agent-access", "llm")
	if strings.Contains(errs, "warning:") {
		t.Errorf("a new person and a new agent: %s", errs)
	}
	old := tokensOf(t, out)[1]
	do("", "add", "-name", "nightly", "-access", "llm", "-owner", "smirnova")
	do("", "revoke", "-name", "smirnova")
	if _, ok := who(t, path, "llm", old); ok {
		t.Fatal("nobody answers for the agent, and it gets in")
	}
	const woken = "warning: from now on smirnova answers for smirnova-agent, nightly: these entries were on the list already, and their tokens work again."
	if _, errs := do("", "add", "-name", "smirnova", "-access", "llm"); !strings.Contains(errs, woken) ||
		!strings.Contains(errs, "esgate users renew -name smirnova-agent") || !strings.Contains(errs, "esgate users revoke -name smirnova-agent") {
		t.Errorf("a namesake: %s", errs)
	}
	if name, ok := who(t, path, "llm", old); name != "smirnova-agent" || !ok {
		t.Errorf("the token on the former machine is of %q, let in: %v", name, ok)
	}
	// То же таблицей; об агенте из самой таблицы — ни слова.
	do("", "revoke", "-name", "smirnova")
	if _, errs := do("name,access,owner\nsmirnova,llm,\nkim,llm,\nreport,llm,smirnova\n", "issue", "-csv", "-"); !strings.Contains(errs, woken) {
		t.Errorf("a namesake in a table: %s", errs)
	}
	// Агент, которого команда завела, — новый; остался скрипт.
	do("", "revoke", "-name", "smirnova-agent")
	do("", "revoke", "-name", "report")
	do("", "revoke", "-name", "smirnova")
	if _, errs := do("", "add", "-name", "smirnova", "-access", "view", "-agent-access", "llm"); !strings.Contains(errs, "from now on smirnova answers for nightly: this entry was on the list already, and its token works again.") {
		t.Errorf("a namesake with an agent of their own: %s", errs)
	}
}

// Те, у кого и страницы, и программы в одной записи, без файла для машины
// заводятся как раньше: таблицей и командой; сказано, что токен — для браузера,
// и как завести агента. Уже заведённому агенту файл пишет renew.
func TestTokensOfPeopleWithPages(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users.json")
	code, out, errs := usersRun(t, "name,access,sees,owner\nivanov,llm,,\npetrova,\"llm,view\",Sales,\ndirector,view,*,\nnightly,llm,,ivanov\n", "issue", "-file", path, "-csv", "-")
	if code != 0 || strings.Count(out, users.TokenPrefix) != 4 || !strings.Contains(errs, "the pages for people are open to petrova, director: their tokens are typed in the browser and must not go into the settings of any program") ||
		!strings.Contains(errs, "put nightly into people of a group in rules.json") {
		t.Fatalf("issue: %d %s", code, errs)
	}
	code, _, errs = usersRun(t, "", "renew", "-file", path, "-name", "petrova")
	if code != 0 || !strings.Contains(errs, "to type in the browser") || !strings.Contains(errs, "if petrova works with Claude Code or Codex, the agent needs a token of its own: esgate users add -name petrova-agent -access llm -owner petrova") {
		t.Fatalf("renew: %d %s", code, errs)
	}
	if code, _, errs = usersRun(t, "", "renew", "-file", path, "-name", "director"); code != 0 || !strings.Contains(errs, "to type in the browser") || strings.Contains(errs, "note:") {
		t.Fatalf("a person with pages only: %d %s", code, errs)
	}
	if code, _, errs = usersRun(t, "", "renew", "-file", path, "-name", "ivanov"); code != 0 || strings.Contains(errs, "browser") {
		t.Fatalf("a person without pages: %d %s", code, errs)
	}
	file := filepath.Join(filepath.Dir(path), "petrova.essetup")
	if code, _, errs = usersRun(t, "", append([]string{"add", "-file", path, "-name", "petrova-agent", "-access", "llm", "-owner", "petrova", "-setup", file}, office...)...); code != 0 {
		t.Fatalf("the agent: %s", errs)
	}
	// У агента запись своя: отказ называет её, а не заводит вторую.
	code, _, errs = usersRun(t, "", append([]string{"renew", "-file", path, "-name", "petrova", "-setup", file}, office...)...)
	if code != 1 || !strings.Contains(errs, "petrova-agent has a token of its own, and a machine takes that one (esgate users renew -name petrova-agent -setup ") || strings.Contains(errs, "users add") {
		t.Fatalf("renew -setup of a person whose agent has a token: %d %s", code, errs)
	}
	code, out, errs = usersRun(t, "", append([]string{"renew", "-file", path, "-name", "petrova-agent", "-setup", file}, office...)...)
	if s, err := clientsetup.Read(file); code != 0 || err != nil || s.Name != "petrova-agent" || s.Token != strings.TrimSpace(out) {
		t.Fatalf("renew -setup of the agent: %d %v %s", code, err, errs)
	}
	if code, _, errs = usersRun(t, "", "renew", "-file", path, "-name", "petrova"); code != 0 || strings.Contains(errs, "note:") {
		t.Fatalf("renew of a person whose agent has a token: %d %s", code, errs)
	}
}

// ⭐ Страница, открытая позже: право даётся, а команда предупреждает, что токен
// человека, может быть, уже на его машине, и называет две команды — они
// выполнимы. Нечего бояться — нет и предупреждения.
func TestAccessToAPageLaterWarns(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users.json")
	for _, args := range [][]string{{"-name", "lee", "-access", "llm,pg-shop"}, {"-name", "director", "-access", "view", "-sees", "*"}, {"-name", "webui", "-access", "llm", "-vouches", "X-User-Email", "-from", "10.0.0.5"}} {
		if code, _, errs := usersRun(t, "", append([]string{"add", "-file", path}, args...)...); code != 0 {
			t.Fatal(errs)
		}
	}
	access := func(args ...string) string {
		t.Helper()
		code, out, errs := usersRun(t, "", append([]string{"access", "-file", path}, args...)...)
		if code != 0 || out != "" {
			t.Fatalf("access %v: %d %q %s", args, code, out, errs)
		}
		return errs
	}
	was := listed(t, path)["lee"].Token
	errs := access("-name", "lee", "-access", "llm,pg-shop,approve", "-sees", "Sales")
	if !strings.Contains(errs, "warning: the token of lee is also for llm, pg-shop, so it may be on their machine already") ||
		!strings.Contains(errs, "An agent can read it there and, as lee, decide on the changes of other people's agents.") || strings.Contains(errs, "asked the models") {
		t.Fatalf("approve given later: %s", errs)
	}
	if p := listed(t, path)["lee"]; !slices.Contains(p.Access, "approve") || p.Token != was {
		t.Fatalf("the right is not given, or the token is another: %+v", p)
	}
	cmds := advised(errs)
	if len(cmds) != 2 || cmds[0][0] != "add" || cmds[1][0] != "renew" {
		t.Fatalf("the commands: %q", cmds)
	}
	for _, args := range cmds {
		if i := slices.Index(args, "-setup"); i > 0 {
			args[i+1] = filepath.Join(filepath.Dir(path), args[i+1])
			args = append(args, office...)
		}
		if code, _, errs := usersRun(t, "", append(args, "-file", path)...); code != 0 {
			t.Fatalf("the advice %q: %s", args, errs)
		}
	}
	l := listed(t, path)
	if a := l["lee-agent"]; a.Owner != "lee" || !slices.Equal(a.Access, []string{"llm", "pg-shop"}) || l["lee"].Token == was {
		t.Fatalf("after the advice: %+v", l)
	}
	// Агент уже со своим токеном — остаётся только новый токен человеку.
	errs = access("-name", "lee", "-access", "approve,view,llm")
	if !strings.Contains(errs, "read what other people asked the models and decide on the changes of other people's agents") || !strings.Contains(errs, "lee-agent has a token of its own") {
		t.Fatalf("a person whose agent has a token: %s", errs)
	}
	if cmds = advised(errs); len(cmds) != 1 || cmds[0][0] != "renew" {
		t.Fatalf("the commands: %q", cmds)
	}
	// Агента отдали другому человеку: у lee своего снова нет.
	if code, _, errs := usersRun(t, "", "owner", "-file", path, "-name", "lee-agent", "-owner", "director"); code != 0 {
		t.Fatal(errs)
	}
	if errs = access("-name", "lee", "-access", "approve,view,llm"); strings.Contains(errs, "has a token of its own,") || !strings.Contains(errs, "users add -name lee-agent") {
		t.Fatalf("the agent of another person is taken for theirs: %s", errs)
	}
	// Кто не решает, о том и не сказано, что агент решит за него.
	if errs = access("-name", "lee", "-access", "view,llm"); !strings.Contains(errs, "as lee, read what other people asked the models. Give") {
		t.Fatalf("a person who only looks: %s", errs)
	}
	access("-name", "lee", "-access", "approve,llm")
	// Токен был у программ, а теперь только для страниц: на машине он остался.
	if errs = access("-name", "lee", "-access", "approve"); !strings.Contains(errs, "warning: the token of lee was also for llm") {
		t.Fatalf("a token that was for programs: %s", errs)
	}
	for _, args := range [][]string{
		{"-name", "lee", "-access", "approve,view"},   // и прежде ничего, кроме страниц
		{"-name", "director", "-access", "llm"},       // страницу забрали
		{"-name", "lee-agent", "-access", "llm"},      // агент
		{"-name", "webui", "-access", "llm,view,crm"}, // служба, что называет людей
	} {
		if errs = access(args...); strings.Contains(errs, "warning:") {
			t.Errorf("%v: %s", args, errs)
		}
	}
}

// Агенту страницу для людей не открывает ни одна команда; открытую прежней
// программой видно по отказу записать его файл.
func TestAgentGetsNoPages(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users.json")
	if err := os.WriteFile(path, []byte(`{"users": [
	  {"name": "ivanov", "token_sha256": "`+strings.Repeat("1", 64)+`", "access": ["llm"]},
	  {"name": "nightly", "token_sha256": "`+strings.Repeat("2", 64)+`", "access": ["llm", "view"], "owner": "ivanov"}
	]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(path)
	for name, c := range map[string]struct {
		stdin string
		args  []string
		want  string
	}{
		"add":    {"", []string{"add", "-name", "bot", "-access", "llm,approve", "-owner", "ivanov"}, "bot is an agent, and approve is for people"},
		"access": {"", []string{"access", "-name", "nightly", "-access", "llm,view,pg-shop"}, "nightly is an agent, and view is for people"},
		"issue":  {"name,access,owner\nbot,view,ivanov\n", []string{"issue", "-csv", "-"}, "line 2: bot is an agent, and view is for people"},
		"renew":  {"", append([]string{"renew", "-name", "nightly", "-setup", filepath.Join(filepath.Dir(path), "n.essetup")}, office...), "Take it away first: esgate users access -name nightly -access llm"},
	} {
		if code, out, errs := usersRun(t, c.stdin, append(c.args, "-file", path)...); code != 1 || out != "" || !strings.Contains(errs, c.want) {
			t.Errorf("%s: %d %q %s; want an error saying %q", name, code, out, errs, c.want)
		}
	}
	if after, _ := os.ReadFile(path); !bytes.Equal(before, after) {
		t.Error("a refused command changed the list")
	}
	// Без файла для машины новый токен агенту выпускают, как раньше; и о токене
	// агента не предупреждают словами о человеке.
	if code, _, errs := usersRun(t, "", "access", "-file", path, "-name", "nightly", "-sees", ""); code != 0 || strings.Contains(errs, "warning:") {
		t.Errorf("sees of an agent from an old list: %d %s", code, errs)
	}
	if code, _, errs := usersRun(t, "", "renew", "-file", path, "-name", "nightly"); code != 0 {
		t.Errorf("renew of an agent from an old list: %s", errs)
	}
}

// Новый сервер в правах агента: файл на машине его человека о нём не знает.
func TestNewServerForTheAgentOfAPerson(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "users.json")
	serverJSON(t, dir, string(must(json.Marshal(map[string]any{"users_file": path, "gateway": "https://gate.office.example:8443", "servers": map[string]int{"pg-shop": 8444, "jira": 8445}}))))
	if code, _, errs := usersRun(t, "", "add", "-name", "petrova", "-access", "approve", "-agent-access", "llm,pg-shop", "-setup", filepath.Join(dir, "petrova.essetup")); code != 0 {
		t.Fatal(errs)
	}
	if s, err := clientsetup.Read(filepath.Join(dir, "petrova.essetup")); err != nil || strings.Join(s.Mcp, ",") != "pg-shop:8444" {
		t.Fatalf("the servers of the agent's access: %+v, %v", s, err)
	}
	code, _, errs := usersRun(t, "", "access", "-name", "petrova-agent", "-access", "llm,pg-shop,jira")
	if code != 0 || !strings.Contains(errs, "a machine set up before does not know jira: esgate users renew -name petrova-agent -setup petrova.essetup writes a new file for it") {
		t.Fatalf("a new server for the agent: %d %s", code, errs)
	}
	// Человеку со страницей файл не пишется — о нём и не говорится.
	if _, _, errs = usersRun(t, "", "access", "-name", "petrova", "-access", "approve,jira"); strings.Contains(errs, "a machine set up before") || !strings.Contains(errs, "warning:") {
		t.Fatalf("a new server for a person with a page: %s", errs)
	}
}

// ⭐ esgate -check называет людей, у которых страницы для людей и программы — на
// одном токене; это предупреждение, шлюз с таким списком работает.
func TestCheckWarnsOfOneTokenForPagesAndPrograms(t *testing.T) {
	dir, path := checkBench(t, nil)
	entry := func(name, access, more string) string {
		_, sum := users.NewToken()
		return `{"name": "` + name + `", "token_sha256": "` + sum + `", "access": [` + access + `]` + more + `}`
	}
	run := func(entries ...string) string {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, "users.json"), []byte(`{"users": [`+strings.Join(entries, ",\n")+`]}`), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := loadConfig(path)
		if err != nil {
			t.Fatal(err)
		}
		warnings, _, err := check(cfg, path)
		if err != nil {
			t.Fatalf("the check refuses: %v", err)
		}
		return warnings
	}
	apart := []string{
		entry("ivanov", `"llm", "pg-shop"`, ""),
		entry("director", `"view", "approve"`, `, "sees": ["*"]`),
		entry("director-agent", `"llm", "pg-shop"`, `, "owner": "director"`),
		entry("nightly", `"llm", "view"`, `, "owner": "ivanov"`),
		entry("webui", `"llm", "view"`, `, "vouches": "X-User-Email", "from": ["10.0.0.5"]`),
	}
	if w := run(apart...); w != "" {
		t.Errorf("nothing to warn of: %s", w)
	}
	w := run(append(apart, entry("petrova", `"llm", "view"`, ""), entry("kim", `"approve", "pg-shop", "view"`, ""))...)
	if !strings.Contains(w, "level=WARN") || !strings.Contains(w, `people="[petrova (view; llm) kim (approve, view; pg-shop)]"`) ||
		!strings.Contains(w, "This is a warning, not an error: a person who uses the Open WebUI chat keeps llm") || strings.Count(w, "\n") != 1 {
		t.Errorf("the warning: %s", w)
	}
}

// ⭐⭐ САМА АТАКА: агент прочёл токен в настройках программ на машине petrova и
// идёт с ним на страницы, где она решает о чужих изменениях и читает чужие
// запросы. Токен из файла, который пишет esgate users, туда не проходит, — а к
// модели и к серверу базы, ради которых он на машине, проходит. С её собственным
// токеном — наоборот. Службы — настоящие, список у них один.
func TestTokenOfTheFileOpensNoPageForPeople(t *testing.T) {
	dir := t.TempDir()
	path, file := filepath.Join(dir, "users.json"), filepath.Join(dir, "petrova.essetup")
	if code, _, errs := usersRun(t, "", "add", "-file", path, "-name", "ivanov", "-access", "llm,pg-shop", "-department", "Sales"); code != 0 {
		t.Fatal(errs)
	}
	code, out, errs := usersRun(t, "", append([]string{"add", "-file", path, "-name", "petrova", "-access", "view,approve", "-sees", "Sales", "-department", "Sales", "-agent-access", "llm,pg-shop", "-setup", file}, office...)...)
	if code != 0 {
		t.Fatal(errs)
	}
	s, err := clientsetup.Read(file)
	if err != nil {
		t.Fatal(err)
	}
	stolen, hers := s.Token, strings.TrimSpace(out)
	list := func(service string) *users.List {
		t.Helper()
		l, err := users.Load(path, users.Options{Service: service, Now: usersNow})
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	key := func() ed25519.PrivateKey {
		t.Helper()
		_, k, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	keys := func(k ed25519.PrivateKey) *gateway.KeySet { return gateway.OneKey(k.Public().(ed25519.PublicKey)) }

	// Шлюз к моделям перед подставной моделью: запрос ivanov уже в квитанциях.
	model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"type":"message","role":"assistant","model":"m","content":[{"type":"text","text":"ok"}],"usage":{"input_tokens":1,"output_tokens":1}}`)
	}))
	defer model.Close()
	cfg, err := loadConfig(writeConfig(t, `{"listen": "127.0.0.1:0", "receipts": "gate.jsonl", "key": "gate.key", "routes": [{"path": "/anthropic", "api": "anthropic", "upstream": "`+model.URL+`"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	gateKey := key()
	gate, err := llmgate.New(llmgate.Config{Routes: cfg.routes, UserHeader: cfg.UserHeader, TokenHeader: "x-es-token", Users: list("llm"), ReceiptsPath: filepath.Join(dir, "gate.jsonl"), HeadPath: filepath.Join(dir, "gate.head"), Key: gateKey, Gateway: "esgate"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ask := func(token string) int {
		r := httptest.NewRequest("POST", "/anthropic/v1/messages", strings.NewReader(`{"model":"m","max_tokens":1,"messages":[{"role":"user","content":"hi"}]}`))
		r.Header.Set("x-es-token", token)
		w := httptest.NewRecorder()
		gate.ServeHTTP(w, r)
		return w.Code
	}
	// Сервер базы: пускает ли он токен, видно по уведомлению клиента — 202, до
	// самой базы оно не доходит.
	mcp := mcpcore.NewHTTP(mcpcore.HTTPConfig{Users: list("pg-shop"), Core: func(string) *mcpcore.Core { return nil }})
	call := func(token string) int {
		r := httptest.NewRequest("POST", mcpcore.MCPPath, strings.NewReader(`{"jsonrpc":"2.0","method":"notifications/initialized"}`))
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		mcp.ServeHTTP(w, r)
		return w.Code
	}
	// Изменение агента ivanov остановлено до решения человека.
	const id = "20261208T100000Z-aabbccddeeff"
	db := gateway.Chain{Path: filepath.Join(dir, "esmcp.jsonl"), Head: filepath.Join(dir, "esmcp.head"), Key: key(), Name: "esmcp"}
	now := time.Now().UTC()
	body := map[string]any{"action_id": id, "time": now.Format(time.RFC3339Nano), "agent": "ivanov", "tool": "execute", "reason": "r", "outcome": "pending", "sql": "DELETE FROM orders", "statements": []string{"DELETE FROM orders"}}
	raw, _ := json.Marshal(body)
	sum, err := approval.Sum(raw)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range []string{"intent", "outcome"} {
		if step == "outcome" {
			body["outcome"], body["cause"], body["rows"], body["ask"] = "refused", "needs-approval", 120, map[string]any{"sum": sum, "rows": 120, "over": 50}
		}
		raw, _ := json.Marshal(body)
		if _, err := db.Append(gateway.Draft{Time: now, Action: id, Step: step, Body: raw}); err != nil {
			t.Fatal(err)
		}
	}
	acts, err := view.NewActions(view.ActionsConfig{Sources: []view.ActionSource{{Name: "shop", Files: []string{db.Path}, Keys: keys(db.Key)}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := acts.Poll(); err != nil {
		t.Fatal(err)
	}
	own := gateway.Chain{Path: filepath.Join(dir, "decisions.jsonl"), Head: filepath.Join(dir, "decisions.head"), Key: key(), Name: approval.DefaultGateway}
	approvals, err := approver.New(approver.Config{Actions: acts, Users: list(users.Approve), Chain: own, Keys: keys(own.Key), Log: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	if ivanov := listed(t, path)["ivanov"]; ivanov.Name == "" {
		t.Fatal("no ivanov")
	}
	requests, err := view.New(view.Config{Files: []string{filepath.Join(dir, "gate.jsonl")}, Keys: keys(gateKey)})
	if err != nil {
		t.Fatal(err)
	}
	// Свой журнал открыт всем, кому можно к шлюзу: самая широкая из дверей.
	page, err := view.NewServerWith(requests, view.ServerConfig{Users: list(users.View), Actions: acts, GatewayService: "llm", OwnJournal: true})
	if err != nil {
		t.Fatal(err)
	}
	open := func(h http.Handler, token, method, url, body string) (int, string) {
		r := httptest.NewRequest(method, url, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code, w.Body.String()
	}
	decide := `{"allow": true, "sum": "` + sum + `"}`

	if a, b := ask(stolen), call(stolen); a != http.StatusOK || b != http.StatusAccepted {
		t.Errorf("the token of the file: the gateway %d, the server of the database %d; it is on the machine for them", a, b)
	}
	if err := requests.Poll(); err != nil {
		t.Fatal(err)
	}
	for _, x := range []struct {
		what        string
		h           http.Handler
		method, url string
		body        string
	}{
		{"the list of requests to approve", approvals, "GET", "/api/requests", ""},
		{"the change of another person's agent", approvals, "GET", "/api/requests/0." + id, ""},
		{"a decision on it", approvals, "POST", "/api/requests/0." + id, decide},
		{"what people asked the models", page, "GET", "/api/requests", ""},
		{"who the page takes it for", page, "GET", "/api/me", ""},
		{"what agents did in the databases", page, "GET", "/api/actions", ""},
	} {
		if code, body := open(x.h, stolen, x.method, x.url, x.body); code != http.StatusUnauthorized || strings.Contains(body, "DELETE") {
			t.Errorf("%s opens with the token of the file: %d %s", x.what, code, body)
		}
	}
	if raw, _ := os.ReadFile(own.Path); len(raw) > 0 {
		t.Fatalf("the agent decided: %s", raw)
	}

	// Её собственный токен — на страницах, и только там.
	if a, b := ask(hers), call(hers); a != http.StatusForbidden || b != http.StatusUnauthorized {
		t.Errorf("the token for the browser: the gateway %d, the server of the database %d; it is not for programs", a, b)
	}
	if code, body := open(page, hers, "GET", "/api/requests", ""); code != http.StatusOK || !strings.Contains(body, `"user":"petrova-agent"`) {
		t.Errorf("petrova on the manager's page: %d %s", code, body)
	}
	if code, body := open(approvals, hers, "POST", "/api/requests/0."+id, decide); code != http.StatusOK {
		t.Errorf("petrova decides: %d %s", code, body)
	}
	if d, err := (&approval.Source{Path: own.Path, Keys: keys(own.Key), Gateway: approval.DefaultGateway}).Find(id); err != nil || d == nil || !d.Allow || d.By != "petrova" {
		t.Errorf("the decision: %+v, %v", d, err)
	}
}
