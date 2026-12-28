package main

// СВОЙ КЛЮЧ У АГЕНТА (DECISIONS, п. 146). Токен из файла сотрудника лежит в
// настройках Claude Code и Codex, и агент может его прочесть. Токен, который
// открывает страницу для людей (users.Pages: страница руководителя, страница
// одобрений), туда не идёт: с ним агент решал бы за человека об изменениях
// чужих агентов и читал бы чужие запросы. У агента такого человека — своя запись
// с owner, того же вида, что у ночного скрипта (п. 124), и свой токен.

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"runtime"
	"slices"
	"strings"
	"unicode"

	"github.com/Nikolay1994Kaz/evidencestore/internal/clientsetup"
	"github.com/Nikolay1994Kaz/evidencestore/internal/users"
)

// agentSuffix — конец имени агента, которого команда заводит вместе с человеком
// (-agent-access): petrova-agent.
const agentSuffix = "-agent"

// usersAddBoth — человек p и его агент, которому можно access: обе записи
// ложатся одной правкой файла — или ни одной. В файл для машины идёт токен
// агента, и на экран он тогда не выходит: из двух токенов в stdout один ушёл бы
// не туда. Отдела у агента нет: с отделом ему достались бы права отдела, а
// права агента — его собственные (п. 124).
func usersAddBoth(f *users.File, p users.Person, access []string, m *machineSetup, stdout, stderr io.Writer) error {
	a := users.Person{Name: p.Name + agentSuffix, Access: access, Owner: p.Name, Expires: p.Expires}
	switch {
	case p.Owner != "" || p.Vouches != "":
		return errors.New("add: -agent-access puts a person on the list together with their agent: it does not go with -owner or -vouches")
	case len(access) == 0:
		return errors.New("add: -agent-access names no service: what the agent may use, such as llm,pg-shop")
	case f.Find(p.Name) >= 0:
		return fmt.Errorf("add: %s is already on the list, and nobody is added. Their agent is added on its own: %s", p.Name, command("add", "-name", a.Name, "-access", strings.Join(access, ","), "-owner", p.Name))
	case f.Find(a.Name) >= 0:
		return fmt.Errorf("add: %s is already on the list, and nobody is added: take it off (%s), or add %s without -agent-access", a.Name, command("revoke", "-name", a.Name), p.Name)
	}
	if err := agentPages(a.Name, access); err != nil {
		return fmt.Errorf("add: -agent-access: %w", err)
	}
	var token, agentToken string
	token, p.Token = users.NewToken()
	agentToken, a.Token = users.NewToken()
	before := f.People
	f.People = append(f.People, p, a)
	if err := save(f); err != nil {
		return err
	}
	err := printToken(stdout, stderr, p, token, true)
	if m == nil {
		err = errors.Join(err, printToken(stdout, stderr, a, agentToken, false))
	}
	warnWoken(before, p, stderr)
	sayRules(stderr, a.Name)
	if p.Department == "" {
		// Страницы относят агента без отдела к отделу его человека
		// (users.Departments); нет отдела и у того — агента видит только тот,
		// кто видит всех.
		fmt.Fprintf(stderr, "note: %s has no department, so only a person who sees every department (-sees \"*\") sees what %s does and can decide on its changes\n", p.Name, a.Name)
	}
	return errors.Join(err, writeSetup(m, stderr, a, agentToken))
}

// agentPages — отказ открыть агенту страницу для людей. Решать он с ней и так не
// мог (esapprove пускает людей), а на странице руководителя видел бы одного себя.
func agentPages(name string, access []string) error {
	pages, _ := users.Pages(access)
	if len(pages) == 0 {
		return nil
	}
	return fmt.Errorf("%s is an agent, and %s is for people: a person opens it in the browser, with a token of their own", name, strings.Join(pages, ","))
}

// setupRefused — отказ писать файл для машины по записи p, которой открыта
// страница для людей: param — где его просили, instead — что сделать вместо
// этого. nil — такой страницы у неё нет, файл пишется.
func setupRefused(p users.Person, param, instead string) error {
	pages, _ := users.Pages(p.Access)
	if len(pages) == 0 {
		return nil
	}
	what := "a page"
	if len(pages) > 1 {
		what = "pages"
	}
	return fmt.Errorf("%s: %s may use %s, %s for people, and such a token must not be on a machine: the file puts it into the settings of Claude Code and Codex, where an agent can read it. Nothing is changed. %s",
		param, p.Name, strings.Join(pages, " and "), what, instead)
}

// ownAgent — у человека name есть агент, заведённый вместе с ним или потом по
// совету команды: NAME-agent. Другие агенты, за которых он отвечает (ночной
// скрипт), о его машине ничего не говорят.
func ownAgent(f *users.File, name string) bool {
	i := f.Find(name + agentSuffix)
	return i >= 0 && f.People[i].Owner == name
}

// apart — команды, которые разводят человека и его агента по двум токенам:
// programs — что агенту можно, file — файл для машины. Агент уже заведён —
// остаётся новый токен человеку.
func apart(f *users.File, name string, programs []string, file string) string {
	renew := command("renew", "-name", name)
	if ownAgent(f, name) {
		return fmt.Sprintf("%s has a token of its own, and a machine takes that one (%s). If the token of %s was ever on a machine, give %s a new one, for the browser only:\n  %s",
			name+agentSuffix, command("renew", "-name", name+agentSuffix, "-setup", file), name, name, renew)
	}
	return fmt.Sprintf("Give the agent a token of its own and set the machine up with the new file; then give %s a new token, for the browser only:\n  %s\n  %s",
		name, command("add", "-name", name+agentSuffix, "-access", cmp.Or(strings.Join(programs, ","), defaultService), "-owner", name, "-setup", file), renew)
}

// sayAgent — у человека p в одной записи и страницы для людей, и то, куда ходят
// программы, а своей записи у его агента нет: как её завести. Токен p напечатан
// со словами «в программы не класть», и без этого агенту не досталось бы ничего.
func sayAgent(f *users.File, p users.Person, stderr io.Writer) {
	pages, programs := users.Pages(p.Access)
	if p.Owner == "" && p.Vouches == "" && len(pages) > 0 && len(programs) > 0 && !ownAgent(f, p.Name) {
		fmt.Fprintf(stderr, "note: if %s works with Claude Code or Codex, the agent needs a token of its own: %s\n", p.Name,
			command("add", "-name", p.Name+agentSuffix, "-access", strings.Join(programs, ","), "-owner", p.Name))
	}
}

// warnPages — токен человека p открывает страницу для людей, а прежде (had) или
// и теперь — службы, куда с ним ходят программы: он, может быть, уже лежит в их
// настройках. Право остаётся: что сделать, сказано. false — не тот случай.
func warnPages(f *users.File, p users.Person, had []string, stderr io.Writer) bool {
	pages, programs := users.Pages(p.Access)
	is := "is"
	if len(programs) == 0 {
		_, programs = users.Pages(had)
		is = "was"
	}
	if p.Owner != "" || p.Vouches != "" || len(pages) == 0 || len(programs) == 0 {
		return false
	}
	var harm []string
	if slices.Contains(pages, users.View) {
		harm = append(harm, "read what other people asked the models")
	}
	if slices.Contains(pages, users.Approve) {
		harm = append(harm, "decide on the changes of other people's agents")
	}
	fmt.Fprintf(stderr, "warning: the token of %s %s also for %s, so it may be on their machine already, in the settings of Claude Code and Codex. An agent can read it there and, as %s, %s. %s\n",
		p.Name, is, strings.Join(programs, ", "), p.Name, strings.Join(harm, " and "), apart(f, p.Name, programs, p.Name+clientsetup.Ext))
	return true
}

// warnWoken — в списке остались агенты прежнего человека с тем же именем, что у p:
// отвечает за них теперь p, и их токены снова годятся, а лежат они там, где лежали
// (P-1139). before — список до того, как p завели.
func warnWoken(before []users.Person, p users.Person, stderr io.Writer) {
	left := agentsOf(before, p.Name)
	if len(left) == 0 || p.Owner != "" || p.Vouches != "" {
		return
	}
	what := "this entry was on the list already, and its token works again"
	if len(left) > 1 {
		what = "these entries were on the list already, and their tokens work again"
	}
	fmt.Fprintf(stderr, "warning: from now on %[1]s answers for %[2]s: %[3]s. If the %[1]s who used the agent has left, give it a new token (%[4]s) or take it off (%[5]s)\n",
		p.Name, strings.Join(left, ", "), what, command("renew", "-name", left[0]), command("revoke", "-name", left[0]))
}

// sayRules — правила (rules.json) видят имя агента и его собственный отдел, а не
// человека, который за него отвечает (так задумано, п. 124): без его имени в
// группе её правила к нему не относятся.
func sayRules(stderr io.Writer, agents ...string) {
	if len(agents) > 0 {
		fmt.Fprintf(stderr, "note: an agent does not get the rights of its owner or of the owner's department: put %s into people of a group in rules.json, or the rules of that group do not apply to it. What the rules let it do: esgate policy can -config gate.json -name %s\n",
			strings.Join(agents, ", "), agents[0])
	}
}

// warnMixed — предупреждение запуска и -check о людях, чей токен открывает и
// страницу для людей, и то, куда ходят программы. Не ошибка: человеку, который
// пользуется чатом Open WebUI, llm и базы чата нужны на его собственной записи.
func warnMixed(people []users.Entry, file string, log *slog.Logger) {
	var names []string
	for _, p := range people {
		if pages, programs := users.Pages(p.Access); p.Owner == "" && p.Vouches == "" && len(pages) > 0 && len(programs) > 0 {
			names = append(names, fmt.Sprintf("%s (%s; %s)", p.Name, strings.Join(pages, ", "), strings.Join(programs, ", ")))
		}
	}
	if len(names) > 0 {
		log.Warn(mixedNote, "file", file, "people", names)
	}
}

const mixedNote = "the token of these people opens a page for people (view, approve) and also what programs use (llm, an MCP server). If it is in the settings of Claude Code or Codex, an agent can read it there and act on that page as the person. " +
	"Give the agent an entry of its own (esgate users add -name NAME-agent -access ... -owner NAME -setup FILE) and then the person a new token (esgate users renew -name NAME), and leave only the pages in the person's access. " +
	"This is a warning, not an error: a person who uses the Open WebUI chat keeps llm, and the databases that the chat works with, because the chat names people by email and what they may use is read from their own entry"

// command — команда esgate users, которую можно вставить в терминал: пары
// «параметр, значение», пустые значения пропускаются.
func command(cmd string, args ...string) string {
	out := "esgate users " + cmd
	for i := 0; i+1 < len(args); i += 2 {
		if args[i+1] != "" {
			out += " " + args[i] + " " + quoted(args[i+1])
		}
	}
	return out
}

// quoted — значение так, чтобы оболочка отдала его программе как есть. Двойных
// кавычек хватает пробелу, «*» и запятой (у PowerShell она делит список), а «$» и
// «`» исполнились бы и в них (P-1136): такое — в одинарных.
func quoted(s string) string { return quotedFor(runtime.GOOS == "windows", s) }

func quotedFor(powershell bool, s string) string {
	// Одинарная кавычка внутри одинарных: sh закрывает строку и открывает снова,
	// PowerShell её удваивает — и считает кавычками и типографские.
	special, single := "$`\"\\!", strings.NewReplacer("'", `'\''`)
	if powershell {
		special, single = "$`\"“”„", strings.NewReplacer("'", "''", "‘", "‘‘", "’", "’’", "‚", "‚‚", "‛", "‛‛")
	}
	switch {
	case strings.ContainsAny(s, special):
		return "'" + single.Replace(s) + "'"
	case powershell && strings.HasPrefix(s, "@"), // иначе это переменная с параметрами
		strings.ContainsFunc(s, func(r rune) bool {
			return !strings.ContainsRune("._@/:-", r) && !unicode.IsLetter(r) && !unicode.IsDigit(r)
		}):
		return `"` + s + `"`
	}
	return s
}
