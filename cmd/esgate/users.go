package main

// esgate users — правка файла сотрудников (шаг 3.4 плана для офиса,
// DECISIONS, п. 86): добавить человека с новым токеном, сменить ему права,
// выпустить новый токен, убрать его из списка, выпустить токены списком из CSV, показать
// список. Токен печатается один раз, в stdout; в файл ложится его SHA-256.
// Службы, что читают файл (шлюз, страница руководителя, esmcp), берут
// изменение без перезапуска, в пределах users.Every.
//
// Токен, который открывает страницу для людей (users.Pages), в файл для машины
// не идёт: там его прочтёт агент (DECISIONS, п. 146). У агента такого человека —
// своя запись и свой токен.

import (
	"bytes"
	"cmp"
	"encoding/csv"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/clientsetup"
	"github.com/Nikolay1994Kaz/evidencestore/internal/users"
)

const usersUsage = `esgate users — the users file of the gateway, the manager's page and esmcp

  esgate users add    -file users.json -name NAME -access llm[,pg-shop] [-email E] [-department D] [-sees D1,D2|*] [-expires 2027-06-30|90d]
  esgate users add    -file users.json -name NAME -access view[,approve] [-sees D1,D2|*] -agent-access llm[,pg-shop] [-department D] [-expires 2027-06-30|90d]
  esgate users add    -file users.json -name SERVICE -access llm[,pg-shop] -vouches HEADER -from ADDRESS[,SUBNET] [-domain D] [-groups HEADER -group-ids HEADER] [-expires 2027-06-30|90d]
  esgate users add    -file users.json -name AGENT -access llm[,pg-shop] -owner NAME [-department D] [-expires 2027-06-30|90d]
  esgate users access -file users.json -name NAME [-access llm,pg-shop] [-sees D1,D2|*]
  esgate users set    -file users.json -name NAME [-email E] [-department D]
  esgate users owner  -file users.json -name AGENT -owner NAME
  esgate users renew  -file users.json -name NAME [-expires 2027-06-30|90d]
  esgate users revoke -file users.json -name NAME
  esgate users issue  -file users.json -csv people.csv [-new] [-expires 2027-06-30|90d]   (CSV as Excel saves it: name,access,department,sees,expires,email,owner)
  esgate users list   -file users.json
  esgate users domain -domain office.example   (may the emails of this domain let people in: exit code 3 for a public mail service)

A token is printed once, on stdout; the file keeps its SHA-256. The services
that read the file take a change within 10 seconds, without a restart.

issue gives a token to everybody in a table; a table that grows goes in again
with -new: who is on the list already stays as they are.

access changes what a person may use (-access, the whole list) and whose
departments they see (-sees), with the same token; what is not named stays.

set changes a person's email and department in the same way. The company's chat
names people by that email, and the rules go by the department. An empty value
takes it away: -email "".

For the person's machine, add and renew write the employee's file of essetup
as well, and issue writes one for each person:

  esgate users add   ... -setup ivanov.essetup -gateway https://gate.office.example:8443 [-ca office-ca.crt] [-mcp pg-shop:8444] [-codex-route openai]
  esgate users issue ... -setup-dir people -gateway https://gate.office.example:8443 [-ca office-ca.crt]

The file holds the gateway's address, the person's token and the CA of the
gateway's certificate. With -observe the file sets up observation only:
Claude Code and Codex go to their models themselves and send their log to the
gateway, so a gateway that is down stops nothing (and records nothing).
On the person's machine, put the file next to essetup and start that program:
on Windows a double click on essetup.exe, on Linux sudo ./essetup. It sets up
Claude Code and Codex. Delete the file afterwards.

On a server set up by the installer, -file, -gateway and -ca may be left out:
they are taken from the file where the installer wrote them,
/etc/evidencestore/server.json on Linux and
C:\ProgramData\evidencestore\server.json on Windows. So are the ports of the
MCP servers installed there: those the person's access names go into the
file, and -mcp is not needed.

  esgate users add -name ivanov -access llm,pg-shop -department Sales -setup ivanov.essetup

view (the manager's page) and approve (the page of approvals) are for people:
a person opens them in a browser. The token in the employee's file lies in the
settings of Claude Code and Codex, where an agent can read it, so -setup and
-setup-dir refuse a person with view or approve. Give the agent of such a
person a token of its own, in the same command:

  esgate users add -name petrova -access view,approve -sees Sales -agent-access llm,pg-shop -setup petrova.essetup

puts petrova and petrova-agent on the list, or neither. The file holds the
agent's token only. petrova's own is on stdout: she types it in the browser.
Without -setup both are on stdout, the person's first.

-owner makes the entry an agent with a token of its own: the agent of a person
who is on the list already, or a script that runs at night. Its name goes into
the receipts, and the person named by -owner answers for it. Take that person
off the list, and no service lets the agent in until another owner is named
(owner). The rules (rules.json) do not take an agent for its owner: name it in
people of a group.

-vouches makes the entry a service that signs people in itself, such as Open
WebUI: it names the person behind each request in that header, by their email
(X-OpenWebUI-User-Email), and a person without -email is never named. -from
names the addresses of the service's server: its token from anywhere else is
refused. -domain lets the service name people who are not on the list too,
by an email of that domain: their name is the email before @. A public mail
service, such as gmail.com, is refused there: anybody can open a mailbox on
it. Its people go on the list one by one, with their -email. -groups and
-group-ids name the headers in which the service names the person's groups
and their numbers (X-OpenWebUI-User-Groups, X-OpenWebUI-User-Group-Ids),
for the groups of a rules file.
`

// usersCmd выполняет esgate users …; код выхода: 0 — сделано, 1 — отказ, 2 —
// команда не та.
func usersCmd(args []string, stdin io.Reader, stdout, stderr io.Writer, now func() time.Time) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usersUsage)
		return 2
	}
	if args[0] == "domain" {
		return usersDomain(args[1:], stdout, stderr)
	}
	fs := flag.NewFlagSet("esgate users "+args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)
	file := fs.String("file", "", "the users file; without it, the one the installer of this server wrote down (server.json)")
	name := fs.String("name", "", "the person's name: 1 to 128 Latin letters, digits and . _ @ -")
	access := fs.String("access", "", "add, access: the services the person may use, comma-separated: llm (this gateway), view (the manager's page), approve (the page of esapprove), the name of an esmcp")
	department := fs.String("department", "", "add, set: the person's department")
	sees := fs.String("sees", "", "add, access: whose departments the person sees on the manager's page, and whose agents' changes they decide on, comma-separated; * for all")
	expires := fs.String("expires", "", "the term of the token: a date (2027-06-30: to the end of that day), a time (RFC 3339) or a number of days (90d); without it the token has no term")
	csvPath := fs.String("csv", "", "issue: the CSV of people (- for stdin), as Excel saves it; its first line names the columns: name, access, department, sees, expires, email, owner")
	onlyNew := fs.Bool("new", false, "issue: the people of the table who are on the list already stay as they are, and only the others get tokens: for a table that grows")
	owner := fs.String("owner", "", "add, owner: the entry is an agent with a token of its own (the agent of a person on the list, or a script that runs at night), and this person on the list answers for it")
	agentAccess := fs.String("agent-access", "", "add: put the person's agent on the list as well, as NAME-agent with a token of its own and these services, comma-separated (llm, the name of an esmcp); -setup then writes the agent's token, and the person's is for the browser")
	email := fs.String("email", "", "add, set: the person's email: a service that vouches for people (-vouches) names them by it; without it no service names them")
	vouches := fs.String("vouches", "", "the entry is a service that signs people in itself (Open WebUI) and names the person behind each request in this header, by email: X-OpenWebUI-User-Email")
	from := fs.String("from", "", "with -vouches: the addresses or subnets of the service's server, comma-separated (10.0.0.5, 10.0.0.0/24); its token from anywhere else is refused")
	domain := fs.String("domain", "", "with -vouches: the service names people who are not on the list too, by an email of this domain (office.kz); their name is the email before @")
	groups := fs.String("groups", "", "with -vouches: the header in which the service names the person's groups (X-OpenWebUI-User-Groups); goes with -group-ids")
	groupIDs := fs.String("group-ids", "", "with -vouches: the header in which the service names the numbers of those groups (X-OpenWebUI-User-Group-Ids)")
	setup := fs.String("setup", "", "add, renew: write the employee's file of essetup for the person's machine here (ivanov.essetup); needs the gateway's address")
	setupDir := fs.String("setup-dir", "", "issue: write the employee's file of essetup for each person into this folder (NAME.essetup); needs the gateway's address")
	gateway := fs.String("gateway", "", "with -setup or -setup-dir: the gateway's address as the employees' machines call it, without a path: https://gate.office.example:8443; without it, the one the installer of this server wrote down (server.json)")
	ca := fs.String("ca", "", "with -setup or -setup-dir: the CA certificate (PEM or DER) that issued the gateway's certificate (office-ca.crt of esgate cert); leave it out when the machines trust that CA already; without it, the one the installer of this server wrote down (server.json)")
	mcp := fs.String("mcp", "", "with -setup or -setup-dir: the MCP servers of the office server for the person's agents, name:port of each, comma-separated; without it, those of the person's access that the installer of this server wrote down (server.json)")
	codexRoute := fs.String("codex-route", "", "with -setup or -setup-dir: chatgpt (a ChatGPT sign-in in Codex, the default) or openai (an API key)")
	observe := fs.Bool("observe", false, "with -setup or -setup-dir: observation only — Claude Code and Codex go to their models themselves and send their log to the gateway; when the gateway is down they keep working, without the log")
	// Настройка машин: общее для всех (адрес, сертификат, серверы) и куда
	// писать файлы. Собирается после разбора параметров.
	var machines *machineSetup
	var server *serverDefaults // файл сервера, если его читали
	named := map[string]bool{} // что названо в команде; заполняется после разбора
	var run func(*users.File, string) error
	switch args[0] {
	case "add":
		run = func(f *users.File, exp string) error {
			var agent *[]string
			if named["agent-access"] {
				v := split(*agentAccess)
				agent = &v
			}
			return usersAdd(f, users.Person{Name: *name, Access: split(*access), Email: *email, Vouches: *vouches, From: split(*from),
				Domain: *domain, Groups: *groups, GroupIDs: *groupIDs, Owner: *owner,
				Department: *department, Sees: splitDepartments(*sees), Expires: exp}, agent, machines, stdout, stderr)
		}
	case "renew":
		run = func(f *users.File, exp string) error {
			return usersRenew(f, *name, exp, *expires != "", now, machines, stdout, stderr)
		}
	case "access":
		run = func(f *users.File, _ string) error {
			var a, s *[]string
			if named["access"] {
				v := split(*access)
				a = &v
			}
			if named["sees"] {
				v := splitDepartments(*sees)
				s = &v
			}
			return usersAccess(f, *name, a, s, server, stderr)
		}
	case "set":
		run = func(f *users.File, _ string) error {
			var e, d *string
			if named["email"] {
				e = email
			}
			if named["department"] {
				d = department
			}
			return usersSet(f, *name, e, d, stderr)
		}
	case "owner":
		run = func(f *users.File, _ string) error { return usersOwner(f, *name, *owner, stderr) }
	case "revoke":
		run = func(f *users.File, _ string) error { return usersRevoke(f, *name, stderr) }
	case "issue":
		run = func(f *users.File, exp string) error {
			return usersIssue(f, *csvPath, exp, *onlyNew, machines, stdin, stdout, stderr, now)
		}
	case "list":
		run = func(f *users.File, _ string) error { return usersList(f, stdout, now) }
	default:
		fmt.Fprint(stderr, usersUsage)
		return 2
	}
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "esgate users %s: unexpected %q\n", args[0], fs.Arg(0))
		return 2
	}
	// Чего в команде нет — из файла сервера (serverfile.go): названное в
	// команде главнее, и -ca "" — без сертификата УЦ, хотя файл его называет.
	fs.Visit(func(f *flag.Flag) { named[f.Name] = true })
	if named["agent-access"] && args[0] != "add" {
		fmt.Fprintf(stderr, "error: -agent-access goes with add. The agent of a person who is on the list already is added on its own: %s\n", command("add", "-name", "NAME"+agentSuffix, "-access", defaultService, "-owner", "NAME"))
		return 1
	}
	forMachines := *setup != "" || *setupDir != ""
	caFrom := ""
	if *file == "" || (forMachines && !(named["gateway"] && named["ca"] && named["mcp"])) {
		d, err := readServerDefaults(serverFile)
		if err != nil {
			fmt.Fprintln(stderr, "error:", err)
			return 1
		}
		if server = d; d != nil {
			if *file == "" {
				*file = d.UsersFile
			}
			if forMachines && !named["gateway"] {
				*gateway = d.Gateway
			}
			if forMachines && !named["ca"] && d.CA != "" {
				*ca, caFrom = d.CA, serverFile
			}
		}
	}
	if *file == "" {
		fmt.Fprintln(stderr, "esgate users: -file names the users file")
		return 2
	}
	exp, err := expiresOf(*expires, now)
	if err == nil {
		machines, err = machineSetupOf(args[0], *setup, *setupDir, *gateway, *ca, *mcp, *codexRoute, *observe)
		// Порты — этой машины: к чужому шлюзу, названному в команде, они не
		// относятся.
		if machines != nil && server != nil && !named["mcp"] && server.here(*gateway) {
			machines.servers = server.Servers
		}
		var bad caError
		if caFrom != "" && errors.As(err, &bad) {
			err = fmt.Errorf("%w (%s names this CA; -ca names another)", err, caFrom)
		}
	}
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	if args[0] != "list" {
		unlock, err := users.Lock(*file, editWait)
		if err != nil {
			fmt.Fprintln(stderr, "error:", err)
			return 1
		}
		defer unlock()
	}
	f, err := users.Open(*file)
	first := err == nil && !f.Written()
	if err == nil {
		was := f.Raw()
		err = run(f, exp)
		if now := f.Raw(); !bytes.Equal(was, now) {
			leaveNote(*file, was, now, "esgate users "+args[0], stderr)
		}
	}
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	if first && f.Written() && geteuid() == 0 {
		// Новый файл — 0600 и root: служба под своим пользователем его не
		// прочтёт и не запустится.
		fmt.Fprintf(stderr, "note: %[1]s is new, and only root may read it: let the user of the gateway's service read it, such as: chgrp evidencestore %[1]s && chmod 640 %[1]s\n", *file)
	}
	return 0
}

// usersDomain — годится ли домен почты, чтобы по нему пускать людей (users.PublicMail):
// 0 — да, 3 — это публичная почта, 1 — не домен. Списка людей не читает: установщик
// чата спрашивает до того, как что-нибудь записать.
func usersDomain(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("esgate users domain", flag.ContinueOnError)
	fs.SetOutput(stderr)
	domain := fs.String("domain", "", "the domain of the company's emails, such as office.example")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	switch {
	case fs.NArg() > 0:
		fmt.Fprintf(stderr, "esgate users domain: unexpected %q\n", fs.Arg(0))
		return 2
	case !users.ValidDomain(*domain):
		fmt.Fprintf(stderr, "error: domain: -domain %q: the domain of the company's emails, such as office.example\n", *domain)
		return 1
	case users.PublicMail(*domain):
		fmt.Fprintf(stdout, "%s: %s\n", *domain, publicMailNote)
		return 3
	}
	fmt.Fprintf(stdout, "%s: none of the public mail services esgate knows\n", *domain)
	return 0
}

// publicMailNote — чем публичная почта не домен компании.
const publicMailNote = "a public mail service: anybody can open a mailbox there, so it says nothing about who works in the company"

// editWait — сколько команда ждёт другую, которая правит тот же список: сама правка
// — доли секунды, и дольше ждут только таблицу, которую issue читает со stdin.
const editWait = 10 * time.Second

// geteuid — под кем идёт команда: 0 — root, на Windows — всегда -1.
var geteuid = os.Geteuid

// expiresOf — срок из -expires так, как он ляжет в файл: дата или время как
// есть, «90d» — дата через столько дней; "" — без срока.
func expiresOf(s string, now func() time.Time) (string, error) {
	if s == "" {
		return "", nil
	}
	if d, ok := strings.CutSuffix(s, "d"); ok {
		n, err := strconv.Atoi(d)
		if err != nil || n < 1 || n > 36500 {
			return "", fmt.Errorf("-expires %q: a number of days from 1 to 36500, such as 90d", s)
		}
		return now().AddDate(0, 0, n).Format(time.DateOnly), nil
	}
	if _, err := users.ParseExpires(s); err != nil {
		return "", err
	}
	return s, nil
}

// split — значения через запятую (или пробел, в CSV — и через «;»), без
// пустых.
func split(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ';' || r == ' ' })
}

// splitDepartments — отделы из -sees и из ячейки sees: через запятую или
// точку с запятой. Пробел их не делит: он есть в самих именах («Отдел
// продаж»). До 09.12 делил (split), и руководитель с -sees "Отдел продаж"
// получал в файле отделы «Отдел» и «продаж» — и не видел никого (P-692).
func splitDepartments(s string) []string {
	var out []string
	for _, d := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ';' }) {
		if d = strings.TrimSpace(d); d != "" {
			out = append(out, d)
		}
	}
	return out
}

// machineSetup — файлы сотрудников для essetup (настройка их машин,
// cmd/essetup): общее для всех — адрес шлюза, сертификат УЦ,
// серверы MCP — и куда писать: file — файл одного человека (add, renew), dir
// — папка с файлом на каждого (issue).
//
// servers — серверы MCP этой машины (файл сервера): в файл человека идут те,
// что названы в его access; nil — серверы названы в команде (common.Mcp).
type machineSetup struct {
	common    clientsetup.Setup
	servers   map[string]int
	file, dir string
}

// machineSetupOf — настройка машин из параметров команды cmd; nil — файлы не
// просили. Всё, что можно проверить до выпуска токена, проверяется здесь:
// токен, выпущенный до отказа, пришлось бы выпускать заново.
func machineSetupOf(cmd, file, dir, gateway, ca, mcp, route string, observe bool) (*machineSetup, error) {
	if file == "" && dir == "" {
		if gateway != "" || ca != "" || mcp != "" || route != "" || observe {
			return nil, errors.New("-gateway, -ca, -mcp, -codex-route and -observe go with -setup (add, renew) or -setup-dir (issue)")
		}
		return nil, nil
	}
	switch {
	case file != "" && cmd != "add" && cmd != "renew":
		return nil, fmt.Errorf("-setup goes with add and renew; %s does not issue one person's token", cmd)
	case dir != "" && cmd != "issue":
		return nil, fmt.Errorf("-setup-dir goes with issue; for one person, %s -setup FILE", cmd)
	case gateway == "":
		hint := ""
		if serverFile != "" {
			hint = " (install-server.sh --name NAME, or install-server.ps1 -Name NAME, records it in " + serverFile + " for this command)"
		}
		return nil, errors.New("-gateway: the gateway's address as the employees' machines call it, such as https://gate.office.example:8443" + hint)
	}
	m := &machineSetup{common: clientsetup.Setup{Gateway: gateway, CodexRoute: route, Mcp: split(mcp)}, file: file, dir: dir}
	if observe {
		m.common.Mode = clientsetup.ModeObserve
	}
	if ca != "" {
		raw, err := os.ReadFile(ca)
		if err != nil {
			return nil, caError{fmt.Errorf("-ca: %w", err)}
		}
		if m.common.CA, err = clientsetup.CertPEM(raw); err != nil {
			return nil, caError{fmt.Errorf("-ca %s: %w", ca, err)}
		}
	}
	// Проверка всего, кроме токена: его ещё нет.
	probe := m.common
	probe.Token = users.TokenPrefix + strings.Repeat("A", 43)
	if err := probe.Check(); err != nil {
		return nil, err
	}
	if dir != "" {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
	}
	return m, nil
}

// caError — отказ из-за файла сертификата УЦ: команда добавляет к нему, кто
// назвал файл, если не она сама.
type caError struct{ error }

func (e caError) Unwrap() error { return e.error }

// forMachine — что делать с файлом сотрудника на его машине.
const forMachine = "on their machine, put it next to the program and start it (Windows: a double click on essetup.exe; Linux: sudo ./essetup), which sets up Claude Code and Codex; then delete it"

// mcpOf — серверы MCP для машины человека с правами access.
func (m *machineSetup) mcpOf(access []string) []string {
	out := slices.Clone(m.common.Mcp)
	for _, a := range access {
		if port, ok := m.servers[a]; ok {
			if s := a + ":" + strconv.Itoa(port); !slices.Contains(out, s) {
				out = append(out, s)
			}
		}
	}
	return out
}

// write — файл человека name с его токеном и серверами; путь файла и серверы.
func (m *machineSetup) write(name, token string, access []string) (string, []string, error) {
	path := m.file
	if m.dir != "" {
		path = filepath.Join(m.dir, name+clientsetup.Ext)
	}
	s := m.common
	s.Name, s.Token, s.Mcp = name, token, m.mcpOf(access)
	return path, s.Mcp, s.Write(path)
}

// printToken печатает токен записи p: в stdout — сам токен, в stderr — что с
// ним делать. Токен доверенной службы (vouches) — не человеку, а в её
// настройки: с ним она назовёт любого, у кого в списке есть email. Токен
// агента (owner) — в настройки программы: у человека токен свой. browser —
// токен человека, у которого в программах лежит не он: ему открыты страницы для
// людей, или у его агента токен свой. Ошибка — токена не видел никто (stdout шёл в
// файл, и на диске нет места): запись уже в списке, и нужен новый (P-1137).
func printToken(stdout, stderr io.Writer, p users.Person, token string, browser bool) error {
	term := "no term"
	if p.Expires != "" {
		term = "expires " + p.Expires
	}
	switch {
	case p.Vouches != "":
		fmt.Fprintf(stderr, "the token of the service %s (%s) is shown only now: put it in that service's settings and nowhere else — whoever holds it can speak for anyone with an email on the list, naming them in %s\n", p.Name, term, p.Vouches)
	case p.Owner != "":
		fmt.Fprintf(stderr, "the token of the agent %s (%s) is shown only now: put it in the agent's settings and nowhere else; %s answers for what is done with it\n", p.Name, term, p.Owner)
	case browser:
		fmt.Fprintf(stderr, "the token of %s (%s) is shown only now: give it to the person, to type in the browser. It must not go into the settings of any program: an agent can read it there\n", p.Name, term)
	default:
		fmt.Fprintf(stderr, "the token of %s (%s) is shown only now: give it to the person\n", p.Name, term)
	}
	if _, err := fmt.Fprintln(stdout, token); err != nil {
		return fmt.Errorf("%s is on the list, but the token could not be printed: %w (%s makes a new one)", p.Name, err, command("renew", "-name", p.Name))
	}
	return nil
}

// ownerOf — человек name из списка, который ответит за агента: службы и
// другие агенты не отвечают ни за кого. Файл с таким owner службы прочли бы,
// но агента не пустили бы (users.Entry.Orphan) — команда говорит об этом
// сразу.
func ownerOf(f *users.File, name string) error {
	i := f.Find(name)
	switch {
	case i < 0:
		return fmt.Errorf("-owner %s is not on the list: a person on it answers for the agent", name)
	case f.People[i].Vouches != "" || f.People[i].Owner != "":
		return fmt.Errorf("-owner %s is not a person: a person answers for the agent", name)
	}
	return nil
}

// agentsOf — агенты из people, за которых отвечает человек name.
func agentsOf(people []users.Person, name string) []string {
	var out []string
	for _, p := range people {
		if p.Owner == name {
			out = append(out, p.Name)
		}
	}
	return out
}

// usersAccess — другие права записи name: что она может звать (access — весь
// список) и чьи отделы видит (sees); nil — как было. Токен и остальное те же.
func usersAccess(f *users.File, name string, access, sees *[]string, server *serverDefaults, stderr io.Writer) error {
	if name == "" || access == nil && sees == nil {
		return errors.New("access: -name and what to change are required: -access (the whole list of services), -sees or both")
	}
	if access != nil && len(*access) == 0 {
		return errors.New("access: -access names no service: esgate users revoke takes a person off the list")
	}
	i := f.Find(name)
	if i < 0 {
		return fmt.Errorf("access: %s is not on the list", name)
	}
	p := &f.People[i]
	if access != nil && p.Owner != "" {
		if err := agentPages(name, *access); err != nil {
			return fmt.Errorf("access: %w", err)
		}
	}
	had := p.Access
	was, saw := strings.Join(p.Access, ","), strings.Join(p.Sees, ",")
	var fresh []string // серверы MCP, которых у человека не было: его машина их не знает
	if access != nil {
		for _, a := range *access {
			if server != nil && server.Servers[a] > 0 && !slices.Contains(p.Access, a) {
				fresh = append(fresh, a)
			}
		}
		p.Access = *access
	}
	if sees != nil {
		p.Sees = *sees
	}
	if err := save(f); err != nil {
		return err
	}
	fmt.Fprintf(stderr, "%s may use %s now (it was %s)", name, strings.Join(p.Access, ","), was)
	if sees != nil {
		fmt.Fprintf(stderr, " and sees %s (it was %s)", cmp.Or(strings.Join(p.Sees, ","), "nobody"), cmp.Or(saw, "nobody"))
	}
	fmt.Fprintln(stderr, "; the token is the same")
	if !warnPages(f, *p, had, stderr) && len(fresh) > 0 && p.Vouches == "" {
		fmt.Fprintf(stderr, "note: a machine set up before does not know %s: %s writes a new file for it, with a new token\n", strings.Join(fresh, ", "), command("renew", "-name", name, "-setup", fileOf(*p)))
	}
	return nil
}

// usersSet меняет почту и отдел человека: nil — как есть, "" — нет. Токен и права
// (access) прежние. Почта — то, чем человека называет чат: без неё чат приведёт к
// базам не его, а отказ (п. 156); отдел — то, по чему его находят правила.
func usersSet(f *users.File, name string, email, department *string, stderr io.Writer) error {
	if name == "" || email == nil && department == nil {
		return errors.New("set: -name and what to change are required: -email, -department or both")
	}
	i := f.Find(name)
	if i < 0 {
		return fmt.Errorf("set: %s is not on the list: esgate users add puts them there", name)
	}
	p := &f.People[i]
	var now []string
	change := func(what string, field, to *string) {
		if to != nil {
			now = append(now, fmt.Sprintf("%s %s (it was %s)", what, cmp.Or(*to, "none"), cmp.Or(*field, "none")))
			*field = *to
		}
	}
	change("email", &p.Email, email)
	change("department", &p.Department, department)
	if err := save(f); err != nil {
		return err
	}
	fmt.Fprintf(stderr, "%s has %s now; the token is the same\n", name, strings.Join(now, " and "))
	if department != nil {
		fmt.Fprintf(stderr, "note: the rules go by the department: what they let %s do now says esgate policy can -config gate.json -name %[1]s\n", name)
	}
	return nil
}

// fileOf — как назвать файл для машины по записи p: у агента, заведённого
// вместе с человеком, — по человеку, машина-то его.
func fileOf(p users.Person) string {
	if p.Name == p.Owner+agentSuffix {
		return p.Owner + clientsetup.Ext
	}
	return p.Name + clientsetup.Ext
}

// usersOwner — другой ответственный у агента name: токен и имя те же.
func usersOwner(f *users.File, name, owner string, stderr io.Writer) error {
	if name == "" || owner == "" {
		return errors.New("owner: -name (the agent) and -owner (the person who answers for it) are required")
	}
	i := f.Find(name)
	if i < 0 {
		return fmt.Errorf("owner: %s is not on the list", name)
	}
	p := &f.People[i]
	if p.Owner == "" {
		return fmt.Errorf("owner: %s is not an agent with an owner: a person answers for themselves (esgate users add -owner puts an agent on the list)", name)
	}
	if err := ownerOf(f, owner); err != nil {
		return fmt.Errorf("owner: %w", err)
	}
	was := p.Owner
	p.Owner = owner
	if err := save(f); err != nil {
		return err
	}
	fmt.Fprintf(stderr, "%s answers for %s now (it was %s); its token is the same\n", owner, name, was)
	return nil
}

// usersAdd — человек, агент или доверенная служба p (без токена: его выпускает
// команда). agent — что можно агенту этого человека (-agent-access): nil — его
// не заводят.
func usersAdd(f *users.File, p users.Person, agent *[]string, m *machineSetup, stdout, stderr io.Writer) error {
	if p.Name == "" || len(p.Access) == 0 {
		return errors.New("add: -name and -access are required")
	}
	if m != nil && p.Vouches != "" {
		return errors.New("add: -setup is for a person's machine; the token of a service that vouches (-vouches) goes into that service's settings")
	}
	if agent != nil {
		return usersAddBoth(f, p, *agent, m, stdout, stderr)
	}
	if f.Find(p.Name) >= 0 {
		return fmt.Errorf("add: %s is already on the list: esgate users renew gives them a new token", p.Name)
	}
	if users.PublicMail(p.Domain) {
		return fmt.Errorf("add: -domain %s: %s. Leave -domain out, and %s names only people on the list, by their email: esgate users add -name ivanov -access %s -email ivanov@%[1]s",
			p.Domain, publicMailNote, p.Name, defaultService)
	}
	pages, programs := users.Pages(p.Access)
	if p.Owner != "" {
		if err := ownerOf(f, p.Owner); err != nil {
			return fmt.Errorf("add: %w", err)
		}
		if err := agentPages(p.Name, p.Access); err != nil {
			return fmt.Errorf("add: %w", err)
		}
	}
	if m != nil {
		if err := setupRefused(p, "add: -setup", fmt.Sprintf("Give the agent a token of its own: with -access %s -agent-access %s the same command does it, and the file holds that one",
			quoted(strings.Join(pages, ",")), quoted(cmp.Or(strings.Join(programs, ","), defaultService)))); err != nil {
			return err
		}
	}
	token, sum := users.NewToken()
	p.Token = sum
	before := f.People
	f.People = append(f.People, p)
	if err := save(f); err != nil {
		return err
	}
	err := printToken(stdout, stderr, p, token, len(pages) > 0)
	warnWoken(before, p, stderr)
	if p.Owner != "" {
		sayRules(stderr, p.Name)
	}
	sayAgent(f, p, stderr)
	return errors.Join(err, writeSetup(m, stderr, p, token))
}

// writeSetup пишет файл сотрудника для essetup, если его просили. Отказ
// здесь — уже после выпуска токена: человек в списке, токен напечатан, и
// сказано, как получить файл.
func writeSetup(m *machineSetup, stderr io.Writer, p users.Person, token string) error {
	if m == nil {
		return nil
	}
	path, servers, err := m.write(p.Name, token, p.Access)
	if err != nil {
		return fmt.Errorf("%s is on the list, but the employee's file is not written: %w (%s makes a new token and the file)", p.Name, err, command("renew", "-name", p.Name, "-setup", m.file))
	}
	whose, with := p.Name, ""
	if p.Owner != "" {
		whose = "the agent " + p.Name + " (not of " + p.Owner + ")"
	}
	if len(servers) > 0 {
		with = " and the servers for their agents (" + strings.Join(servers, ", ") + ")"
	}
	fmt.Fprintf(stderr, "the employee's file %s holds the token of %s%s: %s\n", path, whose, with, forMachine)
	return nil
}

// usersRenew — новый токен человеку: прежний перестаёт подходить. Срок —
// новый, если назван; иначе прежний, если он ещё не вышел.
func usersRenew(f *users.File, name, expires string, newTerm bool, now func() time.Time, m *machineSetup, stdout, stderr io.Writer) error {
	if name == "" {
		return errors.New("renew: -name is required")
	}
	i := f.Find(name)
	if i < 0 {
		return fmt.Errorf("renew: %s is not on the list: esgate users add puts them there", name)
	}
	p := &f.People[i]
	if m != nil && p.Vouches != "" {
		return fmt.Errorf("renew: -setup is for a person's machine; %s is a service that vouches, and its token goes into that service's settings", name)
	}
	pages, programs := users.Pages(p.Access)
	switch {
	case m == nil:
	case p.Owner != "":
		// Страницу агенту открыли прежней программой или руками.
		if err := agentPages(name, p.Access); err != nil {
			return fmt.Errorf("renew: -setup: %w. Nothing is changed. Take it away first: %s", err, command("access", "-name", name, "-access", cmp.Or(strings.Join(programs, ","), defaultService)))
		}
	default:
		if err := setupRefused(*p, "renew: -setup", apart(f, name, programs, m.file)); err != nil {
			return err
		}
	}
	if !newTerm {
		expires = p.Expires
		if t, err := users.ParseExpires(p.Expires); p.Expires != "" && err == nil && !now().Before(t) {
			return fmt.Errorf("renew: the term of %s ended (%s): name a new one with -expires", name, p.Expires)
		}
	}
	token, sum := users.NewToken()
	p.Token, p.Expires = sum, expires
	if err := save(f); err != nil {
		return err
	}
	err := printToken(stdout, stderr, *p, token, len(pages) > 0 || m == nil && ownAgent(f, name))
	sayAgent(f, *p, stderr)
	return errors.Join(err, writeSetup(m, stderr, *p, token))
}

func usersRevoke(f *users.File, name string, stderr io.Writer) error {
	if name == "" {
		return errors.New("revoke: -name is required")
	}
	i := f.Find(name)
	if i < 0 {
		return fmt.Errorf("revoke: %s is not on the list", name)
	}
	p := f.People[i]
	f.People = slices.Delete(f.People, i, i+1)
	if err := save(f); err != nil {
		return err
	}
	fmt.Fprintf(stderr, "%s is off the list: their token stops working within %s in every service that reads %s\n", name, users.Every, f.Path)
	for _, s := range f.People {
		if stillNamed(s, p) {
			fmt.Fprintf(stderr, "note: %s names people by any email of %s, on the list or not: if %s has an account there, they still ask the models from it. Close the account too: in Open WebUI, Settings > Users, the role pending\n", s.Name, s.Domain, name)
		}
	}
	if left := agentsOf(f.People, name); len(left) > 0 {
		fmt.Fprintf(stderr, "nobody answers for %s now: no service lets it in until another owner is named (esgate users owner -name %s -owner NAME) or it is revoked too\n", strings.Join(left, ", "), left[0])
	}
	return nil
}

// stillNamed — служба s приведёт к шлюзу человека p и без записи о нём в списке: почта
// его — домена службы (п. 107). Записи без почты касается то же: имя такого человека
// служба берёт из почты сама, а занятым оно больше не будет.
func stillNamed(s, p users.Person) bool {
	if s.Vouches == "" || s.Domain == "" || p.Vouches != "" || p.Owner != "" {
		return false
	}
	_, domain, _ := strings.Cut(p.Email, "@")
	return p.Email == "" || strings.EqualFold(domain, s.Domain)
}

// usersIssue — токены списком из CSV: все люди — или никто. В stdout — CSV
// с именами, токенами и сроками: его отдают людям и удаляют.
func usersIssue(f *users.File, path, expires string, onlyNew bool, m *machineSetup, stdin io.Reader, stdout, stderr io.Writer, now func() time.Time) error {
	if path == "" {
		return errors.New("issue: -csv names the CSV of people (- for stdin)")
	}
	in := stdin
	if path != "-" {
		file, err := os.Open(path)
		if err != nil {
			return err
		}
		defer file.Close()
		in = file
	}
	raw, err := io.ReadAll(io.LimitReader(in, peopleMax+1))
	if err != nil {
		return fmt.Errorf("issue: %s: %w", path, err)
	}
	sheet, err := readPeople(raw)
	if err != nil {
		return fmt.Errorf("issue: %s: %w", path, err)
	}
	rows := sheet.rows
	if len(rows) < 2 {
		return fmt.Errorf("issue: %s: a line naming the columns and at least one person", path)
	}
	col := map[string]int{}
	for i, h := range rows[0] {
		h, ok := peopleColumn(h)
		if !ok {
			return fmt.Errorf("issue: %s: column %q: the columns are name, access, department, sees, expires, email, owner", path, h)
		}
		if _, twice := col[h]; twice {
			return fmt.Errorf("issue: %s: column %q twice", path, h)
		}
		col[h] = i
	}
	if _, ok := col["name"]; !ok {
		return fmt.Errorf("issue: %s: no name column", path)
	}
	if _, ok := col["access"]; !ok {
		return fmt.Errorf("issue: %s: no access column", path)
	}
	get := func(row []string, c string) string {
		if i, ok := col[c]; ok && i < len(row) {
			return strings.TrimSpace(row[i])
		}
		return ""
	}
	type issued struct {
		name, token, expires string
		access               []string
	}
	var out []issued
	var agents, browser []string // агенты; люди, чей токен — для браузера
	type owned struct {
		line  int
		owner string
	}
	var owners []owned
	before := f.People
	stay := 0 // уже в списке (-new)
	seen := map[string]int{}
	for n, row := range rows[1:] {
		line := sheet.lines[n+1]
		name := get(row, "name")
		if name == "" {
			return fmt.Errorf("issue: %s line %d: no name", path, line)
		}
		if j, twice := seen[name]; twice {
			return fmt.Errorf("issue: %s line %d: %s is on line %d too", path, line, name, j)
		}
		seen[name] = line
		// Имя и отдел проверит и Save, но без номера строки и без подсказки,
		// а в таблице офиса в столбце имени чаще всего стоит «Иванов И.».
		if !users.ValidName(name) {
			return fmt.Errorf("issue: %s line %d: name %q: 1 to 128 Latin letters, digits and . _ @ - (the name is the person's login, such as ivanov or a.kim: it goes into receipts and logs)", path, line, name)
		}
		if d := get(row, "department"); d != "" && !users.ValidDepartment(d) {
			hint := ""
			if sheet.codec == "Windows-1251" {
				hint = "; the file is read as Windows-1251: if it has letters outside that encoding, save the sheet as «CSV UTF-8»"
			}
			return fmt.Errorf("issue: %s line %d: department %q: 1 to 64 letters, digits, spaces and . _ - ( )%s", path, line, d, hint)
		}
		if e := get(row, "email"); e != "" && !users.ValidEmail(e) {
			return fmt.Errorf("issue: %s line %d: email %q: a mailbox such as petrova@office.kz (the address the person signs in to Open WebUI with)", path, line, e)
		}
		if f.Find(name) >= 0 {
			if onlyNew {
				stay++
				continue
			}
			return fmt.Errorf("issue: %s line %d: %s is already on the list: esgate users renew gives them a new token; with -new the people on the list stay as they are and only the others get tokens", path, line, name)
		}
		exp := expires
		if e := get(row, "expires"); e != "" {
			if exp, err = expiresOf(e, now); err != nil {
				return fmt.Errorf("issue: %s line %d: %w", path, line, err)
			}
		}
		// Эти идут и в команду, которую называет отказ (setupRefused): каких не
		// бывает, туда не попадают.
		access, sees := split(get(row, "access")), splitDepartments(get(row, "sees"))
		for _, a := range access {
			if !users.ValidService(a) {
				return fmt.Errorf("issue: %s line %d: access %q: a service name is 1 to 64 letters, digits and . _ -", path, line, a)
			}
		}
		for _, d := range sees {
			if d != users.AllDepartments && !users.ValidDepartment(d) {
				return fmt.Errorf(`issue: %s line %d: sees %q: a department (1 to 64 letters, digits, spaces and . _ - ( )) or "*" for all`, path, line, d)
			}
		}
		p := users.Person{Name: name, Access: access, Email: get(row, "email"), Owner: get(row, "owner"), Department: get(row, "department"), Sees: sees, Expires: exp}
		pages, programs := users.Pages(p.Access)
		switch {
		case p.Owner != "":
			owners, agents = append(owners, owned{line, p.Owner}), append(agents, name)
			if err := agentPages(name, p.Access); err != nil {
				return fmt.Errorf("issue: %s line %d: %w", path, line, err)
			}
		case len(pages) > 0:
			browser = append(browser, name)
		}
		if m != nil {
			if err := setupRefused(p, fmt.Sprintf("issue: %s line %d: -setup-dir", path, line), "Take this line out of the table and add the person together with their agent:\n  "+
				command("add", "-name", name, "-access", strings.Join(pages, ","), "-department", p.Department, "-sees", strings.Join(p.Sees, ","), "-email", p.Email, "-expires", exp,
					"-agent-access", cmp.Or(strings.Join(programs, ","), defaultService), "-setup", filepath.Join(m.dir, name+clientsetup.Ext))); err != nil {
				return err
			}
		}
		var token string
		token, p.Token = users.NewToken()
		f.People = append(f.People, p)
		out = append(out, issued{name, token, exp, p.Access})
	}
	// Ответственный может стоять в таблице и ниже своего агента: сверяется,
	// когда прочтены все.
	for _, o := range owners {
		if err := ownerOf(f, o.owner); err != nil {
			return fmt.Errorf("issue: %s line %d: %w", path, o.line, err)
		}
	}
	if stay > 0 {
		fmt.Fprintf(stderr, "%d people of %s are on the list already and stay as they are (esgate users access, renew)\n", stay, path)
		if len(out) == 0 {
			fmt.Fprintln(stderr, "nobody new in the table: nothing is changed")
			return nil
		}
	}
	if err := save(f); err != nil {
		return err
	}
	w := csv.NewWriter(stdout)
	w.Comma = sheet.comma
	w.Write([]string{"name", "token", "expires"})
	for _, o := range out {
		w.Write([]string{o.name, o.token, o.expires})
	}
	w.Flush()
	fmt.Fprintf(stderr, "%d people are on the list; their tokens are on stdout, shown only now: give each person theirs and delete the file\n", len(out))
	if len(browser) > 0 {
		fmt.Fprintf(stderr, "note: the pages for people are open to %s: their tokens are typed in the browser and must not go into the settings of any program, where an agent can read them\n", strings.Join(browser, ", "))
	}
	for _, p := range f.People[len(before):] {
		warnWoken(before, p, stderr)
	}
	sayRules(stderr, agents...)
	if err := w.Error(); err != nil {
		return err
	}
	if m != nil {
		for _, o := range out {
			if _, _, err := m.write(o.name, o.token, o.access); err != nil {
				return fmt.Errorf("issue: the people are on the list and their tokens are printed, but the employee's file of %s is not written: %w", o.name, err)
			}
		}
		fmt.Fprintf(stderr, "the employees' files are in %s, one for each person (NAME%s). A person's file: %s\n", m.dir, clientsetup.Ext, forMachine)
	}
	return nil
}

func usersList(f *users.File, stdout io.Writer, now func() time.Time) error {
	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tACCESS\tDEPARTMENT\tSEES\tEXPIRES\tEMAIL\tVOUCHES\tFROM\tDOMAIN\tGROUPS\tOWNER")
	for _, p := range f.People {
		exp := p.Expires
		if t, err := users.ParseExpires(p.Expires); p.Expires != "" && err == nil && !now().Before(t) {
			exp += " (ended)"
		}
		groups := p.Groups
		if p.GroupIDs != "" {
			groups += "," + p.GroupIDs
		}
		owner := p.Owner
		if owner != "" && ownerOf(f, owner) != nil {
			owner += " (not a person on the list: nobody lets it in)"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", p.Name, strings.Join(p.Access, ","), p.Department, strings.Join(p.Sees, ","), exp, p.Email, p.Vouches, strings.Join(p.From, ","), p.Domain, groups, owner)
	}
	return tw.Flush()
}

// save пишет файл (users.File.Save: отказ говорит, тронут ли файл).
func save(f *users.File) error { return f.Save() }
