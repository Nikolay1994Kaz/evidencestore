package main

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Nikolay1994Kaz/evidencestore/internal/users"
)

// Группы Open WebUI и люди без записи (DECISIONS п. 107) в командах esgate.

// esgate users add пишет службе domain и заголовки групп, users list их
// показывает, renew сохраняет; у человека их не бывает, заголовки — парой.
func TestUsersAddDomainAndGroups(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users.json")
	code, _, errs := usersRun(t, "", "add", "-file", path, "-name", "webui", "-access", "llm", "-vouches", "X-OpenWebUI-User-Email", "-from", "10.0.0.5",
		"-domain", "office.kz", "-groups", "X-OpenWebUI-User-Groups", "-group-ids", "X-OpenWebUI-User-Group-Ids")
	if code != 0 {
		t.Fatalf("add webui: %d %s", code, errs)
	}
	raw, _ := os.ReadFile(path)
	if !strings.Contains(string(raw), `"domain":"office.kz","groups":"X-OpenWebUI-User-Groups","group_ids":"X-OpenWebUI-User-Group-Ids"`) {
		t.Fatalf("the file:\n%s", raw)
	}
	code, out, _ := usersRun(t, "", "list", "-file", path)
	if fields := strings.Fields(strings.Split(out, "\n")[1]); code != 0 || len(fields) < 2 ||
		fields[len(fields)-2] != "office.kz" || fields[len(fields)-1] != "X-OpenWebUI-User-Groups,X-OpenWebUI-User-Group-Ids" {
		t.Errorf("list:\n%s", out)
	}
	if code, _, errs := usersRun(t, "", "renew", "-file", path, "-name", "webui"); code != 0 {
		t.Fatalf("renew: %d %s", code, errs)
	}
	if f, _ := users.Open(path); f.People[0].Domain != "office.kz" || f.People[0].Groups != "X-OpenWebUI-User-Groups" || f.People[0].GroupIDs != "X-OpenWebUI-User-Group-Ids" {
		t.Errorf("renew lost them: %+v", f.People[0])
	}
	for _, c := range []struct {
		args []string
		says string
	}{
		{[]string{"-name", "kim", "-access", "llm", "-domain", "office.kz"}, "domain, groups and group_ids are for a service that vouches for people"},
		{[]string{"-name", "svc2", "-access", "llm", "-vouches", "X-User", "-from", "10.0.0.6", "-groups", "X-Groups"}, "groups and group_ids go together"},
		{[]string{"-name", "svc3", "-access", "llm", "-vouches", "X-User", "-from", "10.0.0.6", "-domain", "office..kz"}, `domain "office..kz"`},
	} {
		code, _, errs := usersRun(t, "", append([]string{"add", "-file", path}, c.args...)...)
		if code != 1 || !strings.Contains(errs, c.says) {
			t.Errorf("%v: %d %s", c.args, code, errs)
		}
	}
}

// groupsBench — настройки шлюза policyBench, но служба webui называет людей
// домена office.kz и их группы, а правила — по группе «Сотрудники».
func groupsBench(t *testing.T) (path string, version string) {
	t.Helper()
	dir, path := policyBench(t)
	_, sumW := users.NewToken()
	_, sumT := users.NewToken()
	list := `{"users": [{"name": "webui", "token_sha256": "` + sumW + `", "access": ["llm"], "vouches": "X-OpenWebUI-User-Email", "from": ["10.0.0.5"],` +
		` "domain": "office.kz", "groups": "X-OpenWebUI-User-Groups", "group_ids": "X-OpenWebUI-User-Group-Ids"},` +
		`{"name": "tkp", "token_sha256": "` + sumT + `", "access": ["llm"], "email": "tkp@example.com", "department": "Продажи"}]}`
	rules := `{"groups": [{"name": "staff", "service_groups": ["Сотрудники"]}],
  "rules": [{"service": "llm", "who": "staff", "route": "/cloud", "limit": "50/day", "private": "local"}, {"service": "llm", "who": "*", "route": "/local"}]}`
	if err := os.WriteFile(filepath.Join(dir, "users.json"), []byte(list), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "rules.json"), []byte(rules), 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(rules))
	return path, hex.EncodeToString(sum[:])[:12]
}

// ⭐ esgate policy can для людей из чата: человек без записи — по почте
// домена службы, его группы — флагами -group; у человека из списка группы
// тоже в счёт. Почта чужого домена и имя, занятое в списке, — отказ до
// правил, как в шлюзе. show называет группы службы.
func TestPolicyCanChatGroups(t *testing.T) {
	path, v := groupsBench(t)
	for _, c := range []struct {
		args []string
		code int
		out  string
	}{
		{[]string{"-name", "friend@office.kz", "-group", "Сотрудники", "-group", "Склад"}, 0,
			"friend (friend@office.kz, not on the users list: webui names them by the domain office.kz; no department; groups of the service Сотрудники, Склад), rules version " + v + ":\n" +
				"  /cloud: rule 1, 50 requests a day, what is found private goes to the local model\n" +
				"  /local: rule 2, the model on the office's own server\n"},
		{[]string{"-name", "Friend@Office.kz"}, 0,
			"friend (Friend@Office.kz, not on the users list: webui names them by the domain office.kz; no department), rules version " + v + ":\n" +
				"  /cloud: refused: no rule lets friend use it\n" +
				"  /local: rule 2, the model on the office's own server\n"},
		{[]string{"-name", "tkp", "-group", "Сотрудники"}, 0,
			"tkp (department Продажи; groups of the service Сотрудники), rules version " + v + ":\n" +
				"  /cloud: rule 1, 50 requests a day, what is found private goes to the local model\n" +
				"  /local: rule 2, the model on the office's own server\n"},
		{[]string{"-name", "guest@other.org"}, 1, "guest@other.org is not on the users list %u: the gateway refuses them before the rules\n"},
		{[]string{"-name", "webui@office.kz"}, 1, "webui named webui@office.kz, who is not on the users list, and the list has webui with another email or none: the name in the receipts would be someone else's: the gateway refuses them before the rules\n"},
		{[]string{"-name", "tkp@office.kz"}, 1, "webui named tkp@office.kz, who is not on the users list, and the list has tkp with another email or none: the name in the receipts would be someone else's: the gateway refuses them before the rules\n"},
	} {
		code, out, errs := policyRun(append([]string{"can", "-config", path}, c.args...)...)
		cfg, _ := loadConfig(path)
		want := strings.ReplaceAll(c.out, "%u", cfg.UsersFile)
		if code != c.code || out != want || errs != "" {
			t.Errorf("%v: %d\n%s%s\nwant %d\n%s", c.args, code, out, errs, c.code, want)
		}
	}
	if code, _, errs := policyRun("can", "-config", path, "-name", "x", "-group", "Продажи, опт"); code != 2 || !strings.Contains(errs, `"Продажи, опт": 1 to 128 characters`) {
		t.Errorf("a group with a comma: %d %s", code, errs)
	}
	if code, out, _ := policyRun("show", "-config", path); code != 0 || !strings.Contains(out, "group staff: groups of the service Сотрудники\n") {
		t.Errorf("show: %d\n%s", code, out)
	}
}

// Человека без записи пускает служба: у policy can, как у шлюза, решают её
// access и срок, а не его — своих у него нет.
func TestPolicyCanUnlistedNeedsTheService(t *testing.T) {
	for _, c := range []struct{ entry, out string }{
		{`"access": ["pg-shop"]`, "webui may not use llm (access on the users list): the gateway refuses them before the rules\n"},
		{`"access": ["llm"], "expires": "2020-01-01"`, "webui: the term of their token ended at 2020-01-02 00:00: the gateway refuses them before the rules\n"},
	} {
		path, _ := groupsBench(t)
		dir := filepath.Dir(path)
		raw, err := os.ReadFile(filepath.Join(dir, "users.json"))
		if err != nil {
			t.Fatal(err)
		}
		list := strings.Replace(string(raw), `"access": ["llm"], "vouches"`, c.entry+`, "vouches"`, 1)
		if err := os.WriteFile(filepath.Join(dir, "users.json"), []byte(list), 0o600); err != nil {
			t.Fatal(err)
		}
		if code, out, errs := policyRun("can", "-config", path, "-name", "friend@office.kz", "-group", "Сотрудники"); code != 1 || out != c.out || errs != "" {
			t.Errorf("%s: %d\n%s%s\nwant\n%s", c.entry, code, out, errs, c.out)
		}
	}
}

// -check называет и domain службы, и заголовки её групп.
func TestCheckNamesDomainAndGroups(t *testing.T) {
	path, _ := groupsBench(t)
	cfg, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	_, lines, err := check(cfg, path)
	if err != nil {
		t.Fatal(err)
	}
	want := "service webui names the person by email in X-OpenWebUI-User-Email, from 10.0.0.5; people not on the users list too, by an email of office.kz; their groups in X-OpenWebUI-User-Groups and X-OpenWebUI-User-Group-Ids"
	if len(lines) == 0 || lines[0] != want {
		t.Errorf("lines: %q", lines)
	}
}
