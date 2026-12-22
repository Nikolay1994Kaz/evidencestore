package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// built — страница и обычная esverify, собранные один раз на все тесты.
func built(t *testing.T) (page, native string) {
	t.Helper()
	if testing.Short() {
		t.Skip("builds esverify twice")
	}
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node is needed to run WebAssembly without a browser")
	}
	t.Chdir(filepath.Join("..", ".."))
	dir := t.TempDir()
	page, native = filepath.Join(dir, "sub", "esverify.html"), filepath.Join(dir, "esverify")
	if err := run(page); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("go", "build", "-o", native, "./cmd/esverify").CombinedOutput(); err != nil {
		t.Fatalf("esverify: %v\n%s", err, out)
	}
	return page, native
}

type task struct {
	Args  []string          `json:"args"`
	Files map[string]string `json:"files"`
}

type said struct {
	Code           int
	Stdout, Stderr string
	Out            map[string][]byte
}

// ⭐ Программа в странице говорит то же, что обычная esverify, слово в слово: на
// настоящие доказательства, на подделанное, с чужим ключом, без корня службы
// времени, на мусор и на неверный вызов, — и отдаёт те же тела записей.
func TestThePageSaysWhatTheProgramSays(t *testing.T) {
	page, native := built(t)
	data := filepath.Join("internal", "verifypage", "testdata")
	at := func(name string) string { return filepath.Join(data, name) }
	forged, junk := filepath.Join(t.TempDir(), "forged.json"), filepath.Join(t.TempDir(), "junk.json")
	raw, err := os.ReadFile(at("proof.json"))
	if err != nil {
		t.Fatal(err)
	}
	var b map[string]any
	if err := json.Unmarshal(raw, &b); err != nil {
		t.Fatal(err)
	}
	ev := []byte(b["evidence"].(string))
	ev[80] ^= 3 // один знак записи
	b["evidence"] = string(ev)
	raw, _ = json.Marshal(b)
	if err := errors.Join(os.WriteFile(forged, raw, 0o600), os.WriteFile(junk, []byte(`{"v":4,"evidence":`), 0o600)); err != nil {
		t.Fatal(err)
	}
	pub, err := os.ReadFile(at("store.pub"))
	if err != nil {
		t.Fatal(err)
	}
	key := strings.TrimSpace(string(pub))
	other := "A" + key[1:]
	if other == key {
		other = "B" + key[1:]
	}
	root, digicert := at("tsa-root.crt"), filepath.Join("configs", "tsa", "digicert", "DigiCertTrustedRootG4.crt")
	type call struct {
		name, proof, key, root string
		out                    string // -body или -bodies
		code, bodies           int
	}
	calls := []call{
		{"a record", at("proof.json"), key, root, "-body", 0, 1},
		{"a closed record", at("proof-closed.json"), key, root, "-body", 2, 0},
		{"one source", at("source.json"), key, root, "-bodies", 0, 3},
		{"every source", at("window.json"), key, root, "-bodies", 0, 3},
		{"a changed record", forged, key, root, "-body", 1, 0},
		{"another store's key", at("proof.json"), other, root, "-body", 1, 0},
		{"an unknown authority", at("proof.json"), key, digicert, "-body", 1, 0},
		{"junk", junk, key, root, "-body", 1, 0},
		{"a key that is not one", at("proof.json"), "x", root, "-body", 2, 0},
	}
	var tasks []task
	var want []said
	for _, c := range calls {
		for _, form := range []string{"-json", ""} {
			out := t.TempDir()
			args := func(proof, root, out string) []string {
				a := []string{"-proof", proof, "-store-key", c.key, "-tsa-trust", root}
				if form != "" {
					a = append(a, form, c.out, out+"/got")
				}
				return a
			}
			cmd := exec.Command(native, args(c.proof, c.root, out)...)
			var o, e bytes.Buffer
			cmd.Stdout, cmd.Stderr = &o, &e
			err := cmd.Run()
			var exit *exec.ExitError
			if err != nil && !errors.As(err, &exit) {
				t.Fatal(err)
			}
			w := said{Code: cmd.ProcessState.ExitCode(), Stdout: o.String(), Stderr: strings.ReplaceAll(e.String(), out, "/out"), Out: map[string][]byte{}}
			_ = filepath.WalkDir(out, func(p string, d os.DirEntry, err error) error {
				if err == nil && !d.IsDir() {
					rel, _ := filepath.Rel(out, p)
					w.Out[filepath.ToSlash(rel)], _ = os.ReadFile(p)
				}
				return nil
			})
			if code := c.code; form == "" && c.name == "a closed record" {
				if w.Code != 0 {
					t.Errorf("%s: esverify says %d", c.name, w.Code)
				}
			} else if w.Code != code || form != "" && len(w.Out) != c.bodies {
				t.Errorf("%s: esverify says %d with %d bodies, want %d with %d\n%s%s", c.name, w.Code, len(w.Out), code, c.bodies, w.Stdout, w.Stderr)
			}
			want = append(want, w)
			tasks = append(tasks, task{args("/in/proof.json", "/in/root", "/out"), map[string]string{"proof.json": c.proof, "root": c.root}})
		}
	}
	list := filepath.Join(t.TempDir(), "tasks.json")
	raw, _ = json.Marshal(tasks)
	if err := os.WriteFile(list, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	var o, e bytes.Buffer
	cmd := exec.Command("node", "scripts/verifypage/page.mjs", page, list)
	cmd.Stdout, cmd.Stderr = &o, &e
	if err := cmd.Run(); err != nil {
		t.Fatalf("node: %v\n%s", err, e.String())
	}
	var got []said
	if err := json.Unmarshal(o.Bytes(), &got); err != nil || len(got) != len(want) {
		t.Fatalf("%v: %d answers\n%s", err, len(got), o.String())
	}
	for i := range want {
		if !reflect.DeepEqual(got[i], want[i]) {
			t.Errorf("%s: in the page\n%+v\nand in a terminal\n%+v", calls[i/2].name, got[i], want[i])
		}
	}
}

// Корни служб времени, вшитые в страницу, — ровно те, что в configs/tsa.
func TestAuthorities(t *testing.T) {
	dirs, err := os.ReadDir(filepath.Join("..", "..", "configs", "tsa"))
	if err != nil {
		t.Fatal(err)
	}
	known := map[string]bool{}
	for _, a := range authorities {
		known[a.dir] = true
	}
	for _, d := range dirs {
		if d.IsDir() && !known[d.Name()] {
			t.Errorf("configs/tsa/%s is not in the page", d.Name())
		}
	}
}
