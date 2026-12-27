package store

// Сервер шлюза поднят из копии (DECISIONS, п. 149) на настоящем хранилище: метка —
// не поломка и не подделка, но и не тишина, а продолжение цепочки цело.

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
	"github.com/Nikolay1994Kaz/evidencestore/internal/metrics"
	"github.com/Nikolay1994Kaz/evidencestore/internal/proof"
)

// gwServer — сервер шлюза: файл квитанций и голова его цепочки.
type gwServer struct {
	t     *testing.T
	chain gateway.Chain
}

func newGWServer(t *testing.T, key ed25519.PrivateKey) *gwServer {
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	return &gwServer{t, gateway.Chain{Path: path, Head: path + ".head", Key: key, Name: "shop-gw",
		Now: func() time.Time { return time.Date(2026, 9, 25, 9, 0, 0, 0, time.UTC) }}}
}

func (g *gwServer) step(action, step string) []byte {
	g.t.Helper()
	a, err := g.chain.Append(gateway.Draft{Time: time.Date(2026, 9, 25, 10, 0, 0, 0, time.UTC), Action: action, Step: step,
		Body: json.RawMessage(`{"note":"` + action + " " + step + `"}`)})
	if err != nil {
		g.t.Fatal(err)
	}
	return a.Line
}

// another — другой сервер с тем же ключом, поднятый из копии, снятой сейчас.
func (g *gwServer) another() *gwServer {
	g.t.Helper()
	data, err := os.ReadFile(g.chain.Path)
	if err != nil {
		g.t.Fatal(err)
	}
	n := newGWServer(g.t, g.chain.Key)
	if err := os.WriteFile(n.chain.Path, data, 0o600); err != nil {
		g.t.Fatal(err)
	}
	return n
}

func (g *gwServer) restart(copied time.Time) []byte {
	g.t.Helper()
	a, done, err := g.chain.Restart(copied)
	if err != nil || done {
		g.t.Fatalf("restart: %v, %v", done, err)
	}
	return a.Line
}

func metricsText(t *testing.T, s *Store) string {
	t.Helper()
	var b bytes.Buffer
	metrics.Write(&b, s.Metrics(time.Now()))
	return b.String()
}

func TestReceiptRestored(t *testing.T) {
	key, pub := receiptGateway(t, 11)
	c := newClock()
	s := openStore(t, testConfig(t, withReceipts(pub)), c)
	copied := time.Date(2026, 9, 25, 3, 0, 0, 0, time.UTC)
	lost := newGWServer(t, key)
	ingest(t, s, "abs-core", 1, 1)
	mustStamp(t, s) // 10:00
	c.add(time.Minute)
	ingestShop(t, s, 1, lost.step("p-1", "mandate"))
	ingestShop(t, s, 2, lost.step("p-1", "cart"))
	now := lost.another()
	ingestShop(t, s, 3, lost.step("p-1", "payment")) // после копии
	ingestShop(t, s, 4, lost.step("p-2", "mandate"))
	ingestShop(t, s, 5, now.restart(copied))
	ingestShop(t, s, 6, now.step("p-3", "mandate"))
	c.add(5 * time.Minute)
	mustStamp(t, s) // 10:06
	mustStampNow(t, s)

	src := s.sources["shop"]
	if p, r := src.gwProblems.Load(), src.gwRestored.Load(); p != 0 || r != 1 {
		t.Errorf("%d problems and %d restores, want 0 and 1", p, r)
	}
	if m := metricsText(t, s); !strings.Contains(m, `evidencestore_gateway_restored_total{source="shop"} 1`) || !strings.Contains(m, `evidencestore_gateway_problems_total{source="shop"} 0`) {
		t.Errorf("the metrics:\n%s", m)
	}
	trust := receiptTrust(t, s, pub)
	const says = "the server of this gateway was restored from a copy of 2026-09-25T03:00:00Z, which ends at its seq 2: receipts 3 to 4 are here and not on that server; the chain goes on at seq 1790326800000001"
	for seq := uint64(1); seq <= 6; seq++ {
		b, err := s.Proof("shop", seq, true)
		if err != nil {
			t.Fatal(err)
		}
		r := proof.Verify(b, trust)
		if text := r.Text(); !r.Valid() || strings.Contains(text, says) != (seq == 5) || strings.Contains(text, "is the word of the gateway") != (seq == 5) {
			t.Errorf("record %d:\n%s", seq, text)
		}
	}

	b, err := s.ProofSource("shop", clockAt(10, 0, 30), clockAt(10, 3, 30), true, 0)
	if err != nil {
		t.Fatal(err)
	}
	r := proof.VerifySource(sourceRoundTrip(t, b), trust, time.Time{}, time.Time{})
	if text := r.Text(); !r.Valid() || len(r.GatewayBroken) != 0 || len(r.GatewayRestored) != 1 || r.GatewayRestored[0] != 5 || r.ReceiptLinks != 5 || r.ReceiptsSigned != 6 ||
		!strings.Contains(text, "6 gateway records, 0 broken at intake; by the store's word, the server of a gateway was restored from a copy") || !strings.Contains(text, "record 5 (gateway shop-gw): "+says) ||
		!strings.Contains(text, "is the word of the gateway") || strings.Contains(text, "were found broken") {
		t.Errorf("the bundle over the source (%v, %v, %d links, %d signed):\n%s", r.GatewayBroken, r.GatewayRestored, r.ReceiptLinks, r.ReceiptsSigned, text)
	}
	wb, err := s.ProofWindow(clockAt(10, 0, 30), clockAt(10, 3, 30), "", false, 0)
	if err != nil {
		t.Fatal(err)
	}
	if w := proof.VerifyWindow(wb, trust, time.Time{}, time.Time{}); !w.Valid() || !strings.Contains(w.Text(), "6 gateway entries, 0 broken; by the store's word, the server of a gateway was restored from a copy") {
		t.Errorf("the bundle over the window:\n%s", w.Text())
	}
	// Тело закрыто — о подъёме говорит только хранилище, и отчёт этого не прячет.
	const closed = "is only the store's word here"
	one, err := s.Proof("shop", 5, false)
	if err != nil {
		t.Fatal(err)
	}
	if r := proof.Verify(one, trust); !r.Valid() || !strings.Contains(r.Text(), says) || !strings.Contains(r.Text(), closed) || strings.Contains(r.Text(), "is the word of the gateway") {
		t.Errorf("the mark with its body closed:\n%s", r.Text())
	}
	sb, err := s.ProofSource("shop", clockAt(10, 0, 30), clockAt(10, 3, 30), false, 0)
	if err != nil {
		t.Fatal(err)
	}
	if r := proof.VerifySource(sourceRoundTrip(t, sb), trust, time.Time{}, time.Time{}); !r.Valid() || !strings.Contains(r.Text(), says) || !strings.Contains(r.Text(), closed) || strings.Contains(r.Text(), "is the word of the gateway") {
		t.Errorf("the bundle over the source with its bodies closed:\n%s", r.Text())
	}

	// Второй раз — тоже из копии, часом позже.
	again := now.another()
	again.chain.Now = func() time.Time { return time.Date(2026, 9, 25, 10, 0, 0, 0, time.UTC) }
	if _, err := s.Ingest("shop", []Incoming{{Seq: 7, Body: again.restart(copied.Add(time.Hour))}, {Seq: 8, Body: again.step("p-4", "mandate")}}); err != nil {
		t.Fatal(err)
	}
	if p, r := src.gwProblems.Load(), src.gwRestored.Load(); p != 0 || r != 2 {
		t.Errorf("after the second restore: %d problems and %d restores", p, r)
	}
}

// Не дошли квитанции, которые в копии были: метка их не объясняет (P-1117). Это
// поломка — и у хранилища, и у проверяющего.
func TestReceiptRestoredWithReceiptsOfTheCopyMissing(t *testing.T) {
	key, pub := receiptGateway(t, 13)
	c := newClock()
	s := openStore(t, testConfig(t, withReceipts(pub)), c)
	g := newGWServer(t, key)
	ingest(t, s, "abs-core", 1, 1)
	mustStamp(t, s) // 10:00
	c.add(time.Minute)
	ingestShop(t, s, 1, g.step("p-1", "mandate"))
	g.step("p-1", "cart") // в копии она есть, а сюда не пришла
	ingestShop(t, s, 2, g.restart(time.Date(2026, 9, 25, 3, 0, 0, 0, time.UTC)))
	ingestShop(t, s, 3, g.step("p-2", "mandate"))
	c.add(5 * time.Minute)
	mustStamp(t, s) // 10:06
	mustStampNow(t, s)
	if p, r := s.sources["shop"].gwProblems.Load(), s.sources["shop"].gwRestored.Load(); p != 1 || r != 0 {
		t.Errorf("%d problems and %d restores, want 1 and 0", p, r)
	}
	trust := receiptTrust(t, s, pub)
	const says = "which ends at its seq 2: receipts 2 to 2 have not come here, and they were in that copy"
	for _, open := range []bool{true, false} {
		b, err := s.Proof("shop", 2, open)
		if err != nil {
			t.Fatal(err)
		}
		if r := proof.Verify(b, trust); r.Valid() || !strings.Contains(r.Text(), says) {
			t.Errorf("the bundle of the mark (its body open: %v) passed:\n%s", open, r.Text())
		}
	}
	b, err := s.ProofSource("shop", clockAt(10, 0, 30), clockAt(10, 3, 30), true, 0)
	if err != nil {
		t.Fatal(err)
	}
	if r := proof.VerifySource(sourceRoundTrip(t, b), trust, time.Time{}, time.Time{}); len(r.GatewayBroken) != 1 || r.GatewayBroken[0] != 2 || len(r.GatewayRestored) != 0 {
		t.Errorf("the bundle over the source: broken %v, restored %v", r.GatewayBroken, r.GatewayRestored)
	}
}

// restoreLiar — хранилище, которое разрыв цепочки называет подъёмом из копии,
// которая кончается на квитанции last.
type restoreLiar struct {
	gateway.Checker
	last uint64
}

func (l restoreLiar) Check(line []byte, received time.Time) gateway.Verdict {
	v := l.Checker.Check(line, received)
	if v.Link == gateway.LinkBroken {
		ends := fmt.Sprintf("ends at its seq %d", l.last)
		if l.last == 0 {
			ends = "holds none of its receipts"
		}
		v.Problem = gateway.RestoredText + "2026-09-25T03:00:00Z, which " + ends + "; and it is all right"
	}
	return v
}

// ⭐ Настоящего разрыва подъёмом из копии не назвать. Открытая квитанция этого не
// говорит, и пакет не проходит; о другой копии — тоже. Тело закрыто — не выйдет ни
// перед обычной квитанцией (номер у неё не метки), ни когда по самому пакету видно,
// что не хватает квитанций из копии.
func TestReceiptRestoredLieIsSeen(t *testing.T) {
	key, pub := receiptGateway(t, 12)
	const opened, ordinary, closed = "the receipt does not say that: the verdict is false", "chaining broken", "is only the store's word here"
	for _, tc := range []struct {
		name        string
		last        uint64
		second      func(g *gwServer) []byte
		open        string // чем не проходит пакет одной записи с открытым телом
		closed      string // … и с закрытым; closed — проходит, словом хранилища
		source      string // пакет по источнику с открытыми телами; пусто — вердикт не о метке
		sourceClose string // … и с закрытыми
	}{
		{"no mark at all", 1, func(g *gwServer) []byte { g.step("p-1", "cart"); return g.step("p-1", "payment") }, opened, ordinary, "", ""},
		{"of another copy", 2, func(g *gwServer) []byte {
			g.step("p-1", "cart")
			return g.restart(time.Date(2026, 9, 25, 4, 0, 0, 0, time.UTC))
		}, opened, closed, "receipts of the copy itself are missing", "receipts of the copy itself are missing"},
		{"of a copy of another time", 1, func(g *gwServer) []byte { return g.restart(time.Date(2026, 9, 25, 4, 0, 0, 0, time.UTC)) }, opened, closed, opened, closed},
		{"of another copy, and it ends elsewhere", 0, func(g *gwServer) []byte {
			g.step("p-1", "cart")
			return g.restart(time.Date(2026, 9, 25, 3, 0, 0, 0, time.UTC))
		}, opened, ordinary, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newClock()
			s := openStore(t, testConfig(t, withReceipts(pub)), c)
			s.sources["shop"].gw = restoreLiar{s.sources["shop"].gw, tc.last}
			g := newGWServer(t, key)
			ingest(t, s, "abs-core", 1, 1)
			mustStamp(t, s) // 10:00
			c.add(time.Minute)
			ingestShop(t, s, 1, g.step("p-1", "mandate"))
			ingestShop(t, s, 2, tc.second(g))
			c.add(5 * time.Minute)
			mustStamp(t, s) // 10:06
			mustStampNow(t, s)
			trust := receiptTrust(t, s, pub)
			for open, words := range map[bool]string{true: tc.open, false: tc.closed} {
				one, err := s.Proof("shop", 2, open)
				if err != nil {
					t.Fatal(err)
				}
				r := proof.Verify(one, trust)
				if r.Valid() != (words == closed) || !strings.Contains(r.Text(), words) {
					t.Errorf("the bundle of the record, its body open: %v; want %q:\n%s", open, words, r.Text())
				}
			}
			for open, words := range map[bool]string{true: tc.source, false: tc.sourceClose} {
				b, err := s.ProofSource("shop", clockAt(10, 0, 30), clockAt(10, 3, 30), open, 0)
				if err != nil {
					t.Fatal(err)
				}
				r := proof.VerifySource(sourceRoundTrip(t, b), trust, time.Time{}, time.Time{})
				if words == "" { // вердикт не о метке: квитанция — поломанная, и это сказано
					if len(r.GatewayBroken) != 1 || len(r.GatewayRestored) != 0 {
						t.Errorf("the bundle over the source, its bodies open: %v: broken %v, restored %v", open, r.GatewayBroken, r.GatewayRestored)
					}
				} else if r.Valid() != (words == closed) || !strings.Contains(r.Text(), words) {
					t.Errorf("the bundle over the source, its bodies open: %v; want %q:\n%s", open, words, r.Text())
				}
			}
			w, err := s.ProofWindow(clockAt(10, 0, 30), clockAt(10, 3, 30), "", false, 0)
			if err != nil {
				t.Fatal(err)
			}
			if text := proof.VerifyWindow(w, trust, time.Time{}, time.Time{}).Text(); tc.closed != closed && !strings.Contains(text, "2 gateway entries, 1 broken") {
				t.Errorf("the bundle over the window:\n%s", text)
			}
		})
	}
}
