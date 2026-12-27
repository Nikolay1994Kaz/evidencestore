package metrics

import (
	"io"
	"math"
	"net/http"
	"strings"
	"testing"
)

func TestWrite(t *testing.T) {
	var b strings.Builder
	err := Write(&b, []Family{
		{Name: "es_records_total", Help: "accepted records", Type: Counter, Samples: []Sample{
			{Labels: [][2]string{{"source", `ab"c\d`}}, Value: 3},
			{Labels: [][2]string{{"source", "x\ny"}}, Value: 0},
		}},
		One("es_failed", "line one\nline two", Gauge, Bool(true)),
		One("es_inf", "edge values", Gauge, math.Inf(1)),
	})
	if err != nil {
		t.Fatal(err)
	}
	want := `# HELP es_failed line one\nline two
# TYPE es_failed gauge
es_failed 1
# HELP es_inf edge values
# TYPE es_inf gauge
es_inf +Inf
# HELP es_records_total accepted records
# TYPE es_records_total counter
es_records_total{source="ab\"c\\d"} 3
es_records_total{source="x\ny"} 0
`
	if b.String() != want {
		t.Fatalf("got:\n%s\nwant:\n%s", b.String(), want)
	}
}

// Корзины накопительные, значение на границе — в её корзине, выше всех границ —
// только в +Inf; сумма и счёт — с теми же метками, без le.
func TestBuckets(t *testing.T) {
	b := NewBuckets([]float64{5, 0.5, 1}) // границы — по возрастанию, как их ни дай
	for _, v := range []float64{0.2, 0.5, 0.7, 5, 60} {
		b.Observe(v)
	}
	labels := [][2]string{{"to", "cloud"}}
	var out strings.Builder
	if err := Write(&out, []Family{{Name: "es_seconds", Help: "h", Type: Histogram, Samples: append(b.Samples(labels), b.Samples([][2]string{{"to", "local"}})...)}}); err != nil {
		t.Fatal(err)
	}
	want := `# HELP es_seconds h
# TYPE es_seconds histogram
es_seconds_bucket{to="cloud",le="0.5"} 2
es_seconds_bucket{to="cloud",le="1"} 3
es_seconds_bucket{to="cloud",le="5"} 4
es_seconds_bucket{to="cloud",le="+Inf"} 5
es_seconds_sum{to="cloud"} 66.4
es_seconds_count{to="cloud"} 5
`
	if !strings.HasPrefix(out.String(), want) || strings.Count(out.String(), `to="local"`) != 6 {
		t.Fatalf("got:\n%s\nwant:\n%s", out.String(), want)
	}
	if len(labels) != 1 {
		t.Errorf("the labels of the caller changed: %v", labels)
	}
}

// Страница отвечает на /metrics и больше ни на что; остановка её закрывает;
// занятый адрес — ошибка; адрес без хоста — не адрес.
func TestListen(t *testing.T) {
	stop, addr, err := Listen("127.0.0.1:0", func() []Family { return []Family{One("es_up", "h", Gauge, 1)} })
	if err != nil {
		t.Fatal(err)
	}
	get := func(path string) (int, string) {
		resp, err := http.Get("http://" + addr + path)
		if err != nil {
			return 0, err.Error()
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	if code, body := get("/metrics"); code != http.StatusOK || !strings.HasSuffix(body, "es_up 1\n") {
		t.Fatalf("%d %s", code, body)
	}
	if code, _ := get("/"); code != http.StatusNotFound {
		t.Errorf("/ answers %d", code)
	}
	if _, _, err := Listen(addr, nil); err == nil {
		t.Error("a taken address is taken again")
	}
	stop()
	if code, _ := get("/metrics"); code != 0 {
		t.Errorf("after the stop: %d", code)
	}
	if CheckAddr("9464") == nil || CheckAddr("127.0.0.1:9464") != nil {
		t.Error("CheckAddr")
	}
}
