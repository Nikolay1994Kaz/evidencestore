// Package metrics — показатели в текстовом формате Prometheus (exposition
// format 0.0.4) без зависимостей. Хранилище собирает их в момент запроса:
// счётчики живут в нём самом, остальное читается из его состояния.
package metrics

import (
	"fmt"
	"io"
	"maps"
	"math"
	"net"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Type — тип показателя.
type Type string

const (
	Counter   Type = "counter"
	Gauge     Type = "gauge"
	Histogram Type = "histogram" // значения — от Buckets.Samples
)

// Sample — одно значение с метками.
type Sample struct {
	Suffix string      // хвост имени у значений Histogram: _bucket, _sum, _count
	Labels [][2]string // пары имя–значение в порядке вывода
	Value  float64
}

// Family — показатель: имя, пояснение, тип и значения.
type Family struct {
	Name    string
	Help    string
	Type    Type
	Samples []Sample
}

// One — показатель с единственным значением без меток.
func One(name, help string, typ Type, v float64) Family {
	return Family{Name: name, Help: help, Type: typ, Samples: []Sample{{Value: v}}}
}

// WithZeros — счёт m вместе с рядами known, в которых ещё ничего не было: они —
// нулём. Ряд, который появляется вместе с первым событием, врёт дважды. После
// перезапуска программы та же единица, что была до него, — не прирост: второго
// события на графике нет. И первое большое число (токены длинного разговора)
// база показателей принимает за начальное и не считает вовсе.
func WithZeros[K comparable](m map[K]int64, known ...K) map[K]int64 {
	out := make(map[K]int64, len(m)+len(known))
	for _, k := range known {
		out[k] = 0
	}
	maps.Copy(out, m)
	return out
}

// Handler — страница GET /metrics: показатели collect в момент запроса.
func Handler(collect func() []Family) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		_ = Write(w, collect())
	})
	return mux
}

// Listen отдаёт страницу /metrics на адресе addr; stop закрывает её, bound —
// адрес, на котором она слушает.
func Listen(addr string, collect func() []Family) (stop func(), bound string, err error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, "", err
	}
	srv := &http.Server{Handler: Handler(collect), ReadHeaderTimeout: 10 * time.Second}
	go srv.Serve(ln)
	return func() { _ = srv.Close() }, ln.Addr().String(), nil
}

// CheckAddr — адрес metrics_listen: хост и порт. Порт без хоста («9464»)
// открыл бы страницу не там, где её ждут.
func CheckAddr(addr string) error {
	_, _, err := net.SplitHostPort(addr)
	return err
}

// Seconds — границы корзин для времени ответа модели, секунды: от десятой доли
// до четверти часа (своя модель на слабой карте читает длинный разговор).
var Seconds = []float64{0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60, 120, 300, 900}

// Buckets — сколько значений не больше каждой границы, их сумма и счёт: по
// ним Prometheus считает среднее и доли («девять ответов из десяти — быстрее»).
type Buckets struct {
	mu     sync.Mutex
	bounds []float64 // по возрастанию
	n      []uint64  // по корзинам: n[i] — в корзине до bounds[i], последняя — выше всех границ
	sum    float64
}

// NewBuckets — счёт по границам bounds.
func NewBuckets(bounds []float64) *Buckets {
	b := slices.Clone(bounds)
	slices.Sort(b)
	return &Buckets{bounds: b, n: make([]uint64, len(b)+1)}
}

// Observe — ещё одно значение.
func (b *Buckets) Observe(v float64) {
	i, _ := slices.BinarySearch(b.bounds, v) // значение на границе — в её корзине
	b.mu.Lock()
	defer b.mu.Unlock()
	b.n[i]++
	b.sum += v
}

// Samples — значения показателя типа Histogram с метками labels.
func (b *Buckets) Samples(labels [][2]string) []Sample {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]Sample, 0, len(b.n)+2)
	var total uint64
	for i, n := range b.n {
		total += n
		le := "+Inf"
		if i < len(b.bounds) {
			le = formatValue(b.bounds[i])
		}
		out = append(out, Sample{Suffix: "_bucket", Labels: append(slices.Clone(labels), [2]string{"le", le}), Value: float64(total)})
	}
	return append(out, Sample{Suffix: "_sum", Labels: labels, Value: b.sum}, Sample{Suffix: "_count", Labels: labels, Value: float64(total)})
}

// Bool — 1 или 0.
func Bool(b bool) float64 {
	if b {
		return 1
	}
	return 0
}

// Write пишет показатели в порядке имён.
func Write(w io.Writer, fams []Family) error {
	sort.SliceStable(fams, func(i, j int) bool { return fams[i].Name < fams[j].Name })
	var b strings.Builder
	for _, f := range fams {
		fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s %s\n", f.Name, escapeHelp(f.Help), f.Name, f.Type)
		for _, s := range f.Samples {
			b.WriteString(f.Name)
			b.WriteString(s.Suffix)
			if len(s.Labels) > 0 {
				b.WriteByte('{')
				for i, l := range s.Labels {
					if i > 0 {
						b.WriteByte(',')
					}
					fmt.Fprintf(&b, "%s=\"%s\"", l[0], escapeLabel(l[1]))
				}
				b.WriteByte('}')
			}
			b.WriteByte(' ')
			b.WriteString(formatValue(s.Value))
			b.WriteByte('\n')
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func formatValue(v float64) string {
	switch {
	case math.IsInf(v, 1):
		return "+Inf"
	case math.IsInf(v, -1):
		return "-Inf"
	case math.IsNaN(v):
		return "NaN"
	}
	return strconv.FormatFloat(v, 'g', -1, 64)
}

func escapeHelp(s string) string {
	return strings.NewReplacer(`\`, `\\`, "\n", `\n`).Replace(s)
}

func escapeLabel(s string) string {
	return strings.NewReplacer(`\`, `\\`, "\n", `\n`, `"`, `\"`).Replace(s)
}
