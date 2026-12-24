package mcpcore

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
)

// Цена действия целиком — намерение, исход, счёт пределов — с головой на
// диске: пустой и такой, какой она бывает через сутки.
func BenchmarkAct(b *testing.B) {
	for _, agents := range []int{0, 20, 50, 200} {
		b.Run(fmt.Sprintf("agents=%d", agents), func(b *testing.B) {
			path := filepath.Join(b.TempDir(), "receipts.jsonl")
			c := New(Config{}, &fakeAdapter{settings: Settings{Agent: "agent000", Limits: Limits{RowLimit: 100, WindowRows: 100_000_000, Window: 24 * time.Hour},
				Receipts: Receipts{Path: path, Head: path + ".head", Key: testKey, Gateway: "esmcp"}}})
			head := gateway.Head{Receipts: path, Gateway: "esmcp", Key: fmt.Sprintf("%x", testKey.Public()), State: agedState(agents, time.Now())}
			data, _ := json.Marshal(head)
			if err := os.WriteFile(path+".head", data, 0o600); err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			for b.Loop() {
				if err := c.Act(b.Context(), "execute", &sqlBody{SQL: "UPDATE t"}, func(st *Step) error {
					if err := st.Intent(); err != nil {
						return err
					}
					st.Changed(1)
					st.Committed()
					return nil
				}); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// То же двадцатью сеансами разом: замок цепочки один на всех.
func BenchmarkActSessions(b *testing.B) {
	for _, agents := range []int{0, 20, 50, 200} {
		b.Run(fmt.Sprintf("agents=%d", agents), func(b *testing.B) {
			path := filepath.Join(b.TempDir(), "receipts.jsonl")
			head := gateway.Head{Receipts: path, Gateway: "esmcp", Key: fmt.Sprintf("%x", testKey.Public()), State: agedState(agents, time.Now())}
			data, _ := json.Marshal(head)
			if err := os.WriteFile(path+".head", data, 0o600); err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			b.SetParallelism(max(1, 20/runtime.GOMAXPROCS(0)+1))
			var n atomic.Int64
			b.RunParallel(func(pb *testing.PB) {
				c := New(Config{}, &fakeAdapter{settings: Settings{Agent: fmt.Sprintf("agent%03d", n.Add(1)), Limits: Limits{RowLimit: 100, WindowRows: 100_000_000, Window: 24 * time.Hour},
					Receipts: Receipts{Path: path, Head: path + ".head", Key: testKey, Gateway: "esmcp"}}})
				for pb.Next() {
					if err := c.Act(b.Context(), "execute", &sqlBody{SQL: "UPDATE t"}, func(st *Step) error {
						if err := st.Intent(); err != nil {
							return err
						}
						st.Changed(1)
						st.Committed()
						return nil
					}); err != nil {
						b.Error(err)
						return
					}
				}
			})
		})
	}
}
