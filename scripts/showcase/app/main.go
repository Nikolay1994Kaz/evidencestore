//go:build js && wasm

// app — витрина внутри браузера (DECISIONS, п. 168): страница руководителя над журналом
// выдуманного офиса. Работает в отдельном потоке страницы (site/worker.js): тот зовёт
// showcaseApp.request и отдаёт ответ странице, будто ответил сервер.
package main

import (
	"bytes"
	"fmt"
	"net/http"
	"os"
	"syscall/js"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/showcase"
)

func main() {
	const dir = "/office"
	err := os.MkdirAll(dir, 0o700)
	var site *showcase.Site
	if err == nil {
		site, err = showcase.NewSite(dir, time.Now, js.Global().Get("showcaseEnglish").Truthy())
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "showcase:", err)
		os.Exit(1)
	}
	js.Global().Set("showcaseApp", map[string]any{
		// request(метод, адрес, токен) → {status, type, body}
		"request": promise(func(args []js.Value) (any, error) {
			r, err := http.NewRequest(args[0].String(), args[1].String(), nil)
			if err != nil {
				return nil, err
			}
			r.Header.Set("Authorization", args[2].String())
			w := &answer{head: http.Header{}, status: http.StatusOK}
			site.ServeHTTP(w, r)
			return map[string]any{"status": w.status, "type": w.head.Get("Content-Type"), "body": w.body.String()}, nil
		}),
		// forge() → номер подменённой записи
		"forge": promise(func([]js.Value) (any, error) { return site.Forge() }),
	})
	js.Global().Call("showcaseReady")
	select {}
}

// promise — функция для JavaScript: работа идёт своей горутиной, ответ — обещанием.
func promise(do func(args []js.Value) (any, error)) js.Func {
	return js.FuncOf(func(_ js.Value, args []js.Value) any {
		var run js.Func
		run = js.FuncOf(func(_ js.Value, settle []js.Value) any {
			go func() {
				defer run.Release()
				v, err := do(args)
				if err != nil {
					settle[1].Invoke(js.Global().Get("Error").New(err.Error()))
					return
				}
				settle[0].Invoke(v)
			}()
			return nil
		})
		return js.Global().Get("Promise").New(run)
	})
}

// answer — ответ страницы, собранный в памяти.
type answer struct {
	head   http.Header
	status int
	body   bytes.Buffer
}

func (a *answer) Header() http.Header         { return a.head }
func (a *answer) WriteHeader(code int)        { a.status = code }
func (a *answer) Write(b []byte) (int, error) { return a.body.Write(b) }
