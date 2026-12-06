// Package mcpcore — общее ядро сервера MCP, через который ИИ-агент ходит в
// систему: одно и то же, какая бы система ни стояла за ним. PostgreSQL —
// адаптер internal/mcpserver; другие системы — свои адаптеры (DECISIONS, п. 72).
//
// В ядре — то, что от системы не зависит: протокол MCP (JSON-RPC 2.0 двух
// эпох, rpc.go) и вход по сети (Streamable HTTP с токенами агентов,
// http.go). У адаптера — то, что знает только система: инструменты и их
// описания, разбор аргументов, исполнение.
//
// Одно ядро (Core) — один агент: по stdio — процесс esmcp, по сети — агент
// двери (HTTP). Вызовы одного ядра идут по одному: ни ядро, ни адаптер не для
// одновременных вызовов.
package mcpcore

import (
	"context"
	"encoding/json"
)

// Adapter — система, в которую агент ходит через ядро.
type Adapter interface {
	// Info — кто отвечает агенту: имя и версия сервера (serverInfo),
	// инструкция модели (instructions).
	Info() Info
	// Tools — описания инструментов для tools/list.
	Tools() []map[string]any
	// Call исполняет инструмент name с аргументами args (как их прислал
	// клиент). Ошибка — текст для модели (результат с isError); UnknownTool —
	// ошибка JSON-RPC; ErrCancelled — клиент отказался от вызова (ctx), ответа
	// нет.
	Call(ctx context.Context, name string, args json.RawMessage) (string, error)
	// Idle — соединения с системой нет (дверь закрывает простоявшие, Close).
	Idle() bool
	// Close закрывает соединение с системой; следующий вызов откроет новое.
	Close()
}

// Info — сведения адаптера о себе.
type Info struct {
	Name, Version, Instructions string
}

// Core — ядро одного агента.
type Core struct {
	adapter Adapter
	// client — clientInfo последнего запроса или initialize: в квитанции.
	client json.RawMessage
}

// New собирает ядро над адаптером a.
func New(a Adapter) *Core { return &Core{adapter: a} }

// Client — сведения о клиенте MCP (имя и версия, clientInfo) из последнего
// запроса, где они были; nil — клиент их не присылал.
func (c *Core) Client() json.RawMessage { return c.client }

// Idle — соединения адаптера с системой нет.
func (c *Core) Idle() bool { return c.adapter.Idle() }

// Close закрывает соединение адаптера с системой.
func (c *Core) Close() { c.adapter.Close() }
