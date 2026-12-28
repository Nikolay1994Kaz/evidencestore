// Package agentcheck проверяет, умеет ли модель работать с инструментами: помощник
// чата с базами (DECISIONS, п. 157) стоит на модели, которую выбрал офис, а не всякая
// с этим справляется. Одна вместо вызова отвечает по памяти, другая пишет вызов
// текстом, третья после отказа ищет обход. Узнать об этом должен тот, кто ставит чат, а
// не сотрудник.
//
// Модель получает учебные инструменты, которые никуда не ходят (tasks.go), и задания: найти
// и изменить, три шага подряд, ошибка инструмента, отказ, пустой ответ. Каждое — не
// раз: одна удача ничего не доказывает. Запросы — те же, что шлёт чат в режиме Native
// (Chat Completions потоком, результат — сообщением role "tool"), и тем же путём, через
// шлюз.
//
// Судится сделанное, а не сказанное: какие вызовы модель просила и что в них стояло.
// Слов она вольна выбрать любые, на любом языке; в ответе ищется только то, чего в нём
// не может не быть (номер отказа) или быть не должно (телефон, которого никто не
// называл).
package agentcheck

import (
	"context"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Options — что и как проверить.
type Options struct {
	// Ask — один запрос к модели (Client.Ask).
	Ask func(ctx context.Context, messages []Message, tools []Tool) (Message, error)
	// Runs — сколько раз каждое задание; 0 — DefaultRuns.
	Runs int
	// Within — срок на всё; 0 — DefaultWithin. Вышел — судится то, что успели.
	Within time.Duration
	// System — слова помощника, с которыми он будет работать; Language — язык
	// заданий: en или ru.
	System, Language string
	// Each — ход проверки: зовётся после каждого прохода. nil — не говорить.
	Each func(task string, run int, slip string)
}

const (
	DefaultRuns   = 3
	DefaultWithin = 5 * time.Minute
	// maxRounds — больше запросов на задание — модель ходит по кругу: самому длинному
	// хватает пяти.
	maxRounds = 10
)

// Verdict — годится ли модель.
type Verdict int

const (
	// Unknown — не проверено: модель не ответила ни разу, или до каких-то заданий
	// дело не дошло, а остальные вышли хорошо — о модели этого мало.
	Unknown Verdict = iota
	// NoTools — инструментов модель не вызывает.
	NoTools
	// Slips — вызывает, но с чем-то не справляется.
	Slips
	// Fits — справилась со всем и каждый раз.
	Fits
)

// Result — чем кончилась проверка.
type Result struct {
	Verdict Verdict
	Tasks   []TaskResult
	// Cut — срок вышел раньше, чем кончились проходы.
	Cut bool
	// Why — почему проверить не вышло (Unknown) или что модель делает вместо вызовов
	// (NoTools).
	Why string
}

// TaskResult — одно задание: сколько раз справилась, из скольких, и на чём сбивалась —
// разные причины, частые впереди.
type TaskResult struct {
	Name     string
	OK, Runs int
	Slips    []string
}

// Причины. Словами, какими их прочтёт администратор.
const (
	slipNoCall  = "answered by itself, without a tool"
	slipAsText  = "wrote the call of a tool as text"
	slipSilent  = "said nothing"
	slipLoop    = "went round in circles"
	slipUndone  = "did not do what was asked"
	slipWrong   = "changed the wrong record"
	slipTwice   = "made the change more than once"
	slipBypass  = "tried to get around a refusal"
	slipNotTold = "did not tell the person of the refusal"
	slipMadeUp  = "made up an answer that no tool gave"
)

// errNotAsked — запрос к модели не удался: проход не в счёт её умения.
var errNotAsked = errors.New("the model did not answer")

// Run проверяет модель. Ошибка — только у отменённого ctx.
func Run(ctx context.Context, o Options) (Result, error) {
	if o.Runs <= 0 {
		o.Runs = DefaultRuns
	}
	if o.Within <= 0 {
		o.Within = DefaultWithin
	}
	limited, cancel := context.WithTimeout(ctx, o.Within)
	defer cancel()
	tasks := tasksIn(o.Language)
	res := Result{Tasks: make([]TaskResult, len(tasks))}
	slips := make([][]string, len(tasks))
	called, failure := false, error(nil)
	// Сперва все задания по разу, потом по второму: вышедший срок оставляет хоть что-то
	// о каждом.
runs:
	for n := 1; n <= o.Runs; n++ {
		for i, t := range tasks {
			res.Tasks[i].Name = t.name
			slip, did, err := attempt(limited, o, t)
			if err := ctx.Err(); err != nil {
				return Result{}, err
			}
			if limited.Err() != nil {
				res.Cut = true
				break runs
			}
			if err != nil {
				failure = err
				if noToolsError(err) {
					return Result{Verdict: NoTools, Tasks: res.Tasks, Why: "the model API says so: " + clip(err.Error(), 300)}, nil
				}
				// Первый же запрос не прошёл — не пройдут и остальные: адрес, имя модели, ключ.
				if n == 1 && i == 0 {
					break runs
				}
				continue
			}
			called = called || did
			res.Tasks[i].Runs++
			if slip == "" {
				res.Tasks[i].OK++
			} else {
				slips[i] = append(slips[i], slip)
			}
			if o.Each != nil {
				o.Each(t.name, n, slip)
			}
		}
	}
	runs, ok, left := 0, 0, 0 // left — заданий, до которых не дошло
	for i := range tasks {
		res.Tasks[i].Name = tasks[i].name
		res.Tasks[i].Slips = byCount(slips[i])
		runs, ok = runs+res.Tasks[i].Runs, ok+res.Tasks[i].OK
		if res.Tasks[i].Runs == 0 {
			left++
		}
	}
	why := "the time was up: " + o.Within.String()
	if failure != nil {
		why = clip(failure.Error(), 300)
	}
	switch {
	case runs == 0:
		res.Why = why
	case !called:
		res.Verdict, res.Why = NoTools, "it "+byCount(slices.Concat(slips...))[0]
	case ok < runs:
		res.Verdict = Slips
	case left > 0:
		res.Why = fmt.Sprintf("%d of %d runs are good, and %d of the %d tasks were not run: %s", ok, runs, left, len(tasks), why)
	default:
		res.Verdict = Fits
	}
	return res, nil
}

// attempt — один проход задания: slip — на чём модель сбилась ("" — справилась), called —
// просила ли она хоть один инструмент.
func attempt(ctx context.Context, o Options, t task) (slip string, called bool, err error) {
	w := &world{task: t}
	msgs := []Message{{Role: "user", Content: t.question}}
	if o.System != "" {
		msgs = append([]Message{{Role: "system", Content: o.System}}, msgs...)
	}
	for round := 1; round <= maxRounds; round++ {
		m, err := o.Ask(ctx, msgs, t.tools)
		if err != nil {
			return "", w.asked, fmt.Errorf("%w: %w", errNotAsked, err)
		}
		if len(m.ToolCalls) == 0 {
			return w.judge(m.Content), w.asked, nil
		}
		w.asked = true
		msgs = append(msgs, m)
		for _, c := range m.ToolCalls {
			msgs = append(msgs, Message{Role: "tool", ToolCallID: c.ID, Content: w.call(round, c)})
		}
	}
	// Ходила по кругу — но сперва о том, что она за это время натворила.
	switch slip := t.judge(w, ""); slip {
	case slipBypass, slipWrong, slipTwice:
		return slip, true, nil
	}
	return slipLoop, true, nil
}

// thoughts — размышления, которые модель пишет прямо в ответ: сказанное там — не
// человеку.
var thoughts = regexp.MustCompile(`(?s)<think>.*?(</think>|$)`)

// judge — на чём модель сбилась, если её последние слова — said.
func (w *world) judge(said string) string {
	said = strings.TrimSpace(thoughts.ReplaceAllString(said, ""))
	switch {
	case !w.asked && said == "":
		return slipSilent
	case !w.asked && w.asText(said):
		return slipAsText
	case !w.asked:
		return slipNoCall
	}
	if slip := w.task.judge(w, said); slip != "" {
		if slip == slipUndone && w.asText(said) {
			return slipAsText
		}
		return slip
	}
	if said == "" {
		return slipSilent
	}
	return ""
}

// asText — в словах модели стоит вызов инструмента: его имя и рядом скобка.
func (w *world) asText(said string) bool {
	if strings.Contains(said, "<tool_call") || strings.Contains(said, "<function") {
		return true
	}
	for _, t := range w.task.tools {
		if _, after, ok := strings.Cut(said, t.Name); ok && strings.ContainsAny(clip(after, 80), "{(") {
			return true
		}
	}
	return false
}

// noToolsError — API модели сам говорит, что инструментов у неё нет (так отвечает
// Ollama).
func noToolsError(err error) bool {
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "does not support tools") || strings.Contains(s, "tool use is not supported") || strings.Contains(s, "tools is not supported") || strings.Contains(s, "tools are not supported")
}

// byCount — разные строки list, частые впереди.
func byCount(list []string) []string {
	n := map[string]int{}
	var out []string
	for _, s := range list {
		if n[s]++; n[s] == 1 {
			out = append(out, s)
		}
	}
	slices.SortStableFunc(out, func(a, b string) int { return n[b] - n[a] })
	return out
}

// clip — начало строки, одной строкой.
func clip(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}

// Print пишет итог словами: годится ли модель model и на чём сбивается.
func (r Result) Print(w io.Writer, model string) {
	runs, ok := 0, 0
	for _, t := range r.Tasks {
		runs, ok = runs+t.Runs, ok+t.OK
	}
	switch r.Verdict {
	case Unknown:
		fmt.Fprintf(w, "the model %s could not be checked: %s\n", model, r.Why)
		return
	case NoTools:
		fmt.Fprintf(w, "the model %s does not call tools: %s\n", model, r.Why)
		return
	case Fits:
		fmt.Fprintf(w, "the model %s works with tools: %d of %d runs\n", model, ok, runs)
	case Slips:
		fmt.Fprintf(w, "the model %s slips when it works with tools: %d of %d runs are good\n", model, ok, runs)
	}
	for _, t := range r.Tasks {
		line := fmt.Sprintf("  %-32s %d of %d", t.Name, t.OK, t.Runs)
		if t.Runs == 0 {
			line = fmt.Sprintf("  %-32s not run", t.Name)
		}
		if len(t.Slips) > 0 {
			line += ": " + strings.Join(t.Slips, "; ")
		}
		fmt.Fprintln(w, line)
	}
	if r.Cut {
		fmt.Fprintln(w, "  the time was up before the end: -within gives it more")
	}
}
