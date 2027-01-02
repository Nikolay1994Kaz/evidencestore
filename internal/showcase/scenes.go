package showcase

// Что происходит в выдуманном офисе: вопросы, работа агентов, отказы. Имена, номера и цены
// придуманы; там, где в настоящем журнале стоял бы ИИН или телефон, стоит то же, что в нём:
// вид находки или метка.

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
)

// talk — вопрос и ответ одного из людей who.
type talk struct {
	who  []string
	d    door
	q, a tr
}

var (
	team     = []string{"ivanov", "petrova"}
	keepers  = []string{"sidorov", "kozlov"}
	makers   = []string{"orlov", "dosova"}
	anyone   = []string{"ivanov", "petrova", "novikova", "sidorov", "kozlov", "kim", "orlov", "dosova", "akhmetova"}
	chatters = []string{"novikova", "kozlov", "kim", "akhmetova"}
)

var plain = []talk{
	{team, claude, tr{"Напиши письмо клиенту: поставка кабеля переносится с четверга на понедельник, извинись и предложи отгрузить часть сейчас", "Write to the customer: the cable delivery moves from Thursday to Monday; apologize and offer to ship a part of it now"},
		tr{"Здравствуйте! Поставка кабеля ВВГнг 3×2,5 переносится на понедельник: партия задержалась на терминале. Готовы отгрузить 400 м со склада уже завтра, остальное — в понедельник до обеда. Приносим извинения за неудобство.", "Hello! The delivery of the VVG 3×2.5 cable moves to Monday: the batch is held up at the terminal. We can ship 400 m from stock tomorrow and the rest on Monday before noon. We are sorry for the inconvenience."}},
	{team, claude, tr{"Сравни условия оплаты в двух договорах поставки: в каком для нас больше риска?", "Compare the payment terms in the two supply contracts: which one is riskier for us?"},
		tr{"Больше риска во втором: предоплаты нет, срок оплаты — 60 дней, а пеня ограничена 5 %. В первом половина суммы приходит до отгрузки. Предложите во втором аванс 30 % или банковскую гарантию.", "The second one is riskier: no prepayment, 60 days to pay, and the penalty is capped at 5%. In the first, half of the sum comes before shipment. Ask for a 30% advance or a bank guarantee in the second."}},
	{chatters, chat, tr{"Придумай пять тем для рассылки о зимней распродаже", "Think of five subject lines for the winter sale newsletter"},
		tr{"1. Тепло дешевле: −20 % на обогреватели. 2. Последние 40 коробок. 3. Зима закончится раньше скидок? 4. Что берут монтажники в январе. 5. Бесплатная доставка до пятницы.", "1. Warmth for less: 20% off heaters. 2. The last 40 boxes. 3. Will winter end before the sale? 4. What electricians buy in January. 5. Free delivery until Friday."}},
	{[]string{"kim"}, claude, tr{"Как отразить возврат товара от покупателя прошлым месяцем?", "How do I book a customer's return that belongs to last month?"},
		tr{"Если период не закрыт — корректировкой реализации датой возврата. Если закрыт — в текущем месяце, сторно выручки и себестоимости, с накладной на возврат. Исправленный счёт-фактуру выпишите в течение 15 дней.", "If the period is still open, correct the sale with the date of the return. If it is closed, book it this month: reverse the revenue and the cost, with the return note attached. Issue the corrected invoice within 15 days."}},
	{chatters, chat, tr{"Составь памятку: какие документы взять в командировку в Алматы", "Make a checklist: what papers do I need for a business trip to Almaty?"},
		tr{"Приказ о командировке, удостоверение личности, билеты и посадочные, договор с гостиницей. После поездки: чеки, счёт гостиницы и авансовый отчёт в течение трёх рабочих дней.", "The travel order, your ID, tickets and boarding passes, the hotel booking. After the trip: receipts, the hotel bill, and the expense report within three working days."}},
	{keepers, codex, tr{"Объясни простыми словами, как считать оборачиваемость склада", "Explain in plain words how to work out the stock turnover"},
		tr{"Возьмите себестоимость проданного за месяц и разделите на средний остаток по себестоимости. Вышло 2 — значит, склад за месяц обернулся дважды. Чем ниже число, тем дольше деньги лежат в товаре.", "Take the cost of what was sold in the month and divide it by the average stock at cost. If you get 2, the stock turned over twice that month. The lower the number, the longer the money sits in goods."}},
	{keepers, chat, tr{"Составь чек-лист приёмки фуры", "Write a checklist for receiving a truck"},
		tr{"1. Пломба и номер фуры. 2. Температура и следы воды. 3. Число мест против накладной. 4. Фото повреждений до разгрузки. 5. Пересчёт трёх случайных коробок. 6. Подпись водителя под расхождениями.", "1. The seal and the truck's number. 2. Temperature and traces of water. 3. The number of pieces against the waybill. 4. Photos of damage before unloading. 5. Count three boxes at random. 6. The driver signs for any difference."}},
	{makers, claude, tr{"Перепиши запрос без подзапроса: он читает таблицу заказов дважды", "Rewrite this query without the subquery: it reads the orders table twice"},
		tr{"Замените подзапрос оконной функцией: sum(total) OVER (PARTITION BY customer_id). Таблица читается один раз, и план — один Seq Scan вместо двух. Проверьте на копии: порядок строк без ORDER BY изменится.", "Replace the subquery with a window function: sum(total) OVER (PARTITION BY customer_id). The table is read once, and the plan has one Seq Scan instead of two. Try it on a copy: without ORDER BY the order of rows changes."}},
	{[]string{"akhmetova"}, claude, tr{"Сократи отчёт о продажах до пяти пунктов для совета директоров", "Cut the sales report to five points for the board"},
		tr{"1. Выручка +12 % к прошлому кварталу. 2. Рост дали кабель и освещение. 3. Склад оборачивается за 41 день, было 47. 4. Просрочка клиентов — 3,1 %. 5. Решение совета нужно по второму складу.", "1. Revenue is up 12% on the last quarter. 2. Cable and lighting made the growth. 3. The stock turns over in 41 days, down from 47. 4. Overdue payments are at 3.1%. 5. The board has to decide on the second warehouse."}},
	{makers, codex, tr{"Напиши тест на пустой файл импорта", "Write a test for an empty import file"},
		tr{"Добавил TestImportEmptyFile: пустой файл — ошибка «no rows», а не паника. Заодно нашлось, что файл из одного заголовка принимался молча; теперь тоже ошибка.", "I have added TestImportEmptyFile: an empty file is the error \"no rows\", not a panic. It turned out that a file with a header alone was taken in silence; that is an error now too."}},
	{anyone, chat, tr{"Переведи на казахский: «Заказ готов, его можно забрать сегодня до 18:00»", "Translate into Kazakh: \"Your order is ready, you can pick it up today until 18:00\""},
		tr{"Тапсырысыңыз дайын, оны бүгін сағат 18:00-ге дейін алып кетуге болады.", "Тапсырысыңыз дайын, оны бүгін сағат 18:00-ге дейін алып кетуге болады."}},
	{keepers, claude, tr{"Почему на складе в таблице «остаток» минус три?", "Why does the stock table show minus three in stock?"},
		tr{"Отгрузку провели раньше прихода: накладная № 2291 датирована вторником, а приход — средой. Остаток ушёл в минус на сутки. Исправляется датой прихода, а не правкой остатка.", "The shipment was booked before the delivery: waybill 2291 is dated Tuesday and the delivery Wednesday, so the stock was below zero for a day. Correct the date of the delivery, not the stock."}},
	{team, chat, tr{"Составь вопросы для звонка клиенту, который молчит две недели", "Write questions for a call to a customer who has been silent for two weeks"},
		tr{"Что изменилось с нашего письма? Кто ещё принимает решение? Что мешает: цена, срок или условия? Когда вернуться к разговору? Чем помочь до этого — образцом, расчётом, отсрочкой?", "What has changed since our letter? Who else takes part in the decision? What is in the way: the price, the date or the terms? When shall we talk again? What would help until then: a sample, an estimate, later payment?"}},
}

var secretly = []talk{
	{[]string{"kim"}, claude, tr{"Проверь анкету нового сотрудника: ИИН [iin], карта [card], дата приёма 12 января", "Check the new employee's form: IIN [iin], card [card], first day 12 January"},
		tr{"ИИН [iin] верный: контрольная цифра сходится. Номер карты [card] — 16 цифр, годится. Не хватает даты рождения и подписи.", "IIN [iin] is valid: the check digit fits. The card number [card] has 16 digits and is fine. The date of birth and the signature are missing."}},
	{team, claude, tr{"Составь доверенность на получение товара: [listed], паспорт [doc], срок — 10 дней", "Draw up a power of attorney to collect goods: [listed], passport [doc], good for 10 days"},
		tr{"Доверенность. Компания доверяет [listed], паспорт [doc], получить товар по накладной № 2304. Срок — 10 дней, без права передоверия.", "Power of attorney. The company authorizes [listed], passport [doc], to collect the goods of waybill 2304. Good for 10 days, without the right to delegate."}},
	{makers, codex, tr{"Сервер не принимает вход: вот строка подключения [secret]", "The server refuses the sign-in: here is the connection string [secret]"},
		tr{"В строке неверный sslmode: сервер просит TLS. Поставьте sslmode=require. И смените этот пароль: он побывал в переписке.", "The string has the wrong sslmode: the server asks for TLS. Use sslmode=require. And change this password: it has been in a conversation."}},
	{keepers, claude, tr{"Позвони поставщику [phone] — нет, лучше напиши текст сообщения ему", "Call the supplier at [phone] — no, better write him a message"},
		tr{"Добрый день! Ждём партию светильников по заказу 118. Подтвердите, пожалуйста, дату отгрузки и номер машины.", "Good afternoon! We are waiting for the lamps of order 118. Please confirm the day of shipment and the truck's number."}},
}

var secretKinds = [][]m{finds("iin", 1, "card", 1), finds("listed", 1, "doc", 1), finds("secret", 1), finds("phone", 1)}

var labelled = []talk{
	{[]string{"novikova"}, chat, tr{"Напиши клиенту [ИМЯ-1], телефон [ТЕЛЕФОН-1], что заказ готов", "Write to the customer [NAME-1], phone [PHONE-1], that the order is ready"},
		tr{"[ИМЯ-1], добрый день! Ваш заказ готов, его можно забрать сегодня до 18:00. Если удобнее доставка, ответьте на это сообщение, и мы позвоним на [ТЕЛЕФОН-1].", "Good afternoon, [NAME-1]! Your order is ready, you can collect it today until 18:00. If you prefer delivery, answer this message and we will call [PHONE-1]."}},
	{[]string{"kozlov"}, chat, tr{"Клиент прислал ИИН [ИИН-1] и просит закрывающие документы. Что ответить?", "The customer sent the IIN [IIN-1] and asks for the closing documents. What do I answer?"},
		tr{"Спасибо, ИИН [ИИН-1] получили. Акт и счёт-фактура будут готовы завтра, пришлём их на почту, с которой вы писали.", "Thank you, we have your IIN [IIN-1]. The act and the invoice will be ready tomorrow; we will send them to the address you wrote from."}},
}

var labelledKinds = [][]m{finds("listed", 1, "phone", 1), finds("iin", 1)}

// scene — одно событие дня: обычный вопрос — чаще, остальное — реже.
func (o *Office) scene(at time.Time, k int) {
	switch r := k % 20; {
	case r < 9:
		t := plain[(k/20*9+r)%len(plain)]
		o.ask(at, t.who[o.rnd.IntN(len(t.who))], t.d, o.session(), o.say(t.q), o.say(t.a), nil, nil)
	case r < 11: // личное — к своей модели
		i := (k/20*2 + r - 9) % len(secretly)
		t := secretly[i]
		o.ask(at, t.who[o.rnd.IntN(len(t.who))], t.d, o.session(), o.say(t.q), o.say(t.a),
			m{"private": m{"found": secretKinds[i]}, "model_sent": ownModel, "upstream": "127.0.0.1:11434", "checked": nil}, m{"ms": o.between(6000, 26000)})
	case r == 11: // чат в облако: метки вместо личного
		i := k / 20 % len(labelled)
		t := labelled[i]
		o.ask(at, t.who[0], t.d, o.session(), o.say(t.q), o.say(t.a), m{"labelled": labelledKinds[i], "checked": nil}, m{"restored": 2, "note": true})
	case r == 12:
		t := plain[(k/20*3+4)%len(plain)]
		o.ask(at, chatters[o.rnd.IntN(len(chatters))], home, o.session(), o.say(t.q), o.say(t.a), nil, nil)
	case r < 16:
		[]func(time.Time){o.minimums, o.reserve, o.prices}[(k/20+r)%3](at)
	case r == 16:
		o.transfer(at)
	case r == 17:
		o.deal(at, k)
	case r == 18:
		o.failingTest(at)
	default:
		[]func(time.Time){o.overLimit, o.overloaded, o.browser, o.noRule, o.tooMany, o.leftEarly}[k/20%6](at)
	}
}

// action — действие агента в системе c: намерение и исход; поля исхода — out.
func (o *Office) action(at time.Time, c *chain, agent, tool, reason string, intent, out m) (id string, end time.Time) {
	id = gateway.NewActionID(at)
	b := m{"action_id": id, "time": at.Format(time.RFC3339Nano), "agent": agent, "tool": tool, "reason": reason, "outcome": "pending", "client": m{"name": "claude-code", "version": "2.1.355"},
		"policy": m{"version": rulesVersion, "rule": 2}}
	if agent == "nightly-report" {
		b["owner"] = "sidorov"
	}
	for k, v := range intent {
		b[k] = v
	}
	step := "intent"
	if b["undoes"] != nil {
		step = "undo"
	}
	done := m{}
	for k, v := range b {
		done[k] = v
	}
	for k, v := range out {
		done[k] = v
	}
	end = at.Add(o.seconds(0, 2))
	if done["outcome"] != "refused" || done["rows"] != nil { // отказ до системы намерения не пишет
		o.add(at, c, id, step, b)
	}
	o.add(end, c, id, "outcome", done)
	return id, end
}

// call — вызов инструмента в ответе модели.
func call(name string, args m) m {
	raw, _ := json.Marshal(args)
	return m{"name": name, "args": string(raw)}
}

// agent — задание человека user агенту: вопрос, шаги с вызовами, последний ответ. calls —
// вызовы модели, acts — что по каждому из них произошло в базах: номер действия или "".
func (o *Office) agent(at time.Time, user, session string, q, final tr, more m, calls []m, acts func(i int, at time.Time) (string, time.Time)) time.Time {
	ticket := ""
	if text := o.say(q); strings.HasPrefix(text, "OPS-") {
		ticket, _, _ = strings.Cut(text, ":")
	}
	with := func(x m) m {
		out := m{}
		for k, v := range more {
			out[k] = v
		}
		for k, v := range x {
			out[k] = v
		}
		if ticket != "" {
			out["ticket"] = m{"id": ticket, "by": "text"}
		}
		return out
	}
	question, step := o.say(q), m{}
	for i, c := range calls {
		name, _ := c["name"].(string)
		_, end := o.ask(at, user, claude, session, question, "", with(step), m{"tool_uses": []string{name}, "tool_calls": []m{c}, "stop": "tool_use", "ms": o.between(1500, 5000)})
		id, done := acts(i, end.Add(o.seconds(0, 1)))
		res := m{"n": 1, "bytes": o.between(120, 5200)}
		if id != "" {
			res["actions"] = []string{id}
		}
		question, step, at = "", m{"tool_results": res}, done.Add(o.seconds(0, 1))
	}
	_, end := o.ask(at, user, claude, session, question, o.say(final), with(step), nil)
	return end
}

func query(sql string) m { return call("mcp__warehouse__query", m{"sql": sql}) }

func change(sql, reason string) m {
	return call("mcp__warehouse__execute", m{"sql": sql, "reason": reason})
}

// Товары, над которыми работают агенты.
var goods = []struct {
	name     tr
	category string
}{{tr{"кабелю", "cable"}, "cable"}, {tr{"светильникам", "lamps"}, "lamp"}, {tr{"автоматам", "breakers"}, "breaker"}, {tr{"крепежу", "fasteners"}, "fastener"}}

// minimums — кладовщик пересчитывает минимальные остатки: чтение, изменение, ответ.
func (o *Office) minimums(at time.Time) {
	n, g, more := o.between(8, 46), goods[o.rnd.IntN(len(goods))], []int{10, 15, 20}[o.rnd.IntN(3)]
	why := o.say(tr{fmt.Sprintf("минимальные остатки на следующий месяц, +%d %%", more), fmt.Sprintf("minimum stock for the next month, +%d%%", more)})
	sql := fmt.Sprintf("UPDATE stock SET minimum = ceil(minimum * 1.%d) WHERE category = '%s'", more, g.category)
	who, task := keepers[o.rnd.IntN(2)], o.ticket(at)
	o.agent(at, who, o.session(), tr{fmt.Sprintf("%s: подними минимальный остаток по %s на %d %%", task, g.name.ru, more), fmt.Sprintf("%s: raise the minimum stock of %s by %d%%", task, g.name.en, more)},
		tr{fmt.Sprintf("Готово: минимальный остаток поднят у %d позиций. Проверил: меньше прежнего не стало ни у одной.", n), fmt.Sprintf("Done: the minimum stock is raised for %d items. I have checked that none went down.", n)}, nil,
		[]m{query(fmt.Sprintf("SELECT id, name, minimum FROM stock WHERE category = '%s' ORDER BY name", g.category)), change(sql, why)},
		func(i int, at time.Time) (string, time.Time) {
			if i == 0 {
				return "", at.Add(o.seconds(0, 1))
			}
			return o.action(at, o.pg, who, "execute", why, m{"sql": sql, "xid": fmt.Sprint(o.between(81000, 99000))}, m{"outcome": "committed", "rows": n, "tags": []string{fmt.Sprintf("UPDATE %d", n)}})
		})
}

// reserve — снять резервы закрытых заказов: строк больше, чем правило даёт за раз.
func (o *Office) reserve(at time.Time) {
	n, why := o.between(3, 21), o.say(tr{"резервы закрытых заказов", "reserves of closed orders"})
	sql := "DELETE FROM reserves r USING orders o WHERE o.id = r.order_id AND o.status = 'closed'"
	o.agent(at, "kozlov", o.session(), tr{"Сними резервы по закрытым заказам", "Release the reserves of closed orders"},
		tr{fmt.Sprintf("Снял %d резервов: все они держались за закрытыми заказами. Открытые не тронуты.", n), fmt.Sprintf("I have released %d reserves: all of them were held by closed orders. Open orders are untouched.", n)}, nil,
		[]m{change(sql, why)}, func(_ int, at time.Time) (string, time.Time) {
			return o.action(at, o.pg, "kozlov", "execute", why, m{"sql": sql, "xid": fmt.Sprint(o.between(81000, 99000))}, m{"outcome": "committed", "rows": n, "tags": []string{fmt.Sprintf("DELETE %d", n)}})
		})
}

// Пересмотры цен: что просят, зачем и чем.
var repricing = []struct {
	ask, why, done tr
	sql            string
}{
	{tr{"Поставь скидку 7 % на зимние позиции", "Put a 7% discount on the winter items"}, tr{"зимняя скидка 7 %", "winter discount of 7%"}, tr{"Скидка 7 % стоит на # позициях", "The 7% discount is on # items"}, "UPDATE prices SET price = round(price * 0.93) WHERE season = 'winter'"},
	{tr{"Поставщик 12 поднял цены на 4 %: обнови наши", "Supplier 12 has raised prices by 4%: update ours"}, tr{"новый прайс поставщика 12, +4 %", "new price list of supplier 12, +4%"}, tr{"Цены подняты на 4 % у # позиций", "Prices are up by 4% for # items"}, "UPDATE prices SET price = round(price * 1.04) WHERE supplier_id = 12"},
	{tr{"Распродаём остатки прошлого года: минус 15 %", "We are selling off last year's stock: 15% off"}, tr{"распродажа остатков прошлого года", "sell-off of last year's stock"}, tr{"Минус 15 % — у # позиций", "15% off for # items"}, "UPDATE prices p SET price = round(p.price * 0.85) FROM stock s WHERE s.id = p.item_id AND s.received_at < date_trunc('year', now())"},
	{tr{"Округли цены светильников до десяти тенге", "Round the prices of lamps to ten tenge"}, tr{"округление цен светильников", "rounding the prices of lamps"}, tr{"Округлил цены у # светильников", "I have rounded the prices of # lamps"}, "UPDATE prices SET price = round(price, -1) WHERE category = 'lamp'"},
}

// prices — цены у многих позиций: больше пятидесяти строк — решает человек.
func (o *Office) prices(at time.Time) {
	n, r := o.between(60, 190), repricing[o.rnd.IntN(len(repricing))]
	who, boss := "ivanov", []string{"akhmetova", "petrova"}[o.rnd.IntN(2)]
	why, sql := o.say(r.why), r.sql
	done := strings.Replace(o.say(r.done), "#", fmt.Sprint(n), 1)
	var asked string
	task := o.ticket(at)
	o.agent(at, who, o.session(), tr{task + ": " + r.ask.ru, task + ": " + r.ask.en}, tr{done + ". Изменение разрешила " + boss + ".", done + ". " + boss + " allowed the change."}, nil,
		[]m{change(sql, why), call("mcp__warehouse__execute", m{"sql": sql, "reason": why, "approval": "…"})},
		func(i int, at time.Time) (string, time.Time) {
			if i == 0 {
				id, end := o.action(at, o.pg, who, "execute", why, m{"sql": sql}, m{"outcome": "refused", "cause": "needs-approval", "rows": n, "error": o.needs(n), "ask": m{"sum": sum(sql), "rows": n, "over": 50}})
				asked = id
				return id, end.Add(time.Duration(o.between(2, 9)) * time.Minute)
			}
			return o.action(at, o.pg, who, "execute", why, m{"sql": sql, "xid": fmt.Sprint(o.between(81000, 99000)), "approved": m{"id": asked, "by": boss}},
				m{"outcome": "committed", "rows": n, "tags": []string{fmt.Sprintf("UPDATE %d", n)}})
		})
}

func (o *Office) needs(n int) string {
	return fmt.Sprintf("it changes %d rows, and more than 50 rows need the approval of a person", n)
}

// transfer — перемещение в 1С.
func (o *Office) transfer(at time.Time) {
	n := o.between(4, 18)
	why := o.say(tr{"перемещение на второй склад по заявке", "transfer to the second warehouse by request"})
	doc := o.say(tr{"Документ.ПеремещениеТоваров", "Document.GoodsTransfer"})
	name := o.say(tr{fmt.Sprintf("Перемещение № %d", o.between(300, 900)), fmt.Sprintf("Transfer No. %d", o.between(300, 900))})
	ops, _ := json.Marshal([]m{{"op": "create", "type": doc, "fields": m{o.say(tr{"Склад", "Warehouse"}): "2", o.say(tr{"Позиций", "Items"}): n}}, {"op": "post", "type": doc, "ref": "new-1"}})
	o.agent(at, "kim", o.session(), tr{fmt.Sprintf("Проведи перемещение %d позиций на второй склад", n), fmt.Sprintf("Post a transfer of %d items to the second warehouse", n)},
		tr{name + fmt.Sprintf(" проведено: %d позиций.", n), name + fmt.Sprintf(" is posted: %d items.", n)}, nil,
		[]m{call("mcp__1c__execute", m{"ops": json.RawMessage(ops), "reason": why})}, func(_ int, at time.Time) (string, time.Time) {
			return o.action(at, o.onec, "kim", "execute", why, m{"ops": json.RawMessage(ops), "user_1c": o.say(tr{"Агент ИИ", "AI agent"})},
				m{"outcome": "committed", "rows": n + 1, "changes": []m{{"op": "create", "type": doc, "ref": "a1", "presentation": name}, {"op": "post", "type": doc, "ref": "a1", "presentation": name}}})
		})
}

// deal — сделка в CRM: одна запись, видно, что было и что стало.
func (o *Office) deal(at time.Time, k int) {
	id := 4800 + k%97
	stage := [2]string{o.say(tr{"Счёт выставлен", "Invoiced"}), o.say(tr{"Оплачено", "Paid"})}
	why := o.say(tr{"оплата пришла", "the payment has come"})
	ch := m{"system": "crm", "description": sum("crm"), "record": m{"id": id}, "before": m{"stage": stage[0]}, "after": m{"stage": stage[1]}}
	who := []string{"novikova", "ivanov"}[k/20%2]
	o.agent(at, who, o.session(), tr{fmt.Sprintf("Переведи сделку %d на стадию «Оплачено»", id), fmt.Sprintf("Move deal %d to the stage Paid", id)},
		tr{fmt.Sprintf("Сделка %d — на стадии «Оплачено». Сумма не менялась.", id), fmt.Sprintf("Deal %d is at the stage Paid. The sum is as it was.", id)}, nil,
		[]m{call("mcp__crm__update_deal", m{"id": id, "stage": stage[1], "reason": why})}, func(_ int, at time.Time) (string, time.Time) {
			return o.action(at, o.crm, who, "update_deal", why, m{"change": ch}, m{"outcome": "committed", "rows": 1, "seen": "new"})
		})
}

// failingTest — программист и его агент: команды в терминале, без баз.
func (o *Office) failingTest(at time.Time) {
	steps := []m{call("Bash", m{"command": "go test ./billing/... -run Rounding"}), call("Read", m{"file_path": "billing/invoice.go"}), call("Edit", m{"file_path": "billing/invoice.go"}), call("Bash", m{"command": "go test ./..."})}
	task := o.ticket(at)
	o.agent(at, makers[o.rnd.IntN(2)], o.session(), tr{task + ": тест TestInvoiceRounding падает на одну копейку. Найди причину и исправь", task + ": TestInvoiceRounding fails by one cent. Find out why and correct it"},
		tr{"Причина — округление строк до сложения: 0,335 × 3 давало 1,02 вместо 1,01. Теперь складывается точное, а округляется итог. Все тесты проходят.", "The lines were rounded before they were added: 0.335 × 3 gave 1.02, not 1.01. Now the exact sums are added and the total is rounded. All tests pass."}, nil,
		steps, func(_ int, at time.Time) (string, time.Time) { return "", at.Add(o.seconds(1, 20)) })
}

// overLimit — агент хотел удалить больше, чем правило даёт за раз.
func (o *Office) overLimit(at time.Time) {
	n, why := o.between(1200, 5200), o.say(tr{"чистка старых записей", "old records go"})
	sql := "DELETE FROM movements WHERE moved_at < now() - interval '1 year'"
	o.agent(at, "kozlov", o.session(), tr{"Почисти движения старше года", "Clear the stock movements older than a year"},
		tr{fmt.Sprintf("Не удалил ничего: строк %d, а за раз можно 500. Частями обходить предел не стал. Решите, нужна ли чистка, и попросите администратора.", n), fmt.Sprintf("I have deleted nothing: there are %d rows, and 500 at once are allowed. I did not go around the limit in parts. Decide whether they should go, and ask the administrator.", n)}, nil,
		[]m{change(sql, why)}, func(_ int, at time.Time) (string, time.Time) {
			return o.action(at, o.pg, "kozlov", "execute", why, m{"sql": sql}, m{"outcome": "refused", "cause": "row-limit", "rows": n, "error": fmt.Sprintf("it changed %d rows, and one action may change at most 500: nothing is changed", n)})
		})
}

func (o *Office) overloaded(at time.Time) {
	t := plain[5]
	o.ask(at, "sidorov", t.d, o.session(), o.say(t.q), "", nil, m{"status": 529, "error": "overloaded_error", "answer": nil, "stop": nil, "usage": nil, "ms": 900})
}

// browser — вопрос на сайте ИИ, мимо шлюза: его видит расширение браузера, и телефон в нём ушёл.
func (o *Office) browser(at time.Time) {
	seen := m{"by": "browser", "client": "chatgpt.com", "version": "1.4", "found": finds("phone", 1)}
	o.ask(at, "novikova", door{client: "chrome", version: "159", route: "/browser", api: "openai"}, o.session(),
		o.say(tr{"Напиши поздравление клиенту, позвоню ему на [phone]", "Write a greeting to a customer, I will call him at [phone]"}), o.say(tr{"С Новым годом! Спасибо, что были с нами. Пусть стройка идёт по плану, а кабеля всегда хватает.", "Happy New Year! Thank you for staying with us. May the building go to plan and the cable never run short."}),
		m{"seen": seen, "upstream": nil, "checked": nil, "model": nil}, m{"seen": seen, "usage": nil})
}

func (o *Office) refusedByRules(at time.Time, user string, why string, rule int) {
	p := m{"version": rulesVersion, "refused": why}
	if rule > 0 {
		p["rule"], p["limit"] = rule, 50
	}
	t := plain[2]
	o.ask(at, user, chat, o.session(), o.say(t.q), "", m{"policy": p}, m{"status": 0, "error": "refused", "answer": nil, "stop": nil, "usage": nil, "ms": 1, "complete": false})
}

func (o *Office) noRule(at time.Time)  { o.refusedByRules(at, "orlov", "no-rule", 0) }
func (o *Office) tooMany(at time.Time) { o.refusedByRules(at, "kozlov", "limit", 1) }

func (o *Office) leftEarly(at time.Time) {
	t := plain[8]
	// Ответ остановили посередине: токенов модель назвать не успела, и это прикидка шлюза.
	o.ask(at, "akhmetova", t.d, o.session(), o.say(t.q), o.say(t.a)[:40], nil, m{"complete": false, "stop": nil, "usage": m{"in": 2140, "out": 10, "estimated": true}})
}

// night — ночной агент без человека: сверка остатков.
func (o *Office) night(at time.Time) {
	n, why := o.between(1, 9), o.say(tr{"ночная сверка остатков", "nightly stock check"})
	sql := "UPDATE stock s SET quantity = c.counted FROM counts c WHERE c.item_id = s.id AND c.day = current_date - 1 AND c.counted <> s.quantity"
	o.agent(at, "nightly-report", o.session(), tr{"Сверь остатки с вчерашним пересчётом и исправь расхождения", "Compare the stock with yesterday's count and correct the differences"},
		tr{fmt.Sprintf("Сверено 412 позиций, исправлено %d.", n), fmt.Sprintf("412 items compared, %d corrected.", n)}, m{"owner": "sidorov"},
		[]m{query("SELECT count(*) FROM counts WHERE day = current_date - 1"), change(sql, why)}, func(i int, at time.Time) (string, time.Time) {
			if i == 0 {
				return "", at.Add(time.Second)
			}
			return o.action(at, o.pg, "nightly-report", "execute", why, m{"sql": sql, "xid": fmt.Sprint(o.between(81000, 99000))}, m{"outcome": "committed", "rows": n, "tags": []string{fmt.Sprintf("UPDATE %d", n)}})
		})
}

// mistake — агент изменил не то, что просили, и человек вернул как было.
func (o *Office) mistake(at time.Time) {
	why := o.say(tr{"обнулить остаток списанного", "zero the stock of written-off items"})
	sql, session, task := "UPDATE stock SET quantity = 0 WHERE supplier_id = 17", o.session(), o.ticket(at)
	var wrong string
	end := o.agent(at, "sidorov", session, tr{task + ": обнули остаток по списанным светильникам", task + ": zero the stock of the written-off lamps"}, tr{"Готово: остаток обнулён у 46 позиций поставщика 17.", "Done: the stock of 46 items of supplier 17 is zero now."}, nil,
		[]m{change(sql, why)}, func(_ int, at time.Time) (string, time.Time) {
			id, end := o.action(at, o.pg, "sidorov", "execute", why, m{"sql": sql, "xid": "84021"}, m{"outcome": "committed", "rows": 46, "tags": []string{"UPDATE 46"}})
			wrong = id
			return id, end
		})
	back := o.say(tr{"обнулили не то: списаны 4 светильника, а не весь поставщик", "the wrong items: 4 lamps were written off, not all of the supplier"})
	o.agent(end.Add(3*time.Minute), "sidorov", session, tr{task + ": верни как было, списали только четыре светильника", task + ": put it back, only four lamps were written off"}, tr{"Вернул: все 46 остатков прежние. Теперь обнулю четыре, если подтвердите их номера.", "It is back: all 46 quantities are as they were. I will zero the four when you confirm their numbers."}, nil,
		[]m{call("mcp__warehouse__undo_apply", m{"action_id": wrong, "reason": back})}, func(_ int, at time.Time) (string, time.Time) {
			return o.action(at, o.pg, "sidorov", "undo_apply", back, m{"undoes": wrong, "xid": "84022"}, m{"outcome": "committed", "rows": 46})
		})
}

// denied — большое изменение, которое человек запретил.
func (o *Office) denied(at time.Time) {
	why := o.say(tr{"скидка 30 % на весь склад", "30% off the whole stock"})
	sql := "UPDATE prices SET price = round(price * 0.7)"
	var asked string
	o.agent(at, "ivanov", o.session(), tr{"Сделай скидку 30 % на весь склад до конца недели", "Take 30% off everything in stock until the end of the week"}, tr{"Цены прежние: изменение запретила akhmetova и написала «только зимние позиции». Сделать скидку на них?", "The prices are as they were: akhmetova denied the change and wrote \"winter items only\". Shall I put the discount on those?"}, nil,
		[]m{change(sql, why), call("mcp__warehouse__execute", m{"sql": sql, "reason": why, "approval": "…"})}, func(i int, at time.Time) (string, time.Time) {
			if i == 0 {
				id, end := o.action(at, o.pg, "ivanov", "execute", why, m{"sql": sql}, m{"outcome": "refused", "cause": "needs-approval", "rows": 412, "error": o.needs(412), "ask": m{"sum": sum(sql), "rows": 412, "over": 50}})
				asked = id
				return id, end.Add(6 * time.Minute)
			}
			return o.action(at, o.pg, "ivanov", "execute", why, m{"sql": sql}, m{"outcome": "refused", "cause": "denied", "by": "akhmetova", "error": "akhmetova denied action " + asked + ": " + o.say(tr{"только зимние позиции", "winter items only"})})
		})
}

// stopped — директор остановил всех агентов: остатки разошлись с пересчётом.
func (o *Office) stopped(at time.Time) {
	for i, who := range []string{"kozlov", "sidorov", "kozlov", "ivanov", "sidorov"} {
		sql := []string{"SELECT name, quantity FROM stock WHERE quantity < minimum", "UPDATE stock SET minimum = 20 WHERE id = 118"}[i%2]
		tool := []string{"query", "execute"}[i%2]
		o.action(at.Add(time.Duration(i*4)*time.Minute), o.pg, who, tool, o.say(tr{"заявка поставщику", "an order to the supplier"}), m{"sql": sql}, m{"outcome": "refused", "cause": "stopped", "by": "akhmetova",
			"error": "akhmetova has stopped all agents and wrote: " + o.say(tr{"остатки разошлись с пересчётом, разбираемся", "the stock does not fit the count, we are looking into it"})})
	}
}
