"use strict";
// ОТЧЁТ ЗА МЕСЯЦ (DECISIONS, п. 166): одна страница на печать для директора — что личное ушло в
// облако, что поменяли агенты и кто это разрешил. Считает сервер (/api/report), здесь — слова.
// Общее (el, num, when, kindShort, plural) — в app.js, смены правил — в settings.js.

const MONTHS = ["январь", "февраль", "март", "апрель", "май", "июнь", "июль", "август", "сентябрь", "октябрь", "ноябрь", "декабрь"];

// monthStart — начало месяца по часам смотрящего: «2026-12» через add месяцев.
function monthStart(key, add) {
  const [y, m] = key.split("-").map(Number);
  return new Date(y, m - 1 + (add || 0), 1);
}
const monthKey = (d) => d.getFullYear() + "-" + String(d.getMonth() + 1).padStart(2, "0");
const monthName = (key) => { const d = monthStart(key); return MONTHS[d.getMonth()] + " " + d.getFullYear(); };
const dayOf = (s) => new Date(s).toLocaleDateString("ru-RU", { day: "2-digit", month: "2-digit", year: "numeric" });
const dayTime = (s) => new Date(s).toLocaleString("ru-RU", { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit" });
const clock = (s) => new Date(s).toLocaleTimeString("ru-RU", { hour: "2-digit", minute: "2-digit" });

// reportMonths — из каких месяцев выбирать: от первого запроса, который страница знает, до
// нынешнего, не больше двух лет; новые — первыми.
function reportMonths(since) {
  const now = monthKey(new Date()), from = since ? monthKey(new Date(since)) : now, out = [];
  for (let k = now; out.length < 24; k = monthKey(monthStart(k, -1))) {
    out.push(k);
    if (k <= from) break;
  }
  return out;
}

// knownWhole — месяц key известен странице целиком: первый запрос — в его первые три дня
// (выходные) или раньше. С месяцем, от которого остался хвост, сравнивать нечего: рост вышел бы
// там, где его не было.
const knownWhole = (since, key) => !!since && new Date(since) < new Date(monthStart(key).getTime() + 3 * 86400000);

const reportPath = (key) => "/api/report?" + new URLSearchParams({ from: monthStart(key).toISOString(), to: monthStart(key, 1).toISOString(), ...(state.repDept ? { department: state.repDept } : {}) });

// refreshReport — вкладка отчёта: считается, когда её открыли или сменили месяц; пока она
// открыта, опрос только смотрит, на связи ли сервер.
async function refreshReport(full) {
  if (full) state.gen++;
  else if (state.busy) return;
  const gen = state.gen;
  state.busy = true;
  try {
    const st = await api("/api/status");
    if (gen !== state.gen) return;
    showTabs(st);
    renderStatus(st);
    if (full) {
      const since = st.since && !st.since.startsWith("0001") ? st.since : "";
      const months = reportMonths(since);
      // Без выбора — последний законченный месяц: за него отчёт и просят.
      if (!months.includes(state.month)) state.month = months[1] || months[0];
      const before = monthKey(monthStart(state.month, -1)), past = knownWhole(since, before);
      const [now, was] = await Promise.all([api(reportPath(state.month)), past ? api(reportPath(before)) : null]);
      if (gen !== state.gen) return;
      $("rep-month").replaceChildren(...months.map((k) => el("option", { value: k, text: monthName(k) })));
      $("rep-month").value = state.month;
      const depts = state.me ? state.me.departments : [];
      $("rep-dept").hidden = $("rep-dept-label").hidden = depts.length < (state.me && state.me.all ? 1 : 2);
      $("rep-dept").replaceChildren(el("option", { value: "", text: state.me && state.me.all ? "весь офис" : "все мои отделы" }), ...depts.map((d) => el("option", { value: d, text: d })));
      $("rep-dept").value = state.repDept || "";
      $("rep-body").replaceChildren(...reportPage(now, was, state.month));
    }
    live(true);
  } catch (e) {
    if (e.message !== "unauthorized") live(false, e);
  } finally {
    if (gen === state.gen) state.busy = false;
  }
}

const kindsList = (list) => (list || []).map((f) => kindShort(f.kind) + " ×" + num(f.n)).join(", ");
const count = (n, one, few, many) => num(n) + " " + plural(n, one, few, many);

// grid — таблица отчёта: заголовки и строки; words — номера столбцов со словами, прочие —
// числа, и они прижаты вправо. Широкая на телефоне прокручивается сама, а не вся страница. tight —
// чисел много: их заголовки идут в две строки, иначе словам первого столбца не осталось бы места.
function grid(words, heads, rows, tight) {
  const cls = (i) => (words.includes(i) ? {} : { class: "n" });
  return el("div", { class: "wide" }, el("table", { class: tight ? "rep tight" : "rep" }, el("thead", {}, el("tr", {}, ...heads.map((h, i) => el("th", { ...cls(i), text: h })))),
    el("tbody", {}, ...rows.map((r) => el("tr", r.total ? { class: "total" } : {}, ...(r.total || r).map((c, i) => el("td", cls(i), ...(Array.isArray(c) ? c : [String(c)]))))))));
}

// reportPage — отчёт r за месяц key; was — за месяц до него, null — целиком его страница не знает.
function reportPage(r, was, key) {
  const a = r.actions, out = [];
  const whom = r.all ? "Весь офис" : r.departments.length === 1 ? "Отдел «" + r.departments[0] + "»" : "Отделы: " + r.departments.join(", ");
  out.push(el("h2", { class: "reptitle", text: "ИИ-помощники: отчёт за " + monthName(key) }),
    el("p", { class: "repwho", text: whom + " · составлен " + dayOf(new Date().toISOString()) + ", " + clock(new Date().toISOString()) + (state.me ? " · " + state.me.viewer : "") }));
  const unfinished = monthStart(key, 1) > new Date();
  if (unfinished) out.push(el("p", { class: "repnote", text: "Месяц ещё не кончился: в отчёте то, что было до этой минуты." }));
  // Чего страница не застала, в отчёте нет — и нулём это быть не должно.
  const late = (s) => s && !s.startsWith("0001") && dayOf(s) !== dayOf(monthStart(key)) && new Date(s) > monthStart(key);
  if (late(r.since)) out.push(el("p", { class: "repnote", text: "Страница знает запросы к моделям с " + dayOf(r.since) + ": что было в этом месяце раньше, здесь не посчитано. Квитанции того времени — в хранилище, если его поставили." }));
  if (a && late(a.since)) out.push(el("p", { class: "repnote", text: "Действия агентов страница знает с " + dayOf(a.since) + ": более ранних здесь нет." }));
  out.push(el("ul", { class: "repsum" }, ...reportBrief(r).map((t) => el("li", { class: t.bad ? "bad" : t.ok ? "ok" : "", text: t.text }))));

  const then = was ? monthName(monthKey(monthStart(key, -1))) : "", spent = (where) => r.tokens[where] || was && was.tokens[where];
  const line = (name, f, kinds) => [[el("span", { text: name }), kinds && kinds(r) ? el("small", { text: kinds(r) }) : null], num(f(r)), ...(was ? [num(f(was))] : [])];
  out.push(el("h3", { text: "Вопросы к моделям" }), grid([0], ["", monthName(key), ...(was ? [then] : [])], [
    line("Запросов", (x) => x.requests), line("Людей и агентов, которые спрашивали", (x) => x.people),
    line("Ушло к моделям в облаке", (x) => x.routes.cloud), line("Ответила своя модель", (x) => x.routes.local, (x) => kindsList(x.routes.why)),
    line("Не отправлено: правила или гриф", (x) => x.routes.refused),
    line("Личное ушло в облако как есть", (x) => x.routes.exposed, (x) => kindsList(x.routes.exposed_why)),
    line("Вместо личного облако получило метки", (x) => x.routes.labelled || 0, (x) => kindsList(x.routes.labelled_why)),
    ...(r.unchecked || was && was.unchecked ? [line("Ушло в облако без проверки на личное", (x) => x.unchecked)] : []),
    ...(spent("cloud") ? [line("Токенов прочли и написали модели в облаке", (x) => x.tokens.cloud)] : []),
    ...(spent("local") ? [line("Токенов прочла и написала своя модель", (x) => x.tokens.local)] : [])]));
  if (!was && r.since && !late(r.since) && !knownWhole(r.since, monthKey(monthStart(key, -1)))) out.push(el("p", { class: "hint", text: "Месяц раньше здесь не показан: целиком страница его не знает — первый запрос от " + dayOf(r.since) + "." }));
  if (r.leaks.length) {
    out.push(grid([0, 2], ["Чьё личное ушло как есть", "Запросов", "Что это было"], r.leaks.map((p) => [[p.user + (p.department ? ", " + p.department : "")], num(p.exposed), kindsList(p.kinds)])));
    if (r.leaks_more) out.push(el("p", { class: "hint", text: "и ещё " + count(r.leaks_more, "человек", "человека", "человек") }));
  }
  if (r.teams.length > 1) out.push(el("h3", { text: "По отделам" }), grid([0], ["Отдел", "Людей и агентов", "Запросов", "Личное как есть", "Метками", "Отказано", ...tokenHeads(r)],
    r.teams.map((t) => [t.name || "без отдела", num(t.people), num(t.requests), num(t.exposed), num(t.labelled), num(t.refused), ...tokenCells(r, t)]), true));
  out.push(...reportTokens(r));
  if (a) out.push(...reportActions(a));
  if (r.all) out.push(...reportSettings(r));
  out.push(el("p", { class: "repproof" + (r.not_intact ? " bad" : ""), text: r.not_intact
    ? "Журнал не цел. Страница прочла " + count(r.receipts, "квитанцию", "квитанции", "квитанций") + ", из них не целы " + num(r.not_intact) + ": их изменили, вынули или писал не тот, кто должен. Какие — на вкладках, с пометкой «не цела»."
    : "Журнал цел. Страница прочла " + count(r.receipts, "квитанцию", "квитанции", "квитанций") + " и проверила подпись и место каждой в цепочке." }, el("span", { class: "repfoot", text: " Чего через шлюз и серверы не проходило, здесь нет." })));
  return out;
}

// tokenHeads, tokenCells — столбцы токенов счёта x: облако и своя модель, которой без них нет.
const tokenHeads = (r) => [...(r.tokens.cloud ? ["Токенов в облаке"] : []), ...(r.tokens.local ? ["Токенов у своей модели"] : [])];
const tokenCells = (r, x) => [...(r.tokens.cloud ? [tok(x.tokens_cloud)] : []), ...(r.tokens.local ? [tok(x.tokens_local)] : [])];

// reportTokens — кто сколько израсходовал: токены — всё, что модель прочла и написала (п. 173). Список
// нужен тому, кто выбирает предел: на бумаге, у директора, остаются итог и отделы.
function reportTokens(r) {
  const t = r.tokens, out = [];
  if (!r.spenders.length && !t.uncounted) return out;
  out.push(el("h3", { text: "Кто сколько израсходовал" }));
  if (r.spenders.length) out.push(grid([0], ["Сотрудник или агент", "Запросов", ...tokenHeads(r), ...(t.cloud ? ["Облако за самый большой день"] : [])],
    r.spenders.map((p) => [p.user + (p.department ? ", " + p.department : ""), num(p.requests), ...tokenCells(r, p), ...(t.cloud ? [tok(p.tokens_day)] : [])]), true));
  if (r.spenders_more) out.push(el("p", { class: "hint", text: "и ещё " + count(r.spenders_more, "человек", "человека", "человек") }));
  const notes = ["Токены — весь текст, который модель прочла и написала; длинный разговор она читает заново с каждым вопросом." + (t.cloud ? " Предел на них в сутки ставит правило шлюза: выбрать его помогает самый большой день." : "")];
  if (t.estimated) notes.push("У " + count(t.estimated, "ответа", "ответов", "ответов") + " модель их не назвала: там прикидка по длине текста.");
  if (t.uncounted) notes.push("У " + count(t.uncounted, "ответа", "ответов", "ответов") + " они неизвестны и сюда не вошли: шлюз прежней версии их не считал.");
  out.push(el("p", { class: "hint", text: notes.join(" ") }));
  return [el("section", { class: "screen" }, ...out)];
}

// reportBrief — главное в нескольких строках.
function reportBrief(r) {
  const a = r.actions, out = [];
  out.push({ text: r.requests ? count(r.people, "сотрудник или агент отправил", "сотрудника или агента отправили", "сотрудников и агентов отправили") + " моделям " + count(r.requests, "запрос", "запроса", "запросов") + "." : "Запросов к моделям не было." });
  if (r.routes.exposed) out.push({ bad: true, text: "Личное ушло в облако как есть в " + count(r.routes.exposed, "запросе", "запросах", "запросах") + ": " + kindsList(r.routes.exposed_why) + "." });
  else if (r.routes.cloud && !r.unchecked) out.push({ ok: true, text: "Личного, которое умеет находить проверка, в облако как есть не ушло." });
  // Никто не смотрел — не то же, что ничего не нашлось.
  if (r.unchecked) out.push({ bad: true, text: r.unchecked === r.routes.cloud ? "На личное запросы в облако не проверял никто: проверка на шлюзе выключена." : "Без проверки на личное в облако ушло: " + count(r.unchecked, "запрос", "запроса", "запросов") + "." });
  if (a) {
    const sum = (f) => a.systems.reduce((n, s) => n + f(s), 0), done = sum((s) => s.done), allowed = sum((s) => s.allowed), undone = sum((s) => s.undone);
    out.push({ text: done ? "Агенты сделали " + count(done, "изменение", "изменения", "изменений") + " в " + count(a.systems.filter((s) => s.done).length, "системе", "системах", "системах") + " (" + count(sum((s) => s.rows), "запись", "записи", "записей") + ")"
      + (allowed ? "; разрешил человек: " + num(allowed) : "") + (undone ? "; отменено: " + num(undone) : "") + "." : "Агенты в базах ничего не меняли." });
    if (a.stops.length) out.push({ bad: true, text: "Агентов останавливали кнопкой: " + count(a.stops.length, "раз", "раза", "раз") + "." });
  }
  if (r.not_intact) out.push({ bad: true, text: "В журнале " + count(r.not_intact, "квитанция не цела", "квитанции не целы", "квитанций не целы") + "." });
  return out;
}

// reportActions — что меняли агенты, кто решал, крупнейшее и остановки.
function reportActions(a) {
  const out = [el("h3", { text: "Что поменяли агенты" })];
  if (!a.systems.length) return [...out, el("p", { text: "За месяц агенты в базах ничего не меняли и не пробовали." })];
  const sum = (f) => num(a.systems.reduce((n, s) => n + f(s), 0));
  const row = (s) => [s.name, num(s.done), num(s.rows) + (s.no_count ? " + ?" : ""), num(s.undone), num(s.refused), num(s.failed + s.unknown)];
  out.push(grid([0], ["Система", "Изменений", "Записей", "Отменено", "Остановлено", "Не вышло или неясно"], [...a.systems.map(row),
    ...(a.systems.length > 1 ? [{ total: ["Всего", sum((s) => s.done), sum((s) => s.rows), sum((s) => s.undone), sum((s) => s.refused), sum((s) => s.failed + s.unknown)] }] : [])]));
  if (a.systems.some((s) => s.no_count)) out.push(el("p", { class: "hint", text: "«+ ?» — у части изменений система не сказала, сколько записей в них было." }));
  if (a.largest.length) out.push(grid([0, 1, 2, 4], ["Крупнейшие", "Кто", "Зачем", "Записей", "Разрешил"], a.largest.map((e) => [
    dayOf(e.time), e.agent + (e.owner ? " (" + e.owner + ")" : ""), e.source + ": " + (e.reason || "причину агент не назвал") + (e.undo && e.undo.outcome === "committed" ? " — отменено" : ""), num(e.rows), e.approved ? e.approved.by : "без одобрения"])));
  const asked = a.systems.reduce((n, s) => n + s.asked, 0), rest = asked - a.systems.reduce((n, s) => n + s.allowed + s.denied, 0);
  out.push(el("h3", { text: "Кто разрешал" }));
  if (a.deciders.length) out.push(grid([0], ["Кто решал", "Разрешений", "Записей в них", "Запретов"], a.deciders.map((d) => [d.name, num(d.allowed), num(d.rows), num(d.denied)])));
  out.push(el("p", { text: asked ? "Агенты спрашивали человека " + count(asked, "раз", "раза", "раз") + (rest > 0 ? "; без решения или без возврата агента за ответом — " + num(rest) : "") + "." : "Агенты ни разу не спрашивали человека: больших изменений, для которых это нужно по правилам, не было." }));
  for (const s of a.stops) out.push(el("p", { class: "bad", text: (s.by || "Человек") + " — остановка всех агентов: " + dayTime(s.first) + (s.calls > 1 ? " – " + (dayOf(s.first) === dayOf(s.last) ? clock(s.last) : dayTime(s.last)) : "") + ", отказано " + count(s.calls, "вызову", "вызовам", "вызовам") + "." }));
  return out;
}

// reportSettings — смены правил и людей строками: когда, кто и что.
function reportSettings(r) {
  const out = [el("h3", { text: "Правила и люди" })];
  if (!r.settings.length) return [...out, el("p", { text: "Правила и список людей за месяц не менялись." })];
  const short = (c) => (c.person ? { add: "добавили ", del: "убрали ", chg: "изменили " }[changeKind(c)] + c.person : c.group ? "группа " + c.group : { add: "новое правило ", del: "убрали правило ", chg: "изменили правило " }[changeKind(c)] + c.rule);
  const what = (s) => { const list = (s.changes || []).map(short), more = list.length - 6 + (s.more || 0); return more > 0 ? list.slice(0, 6).join(", ") + " и ещё " + num(more) : list.join(", ") || "текст файла"; };
  out.push(grid([0, 1, 2], ["Когда", "Кто", "Что"], r.settings.map((s) => [dayTime(s.time), s.by && s.by.length ? [...new Set(s.by.map((x) => x.name))].join(", ") + (s.hand ? " и правка руками" : "") : "правка руками", what(s)])));
  if (r.settings_more) out.push(el("p", { class: "hint", text: "и ещё " + count(r.settings_more, "смена", "смены", "смен") + " — на вкладке «Правила и люди»" }));
  return out;
}
