"use strict";
// ПРАВИЛА И ЛЮДИ (DECISIONS, п. 165): кому что открыли и закрыли, какое правило стало другим, кто
// это сделал. Смены пишет шлюз, показаны они тому, кто видит все отделы. Общие слова страницы (el,
// own, when, num, api) — в app.js.

const SERVICES = { llm: "модели", view: "страница руководителя", approve: "одобрения" };
const FIELDS = { access: "доступ", department: "отдел", sees: "видит отделы", email: "почта", owner: "за агента отвечает", expires: "срок токена",
  vouches: "называет людей заголовком", from: "адреса службы", domain: "называет почту домена", groups: "заголовок групп", group_ids: "заголовок номеров групп" };
const WORDS = { people: "люди", departments: "отделы", service_groups: "группы чата" };

const listOf = (v) => (Array.isArray(v) ? v : v === undefined || v === null || v === "" ? [] : [v]).map(String);
const valueOf = (field, v) => (field === "access" ? own(SERVICES, v) || v : field === "sees" && v === "*" ? "все" : v);

// personText — запись человека словами.
function personText(p) {
  const access = listOf(p.access).map((v) => valueOf("access", v));
  return [access.length ? "доступ: " + access.join(", ") : "доступа нет",
    ...Object.keys(FIELDS).filter((f) => f !== "access" && listOf(p[f]).length).map((f) => FIELDS[f] + ": " + listOf(p[f]).map((v) => valueOf(f, v)).join(", ")),
  ].join(" · ");
}

// differs — чем запись now не та, что was: у списков — что добавили и что убрали.
function differs(was, now, names) {
  const out = [];
  for (const f of Object.keys({ ...names, ...was, ...now })) {
    const a = listOf(was[f]), b = listOf(now[f]);
    if (f === "name" || a.join("\n") === b.join("\n")) continue;
    const name = own(names, f) || f;
    if (Array.isArray(was[f]) || Array.isArray(now[f])) {
      out.push(name + ": " + (signed(a.map((v) => valueOf(f, v)), b.map((v) => valueOf(f, v))).join(", ") || "другой порядок"));
    } else out.push(name + ": " + (a[0] || "не было") + " → " + (b[0] || "убрали"));
  }
  return out.join(" · ");
}

// spanText — «1h30m» как в правилах — «1 ч 30 мин».
const spanText = (s) => (/^(\d+[hms])+$/.test(s) ? s.replace(/(\d+)([hms])/g, (_, n, u) => (+n ? n + { h: " ч ", m: " мин ", s: " с " }[u] : "")).trim() : s);

// ruleWords — правило словами: чьё оно (head) и что велит (points); слова, которых страница
// не знает, — как в файле.
function ruleWords(r) {
  const rest = { ...r }, out = [];
  // say — слово правила k: знает ли его страница, решает text.
  const say = (k, text) => { if (rest[k] !== undefined && text !== undefined) { delete rest[k]; if (text) out.push(text); } };
  const many = (k, text) => say(k, typeof rest[k] === "number" ? text(num(rest[k])) : undefined);
  const { service, who, route, window } = r, aDay = (v) => /^(\d+)\/day$/.exec(v || ""), day = aDay(r.limit), tokensDay = aDay(r.tokens), per = window ? " за " + spanText(String(window)) : " за окно";
  for (const k of ["service", "who"]) delete rest[k];
  say("route", route === "*" ? "любая модель" : "маршрут " + route);
  say("limit", day ? "до " + num(+day[1]) + " запросов в день" : undefined);
  say("tokens", tokensDay ? "до " + num(+tokensDay[1]) + " токенов в день" : undefined);
  say("private", own({ local: "личное — к своей модели", labels: "личное уходит метками" }, r.private));
  say("access", own({ read: "только читает", write: "читает и меняет" }, r.access));
  many("row_limit", (n) => "меняет до " + n + " записей за раз");
  many("approve_over", (n) => (r.approve_over ? "больше " + n + " — с одобрением человека" : "каждое изменение — с одобрением человека"));
  many("window_rows", (n) => "меняет до " + n + " записей" + per);
  many("actions_per_minute", (n) => "до " + n + " действий в минуту");
  say("undo", r.undo === true ? "может отменить своё" : undefined);
  many("max_rows", (n) => "читает до " + n + " записей за раз");
  many("window_read_rows", (n) => "читает до " + n + " записей" + per);
  many("window_read_kb", (n) => "читает до " + n + " КБ" + per);
  if (r.window_rows || r.window_read_rows || r.window_read_kb) delete rest.window;
  say("log_reads", r.log_reads === true ? "чтения записываются" : undefined);
  for (const [k, v] of Object.entries(rest)) out.push(k + ": " + (typeof v === "string" ? v : JSON.stringify(v)));
  return { head: (own(SERVICES, service) || service || "служба не названа") + ", " + (who === "*" ? "все, у кого есть доступ" : "группа " + who), points: out };
}
const ruleLine = (r) => { const w = ruleWords(r); return w.head + ": " + w.points.join(", "); };

// signed — чего стало больше и чего не стало: «+ новое, − прежнее».
const signed = (was, now) => [...now.filter((v) => !was.includes(v)).map((v) => "+ " + v), ...was.filter((v) => !now.includes(v)).map((v) => "− " + v)];

const groupText = (g) => Object.keys(WORDS).filter((k) => listOf(g[k]).length).map((k) => WORDS[k] + ": " + listOf(g[k]).join(", ")).join(" · ");

// changeKind — появилось (add), убрано (del) или стало другим (chg).
const changeKind = (c) => (!c.was === !c.now ? "chg" : c.was ? "del" : "add");

// changeRow — одно изменение: чьё, что стало иначе.
function changeRow(c) {
  const kind = changeKind(c);
  const sign = { add: "+", del: "−", chg: "•" }[kind];
  const li = el("li", { class: kind }, el("span", { class: "sign", "aria-hidden": "true", text: sign }));
  const body = el("div", {});
  li.append(body);
  const did = " — " + { add: "добавили", del: "убрали", chg: "изменили" }[kind] + ": ";
  if (c.person) {
    body.append(el("b", { text: c.person }), did);
    const text = kind === "chg" ? (c.now ? differs(c.was, c.now, FIELDS) : "") : personText(c.now || c.was);
    body.append([text, c.token ? "новый токен" : ""].filter(Boolean).join(" · "));
  } else if (c.group) {
    body.append("группа ", el("b", { text: c.group }), did + (kind === "chg" ? differs(c.was, c.now, WORDS) : groupText(c.now || c.was)));
  } else {
    const was = c.was && ruleWords(c.was), now = c.now && ruleWords(c.now), less = was && now && was.head === now.head ? signed(was.points, now.points) : [];
    body.append(el("b", { text: "правило " + c.rule }), less.length ? " (" + now.head + ")" : "", did);
    if (kind !== "chg") body.append(ruleLine(c.now || c.was));
    else if (less.length) body.append(less.join(", "));
    else body.append(el("div", { class: "was", text: "было: " + ruleLine(c.was) }), el("div", { text: "стало: " + ruleLine(c.now) }));
  }
  return li;
}

// whoChanged — кто это сделал: слово команды, а не доказательство; правили руками — неизвестно.
function whoChanged(s) {
  const by = [...new Set((s.by || []).map((x) => x.name + (x.with ? " · " + x.with : "")))];
  if (s.hand) by.push(by.length ? "и ещё правка файла руками: чья — неизвестно" : "правка файла руками: чья — неизвестно");
  return by.join("; ");
}

function settingsCard(s) {
  const people = s.what === "people", n = (s.changes || []).length + (s.more || 0);
  const card = el("article", { class: "set" }, el("h3", {}, people ? "Люди" : s.what === "rules" ? "Правила" : "Запись", el("small", { text: when(s.time) })));
  const lines = [s.first ? "" : whoChanged(s), s.stopped ? "поменяли, пока шлюз стоял: он увидел это при запуске" : ""].filter(Boolean);
  if (lines.length) card.append(el("p", { class: "setby", text: lines.join(" · ") }));
  if (!s.intact) card.append(el("p", { class: "problem", text: "⚠ Квитанция не цела: " + problemRu(s.problem) }));
  if (!s.what) return card; // прочесть её нельзя
  const list = el("ul", {}, ...(s.changes || []).map(changeRow));
  if (s.more) list.append(el("li", { class: "chg", text: "и ещё изменений: " + num(s.more) + " — в квитанцию они не поместились" }));
  if (s.first) {
    card.append(el("p", { text: "Записано впервые: так было, когда шлюз начал следить за " + (people ? "списком людей" : "правилами") + "." }),
      el("details", {}, el("summary", { text: (people ? "Людей: " : "Правил: ") + num(s.count) }), list));
  } else if (!s.now && s.was) card.append(el("p", { class: "problem", text: "Файл " + (people ? "с людьми" : "с правилами") + " из настроек шлюза убрали: шлюз его больше не читает." }), list);
  else if (n) card.append(list);
  else card.append(el("p", { class: "hint", text: "Текст файла другой, а " + (people ? "люди и права" : "правила") + " те же." }));
  return card;
}

// refreshSettings — вкладка «Правила и люди»: список целиком, он короткий.
async function refreshSettings(full) {
  if (full) state.gen++;
  else if (state.busy) return;
  const gen = state.gen;
  state.busy = true;
  try {
    const st = await api("/api/status");
    if (gen !== state.gen) return;
    const seen = readSoFar(st);
    if (full || seen !== state.receipts) {
      const list = await api("/api/settings");
      if (gen !== state.gen) return;
      state.receipts = seen;
      const sig = JSON.stringify(list);
      if (full || sig !== state.setSig) { // раскрытое смотрящим не закрывается от чужого запроса
        state.setSig = sig;
        $("set-list").replaceChildren(...list.map(settingsCard));
        $("set-empty").hidden = list.length > 0;
      }
    }
    showTabs(st);
    renderStatus(st);
    live(true);
  } catch (e) {
    if (e.message !== "unauthorized") live(false, e);
  } finally {
    if (gen === state.gen) state.busy = false;
  }
}
