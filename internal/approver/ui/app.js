// Страница одобрений: что агент просит выполнить, и решение человека.
// Данные — из API esapprove с личным токеном из этой вкладки; текст агента
// вставляется только как текст (textContent), не как разметка.
//
// Решают по точному тексту: он показан целиком, а то, чего в нём не видно
// глазом (невидимые знаки, перестановка текста, сотни пустых строк, кириллица
// внутри латинского имени), — метками.
"use strict";

const POLL = 3000;
// open — ref открытого запроса, shown — что о нём показано; lost — номер из
// адреса, которого среди видимых запросов нет (сказать об этом один раз).
// first — когда разрешённый запрос показан впервые (outcome). stopped — остановка агентов,
// которая идёт (drawStop).
const state = { rows: [], me: null, open: "", shown: null, lost: "", timer: null, busy: false, sig: "", first: {}, stopped: null };
const $ = (id) => document.getElementById(id);

function token() { return sessionStorage.getItem("esapprove-token") || ""; }

class Failure extends Error { constructor(code, text) { super(text); this.code = code; } }

async function api(path, body) {
  const r = await fetch(path, { method: body ? "POST" : "GET", headers: { Authorization: "Bearer " + token() }, body: body ? JSON.stringify(body) : undefined });
  if (r.status === 401) { showLogin("Токен не подошёл."); throw new Failure(401, "unauthorized"); }
  if (!r.ok) throw new Failure(r.status, (await r.json().catch(() => ({}))).error || r.statusText);
  return r.json();
}

function el(tag, attrs, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (k === "class") e.className = v; else if (k === "text") e.textContent = v; else e.setAttribute(k, v);
  }
  for (const k of kids) if (k != null) e.append(k);
  return e;
}

function button(cls, text, act) {
  const b = el("button", { type: "button", class: cls, text });
  b.addEventListener("click", act);
  return b;
}

const stamp = (s, opts) => new Date(s).toLocaleString("ru-RU", opts || { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit" });
const clock = (s) => stamp(s, { hour: "2-digit", minute: "2-digit" });
const num = (n) => (n || 0).toLocaleString("ru-RU");

function ago(s) {
  const sec = Math.max(0, (Date.now() - new Date(s).getTime()) / 1000);
  if (sec < 60) return "только что";
  if (sec < 3600) return Math.floor(sec / 60) + " мин назад";
  if (sec < 86400) return Math.floor(sec / 3600) + " ч назад";
  return stamp(s);
}

// forms — слово при числе n: 1 строка, 2 строки, 5 строк.
function forms(n, one, few, many) {
  const d = Math.abs(n) % 100, u = d % 10;
  return d > 10 && d < 20 ? many : u === 1 ? one : u >= 2 && u <= 4 ? few : many;
}
const rowsText = (r) => (r.more ? "не меньше " + num(r.rows) + " " + forms(r.rows, "строки", "строк", "строк") : num(r.rows) + " " + forms(r.rows, "строку", "строки", "строк"));
const isUndo = (r) => r.tool === "undo_apply";
// isRecord — изменение одной записи в системе с HTTP API: «было → станет».
const isRecord = (r) => r.kind === "change";
const headline = (r) => isRecord(r) ? "Изменит одну запись" : (isUndo(r) ? "Откатит " : "Изменит ") + rowsText(r);
const limitText = (r) => (r.over > 0 ? "без одобрения — до " + num(r.over) + " " + forms(r.over, "строки", "строк", "строк") : "каждое изменение — с одобрением");
// whoText — кто просит; у вызова из чата программа агента — сам чат.
const whoText = (r, dept) => r.agent + (dept ? " (" + dept + ")" : "") + (r.via ? " · через чат" : r.client ? " · " + r.client : "");

const STATUS = {
  waiting: "ждёт решения", allowed: "разрешено, агент ещё не выполнил", used: "разрешено и выполнено",
  denied: "запрещено", expired: "разрешение прошло", again: "агент спросил заново", late: "никто не решил",
  void: "больше не действует",
};
// OUTCOMES — чем кончилось действие, которое пошло по одобрению.
const OUTCOMES = { committed: "разрешено и выполнено", pending: "разрешено, выполняется", unknown: "разрешено, чем кончилось — неизвестно" };
// movedOn — разрешённое сделано, а в записи после него стояло иное (view.Action.Seen).
const movedOn = (r) => Boolean(r.status === "used" && r.ran && r.ran.outcome === "committed" && r.ran.seen === "other");
const statusText = (r) => (movedOn(r) ? "разрешено, а в записи иное" : r.status === "used" && r.ran ? OUTCOMES[r.ran.outcome] || "разрешено, исход: " + r.ran.outcome : STATUS[r.status] || r.status);

// --- текст, как он есть ---

// ODD — то, чего глазом не видно или что прячет остальное: ряд пустых строк,
// ряд пробелов, управляющие и невидимые знаки, перестановка текста, особые
// пробелы.
const ODD = /(?:[ \t]*\r?\n){7,}|[ \t]{60,}|(?![\n\t ]|\r\n)[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Zs}\p{Co}\p{Default_Ignorable_Code_Point}\u2800]/gu;
const WORD = /[\p{L}\p{M}\p{N}_]+/gu;
const LATIN = /\p{Script=Latin}/u, ALIKE = /[\p{Script=Cyrillic}\p{Script=Greek}]/u;

// reveal кладёт text в parent с метками на месте невидимого; отдаёт, что
// нашлось: odd — невидимых знаков, mixed — слов из двух алфавитов.
function reveal(parent, text) {
  const found = { odd: 0, mixed: 0 };
  const plain = (s) => {
    let at = 0;
    for (const m of s.matchAll(WORD)) {
      if (!LATIN.test(m[0]) || !ALIKE.test(m[0])) continue;
      parent.append(s.slice(at, m.index), el("mark", { class: "mixed", title: "в этом слове буквы двух алфавитов", text: m[0] }));
      at = m.index + m[0].length;
      found.mixed++;
    }
    parent.append(s.slice(at));
  };
  let at = 0;
  for (const m of text.matchAll(ODD)) {
    plain(text.slice(at, m.index));
    at = m.index + m[0].length;
    const lines = (m[0].match(/\n/g) || []).length;
    if (lines > 0) {
      parent.append("\n", el("mark", { class: "odd", text: num(lines - 1) + " " + forms(lines - 1, "пустая строка", "пустые строки", "пустых строк") }), "\n");
    } else if (m[0].length >= 60) {
      parent.append(el("mark", { class: "odd", text: num(m[0].length) + " " + forms(m[0].length, "пробел", "пробела", "пробелов") }));
    } else {
      parent.append(el("mark", { class: "odd", title: "невидимый знак", text: "U+" + m[0].codePointAt(0).toString(16).toUpperCase().padStart(4, "0") }));
      found.odd++;
    }
  }
  plain(text.slice(at));
  return found;
}

// pretty — операции 1С по строкам; числа и порядок ключей — как в квитанции:
// JSON.parse округлил бы большие числа, поэтому переносы ставятся в самом тексте.
function pretty(ops) {
  let out = "", depth = 0, quoted = false;
  for (let i = 0; i < ops.length; i++) {
    const c = ops[i];
    if (quoted) {
      out += c;
      if (c === "\\") out += ops[++i] || ""; else if (c === '"') quoted = false;
      continue;
    }
    if (c === '"') { quoted = true; out += c; continue; }
    if (c === "{" || c === "[") {
      const close = c === "{" ? "}" : "]";
      if (ops[i + 1] === close) { out += c + close; i++; continue; }
      out += c + "\n" + "  ".repeat(++depth);
    } else if (c === "}" || c === "]") out += "\n" + "  ".repeat(depth = Math.max(0, depth - 1)) + c;
    else if (c === ",") out += ",\n" + "  ".repeat(depth);
    else if (c === ":") out += ": ";
    else out += c;
  }
  // \u003c и подобное пишет квитанция: знак показывается сам, если он видимый.
  return out.replace(/(?<!\\)((?:\\\\)*)\\u([0-9a-f]{4})/gi, (all, before, hex) => {
    const ch = String.fromCharCode(parseInt(hex, 16));
    return /[<>&]/.test(ch) ? before + ch : all;
  });
}

// --- список ---

// plainly — текст агента в элементе tag: невидимое — метками, и здесь, а не
// только в открытом запросе.
function plainly(tag, cls, text) {
  const e = el(tag, cls ? { class: cls } : null);
  reveal(e, text);
  return e;
}

function card(r) {
  const c = el("article", { class: "ask" + (r.mine ? " mine" : "") });
  c.append(el("div", { class: "top" }, plainly("span", "who", whoText(r)), el("small", { text: ago(r.time), title: stamp(r.time) })));
  c.append(el("div", null, el("span", { class: "rows-n", text: headline(r) }), " ", el("small", { text: "· " + r.source + " · " + limitText(r) })));
  if (r.reason) c.append(plainly("div", "reason", "«" + r.reason + "»"));
  c.append(plainly("div", "preview", isUndo(r) ? "откат действия " + r.undoes : r.what));
  if (r.status === "expired") c.append(el("small", { text: "Уже разрешали: " + r.by + ", " + stamp(r.at) + ". Агент за " + state.me.valid_minutes + " минут не повторил вызов." }));
  if (r.mine) c.append(el("small", { text: "Это изменение вашего агента: решить должен другой человек." }));
  const go = button(r.mine ? "" : "main", r.mine ? "Посмотреть" : "Посмотреть и решить", () => openRequest(r.ref));
  c.append(el("div", null, go));
  return c;
}

function row(r) {
  const b = button("row", "", () => openRequest(r.ref));
  b.append(el("span", { class: "muted", text: stamp(r.time) }),
    plainly("span", "what", whoText(r) + " — " + headline(r).toLowerCase() + ", " + r.source + (r.by ? " · " + r.by : "")),
    el("span", { class: "badge " + (movedOn(r) ? "moved" : r.status), text: statusText(r) }));
  return b;
}

// undecided — человеку есть что решать: ждёт или прежнее разрешение прошло.
const undecided = (r) => r.status === "waiting" || r.status === "expired";

// draw перерисовывает список, только когда он другой: иначе каждые 3 с
// пропадало бы выделение и прыгал фокус.
function draw() {
  const sig = JSON.stringify([state.rows, Math.floor(Date.now() / 60000)]);
  if (sig === state.sig) return;
  state.sig = sig;
  // Разрешённое, за чем агент не вернулся, — отдельно: иначе за ним не видно того, о чём ещё не решали.
  const todo = state.rows.filter((r) => r.status === "waiting"), unused = state.rows.filter((r) => r.status === "expired"), rest = state.rows.filter((r) => !undecided(r));
  const waiting = todo.filter((r) => !r.mine).length;
  document.title = (waiting ? "(" + waiting + ") " : "") + "Одобрения — esapprove";
  $("n-waiting").textContent = todo.length || "";
  $("waiting").replaceChildren(...todo.map(card));
  $("nothing").hidden = todo.length > 0;
  $("unused-head").hidden = unused.length === 0;
  $("n-unused").textContent = unused.length || "";
  $("unused").replaceChildren(...unused.map(card));
  $("done-head").hidden = rest.length === 0;
  $("done").replaceChildren(...rest.map(row));
}

async function refresh() {
  if (state.busy) return;
  state.busy = true;
  try {
    const data = await api("api/requests");
    state.rows = data.requests;
    live(true);
    $("problem").hidden = !data.problems;
    $("problem").textContent = data.problems ? "Квитанций с нарушенной подписью или цепочкой: " + num(data.problems) + ". Решать по таким нельзя; покажите это администратору." : "";
    $("restored").hidden = !data.restored;
    $("restored").textContent = data.restored ? "Сервер поднят из копии, снятой " + stamp(data.restored.copied) + ". Запросов и решений между ней и поломкой эта страница не знает: прежний сервер мог успеть их выполнить. Если агентов после копии остановили, остановите их снова." : "";
    drawStop(data.stopped || null);
    draw();
    followOpen();
  } catch (e) {
    if (e.code !== 401) live(false);
  } finally { state.busy = false; }
}

function live(ok) {
  $("live").hidden = false;
  $("live").className = "live" + (ok ? "" : " off");
  $("live-text").textContent = ok ? "обновляется" : "нет связи с сервером";
}

// followOpen — открытый запрос решили без нас (или агент им воспользовался):
// показать, что стало. Адрес с номером (из тревоги или от агента) — открыть.
function followOpen() {
  const at = state.shown && state.rows.find((r) => r.ref === state.shown.ref);
  if (at && at.status !== state.shown.status) openRequest(at.ref);
  const id = decodeURIComponent(location.hash.slice(1));
  if (id && !state.open) {
    const r = state.rows.find((x) => x.id === id);
    if (r) openRequest(r.ref); else if (state.lost !== id) { state.lost = id; lostRequest(id); }
  }
}

function lostRequest(id) {
  show(el("div", { class: "content" }, el("h2", { id: "d-title", text: "Запрос не найден" }),
    el("p", { text: "Среди запросов, которые вам видны, нет номера " + id + ". Возможно, его агент не из ваших отделов — спросите администратора." })));
}

// --- запрос ---

function show(...nodes) {
  $("detail-body").replaceChildren(...nodes.filter(Boolean));
  $("detail").hidden = false;
}

function closeRequest() {
  $("detail").hidden = true;
  $("detail-body").replaceChildren();
  state.open = ""; state.shown = null; state.lost = "";
  if (location.hash) history.replaceState(null, "", location.pathname);
}

async function openRequest(ref, said) {
  state.open = ref;
  let d;
  try { d = await api("api/requests/" + encodeURIComponent(ref)); } catch (e) {
    if (e.code === 401) return;
    show(el("div", { class: "content" }, el("h2", { id: "d-title", text: "Запрос не открылся" }), el("p", { text: failureText(e) })));
    return;
  }
  if (state.open !== ref) return; // пока он шёл, открыли другой или закрыли
  const comment = $("comment") ? $("comment").value : "";
  state.shown = d;
  history.replaceState(null, "", "#" + d.id);
  show(content(d, said), decision(d));
  if ($("comment")) $("comment").value = comment;
  document.querySelector(".detail .card").scrollTop = 0;
  untilRead();
}

function content(d, said) {
  const c = el("div", { class: "content" });
  c.append(el("h2", { id: "d-title", text: headline(d) }), el("span", { class: "badge " + (movedOn(d) ? "moved" : d.status), text: statusText(d) }));
  if (said) c.append(el("div", { class: "box bad", text: said }));
  const dl = el("dl");
  const put = (k, v) => { if (v) dl.append(el("dt", { text: k }), plainly("dd", "", v)); };
  put("Кто просит", whoText(d, d.department));
  put("Отвечает за агента", d.owner);
  put("Через", d.via ? "чат: сотрудника назвала служба " + d.via : "");
  put("Где", d.source);
  if (isRecord(d)) put("Чем", d.tool);
  put("Когда", stamp(d.time));
  put("Правило", limitText(d));
  put("Зачем, словами агента", d.reason);
  put("Номер", d.id);
  c.append(dl);
  if (d.problem) {
    c.append(el("div", { class: "box bad" }, el("p", { text: "Показать запрос целиком нельзя, и решать по нему тоже: " + d.problem }), el("p", { text: "Покажите это администратору." })));
    return c;
  }
  if (d.earlier && (undecided(d) || d.status === "allowed")) c.append(earlier(d));
  c.append(el("h3", { text: d.kind === "ops" ? "Операции 1С" : isUndo(d) ? "Что вернётся" : isRecord(d) ? "Что изменится" : "Что выполнится" }));
  const found = { odd: 0, mixed: 0 };
  const put2 = (parent, text) => { const f = reveal(parent, text); found.odd += f.odd; found.mixed += f.mixed; };
  const box = el("div");
  d.parts.forEach((p, i) => {
    const pre = el("pre");
    put2(pre, d.kind === "ops" ? pretty(p) : p);
    box.append(el("div", { class: "part" }, d.parts.length > 1 ? el("small", { text: "Команда " + (i + 1) + " из " + d.parts.length }) : null, pre));
  });
  if (d.change) box.append(record(d.change, put2));
  if (isUndo(d)) {
    box.append(el("p", { text: "Строки, которые изменило действие " + d.undoes + ", получат прежние значения." }));
    if (d.undone) {
      const pre = el("pre");
      put2(pre, d.undone.what);
      box.append(el("div", { class: "part" }, el("small", { text: d.undone.agent + ", " + stamp(d.undone.time) + ", изменено строк: " + num(d.undone.rows) }), pre));
    }
  }
  if (found.odd) c.append(el("div", { class: "box bad", text: "В тексте есть невидимые знаки: они показаны красными метками. Если не ясно, зачем они там, — запретите." }));
  if (found.mixed) c.append(el("div", { class: "box warn", text: "Есть слова из букв двух алфавитов (подчёркнуты): " + (isRecord(d) ? "такое слово выглядит знакомым, а для системы оно другое." : "такое имя выглядит знакомым, а таблица за ним может быть другая.") }));
  c.append(box);
  if (undecided(d)) {
    c.append(el("p", { class: "muted", text: isRecord(d) ? "Прежние значения сервер прочитал в системе, когда остановил агента: " + (d.earlier ? "по этому запросу" : "туда") + " ещё ничего не отправлено. Если запись до повтора поправят, агент спросит снова. Отменить отправленное сервер не сможет."
      : (d.more ? "1С считает строки только до предела, поэтому известно лишь «не меньше». " : "Агент уже пробовал: база посчитала строки и всё откатила. ") +
      "Сейчас ничего не изменено." + (d.more ? "" : " Если к повтору строк станет больше, агент спросит снова.") }));
  }
  const next = outcome(d);
  if (next) c.append(next);
  return c;
}

// earlier — такое же изменение этого агента уже ушло: решают о повторе.
function earlier(d) {
  const e = d.earlier;
  if (e.outcome === "lost") {
    return el("div", { class: "box bad", text: "О том же агент просил " + stamp(e.time) + " (действие " + e.id + (e.by ? ", разрешение — " + e.by : "") + "). С тех пор сервер подняли из копии, и выполнил ли агент это до поломки, здесь не видно. " +
      "Прежде чем разрешать, посмотрите " + (isRecord(d) ? "запись в системе." : "в базе.") });
  }
  const first = "Это повтор: такое же изменение этого агента уже " + (e.outcome === "committed" ? "выполнено " : "отправлено ") + stamp(e.time) + " (действие " + e.id + (e.by ? ", разрешение — " + e.by : "") + "). ";
  return el("div", { class: "box " + (e.outcome === "committed" ? "warn" : "bad"), text: first + (e.outcome === "committed" ? "Разрешите — оно выполнится ещё раз." :
    (e.outcome === "pending" ? "Исхода ещё нет: дождитесь его. " : "Чем оно кончилось, неизвестно, и оно могло пройти. ") + "Прежде чем разрешать, посмотрите " + (isRecord(d) ? "запись в системе." : "в базе.")) });
}

// record — изменение записи: где она, чем названа, и каждое поле — что стоит и
// что станет. put — вставить текст с метками невидимого.
function record(ch, put) {
  const cell = (cls, v) => {
    const td = el("td", { class: cls });
    if (v === null || v === "") td.append(el("span", { class: "none", text: "пусто" })); else put(td, v);
    return td;
  };
  const name = el("p", { class: "rec" });
  put(name, ch.system + (ch.record ? ": " + ch.record : ""));
  const body = el("tbody");
  for (const f of ch.fields) {
    const th = el("th", { scope: "row" });
    put(th, f.name);
    body.append(el("tr", null, th, cell("was", f.before), cell("will", f.after)));
  }
  return el("div", null, name, el("table", { class: "record" },
    el("thead", null, el("tr", null, el("th", { scope: "col", text: "Поле" }), el("th", { scope: "col", text: "Было" }), el("th", { scope: "col", text: "Станет" }))), body));
}

// SOON — агент, чей вызов ждёт решения, узнаёт о нём за секунду и выполняет
// изменение сам; за столько страница это увидит. Не увидела — он не ждал, и
// решение ему надо передать.
const SOON = 15000;

// expected — ещё рано говорить, что агент решения не ждал. Часы человека могут
// отставать, поэтому считается и время от первого показа.
function expected(d) {
  const first = state.first[d.ref] ??= performance.now();
  const left = Math.min(SOON - (Date.now() - new Date(d.at).getTime()), SOON - (performance.now() - first));
  if (left > 0) setTimeout(() => { if (state.shown && state.shown.ref === d.ref && state.shown.status === "allowed") openRequest(d.ref); }, left + 100);
  return left > 0;
}

// outcome — что решено и что делать дальше.
function outcome(d) {
  const box = (cls, ...lines) => el("div", { class: "box " + cls }, ...lines.map((l) => (typeof l === "string" ? el("p", { text: l }) : l)));
  const words = d.comment ? ["Слова агенту: «" + d.comment + "»"] : [];
  switch (d.status) {
  case "allowed": {
    const say = "Одобрено. Повтори вызов " + d.tool + " с теми же аргументами и \"approval\": \"" + d.id + "\".";
    const copy = button("", "Скопировать", async () => { try { await navigator.clipboard.writeText(say); copy.textContent = "Скопировано"; } catch { copy.textContent = "Не вышло"; } });
    const until = "Разрешено до " + clock(d.until) + ", решение — " + d.by + ". Годится на один раз.";
    if (expected(d)) return box("ok", until, "Агент, который ждёт решения, выполнит изменение сам за несколько секунд.");
    return box("ok", until, el("p", { text: "Агент решения не дождался и сам о нём не узнает. Передайте это тому, кто с ним работает, — пусть вставит агенту:" }),
      el("div", { class: "say" }, el("code", { text: say }), copy));
  }
  case "used":
    if (movedOn(d)) {
      return box("warn", "Разрешение — " + d.by + ", " + stamp(d.at) + ". Система сказала, что изменение сделано: " + d.ran.id + ", " + stamp(d.ran.time) + ". Но в записи после него стояло не то, что вы разрешили: её дальше двинул робот или человек, или система не дала изменить поле. Посмотрите запись.");
    }
    return box("ok", "Разрешение — " + d.by + ", " + stamp(d.at) + ". " + (d.ran && d.ran.outcome === "committed" ? "Действие выполнено: " + d.ran.id + ", " + stamp(d.ran.time) + "." :
      d.ran && d.ran.outcome === "pending" ? "Агент повторил вызов, исхода ещё нет: действие " + d.ran.id + "." : "Чем кончилось действие " + (d.ran ? d.ran.id : "") + ", неизвестно: проверьте " + (isRecord(d) ? "запись в системе." : "в базе.")));
  case "denied": return box("bad", "Запретил(а) " + d.by + ", " + stamp(d.at) + ". Агент это действие не выполнит.", ...words);
  case "expired": return box("warn", d.by + " разрешал(а) в " + clock(d.at) + ", но агент за " + state.me.valid_minutes + " минут не повторил вызов. Можно разрешить снова.");
  case "again": return box("plain", (d.by ? d.by + " разрешал(а) " + stamp(d.at) + ", но агент не успел повторить вызов. " : "") + "Агент спросил о том же заново: решать — о новом запросе.");
  case "void": return box("plain", (d.by ? d.by + " разрешал(а) " + stamp(d.at) + ". " : "") + "С тех пор сервер подняли из копии, и этот запрос он забыл: разрешение по нему уже не сработает. Если изменение ещё нужно, агент спросит заново. " +
    "Выполнил ли он его до поломки, здесь не видно: посмотрите " + (isRecord(d) ? "запись в системе." : "в базе."));
  case "late": return box("plain", "За " + state.me.wait_hours + " " + forms(state.me.wait_hours, "час", "часа", "часов") + " никто не решил. Если изменение ещё нужно, агент спросит заново.");
  }
  return null;
}

function decision(d) {
  if (d.problem || !undecided(d) && d.status !== "allowed") return null;
  if (d.mine) return el("div", { class: "decide" }, el("div", { class: "box warn", text: "Это изменение вашего агента. Себе одобрение не дают — решить должен другой человек." }));
  const bar = el("div", { class: "decide" });
  const buttons = el("div", { class: "buttons" });
  const decide = async (allow) => {
    for (const b of buttons.children) b.disabled = true;
    try {
      await api("api/requests/" + encodeURIComponent(d.ref), { allow, sum: d.sum, comment: $("comment").value });
      $("comment").value = "";
      await openRequest(d.ref);
      refresh();
    } catch (e) {
      if (e.code !== 401) await openRequest(d.ref, failureText(e));
    }
  };
  const comment = el("textarea", { id: "comment", rows: "1", maxlength: String(Math.floor(state.me.max_comment / 2)) });
  bar.append(el("label", { for: "comment", text: "Слова агенту (необязательно): почему нельзя или что сделать сначала" }), comment);
  if (d.status === "allowed") buttons.append(button("deny", "Отозвать разрешение", () => decide(false)));
  else buttons.append(button("allow", "Разрешить", () => decide(true)), button("deny", "Запретить", () => decide(false)));
  bar.append(buttons);
  return bar;
}

// untilRead — текст длиннее экрана: «Разрешить» нажимается, когда его
// долистали до конца. Иначе решали бы по его началу.
function untilRead() {
  const allow = document.querySelector(".decide .allow");
  const card = document.querySelector(".detail .card");
  if (!allow) return;
  const atEnd = () => card.scrollTop + card.clientHeight >= card.scrollHeight - 4;
  if (atEnd()) return;
  const note = el("small", { class: "muted", text: "Текст длиннее экрана: «Разрешить» станет доступно, когда долистаете до конца." });
  allow.disabled = true;
  allow.closest(".decide").append(note);
  const check = () => {
    if (allow.isConnected && !atEnd()) return;
    allow.disabled = false;
    note.remove();
    card.removeEventListener("scroll", check);
    window.removeEventListener("resize", check);
  };
  card.addEventListener("scroll", check);
  window.addEventListener("resize", check); // окно стало больше — листать уже нечего
}

// --- остановка агентов (DECISIONS, п. 164) ---

const serversText = () => (state.me.servers || []).join(", ");

// drawStop — агенты остановлены: кем, когда и почему. Перерисовывается, только когда другое:
// иначе каждые 3 с из-под пальца уходила бы кнопка.
function drawStop(h) {
  if (JSON.stringify(h) === JSON.stringify(state.stopped) && $("stop").hidden === Boolean(h)) return;
  state.stopped = h;
  $("stop").hidden = Boolean(h);
  $("stopped").hidden = !h;
  if (!h) return;
  $("stopped").replaceChildren(...[
    el("p", null, el("b", { text: "Агенты остановлены" }), " · " + h.by + ", " + stamp(h.at)),
    h.comment ? plainly("p", "", "Почему: «" + h.comment + "»") : null,
    el("p", { text: "Ни один агент ничего не читает и не меняет здесь: " + serversText() + ". Разрешённое раньше тоже не выполнится." }),
    h.resume ? button("main", "Пустить агентов снова", () => askStop(false)) : el("p", { text: "Пустить их снова может " + h.by + " или тот, кто видит все отделы." }),
  ].filter(Boolean));
}

// askStop — спросить ещё раз и, если человек хочет, почему.
function askStop(stop, said) {
  state.open = "stop"; // запрос из адреса (followOpen) сюда не лезет
  state.shown = null;
  if (location.hash) history.replaceState(null, "", location.pathname);
  const h = state.stopped;
  const c = el("div", { class: "content" }, el("h2", { id: "d-title", text: stop ? "Остановить всех агентов?" : "Пустить агентов снова?" }));
  if (said) c.append(el("div", { class: "box bad", text: said }));
  if (stop) {
    c.append(el("p", { text: "Пока их не пустят снова, ни один агент ничего не прочтёт и не изменит здесь: " + serversText() + ". Изменение, которое идёт прямо сейчас, отменится, если его ещё можно отменить." }),
      el("p", { class: "muted", text: "Модели и чат отвечать продолжат, только без этих систем. Остановка записывается с вашим именем, и её видят все, кто решает на этой странице." }));
  } else {
    if (h) c.append(plainly("p", "", "Остановил(а) " + h.by + ", " + stamp(h.at) + (h.comment ? ": «" + h.comment + "»" : "") + "."));
    c.append(el("p", { text: "Агенты снова будут работать по правилам и своим пределам." }));
  }
  const why = el("textarea", { id: "why", rows: "2", maxlength: String(Math.floor(state.me.max_comment / 2)) });
  const buttons = el("div", { class: "buttons" });
  const act = async () => {
    for (const b of buttons.children) b.disabled = true;
    try {
      await api("api/stop", { stop, comment: why.value });
      closeRequest();
      await refresh();
    } catch (e) {
      if (e.code === 401) return;
      await refresh();
      askStop(stop, stopFailure(e));
      $("why").value = why.value;
    }
  };
  buttons.append(button(stop ? "halt" : "allow", stop ? "Остановить" : "Пустить", act), button("", "Не сейчас", closeRequest));
  show(c, el("div", { class: "decide" },
    el("label", { for: "why", text: stop ? "Почему (необязательно): это прочтут агенты и все, кто здесь решает" : "Что выяснили или исправили (необязательно)" }), why, buttons));
  buttons.firstChild.focus();
}

function stopFailure(e) {
  switch (e.code) {
  case 403: return "Агентов остановил другой человек: пустить их может он или тот, кто видит все отделы.";
  case 409: return state.stopped ? "Агенты уже остановлены: " + state.stopped.by + ", " + stamp(state.stopped.at) + "." : "Агенты уже работают.";
  case 503: return "Не записано, и ничего не изменилось. Причина — в журнале esapprove.";
  }
  return "Не вышло: " + e.message;
}

function failureText(e) {
  switch (e.code) {
  case 403: return "Это изменение вашего агента: решить должен другой человек.";
  case 404: return "Такого запроса среди видимых вам нет.";
  case 409: return "Решение не записано: пока вы читали, запрос изменился. Он открыт заново.";
  case 503: return "Решение не записано: сервер не смог его сохранить. Причина — в журнале esapprove.";
  }
  return "Не вышло: " + e.message;
}

// --- вход ---

function showLogin(error) {
  clearInterval(state.timer); state.timer = null;
  sessionStorage.removeItem("esapprove-token");
  $("stop").hidden = true;
  $("login").hidden = false; $("app").hidden = true; $("detail").hidden = true; $("live").hidden = true; $("me").hidden = true;
  $("login-error").hidden = !error; $("login-error").textContent = error || "";
  $("token").value = ""; $("token").focus();
}

async function start() {
  if (!token()) { showLogin(""); return; }
  try { state.me = await api("api/me"); } catch (e) {
    if (e.code === 403) showLogin("Это токен агента или службы. Решает только человек."); else if (e.code !== 401) { live(false); setTimeout(start, POLL); }
    return;
  }
  $("login").hidden = true; $("app").hidden = false; $("me").hidden = false;
  $("me").textContent = "Решения — от имени: " + state.me.name;
  state.sig = "";
  $("stop").hidden = false;
  await refresh();
  if (!state.timer) state.timer = setInterval(refresh, POLL);
}

$("login-form").addEventListener("submit", (e) => { e.preventDefault(); sessionStorage.setItem("esapprove-token", $("token").value.trim()); start(); });
$("stop").addEventListener("click", () => askStop(true));
$("close").addEventListener("click", closeRequest);
$("detail").addEventListener("click", (e) => { if (e.target === $("detail")) closeRequest(); });
document.addEventListener("keydown", (e) => { if (e.key === "Escape" && !$("detail").hidden) closeRequest(); });
window.addEventListener("hashchange", () => { state.open = ""; state.lost = ""; followOpen(); });
start();
