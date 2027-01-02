// Страница руководителя: запросы сотрудников к ИИ по квитанциям шлюза.
// Данные — из API esview с токеном из этой вкладки; текст запросов и
// ответов вставляется только как текст (textContent), не как разметка.
//
// Видно, куда ушёл каждый запрос — в облако или к локальной модели — и
// почему. Сводка сверху — это и отбор: нажатая причина («ИИН 9») оставляет в
// списке её запросы, а карточка запроса говорит, что именно нашлось. Список
// живой: раз в 3 с новое встаёт сверху и подсвечивается.
"use strict";

const POLL = 3000;
const PAGE = 100;
const state = {
  user: "", route: "", why: "", dept: "", // отбор: сотрудник, маршрут, причина, отдел
  me: null, // кто смотрит и какие отделы ему видны (/api/me)
  rows: [], trs: new Map(), more: false,
  timer: null, busy: false, gen: 0, // gen — номер отбора: ответ на прежний не применяется
  receipts: "", counts: null, users: [], usersAt: 0, trail: [], since: "",
  tasks: 0, open: new Set(), steps: new Map(), // задачи списка: сколько их, какие раскрыты, сколько шагов было у каждой
  tab: "requests", // вкладка: requests — запросы к моделям, tickets — задачи, actions — действия в базах
  acts: { rows: [], known: null, sig: "", more: false, source: "", outcome: "" },
  session: null, // отбор одного сеанса: { user, session }
  ticket: "", // открытая страница задачи; back — отбор, с которым её открыли
  back: null,
  tix: { any: false, sig: "", at: 0 }, // есть ли в квитанциях задачи; что нарисовано и когда спрошено
};
const $ = (id) => document.getElementById(id);

// Виды находок проверки личного (llmgate) и причины без проверки: короткое
// имя — для меток, полное — для карточки.
const KINDS = {
  secret: ["ключ", "ключ или пароль"],
  iin: ["ИИН", "ИИН"],
  card: ["карта", "номер карты"],
  iban: ["IBAN", "IBAN"],
  phone: ["телефон", "номер телефона"],
  doc: ["паспорт", "номер паспорта"],
  email: ["почта", "адрес почты"],
  marker: ["гриф", "гриф («конфиденциально», «коммерческая тайна»…)"],
  term: ["слово компании", "слово из списка компании"],
  listed: ["из списка компании", "имя или номер из списков компании (клиент, договор…)"],
  template: ["шаблон компании", "текст шаблона компании (ТКП, прайс…)"],
  attachment: ["вложение", "вложение (картинка или файл)"],
  compressed: ["сжатый запрос", "запрос сжат"],
  unreadable: ["нечитаемый запрос", "запрос не читается"],
  sticky: ["тот же разговор", "разговор уже у локальной модели"],
  private: ["личное", "личное"],
  route: ["свой сервер", "модель на своём сервере"],
  task: ["служебный запрос чата", "служебный запрос чата (заголовок, метки, продолжения)"],
  down: ["облако не отвечало", "облако не отвечало"],
};
// own — значение словаря по ключу из квитанции: только своё. У объекта есть
// и чужие — «constructor», «toString», — и слово из квитанции, совпавшее с
// таким, давало функцию вместо перевода: строка действий с исходом
// «constructor» роняла отрисовку всей вкладки (P-716).
const own = (dict, key) => (typeof key === "string" && Object.prototype.hasOwnProperty.call(dict, key) ? dict[key] : undefined);
const kindShort = (k) => (own(KINDS, k) || [k])[0];
const kindLong = (k) => (own(KINDS, k) || [k, k])[1];
const NOREAD = ["compressed", "unreadable"]; // не находки: шлюз не прочёл тело

function token() { return sessionStorage.getItem("esview-token") || ""; }

async function api(path) {
  const r = await fetch(path, { headers: { Authorization: "Bearer " + token() } });
  if (r.status === 401) { showLogin("Токен не подошёл."); throw new Error("unauthorized"); }
  if (!r.ok) throw new Error((await r.json().catch(() => ({}))).error || r.statusText);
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

function when(s) {
  if (!s || s.startsWith("0001")) return "—";
  const d = new Date(s);
  return d.toLocaleString("ru-RU", { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

function ago(s) {
  if (!s || s.startsWith("0001")) return "—";
  const sec = Math.max(0, (Date.now() - new Date(s).getTime()) / 1000);
  if (sec < 60) return "только что";
  if (sec < 3600) return Math.floor(sec / 60) + " мин назад";
  if (sec < 86400) return Math.floor(sec / 3600) + " ч назад";
  return Math.floor(sec / 86400) + " дн назад";
}

function num(n) { return (n || 0).toLocaleString("ru-RU"); }

// Куда ушёл запрос (route с сервера): local, cloud или "" — квитанции
// запроса нет. reasons — почему к локальной модели.
// routeOf — куда ушёл запрос: local, cloud, refused — никуда, правила шлюза
// его не пустили (п. 106), или "" — квитанции запроса нет.
const routeOf = (e) => (e.error === "refused" || e.withheld || (e.policy && e.policy.refused) ? "refused" : e.route || "");
// ruleText — что решили правила шлюза о пропущенном запросе: «правило 1,
// 12-й из 50 за сутки»; "" — шлюз без правил. Шаг задания из чата в счёт не идёт
// (п. 157).
function ruleText(d) {
  const p = d.policy;
  if (!p || !p.rule) return "";
  const spent = p.tokens_limit ? "; токенов за сутки было " + num(p.tokens || 0) + " из " + num(p.tokens_limit) : "";
  if (p.uncounted) return "правило " + p.rule + ", шаг задания: в счёт " + p.limit + " за сутки не идёт" + spent;
  return "правило " + p.rule + (p.limit ? (p.count ? ", " + p.count + "-й из " + p.limit + " за сутки" : ", предел " + p.limit + " в сутки") : "") + spent;
}
// refusalText — почему шлюз не пустил запрос: правила или личное, которому некуда идти
// (п. 163).
function refusalText(d) {
  if (d.withheld) return "Шлюз не отправил запрос: в разговоре есть то, что не уходит в облако и чего не закрыть меткой, а своей модели у этого маршрута нет. " + d.user + " видит в чате, что мешает.";
  const p = d.policy || {};
  const where = d.gate_route ? " на маршруте " + d.gate_route : "";
  if (p.refused === "limit") return "Шлюз не отправил запрос: " + d.user + " уже отправил за сутки столько запросов" + where + ", сколько позволяет правило " + p.rule + " (" + p.limit + "). Счёт начнётся заново в полночь по часам шлюза.";
  if (p.refused === "tokens") return "Шлюз не отправил запрос: модель уже прочла и написала для " + d.user + " за сутки " + num(p.tokens) + " токенов" + where + ", а правило " + p.rule + " позволяет " + num(p.tokens_limit) + ". Счёт начнётся заново в полночь по часам шлюза.";
  if (p.refused === "no-rule") return "Шлюз не отправил запрос: ни одно правило не позволяет " + d.user + where + ".";
  if (p.refused === "no-tools") return "Шлюз не отправил вопрос: чат не подключил помощнику ни одной из его систем, и модель ответила бы по памяти. " + d.user + " видит в чате, почему: систему ему не открыли или до неё нет связи.";
  return "Шлюз не отправил запрос: его не пропустили правила.";
}
const reasons = (e) => (e.local ? e.local.split(",") : []);
const reasonsText = (local) => (local || "").split(",").filter(Boolean).map(kindShort).join(", ");
function times(e, kind) {
  const f = (e.found || []).find((x) => x.kind === kind);
  return f && f.n > 1 ? " ×" + f.n : "";
}

// withHidden — текст с плашками на месте меток шлюза [iin], [card]…: в
// квитанции на этом месте стояло то, что проверка личного нашла и заменила.
// Метка «[ИИН-1]» (п. 163) — другое: её вместо значения видело и само облако.
const HIDDEN = /\[(?:(secret|iin|card|iban|phone|doc|email|marker|term|listed|template|attachment)|(?:ИИН|КАРТА|СЧЁТ|ТЕЛЕФОН|ПАСПОРТ|ПОЧТА|СЕКРЕТ|СЛОВО|ИМЯ|НОМЕР|IIN|CARD|ACCOUNT|PHONE|PASSPORT|EMAIL|SECRET|WORD|NAME|NUMBER)-\d{1,6}(?:\.\d{1,4})?)\]/g;
function withHidden(parent, text) {
  let at = 0;
  for (const m of text.matchAll(HIDDEN)) {
    if (m.index > at) parent.append(text.slice(at, m.index));
    parent.append(m[1] ? el("mark", { class: "hide", title: "скрыто шлюзом: " + kindLong(m[1]), text: "скрыто: " + kindShort(m[1]) })
      : el("mark", { class: "label", title: "метка: так шлюз назвал личное, которого облако не видело", text: m[0] }));
    at = m.index + m[0].length;
  }
  if (at < text.length) parent.append(text.slice(at));
  return parent;
}

// commandOf — команда из аргументов вызова инструмента: поле command
// (строка или список, как у оболочки Claude Code и Codex), cmd или
// full_command (так её называет журнал Claude Code: до 22.12 у запросов мимо
// шлюза на месте команды стояло одно «Bash»). Аргументы, которые шлюз или
// список обрезал, — уже не JSON: команда берётся из начала.
function commandOf(args) {
  try {
    const a = JSON.parse(args);
    const c = a && typeof a === "object" ? (a.command ?? a.cmd ?? a.full_command) : undefined;
    if (Array.isArray(c)) return c.join(" ");
    if (typeof c === "string") return c;
    return "";
  } catch (err) {
    const m = /"(?:command|cmd|full_command)"\s*:\s*(\[[^\]]*\]?|"(?:[^"\\]|\\.)*"?)/.exec(args || "");
    if (!m) return "";
    for (const tail of ["", "\"", "\"]", "]"]) {
      try { return [].concat(JSON.parse(m[1] + tail)).join(" "); } catch (e2) { /* обрезано: закрыть иначе */ }
    }
    return m[1].replace(/^[\["]+|["\]]+$/g, "");
  }
}

// targetOf — над чем работал вызов, который не команда оболочки: файл, путь,
// шаблон поиска, адрес (Read, Edit, Grep, WebFetch…), запрос к базе (esmcp:
// sql — PostgreSQL, text — 1С, reason — изменение в 1С). Обрезанные
// аргументы — уже не JSON: тогда пусто.
function targetOf(args) {
  try {
    const a = JSON.parse(args);
    for (const k of ["file_path", "pattern", "path", "url", "query", "sql", "text", "reason"]) {
      if (a && typeof a[k] === "string" && a[k]) return a[k];
    }
  } catch (err) { /* обрезано */ }
  return "";
}

// callOf — вызов инструмента коротко: имя и команда или то, над чем он
// работал. Codex зовёт инструменты программой на JavaScript (exec), правит
// файлы заплаткой (apply_patch): это не JSON, а сам текст, и он и показан —
// одно «exec» не говорило ничего (P-752).
function callOf(c) {
  const args = c.args || "";
  const what = commandOf(args) || targetOf(args) || (/^\s*[{[]/.test(args) ? "" : args.replace(/\s+/g, " ").trim());
  return what ? c.name + ": " + what : c.name;
}

// denied — вызов программа не выполнила: запретил человек, её настройки или
// проверка (у запросов мимо шлюза, п. 131).
const denied = (c) => !!c.verdict && c.verdict.decision === "denied";

// verdictText — кто решил о вызове, словами: «разрешил человек», «без вопроса:
// режим auto». Всё — со слов программы сотрудника; чего она не сказала, того
// нет и здесь.
const MODES = {
  bypassPermissions: "проверка разрешений выключена",
  acceptEdits: "режим «принимать правки»",
  auto: "режим auto",
  plan: "режим плана",
  dontAsk: "режим «не спрашивать»",
};
function verdictText(v) {
  if (!v) return "";
  if (!v.decision) return "решение программы: " + v.said;
  if (v.decision === "denied") {
    if (/(^| )user_abort( |$)/.test(v.said)) return "не выполнено: человек закрыл вопрос, не ответив";
    if (/ (no_verdict|unavailable)$/.test(v.said) || /^timed_out/.test(v.said)) return "не выполнено: проверка программы не ответила";
    return { person: "запретил человек", settings: "запретили настройки программы", reviewer: "запретила проверка программы", hook: "запретил скрипт из настроек (hook)" }[v.by] || "не выполнено";
  }
  if (v.by === "person") return "разрешил человек" + (v.keep === "always" ? " — и впредь без вопроса" : v.keep === "session" ? " — до конца сеанса без вопроса" : "");
  if (v.by === "reviewer") return "без вопроса: проверила сама программа";
  if (v.by === "hook") return "разрешил скрипт из настроек (hook)";
  if (v.by === "settings") return "без вопроса: " + (own(MODES, v.mode) || "по настройкам программы");
  return "разрешено";
}

// APPROVALS, SANDBOXES — как Codex был настроен в начале разговора: когда он
// спрашивает человека и что может без него.
const APPROVALS = {
  "never": "человека не спрашивает",
  "on-request": "спрашивает человека, когда нужно больше прав",
  "on-failure": "спрашивает человека, когда команда не удалась в песочнице",
  "untrusted": "спрашивает человека обо всём, кроме заведомо безвредного",
};
const SANDBOXES = {
  "read-only": "сам может только читать",
  "workspace-write": "сам может писать в папке проекта",
  "danger-full-access": "сам может всё: песочницы нет",
  "external-sandbox": "песочница внешняя",
};

// unbound — программа выполняла команды без вопросов и без песочницы: режим
// bypassPermissions у Claude Code, never вместе с полным доступом у Codex.
const unbound = (e) => (e.tool_calls || []).some((c) => c.verdict && c.verdict.decision === "allowed" && c.verdict.mode === "bypassPermissions")
  || (e.approval === "never" && e.sandbox === "danger-full-access" && (e.tool_calls || []).length > 0);

// callsText — вызовы инструментов запроса. У квитанций до 08.12 аргументов
// нет — только имена.
function callsText(e) {
  if (e.tool_calls && e.tool_calls.length) return e.tool_calls.map(callOf).join("; ");
  return (e.tool_uses || []).join(", ");
}

// ERRORS — что значит ошибка из квитанции: руководителю «overloaded_error»
// ни о чём не говорит (P-693). Ключ — тип ошибки, как его назвал API модели
// (Anthropic: type; OpenAI: type или code) или сам шлюз. Неизвестный тип
// показан как есть.
const ERRORS = {
  "overloaded_error": "модель перегружена",
  "server_is_overloaded": "модель перегружена",
  "slow_down": "модель перегружена",
  "rate_limit_error": "превышен лимит запросов",
  "rate_limit_exceeded": "превышен лимит запросов",
  "insufficient_quota": "закончилась квота",
  "billing_error": "закончилась квота",
  "authentication_error": "вход в модель не принят",
  "invalid_api_key": "вход в модель не принят",
  "permission_error": "модель отказала в доступе",
  "not_found_error": "модель не найдена",
  "model_not_found": "модель не найдена",
  "invalid_request_error": "модель не приняла запрос",
  "request_too_large": "запрос слишком большой",
  "context_length_exceeded": "разговор не помещается в модель",
  "timeout_error": "модель не успела ответить",
  "api_error": "сбой на стороне модели",
  "server_error": "сбой на стороне модели",
  "upstream-unreachable": "модель недоступна",
  "upstream-broke-off": "обрыв связи до ответа",
  "upstream-redirected": "модель отослала на другой адрес",
  "client-gone": "клиент не дождался ответа",
  "no-response": "ответа не было",
  "not-forwarded": "запрос не отправлен",
  "refused": "не пропущен",
};

// errorOf — ошибка запроса словами; "" — ошибки нет. raw — как она записана:
// тип из квитанции и статус HTTP, для подсказки и карточки.
function errorOf(e) {
  if (!e.error && !(e.status >= 400)) return { text: "", raw: "" };
  const raw = [e.error, e.status >= 400 ? "HTTP " + e.status : ""].filter(Boolean).join(", ");
  return { text: own(ERRORS, e.error) || e.error || "ошибка " + e.status, raw };
}

// going — вопрос мимо шлюза ещё идёт: его ответ ложится в журнал, когда вопрос
// кончился (п. 119), а до того «нет ответа» было бы неправдой. Дольше получаса
// молчать нечему: журнал остановили посреди вопроса.
const going = (e) => !e.answered && !!e.seen && !byBrowser(e) && Date.now() - new Date(e.time) < 30 * 60 * 1000;

function outcome(e) {
  if (going(e)) return el("span", { class: "tag", title: "ответ появится здесь, когда программа закончит с этим вопросом", text: "ещё идёт" });
  if (!e.answered) return el("span", { class: "tag", text: "нет ответа" });
  const err = errorOf(e);
  if (err.text) return el("span", { class: "badmark", title: err.raw, text: err.text });
  if (e.answer_unparsed && !e.answer) return el("span", { class: "tag", text: "ответ не разобран" });
  // Оборванный ответ — клиент ушёл, шлюз остановили, связь пропала — с «✓»
  // читался бы как дошедший; что он оборван, говорила только карточка (P-754).
  if (!e.complete) return el("span", { class: "warnmark", text: "ответ оборван" });
  return el("span", { class: "okmark", text: "✓" });
}

// answerOf — текст ответа для карточки. Ответ, который шлюз не разобрал, —
// не пустой ответ модели: в квитанции только его размер и хэш (P-439).
function answerOf(d) {
  if (d.answer_full || d.answer) return d.answer_full || d.answer;
  if (!d.answered) return going(d) ? "вопрос ещё идёт: ответ появится, когда программа закончит" : "ответа нет";
  if (d.answer_unparsed) return "ответ не разобран шлюзом: в квитанции только его размер (" + num(d.answer_bytes) + " байт) и хэш, текста нет";
  return "—";
}

// callsLine — что модель попросила сделать: строка под ответом, во всю его
// ширину. В столбце «Исход» команда в двадцать слов шла столбиком в шесть
// строк, а она — главное, что руководитель ищет глазами.
function callsLine(e) {
  const calls = callsText(e);
  if (!calls) return null;
  const line = el("div", { class: "calls", title: calls });
  if (!(e.tool_calls || []).some(denied)) {
    line.append("→ " + calls);
  } else {
    // Запрещённое — зачёркнуто: в одной строке с выполненным «rm -rf»
    // читался бы как сделанное.
    line.append("→ ");
    e.tool_calls.forEach((c, i) => line.append(i ? "; " : "", denied(c) ? el("s", { class: "denied", title: verdictText(c.verdict), text: callOf(c) }) : callOf(c)));
  }
  const marks = [];
  for (const [by, what] of [["person", "запретил человек"], ["", "запретила программа"]]) {
    const n = (e.tool_calls || []).filter((c) => denied(c) && (c.verdict.by === "person") === (by === "person")).length;
    if (n) marks.push(el("span", { class: "chip denied", text: what + (n > 1 ? " ×" + n : "") }));
  }
  if (unbound(e)) marks.push(el("span", { class: "chip unbound", title: "программа сотрудника выполняла команды, ни о чём не спрашивая и без песочницы", text: "без ограничений" }));
  return marks.length ? el("div", {}, line, el("div", { class: "marks" }, ...marks)) : line;
}

function questionOf(e) {
  if (e.continues) return "[продолжение вопроса: программа ждала дольше, чем шлюз]";
  if (e.seen && e.class === "auxiliary") return "[служебный запрос самой программы] " + e.text;
  if (e.unparsed) return e.encoding ? "сжатое тело (" + e.encoding + "), текст не прочитан" : "тело не разобрано";
  if (e.text) return e.text;
  if (e.tool_results) return "[результаты инструментов: " + e.tool_results + "]";
  return "—";
}

// Почему квитанция не цела — словами страницы (P-478): проверка пишет
// по-английски, для журнала и API. Чего здесь нет — как есть.
const PROBLEMS = [
  [/^the (?:(request|answer)'s )?receipt in the database fails the gateway's signature: it was changed in the database$/,
    (m) => "квитанция " + ({ request: "запроса ", answer: "ответа " }[m[1]] || "") + "в базе не сходится с подписью шлюза — её изменили в базе"],
  [/^the (?:(request|answer)'s )?receipt in the database is not a receipt of the gateway$/,
    (m) => "квитанция " + ({ request: "запроса ", answer: "ответа " }[m[1]] || "") + "в базе — не квитанция шлюза"],
  [/^the row in the database differs from the gateway's receipts \((\w+)\): it was changed in the database$/,
    (m) => "строка в базе расходится с квитанциями шлюза (столбец " + m[1] + ") — её изменили в базе"],
  [/^the receipt signature does not verify with the gateway key/,
    () => "подпись не сходится с ключом: квитанцию изменили или её писал не этот шлюз"],
  [/^the signature is (\w+): the receipt is not the gateway's or was changed$/,
    () => "подпись не сходится: квитанцию писал не шлюз или её изменили"],
  [/^the chain is broken before it: receipts are missing, reordered or replaced$/,
    () => "цепочка разорвана перед ней: квитанций не хватает, их переставили или подменили"],
  [/^prev does not match the previous receipt of this gateway \(seq (\d+)\)/,
    (m) => "не сцеплена с прежней квитанцией шлюза (№ " + m[1] + "): квитанций не хватает, их переставили или подменили"],
  [/^(seq \d+ after seq \d+: )?a copy of an earlier receipt/, () => "копия прежней квитанции или вторая ветка цепочки"],
  [/^a copy of the gateway's last receipt/, () => "копия последней квитанции шлюза"],
  [/^the gateway started a new chain at seq (\d+) after seq (\d+)/,
    (m) => "шлюз начал цепочку заново (№ " + m[1] + " после № " + m[2] + "): квитанции между ними могли пропасть"],
  [/^a line longer than any receipt/, () => "строка длиннее любой квитанции — не квитанция шлюза"],
  [/^not a receipt of the gateway: (.*)$/, (m) => "не квитанция шлюза (" + m[1] + ")"],
];
function problemRu(text) {
  return (text || "").split("; ").map((p) => {
    for (const [re, f] of PROBLEMS) { const m = p.match(re); if (m) return f(m); }
    return p;
  }).join("; ");
}

// Отбор из фильтров страницы; base — без маршрута и причины (для сводки:
// она показывает, из чего выбирать).
// dayStart — начало суток даты из поля (ГГГГ-ММ-ДД) по часам смотрящего,
// через days суток: момент для API. Время в списке показано местное, и «с
// 10.12» значит с местной полуночи; дата как есть резалась бы по UTC, и
// ночные строки уходили бы в чужой день (P-721).
function dayStart(value, days) {
  const [y, m, d] = value.split("-").map(Number);
  const t = new Date(y, m - 1, d + days);
  return isNaN(t) ? value : t.toISOString();
}

// common — отбор, общий для всех вкладок: отдел, сотрудник, даты и слова.
function common(words) {
  const p = new URLSearchParams();
  if (state.dept) p.set("department", state.dept);
  if (state.user) p.set("user", state.user);
  if (words && $("q").value.trim()) p.set("q", $("q").value.trim());
  if ($("from").value) p.set("from", dayStart($("from").value, 0));
  if ($("to").value) p.set("to", dayStart($("to").value, 1));
  return p;
}

function params(base, before) {
  const p = common(true);
  if (state.ticket) p.set("ticket", state.ticket);
  if (state.session) { p.set("session", state.session.session); p.set("user", state.session.user); }
  if (!base && state.route) p.set("route", state.route);
  if (!base && state.why) p.set("why", state.why);
  if (before) p.set("before", before);
  if (!base) p.set("limit", String(PAGE));
  return p.toString();
}

// Строка списка: метка «Облако» или «Локально» с причинами, полоска того же
// цвета слева, плашки на месте скрытого.
function row(e) {
  const route = routeOf(e);
  const badge = route === "local" ? el("span", { class: "badge local", text: "Локально" })
    : route === "cloud" ? el("span", { class: "badge cloud", text: "Облако" })
      : route === "refused" ? el("span", { class: "badge refused", text: "Отказ" })
        : el("span", { class: "badge unknown", text: "неизвестно" });
  if (e.upstream) badge.title = e.upstream;
  const where = el("div", { class: "route" }, badge, modelOf(e) ? el("div", { class: "model", text: modelOf(e) }) : null);
  if (route === "local") {
    const rs = el("div", { class: "reasons" });
    for (const k of reasons(e)) rs.append(el("span", { class: "chip local", text: kindShort(k) + times(e, k) }));
    where.append(rs);
  }
  if (route === "cloud" && e.labelled) {
    const rs = el("div", { class: "reasons" });
    const title = neverLeft(e) ? "закрыто метками; " + errorOf(e).text : "закрыто метками: этого облако не видело";
    for (const x of finds(e)) rs.append(el("span", { class: neverLeft(e) ? "chip" : "chip hid", title, text: kindShort(x.kind) + (x.n > 1 ? " ×" + x.n : "") }));
    where.append(rs);
  } else if (route === "cloud" && finds(e).length) {
    const rs = el("div", { class: "reasons" });
    const title = neverLeft(e) ? "нашлось в запросе; " + errorOf(e).text
      : mayHaveLeft(e) ? "нашлось в запросе; он мог уйти в облако: связь оборвалась до ответа"
      : byBrowser(e) ? "нашлось в том, что сотрудник отправил на сайте ИИ из браузера; запрос ушёл туда мимо шлюза"
      : e.seen ? "нашлось в том, что клиент отправил модели; запрос ушёл в облако мимо шлюза"
        : "нашлось в запросе; своей модели у маршрута нет, и запрос ушёл в облако как есть";
    for (const x of finds(e)) rs.append(el("span", { class: neverLeft(e) ? "chip" : "chip seen", title, text: kindShort(x.kind) + (x.n > 1 ? " ×" + x.n : "") }));
    where.append(rs);
  }
  const tr = el("tr", { class: route, "data-req": e.req },
    el("td", { text: when(e.time) }),
    el("td", {}, el("span", { class: "person", text: e.user }), ownerMark(e), programMark(e), viaMark(e), seenMark(e)),
    el("td", {}, where),
    el("td", {}, ticketMark(e), withHidden(el("div", { class: "clip" }), questionOf(e))),
    el("td", {}, withHidden(el("div", { class: "clip" }), e.answer || ""), callsLine(e)),
    el("td", {}, outcome(e), e.intact ? null : el("div", { class: "badmark", text: "⚠ не цела" })));
  tr.onclick = () => { state.trail = []; showDetail(e.req); };
  tr.addEventListener("animationend", () => tr.classList.remove("fresh", "changed"));
  state.trs.set(e.req, tr);
  return tr;
}

// PROGRAMS — программы, как их знают люди: имя из User-Agent или из журнала
// клиента → название. Чего здесь нет — как назвалось.
// У Codex имя своё у каждой оболочки (codex_cli_rs, codex-tui, codex_vscode…).
const PROGRAMS = { "claude-cli": "Claude Code", "claude-code": "Claude Code" };
const programName = (name) => own(PROGRAMS, name) || (/^codex([ _-]|$)/i.test(name || "") ? "Codex" : name) || "";
const programOf = (e) => programName(e.client);
const programRaw = (e) => [e.client, e.client_version].filter(Boolean).join(" ");

// programMark — чем сделан запрос: «Claude Code · субагент» под сотрудником
// (п. 124). Это слова клиента (User-Agent, X-Claude-Code-Agent-Id), а не
// доказательство: так и сказано в подсказке. У запроса из чата программа —
// сам чат, и о нём говорит viaMark.
function programMark(e) {
  const what = [e.via ? "" : programOf(e), e.agent_id ? "субагент" : ""].filter(Boolean).join(" · ");
  if (solo()) return null; // там программа — вместо сотрудника (seenMark)
  return what ? el("div", { class: "via program", title: "со слов клиента, не доказательство: " + [programRaw(e), e.agent_id ? "субагент " + e.agent_id : ""].filter(Boolean).join(", "), text: what }) : null;
}

// ownerMark — отправитель — агент без человека (ночной скрипт): кто за него
// отвечает по списку сотрудников.
function ownerMark(e) {
  return e.owner ? el("div", { class: "via", title: "за этим агентом никто не сидит: за него отвечает " + e.owner, text: "агент, отвечает " + e.owner }) : null;
}

// ticketMark — номер задачи над вопросом (п. 125). Это слова человека, а не
// учёта задач: так на метке и сказано. Шаг, чей номер назван раньше в сеансе,
// его не повторяет (app.css): он — у вопроса. На странице самой задачи номер
// у каждой строки один, и его нет.
function ticketMark(e) {
  if (!e.ticket || e.ticket.id === state.ticket) return null;
  const named = e.ticket.by === "text";
  return el("div", { class: "ticket" + (named ? "" : " held"), title: ticketNote(e) },
    taskChip(e.ticket.id), el("small", { text: named ? "по тексту запроса" : "раньше в сеансе" }));
}
// taskChip — номер задачи; нажатый открывает её страницу.
function taskChip(id, title) {
  const b = el("button", { type: "button", class: "chip task", title: (title ? title + " · " : "") + "открыть страницу задачи", text: id });
  b.onclick = (ev) => { ev.stopPropagation(); openTask(id); };
  return b;
}
const ticketNote = (e) => (e.ticket.by === "text" ? "номер — из текста этого запроса" : "номер назван раньше в этом сеансе, в тексте запроса") + ": сотрудник мог ошибиться";

// viaMark — подпись «через чат» под сотрудником: его назвала доверенная
// служба (Open WebUI, п. 104), а не личный токен; служба — в подсказке.
function viaMark(e) {
  return e.via ? el("div", { class: "via", title: "сотрудника назвала служба " + e.via, text: "через чат" }) : null;
}

// seenMark — подпись «мимо шлюза»: запрос ушёл в облако сам, шлюз знает о
// нём по телеметрии клиента (режим наблюдения, п. 119); клиент — в подсказке.
// Отправленное на сайте ИИ из браузера (п. 123) — «через браузер».
function seenMark(e) {
  if (byBrowser(e)) return el("div", { class: "via seen", title: "отправлено на сайте " + siteOf(e) + "; шлюз знает о нём по расширению браузера", text: "через браузер" });
  if (solo()) return el("div", { text: progOf(e), title: e.seen });
  return e.seen ? el("div", { class: "via seen", title: "запрос шёл мимо шлюза; шлюз знает о нём по телеметрии клиента " + e.seen, text: "мимо шлюза" }) : null;
}

// solo — журнал одного человека на его машине (esme, п. 135): шлюза и
// начальника в нём нет, и слов о них — тоже. progOf — чем спрашивали.
const solo = () => !!(state.me && state.me.personal);
// ownAgents — агенты со своим токеном, за которых отвечает смотрящий: их запросы он
// видит всегда.
const ownAgents = () => (state.me && state.me.agents) || [];
const progOf = (e) => programName((e.seen || "").split(" ")[0]);

// modelOf — модель: из квитанции запроса, а у вопроса Claude Code мимо шлюза —
// из квитанции ответа.
const modelOf = (e) => e.model || e.seen_model || "";

// byBrowser — запрос отправлен на сайте ИИ из браузера, шлюз знает о нём по
// расширению; siteOf — сайт, extOf — версия расширения.
const byBrowser = (d) => d.seen_by === "browser";
const siteOf = (d) => (d.seen || "").split(" ")[0];
const extOf = (d) => (d.seen || "").split(" ").slice(1).join(" ");
const sizeOf = (n) => (n >= 1 << 20 ? (n / (1 << 20)).toFixed(1) + " МБ" : n >= 1024 ? Math.round(n / 1024) + " КБ" : n + " Б");

// sig — что из строки видно в списке: изменилось (ответ пришёл позже
// запроса, строку поправили в базе) — строка рисуется заново.
const sig = (e) => JSON.stringify([e.answered, e.answer, e.status, e.error, e.intact, e.route, e.local, e.upstream, e.tool_uses, e.tool_calls, e.answer_unparsed, e.complete, e.model, e.text, e.via, e.seen, e.seen_by, e.seen_found, e.calls, e.files, e.approval, e.sandbox, e.continues, e.seen_model, e.exposed, e.labelled, e.restored, e.withheld, e.found, e.client, e.agent_id, e.owner, e.ticket, e.actions]);

function renderAll() {
  const tb = $("rows");
  tb.textContent = "";
  state.trs = new Map();
  for (const e of state.rows) tb.append(row(e));
  after();
}

// merge — первая страница опроса поверх списка: её порядок — порядок
// сервера; новое подсвечено, изменившееся рисуется на месте. Нового больше
// страницы — список заново: иначе между новым и прежним осталась бы дыра.
function merge(first) {
  const have = new Map(state.rows.map((e) => [e.req, e]));
  if (first.length === PAGE && state.rows.length && !first.some((e) => have.has(e.req))) {
    state.rows = first;
    state.more = true;
    renderAll();
    return;
  }
  const tb = $("rows");
  const top = [];
  first.forEach((e, i) => {
    let old = have.get(e.req), tr;
    if (!old) {
      old = e;
      tr = row(e);
      tr.classList.add("fresh");
    } else {
      tr = state.trs.get(e.req);
      if (sig(old) !== sig(e)) {
        Object.assign(old, e);
        const n = row(old);
        n.classList.add("changed");
        tr.replaceWith(n);
        tr = n;
      }
    }
    top.push(old);
    if (tb.children[i] !== tr) tb.insertBefore(tr, tb.children[i] || null);
  });
  const seen = new Set(first.map((e) => e.req));
  state.rows = top.concat(state.rows.filter((e) => !seen.has(e.req)));
  after();
}

// Задача здесь — вопрос человека и шаги агента за ним (не задача учёта: у той
// номер, ticket). Агент на один вопрос шлёт
// модели десятки запросов: каждый вызов инструмента — новый запрос, где
// «вопрос» — результат прошлого вызова; у подчинённых агентов, сжатия истории
// и служебных запросов клиента (заголовок разговора) текст пишет не человек.
// В списке всё это — шаги: они свёрнуты под строкой вопроса, а она говорит,
// сколько их, какие инструменты и команды просила модель и чем кончилось.
// Список при этом тот же (state.rows и строки таблицы): шаги прячутся
// атрибутом hidden, и опрос (merge) о задачах не знает.
//
// Шаг — запрос не основного класса (класс называет клиент: Claude Code с
// CLAUDE_CODE_GATEWAY_HINT_HEADERS) или запрос без текста человека, с одними
// результатами инструментов, или продолжение вопроса мимо шлюза (continues).
// Задачи одного сеанса идут друг за другом; у
// клиента без сеанса шаг — продолжение прошлого запроса того же сотрудника,
// если между ними не больше четверти часа.
//
// Текст рядом с результатами инструментов пишет не только человек: Claude
// Code 2.1.340 кладёт «Tool loaded.» после своего ToolSearch, и задача
// распадалась на две строки (P-706). Такие строки клиента (CLIENT_NOTES) —
// не текст человека; в строке шага и в карточке текст показан как записан.
// Что человек дописал посреди задачи, по-прежнему начинает новую строку: его
// текст не прячется под шагами.
const CLIENT_NOTES = new Set(["Tool loaded."]);
const personWrote = (e) => !!e.text && e.text.split("\n").some((l) => l.trim() !== "" && !CLIENT_NOTES.has(l.trim()));
// Субагента (agent_id) Claude Code называет и без подсказок о классе запроса
// (CLAUDE_CODE_GATEWAY_HINT_HEADERS): его текст пишет не человек.
const isMain = (e) => !e.agent_id && (!e.class || e.class === "main");
const isStep = (e) => !isMain(e) || !!e.continues || (!personWrote(e) && !e.unparsed && e.tool_results > 0);
const GAP = 15 * 60 * 1000;
// chatOf — запрос разговора в чате (п. 108): его прислала доверенная служба
// (Open WebUI) с номером разговора. Все запросы одного разговора — вопросы
// сотрудника и служебные запросы чата — одна строка, хоть вопросов и много:
// руководитель видит разговор, а не каждый вопрос отдельно.
const chatOf = (e) => !!e.via && !!e.session;

// folding — список свёрнут в задачи. С поиском и с отбором по маршруту —
// нет: сервер отдаёт только подошедшие запросы, и шаг без своей задачи рядом
// выглядел бы сиротой, а найденное должно быть видно сразу.
const folding = () => !$("q").value.trim() && !state.route && !state.why;

// tasksOf — задачи списка rows (новые первыми): голова и её шаги по порядку.
// Шаг, чья голова не загружена (она раньше страницы) или которой нет вовсе
// (служебный запрос до первого вопроса), сам становится головой: остальные
// шаги собираются под ним. end — последний запрос задачи; done — последний
// основного класса, его ответ и есть итог: после ответа Claude Code
// спрашивает модель ещё и о том, что человек наберёт дальше, и её «да, сделай
// страницу» читалось как итог (P-758).
//
// Разговор чата (chatOf) — одна задача, как бы долго он ни шёл: голова —
// первый вопрос разговора среди загруженных, остальные вопросы и служебные
// запросы — её шаги. Служебный запрос, пришедший раньше первого вопроса
// (заголовок Open WebUI шлёт вместе с вопросом), уходит в шаги, как и у
// агента.
function tasksOf(rows) {
  const tasks = [], last = new Map();
  for (let i = rows.length - 1; i >= 0; i--) {
    const e = rows[i], key = e.user + "\n" + (e.session || "");
    let t = last.get(key);
    if (t && chatOf(e) && chatOf(t.head)) {
      if (isStep(t.head) && !isStep(e)) {
        t.steps.unshift(t.head);
        t.head = e;
      } else {
        t.steps.push(e);
      }
      t.end = e;
      if (isMain(e)) t.done = e;
      continue;
    }
    const near = t && (e.session || new Date(e.time) - new Date(t.end.time) <= GAP);
    if (t && near && isStep(e)) {
      t.steps.push(e);
      t.end = e;
      if (isMain(e)) t.done = e;
    } else if (t && near && isStep(t.head) && t.head.class && t.head.class !== "main") {
      // Служебные запросы клиента перед самим вопросом (заголовок разговора
      // уходит раньше него) — шаги этой же задачи. Шаг основного класса
      // (результат инструмента: Claude Code и его помечает «main») — не они:
      // это хвост прошлой задачи, чьё начало раньше загруженной страницы, и
      // под новый вопрос он не идёт (P-717).
      t.steps.unshift(t.head);
      t.head = t.end = t.done = e;
    } else {
      t = { head: e, steps: [], end: e, done: e };
      last.set(key, t);
      tasks.push(t);
    }
  }
  // Заголовок разговора Codex спрашивает отдельным разговором, в тот же миг, что
  // и человек: одна такая строка — шаг его вопроса, а не ещё одна задача.
  const title = (t) => !t.steps.length && t.head.class === "auxiliary" && /^codex( |$)/.test(t.head.seen || "");
  return tasks.filter((t) => {
    if (!title(t)) return true;
    const near = tasks.filter((x) => x !== t && !title(x) && x.head.user === t.head.user && /^codex( |$)/.test(x.head.seen || "")
      && Math.abs(new Date(x.head.time) - new Date(t.head.time)) <= 5000);
    if (near.length !== 1) return true;
    near[0].steps.push(t.head);
    return false;
  });
}

// stepsLine — строка под вопросом задачи: кнопка «N шагов агента», что
// просила модель за эти шаги и чем кончилось.
function stepsLine(t, open) {
  const names = new Map(), shell = [], rest = []; // команды оболочки — первыми: их ищут глазами
  let errors = 0, refused = 0, cut = 0;
  for (const e of t.steps) {
    const calls = e.tool_calls && e.tool_calls.length ? e.tool_calls : (e.tool_uses || []).map((name) => ({ name }));
    for (const c of calls) {
      names.set(c.name, (names.get(c.name) || 0) + 1);
      if (c.args) (commandOf(c.args) ? shell : rest).push(callOf(c));
    }
    // Сбой служебного запроса клиента (заголовок разговора, проверка лимита
    // при запуске) работе человека не помешал: он виден в раскрытых шагах
    // (P-760). Служебные запросы чата — так же.
    if (e.class === "auxiliary" || (e.via && !isMain(e))) continue;
    if (e.error === "refused") refused++; // правила не пустили: не ошибка, свой счёт
    else if (e.error || e.status >= 400) errors++;
    else if (e.answered && !e.complete) cut++;
  }
  const n = t.steps.length;
  // В чате (запрос пришёл через доверенную службу) шаги — не агент: это
  // другие вопросы разговора, запросы с результатами инструментов и
  // служебные запросы самого чата (P-783).
  let label = (isStep(t.head) ? "ещё " : "") + n + " " + plural(n, "шаг", "шага", "шагов") + " агента";
  if (t.head.via) {
    const asked = t.steps.filter((e) => isMain(e) && personWrote(e)).length;
    const service = t.steps.filter((e) => !isMain(e)).length;
    const tools = n - asked - service;
    const parts = [];
    if (asked) parts.push("ещё " + asked + " " + plural(asked, "вопрос", "вопроса", "вопросов"));
    if (tools) parts.push("шагов с инструментами: " + tools);
    if (service) parts.push("служебных запросов чата: " + service);
    label = parts.join(" · ");
  }
  const btn = el("button", { type: "button", class: "steps-btn", "aria-expanded": String(open), text: (open ? "▾ " : "▸ ") + label });
  btn.onclick = (ev) => {
    ev.stopPropagation();
    if (state.open.has(t.head.req)) state.open.delete(t.head.req); else state.open.add(t.head.req);
    fold();
  };
  const box = el("div", { class: "steps" }, btn);
  // Сколько субагентов работало над задачей: их шаги — здесь же.
  const subs = new Set(t.steps.map((e) => e.agent_id).filter(Boolean));
  if (subs.size) box.append(el("span", { class: "steps-tools", text: "субагентов: " + subs.size }));
  // Задачи, названные посреди разговора, у его первого вопроса не видны.
  const others = new Set(t.steps.map((e) => (e.ticket ? e.ticket.id : "")).filter((id) => id && !(t.head.ticket && t.head.ticket.id === id)));
  for (const id of others) if (id !== state.ticket) box.append(taskChip(id, "названа дальше в этом разговоре: по тексту запроса, сотрудник мог ошибиться"));
  // Что шаги сделали в базах: номера действий шлюз записал из ответов esmcp.
  const did = new Set([t.head, ...t.steps].flatMap((e) => e.actions || []));
  if (did.size) box.append(el("span", { class: "steps-tools", title: "результаты этих действий принесли модели шаги задачи; какие они — в карточке шага", text: "действий в базах: " + did.size }));
  if (names.size) box.append(el("span", { class: "steps-tools", text: [...names].map(([k, v]) => (v > 1 ? k + " ×" + v : k)).join(", ") }));
  // Метка слева — у первого запроса задачи. Шаг, который ушёл не туда же —
  // агент прочитал личное, и дальше отвечала локальная модель, — под ней не
  // виден (P-746).
  const went = { local: 0, cloud: 0 }, why = new Set();
  for (const e of t.steps) {
    const r = routeOf(e);
    if (r === routeOf(t.head) || !(r in went)) continue;
    went[r]++;
    for (const k of reasons(e)) why.add(kindShort(k));
  }
  if (went.local) box.append(el("span", { class: "badge local", text: "Локально: " + went.local + (why.size ? " · " + [...why].join(", ") : "") }));
  if (went.cloud) box.append(el("span", { class: "badge cloud", text: "Облако: " + went.cloud }));
  // Личное, которое ушло в облако с шагом, а не с вопросом: агент прочёл файл,
  // и дальше оно едет в каждом запросе. Под вопросом без него оно не видно. Закрытое
  // метками (п. 163) — отдельно: самих значений облако не видело.
  const leaked = new Set(), hid = new Set();
  let sure = false; // хоть один такой шаг ушёл наверняка
  for (const e of t.steps) {
    if (routeOf(e) !== "cloud" || neverLeft(e) || !finds(e).length) continue;
    for (const x of finds(e)) (e.labelled ? hid : leaked).add(kindShort(x.kind));
    sure = sure || !e.labelled && !mayHaveLeft(e);
  }
  if (hid.size) box.append(el("span", { class: "chip hid", title: "нашлось в шагах агента; облако вместо этого видело метки", text: "закрыто метками: " + [...hid].join(", ") }));
  if (leaked.size) {
    box.append(el("span", {
      class: "chip seen", title: "нашлось в шагах агента; эти запросы " + (sure ? "ушли в облако" : "могли уйти в облако: связь оборвалась до ответа"),
      text: (sure ? "личное в облако: " : "личное могло уйти в облако: ") + [...leaked].join(", "),
    }));
  }
  if (errors) box.append(el("span", { class: "badmark", text: "ошибок: " + errors }));
  if (refused) box.append(el("span", { class: "badmark", text: "не пропущено шлюзом: " + refused }));
  if (cut) box.append(el("span", { class: "warnmark", text: "ответов оборвано: " + cut }));
  const cmds = shell.concat(rest);
  if (cmds.length) box.append(el("div", { class: "calls", title: cmds.join("\n"), text: "→ " + cmds.join("; ") }));
  const end = t.done !== t.head ? t.done.answer || "" : "";
  if (end && !open) box.append(withHidden(el("div", { class: "steps-end" }, el("span", { class: "steps-label", text: t.head.via ? "Последний ответ: " : "Итог: " })), end));
  return box;
}

// plural — слово при числе n: 1 вопрос, 2 вопроса, 5 вопросов.
// EN — страница по-английски (/en/): те же файлы, где строки заменены по словарю en.json.
const EN = document.documentElement.lang === "en";
function plural(n, one, few, many) {
  if (EN) return n === 1 ? one : few; // «many» бывает тем же словом, что «one»: 5 раз
  if (n % 10 === 1 && n % 100 !== 11) return one;
  if (n % 10 >= 2 && n % 10 <= 4 && (n % 100 < 12 || n % 100 > 14)) return few;
  return many;
}

// fold — задачи на строках таблицы: шаги спрятаны или раскрыты, у головы —
// строка о шагах. Зовётся после каждой отрисовки (after): опрос мог заменить
// строку, и приписанное к ней ушло с ней.
function fold() {
  const on = folding();
  const tasks = on ? tasksOf(state.rows) : state.rows.map((e) => ({ head: e, steps: [], end: e, done: e }));
  state.tasks = tasks.length;
  const grown = new Map();
  for (const t of tasks) {
    const tr = state.trs.get(t.head.req);
    if (!tr) continue;
    const open = state.open.has(t.head.req);
    tr.hidden = false;
    tr.classList.remove("step");
    tr.classList.toggle("orphan", on && isStep(t.head) && t.steps.length > 0);
    const q = tr.children[3];
    for (const old of q.querySelectorAll(".steps")) old.remove();
    if (t.steps.length) q.append(stepsLine(t, open));
    // Новые шаги встают в список спрятанными: о них говорит их задача.
    const was = state.steps.get(t.head.req);
    if (was !== undefined && t.steps.length > was) {
      tr.classList.remove("changed");
      void tr.offsetWidth; // анимация — заново
      tr.classList.add("changed");
    }
    grown.set(t.head.req, t.steps.length);
    for (const e of t.steps) {
      const str = state.trs.get(e.req);
      if (!str) continue;
      for (const old of str.children[3].querySelectorAll(".steps")) old.remove();
      str.classList.add("step");
      str.classList.remove("orphan", "fresh");
      str.hidden = !open;
    }
  }
  state.steps = grown;
}

// total — сколько всего под отбором маршрута, по сводке; без отбора — не
// считается (у строк без квитанции запроса маршрута нет).
function total() {
  const c = state.counts;
  if (!c) return null;
  if (state.why) { const f = (state.route === "exposed" ? c.exposed_why || [] : state.route === "labelled" ? c.labelled_why || [] : c.why).find((x) => x.kind === state.why); return f ? f.n : 0; }
  if (state.route) return c[state.route];
  return null;
}

function after() {
  fold();
  $("more").hidden = !state.more;
  const who = $("who");
  who.textContent = "";
  if (state.user) who.append("Сотрудник: " + state.user + ". ");
  if (state.session) {
    const clear = el("button", { type: "button", class: "clear", text: state.ticket ? "все сеансы задачи" : "показать все" });
    clear.onclick = () => { state.session = null; refresh(true); };
    who.append("Только один сеанс, сотрудник " + state.session.user + ".", clear);
  }
  if (state.route) {
    const what = state.route === "cloud" ? "ушедшие в облако" : state.route === "refused" ? "не пропущенные шлюзом"
      : state.route === "labelled" ? "ушедшие в облако с метками вместо личного" + (state.why ? ": " + kindLong(state.why) : "")
      : state.route === "exposed" ? "ушедшие в облако с личным" + (state.why ? ": " + kindLong(state.why) : "")
      : state.why ? "ушедшие к локальной модели, причина — " + kindLong(state.why) : "ушедшие к локальной модели";
    const clear = el("button", { type: "button", class: "clear", text: "показать все" });
    clear.onclick = () => { state.route = ""; state.why = ""; refresh(true); };
    who.append("Только " + what + ".", clear);
  }
  const t = total();
  const n = state.rows.length;
  who.append(state.tasks < n ? "Показано: вопросов " + num(state.tasks) + ", запросов в них " + num(n) : "Показано: " + num(n) + (t !== null && t > n ? " из " + num(t) : ""));
}

function renderRoutes(r) {
  const prev = state.counts;
  state.counts = r;
  const bump = (id, card, n, was) => {
    $(id).textContent = num(n);
    if (was !== undefined && n > was) {
      $(card).classList.remove("bump");
      void $(card).offsetWidth; // анимация — заново
      $(card).classList.add("bump");
    }
  };
  bump("n-cloud", "r-cloud", r.cloud, prev ? prev.cloud : undefined);
  bump("n-local", "r-local", r.local, prev ? prev.local : undefined);
  bump("n-refused", "r-refused", r.refused || 0, prev ? prev.refused || 0 : undefined);
  bump("n-exposed", "r-exposed", r.exposed || 0, prev ? prev.exposed || 0 : undefined);
  bump("n-labelled", "r-labelled", r.labelled || 0, prev ? prev.labelled || 0 : undefined);
  $("r-labelled").hidden = !r.labelled && state.route !== "labelled"; // метки ставит не всякий шлюз
  const all = r.cloud + r.local;
  // Ширина — свойством стиля (CSSOM): атрибут style запрещён CSP страницы.
  $("bar-cloud").style.width = all ? (100 * r.cloud / all).toFixed(1) + "%" : "0";
  $("bar-local").style.width = all ? (100 * r.local / all).toFixed(1) + "%" : "0";
  const box = $("why-chips");
  box.textContent = "";
  if (!r.why.length) box.append(el("span", { class: "chip none", text: "пока ни один" }));
  for (const f of r.why) {
    const b = el("button", { type: "button", class: "chip local", "data-kind": f.kind, title: kindLong(f.kind) + " — показать эти запросы" },
      kindShort(f.kind) + " ", el("span", { class: "n", text: num(f.n) }));
    b.onclick = () => pickWhy(f.kind);
    box.append(b);
  }
  for (const [name, list, look, title] of [
    ["exposed", r.exposed_why, "seen", " — показать запросы, с которыми это ушло в облако"],
    ["labelled", r.labelled_why, "hid", " — показать запросы, в которых это закрыто метками"],
  ]) {
    const out = $(name + "-chips");
    out.textContent = "";
    for (const f of list || []) {
      const b = el("button", { type: "button", class: "chip " + look, "data-kind": f.kind, title: kindLong(f.kind) + title },
        kindShort(f.kind) + " ", el("span", { class: "n", text: num(f.n) }));
      b.onclick = () => pickWhy(f.kind, name);
      out.append(b);
    }
    $(name + "-line").hidden = !(list || []).length;
  }
  pressed();
}

// pressed — нажатое в сводке: то, чем отобран список.
function pressed() {
  $("r-cloud").setAttribute("aria-pressed", String(state.route === "cloud"));
  $("r-local").setAttribute("aria-pressed", String(state.route === "local" && !state.why));
  $("r-refused").setAttribute("aria-pressed", String(state.route === "refused"));
  $("r-exposed").setAttribute("aria-pressed", String(state.route === "exposed" && !state.why));
  $("r-labelled").setAttribute("aria-pressed", String(state.route === "labelled" && !state.why));
  for (const [box, on] of [["why-chips", state.route !== "exposed" && state.route !== "labelled"], ["exposed-chips", state.route === "exposed"], ["labelled-chips", state.route === "labelled"]]) {
    for (const b of $(box).querySelectorAll("button")) b.setAttribute("aria-pressed", String(on && state.why === b.dataset.kind));
  }
}

// silentText — сколько человек молчит: дни, а не «N дн назад», как у тех, кто
// работает; срок токена вышел — это и есть причина.
function silentText(u) {
  const days = Math.floor((Date.now() - new Date(u.last).getTime()) / 86400000);
  const parts = [u.requests ? "нет " + num(days) + " " + plural(days, "день", "дня", "дней") : "ни одного запроса"];
  if (u.token_expired) parts.push("срок токена вышел");
  return parts.join(" · ");
}

// renderSilent — кому можно к шлюзу, а запросов от них нет (сервер знает это по
// списку сотрудников): без этого машина, где настройка не встала или снята, на
// странице не видна ничем.
function renderSilent(users) {
  const ul = $("silent-list");
  ul.textContent = "";
  for (const u of users) {
    const li = el("li", { class: (u.requests ? "" : "never") + (state.user === u.user ? " on" : "") },
      el("div", { class: "name", text: u.user }),
      el("div", { class: "meta", text: (u.department ? u.department + " · " : "") + silentText(u) }));
    if (u.requests) li.onclick = () => pick(u.user);
    ul.append(li);
  }
  $("silent").hidden = !users.length;
  $("n-silent").textContent = "· " + num(users.length);
  const days = (state.me && state.me.silent_days) || 7;
  $("silent-hint").textContent = "Им можно к шлюзу, но запросов от них нет: ни одного с начала журнала"
    + (state.since ? " (" + new Date(state.since).toLocaleDateString("ru-RU") + ")" : "") + " или " + days + " " + plural(days, "день", "дня", "дней")
    + " и дольше. Так выглядит отпуск — и машина, где настройка не встала или снята: essetup ставит её заново.";
}

function renderUsers(users) {
  const shown = users.filter((u) => !state.dept || u.department === state.dept);
  renderSilent(shown.filter((u) => u.silent));
  const ul = $("users");
  ul.textContent = "";
  const all = el("li", { class: state.user === "" ? "on" : "" }, el("div", { class: "name", text: "Все" }));
  all.onclick = () => pick("");
  ul.append(all);
  for (const u of shown) {
    if (u.silent) continue;
    const li = el("li", { class: state.user === u.user ? "on" : "" },
      el("div", { class: "name", text: u.user }),
      u.owner ? el("div", { class: "meta", text: "агент, отвечает " + u.owner }) : null,
      el("div", { class: "meta", text: (u.department ? u.department + " · " : "") + num(u.requests) + " запр. · " + ago(u.last) + (u.errors ? " · ошибок " + u.errors : "") }));
    li.onclick = () => pick(u.user);
    ul.append(li);
  }
}

// Шапка: «целы» — о прочитанном из файлов квитанций; строку, правленую в
// базе, ловит её показ — она «не цела» в списке и считается отдельно (P-478).
function renderStatus(s) {
  const box = $("status");
  box.textContent = "";
  renderRestored(s.restored);
  // Свой журнал: о чужих квитанциях и файлах сервера ему не говорят.
  if (state.me && state.me.own) {
    box.append((ownAgents().length ? "Запросов ваших и ваших агентов: " : "Ваших запросов: ") + num(s.requests) + (state.since ? " · первый: " + when(s.since) : "") + " · последний: " + when(s.last));
    return;
  }
  box.append("Квитанций: " + num(s.receipts) + " · запросов: " + num(s.requests) + " · ");
  box.append(s.not_intact ? el("span", { class: "bad", text: "при чтении файлов не целы: " + num(s.not_intact) })
    : el("span", { class: "ok", text: "при чтении файлов все целы" }));
  const shown = state.rows.filter((e) => !e.intact).length;
  if (shown) box.append(" · ", el("span", { class: "bad", text: "в списке не целы: " + num(shown) }));
  box.append(" · последняя: " + when(s.last));
}

// renderRestored — сервер подняли из копии: дыру между ней и поломкой видно
// здесь, а не догадкой по пустым часам в списке.
function renderRestored(r) {
  $("restored").hidden = !r;
  if (!r) return;
  const at = (s) => new Date(s).toLocaleString("ru-RU", { day: "2-digit", month: "2-digit", year: "numeric", hour: "2-digit", minute: "2-digit" });
  $("restored").textContent = "Сервер поднят " + at(r.at) + " из копии от " + at(r.copied) + ". Того, что было между копией и поломкой, здесь нет: " +
    "эти записи — в хранилище улик, если сервер успел их туда отправить.";
}

function live(ok, err) {
  $("live").classList.toggle("off", !ok);
  $("live-text").textContent = ok ? "в эфире · " + new Date().toLocaleTimeString("ru-RU") : "нет связи" + (err ? ": " + err.message : "");
}

// refresh — опрос. full — отбор сменился: список рисуется заново; иначе
// свежее встаёт поверх (merge). Сводка и сотрудники запрашиваются, когда
// прочитано новое (счёт квитанций в /api/status сдвинулся): счёт в базе —
// по всей таблице, открытой вкладке незачем гонять его раз в 3 с.
async function refresh(full) {
  if (state.tab === "actions") return refreshActions(full);
  if (state.tab === "tickets" && !state.ticket) return refreshTickets(full);
  if (state.tab === "settings") return refreshSettings(full);
  if (state.tab === "report") return refreshReport(full);
  if (full) { state.gen++; pressed(); } // нажатое — сразу, список — когда придёт
  else if (state.busy) return;
  const gen = state.gen;
  state.busy = true;
  try {
    const st = await api("/api/status");
    if (gen !== state.gen) return;
    const seen = readSoFar(st), moved = full || seen !== state.receipts;
    // Страница задачи — и раз в полминуты: исход действия в базе приходит из
    // квитанций другого сервера, и счёт квитанций шлюза от него не сдвинется.
    const task = state.ticket && (moved || Date.now() - state.tix.at > 30000);
    const [rows, routes, users, page] = await Promise.all([
      api("/api/requests?" + params(false)),
      moved && !state.ticket ? api("/api/routes?" + params(true)) : null,
      moved ? api("/api/users") : null,
      task ? api("/api/tickets/" + encodeURIComponent(state.ticket) + "?" + common(false)).catch((e) => { if (e.message === "unauthorized") throw e; return { gone: true }; }) : null]);
    if (gen !== state.gen) return;
    state.receipts = seen;
    state.since = st.since && !st.since.startsWith("0001") ? st.since : "";
    showTabs(st);
    if (page) { renderTask(page); state.tix.at = Date.now(); }
    // Сотрудники — заново, когда пришли, и раз в полминуты: «N мин назад»
    // идёт, а чаще перерисовка только мешала бы нажать.
    if (users || Date.now() - state.usersAt > 30000) {
      if (users) state.users = users;
      renderUsers(state.users);
      state.usersAt = Date.now();
    }
    if (routes) renderRoutes(routes);
    if (full) {
      state.rows = rows;
      state.more = rows.length === PAGE;
      renderAll();
    } else {
      merge(rows);
    }
    renderStatus(st);
    live(true);
  } catch (e) {
    if (e.message !== "unauthorized") live(false, e);
  } finally {
    if (gen === state.gen) state.busy = false;
  }
}

async function loadMore() {
  const last = state.rows[state.rows.length - 1];
  if (!last) return;
  const gen = state.gen;
  const rows = await api("/api/requests?" + params(false, last.req));
  if (gen !== state.gen || state.rows[state.rows.length - 1] !== last) return; // список сменился, пока шёл ответ
  state.rows = state.rows.concat(rows);
  state.more = rows.length === PAGE;
  const tb = $("rows");
  for (const e of rows) tb.append(row(e));
  after();
}

function pick(user) { state.user = user; refresh(true); }
function pickRoute(route) {
  state.route = state.route === route && !state.why ? "" : route;
  state.why = "";
  refresh(true);
}
// pickWhy — причина из сводки: второе нажатие снимает отбор. route — local:
// почему к локальной модели, exposed: какое личное ушло в облако, labelled: какое
// закрыто метками.
function pickWhy(kind, route = "local") {
  if (state.why === kind && state.route === route) { state.why = ""; state.route = ""; } else { state.why = kind; state.route = route; }
  refresh(true);
}
// showWhy — причина из карточки: список — все запросы с ней.
function showWhy(kind, route = "local") {
  closeDetail();
  if (state.tab !== "requests" && !state.ticket) { state.tab = "requests"; arrange(); }
  state.why = kind; state.route = route;
  refresh(true);
}

// Адрес страницы с #req=… открывает карточку запроса: такую ссылку несёт
// тревога шлюза, и её же можно взять из адресной строки. Чужой запрос по ней не
// откроется: сервер отвечает 404, как на незнакомый.
const hashReq = () => (/^#req=([0-9A-Za-z_.:-]{1,128})$/.exec(location.hash) || [])[1] || "";
function openHash() {
  const req = hashReq();
  if (!req) return;
  state.trail = [];
  showDetail(req);
}
// Карточку закрыли — в адресе снова то, что под ней: страница задачи или
// ничего. Без этого «← все задачи» после карточки не срабатывала бы: адрес уже
// пуст, и о его смене браузер не говорит.
function closeDetail() {
  $("detail").hidden = true;
  if (hashReq()) history.replaceState(null, "", location.pathname + location.search + (state.ticket ? "#task=" + encodeURIComponent(state.ticket) : ""));
}

// Карточка запроса: путь (сотрудник → шлюз → куда), почему туда, тексты с
// плашками и подробности.
async function showDetail(req) {
  let d;
  try { d = await api("/api/requests/" + encodeURIComponent(req)); } catch (e) {
    // По ссылке: страница иначе промолчала бы, и человек искал бы карточку сам.
    if (e.message !== "unauthorized" && hashReq() === req) {
      $("detail-body").replaceChildren(el("h2", { text: "Запрос не открылся" }),
        el("p", { text: "Запроса " + req + " среди прочитанных нет, или он не из ваших отделов." }));
      $("detail").hidden = false;
    }
    return;
  }
  const body = $("detail-body");
  body.textContent = "";
  history.replaceState(null, "", "#req=" + encodeURIComponent(d.req));
  if (state.trail.length) {
    const back = el("button", { type: "button", class: "back", text: "← назад к запросу" });
    back.onclick = () => showDetail(state.trail.pop());
    body.append(back);
  }
  body.append(el("h2", { text: [d.user, d.via ? "" : programOf(d), d.agent_id ? "субагент" : "", when(d.time)].filter(Boolean).join(" · ") }));
  const links = el("div", { class: "links" });
  if (d.ticket) links.append(taskChip(d.ticket.id), el("small", { text: ticketNote(d) }));
  if (d.session) {
    const all = el("button", { type: "button", class: "linklike", text: "показать весь сеанс" });
    all.onclick = () => showSession(d.user, d.session);
    links.append(all);
  }
  if (links.children.length) body.append(links);
  if (!d.intact) body.append(el("p", { class: "problem", text: "⚠ Квитанция не цела: " + problemRu(d.problem) }));
  body.append(pathOf(d));
  const why = whyOf(d);
  if (why) body.append(why);
  if (why && d.instead) why.append(el("p", { text: "Облако на этот запрос не ответило, и вместо него ответила локальная модель:" }), linkedReq(d, d.instead, "Её ответ, " + when(d.instead.time)));
  const again = resumeOf(d);
  if (again) {
    const copy = el("button", { type: "button", class: "linklike", text: "скопировать" });
    copy.onclick = async () => { try { await navigator.clipboard.writeText(again); copy.textContent = "скопировано"; } catch (e) { copy.textContent = "выделите и скопируйте"; } };
    body.append(el("p", { class: "resume" }, "Продолжить этот разговор в терминале: ", el("code", { text: again }), " ", copy));
  }
  body.append(el("h3", { text: "Вопрос" }), withHidden(el("pre"), questionOf(d)));
  body.append(el("details", {}, el("summary", { text: solo() ? "Весь текст запроса, как он записан" : "Весь текст запроса, как его записал шлюз (со служебными блоками клиента)" }),
    withHidden(el("pre"), d.prompt || "")));
  body.append(el("h3", { text: "Ответ модели" }), withHidden(el("pre"), answerOf(d)));
  // Что модель попросила выполнить: команда оболочки, правка файла — с
  // аргументами, личное в них шлюз заменил плашкой. У запроса мимо шлюза — ещё
  // и кто разрешил и чем кончилось.
  if (d.tool_calls && d.tool_calls.length) {
    const told = d.tool_calls.some((c) => c.verdict);
    body.append(el("h3", { text: "Вызовы инструментов (просила модель)" }));
    if (told) body.append(el("p", { class: "note", text: solo() ? "Кто разрешил вызов и удался ли он — со слов самой программы (" + d.seen + ")."
      : "Кто разрешил вызов и удался ли он — со слов программы сотрудника (" + d.seen + "): шлюз при этом не присутствовал." }));
    else if (!d.seen) body.append(el("p", { class: "note", text: "Разрешил ли сотрудник вызов и удался ли он, шлюз не видит: это знает программа на его машине и сообщает в режиме наблюдения." }));
    for (const c of d.tool_calls) {
      const call = el("div", { class: "call" + (denied(c) ? " denied" : "") }, el("b", { text: c.name }));
      if (c.verdict) call.append(" ", el("span", { class: "verdict " + (denied(c) ? "no" : c.verdict.by === "person" ? "yes" : "auto"), title: "словами программы: " + c.verdict.said + (c.verdict.mode ? ", режим " + c.verdict.mode : ""), text: verdictText(c.verdict) }));
      if (c.ok === true) call.append(" ", el("span", { class: "okmark", text: "✓ удался" }));
      if (c.ok === false) call.append(" ", el("span", { class: "badmark", text: "ошибка" + (c.error ? ": " + c.error : "") }));
      if (c.args) call.append(withHidden(el("pre"), c.args + (c.args_cut ? " …" : "")));
      if (c.args_cut) call.append(el("small", { text: "аргументы обрезаны шлюзом" }));
      body.append(call);
    }
    if (d.tools_more) body.append(el("p", { class: "note", text: "И ещё вызовов: " + num(d.tools_more) + " — в квитанции перечислены первые " + num(d.tool_calls.length) + "." }));
  }
  // Действия, результата которых модель не получила: их попросил этот запрос, а ответ
  // остановили (п. 157).
  const unheard = (d.acts || []).filter((a) => a.from && a.from.asked);
  if (unheard.length) {
    body.append(el("h3", { text: "Действия в базах, о результате которых модель не узнала" }), el("p", { class: "note", text: "Их попросил этот запрос, а ответ в чате остановили или он оборвался." }));
    for (const a of unheard) body.append(actLine(a));
  }
  if (d.actions && d.actions.length) {
    const brought = (d.acts || []).filter((a) => !unheard.includes(a));
    body.append(el("h3", { text: "Действия в базах: их результаты принёс модели этот запрос" }));
    for (const a of brought) body.append(actLine(a));
    const known = new Set(brought.map((a) => a.id)), rest = d.actions.filter((id) => !known.has(id));
    if (rest.length) body.append(el("p", { class: "hint", text: "Квитанций " + (rest.length > 1 ? "этих действий" : "этого действия") + " среди видимых нет: " + rest.join(", ") }));
  }
  const dl = el("dl");
  const kv = (k, v) => { if (v !== undefined && v !== null && v !== "" && v !== 0) dl.append(el("dt", { text: k }), el("dd", { text: String(v) })); };
  kv("Куда ушёл", routeOf(d) === "refused" ? (d.withheld ? "никуда: в разговоре то, что не уходит в облако"
    : d.policy && d.policy.refused === "no-tools" ? "никуда: помощник остался без своих систем" : "никуда: не пропущен правилами шлюза")
    : (routeOf(d) === "local" ? "локальная модель " : routeOf(d) === "cloud" ? "облако " : "") + (d.upstream || ""));
  if (solo()) kv("Программа", d.seen);
  else {
    kv("Маршрут шлюза", d.gate_route);
    kv("Программа (со слов клиента)", d.client ? programOf(d) + (programRaw(d) !== programOf(d) ? " (" + programRaw(d) + ")" : "") : "");
  }
  kv("Субагент (со слов клиента)", d.agent_id);
  kv("За агента отвечает", d.owner);
  kv("Задача (по тексту запроса)", d.ticket ? d.ticket.id + (d.ticket.req ? ", назвал её запрос " + d.ticket.req : "") : "");
  if (!solo()) kv("Через", d.via ? "чат: сотрудника назвала служба " + d.via
    : byBrowser(d) ? "браузер: сайт " + siteOf(d) + (extOf(d) ? ", расширение " + extOf(d) : "")
    : d.seen ? "мимо шлюза: шлюз знает о запросе по телеметрии клиента (" + d.seen + ")" : "");
  kv("Файлы", (d.files || []).map((f) => f.name + " (" + sizeOf(f.size) + (f.type ? ", " + f.type : "") + (f.read ? ", текст проверен" : "") + ")").join("; "));
  kv("Запросов к модели за вопрос", d.calls);
  kv("Стоимость, по подсчёту программы", d.cost_usd_micros ? "≈ $" + (d.cost_usd_micros / 1e6).toLocaleString("ru-RU", { maximumSignificantDigits: 3 }) + " по ценам API" : "");
  kv("Codex в начале разговора", [own(APPROVALS, d.approval) || d.approval, own(SANDBOXES, d.sandbox) || d.sandbox].filter(Boolean).join("; "));
  kv("Продолжает запрос", d.continues);
  kv("Правила шлюза", d.policy ? (ruleText(d) || "ни одно правило не подошло") + " · версия " + d.policy.version.slice(0, 12) : "");
  kv("Модель", modelOf(d)); kv("Путь", (d.api || "") + " " + (d.path || "")); kv("Сеанс", d.session); kv("Класс", d.class);
  kv("Инструменты (просила модель)", (d.tool_uses || []).join(", ")); kv("Результатов инструментов", d.tool_results);
  kv("Сообщений в разговоре", d.messages); kv("Токенов вход / выход", d.tokens_in || d.tokens_out ? (d.tokens_estimated ? "≈ " : "") + num(d.tokens_in) + " / " + num(d.tokens_out) + (d.tokens_estimated ? " (прикидка по длине текста: модель их не назвала)" : "") : d.tokens_unknown ? "неизвестно: модель их не назвала" : "");
  kv("Токенов через кэш модели", d.tokens_cache ? num(d.tokens_cache) + (d.api === "anthropic" ? " (сверх входа)" : " (в счёте входа)") : "");
  kv("Ждал очереди к локальной модели, мс", d.waited_ms); kv("Ответ начался через, мс", d.first_ms); kv("Время ответа, мс", d.ms); kv("Статус", d.status); kv("Ошибка", errorOf(d).text && errorOf(d).text + " (" + errorOf(d).raw + ")"); kv("Ответ дошёл до конца", d.answered ? (d.complete ? "да" : "нет") : "");
  kv("Размер ответа, байт", d.answer_bytes ? num(d.answer_bytes) : ""); kv("Ответ не разобран шлюзом", d.answer_unparsed ? "да" : "");
  kv("Пометка в ответе", noteText(d));
  kv("Текст обрезан шлюзом", d.prompt_cut ? "да" : ""); kv("Номер запроса", d.req); kv("Примечание", d.note);
  if (!d.intact) kv("Проверка (как записана)", d.problem);
  body.append(el("h3", { text: "Подробности" }), dl);
  $("detail").hidden = false;
  $("detail").querySelector(".card").scrollTop = 0;
}

// resumeOf — команда, которой человек продолжит этот разговор у себя: номер
// сеанса в журнале — тот же, по которому его знает программа. Только в своём
// запросе и в запросе своего агента: чужой разговор лежит на чужой машине. "" —
// продолжить нечем (чат, сайт, служебный запрос, программа своего сеанса не назвала).
function resumeOf(d) {
  if (!state.me || d.user !== state.me.viewer && !ownAgents().includes(d.user) || d.via || byBrowser(d) || d.class === "auxiliary") return "";
  return talkOf(d.api, d.session);
}

// talkOf — команда, которой программа продолжает разговор session.
function talkOf(api, session) {
  if (!/^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(session || "")) return "";
  return api === "anthropic" ? "claude --resume " + session : api === "openai" ? "codex resume " + session : "";
}

const arrow = () => el("span", { class: "arrow", text: "→" });
// finds — находки запроса (без «не прочёл»), чаще — первыми. У запроса,
// ушедшего с личным в облако, — ещё и найденное во всём, что ушло
// (seen_found): в прошлых ходах, в прочитанных файлах; у вида — большее.
function finds(d) {
  const m = new Map();
  for (const f of [...(d.found || []), ...(routeOf(d) === "cloud" ? d.seen_found || [] : [])]) {
    if (!NOREAD.includes(f.kind)) m.set(f.kind, Math.max(m.get(f.kind) || 0, f.n));
  }
  return [...m].map(([kind, n]) => ({ kind, n })).sort((a, b) => b.n - a.n);
}

// neverLeft — запрос не ушёл: личное в нём нашлось, но осталось у шлюза. Так же
// считает и сервер (neverLeft в index.go).
const neverLeft = (e) => e.error === "upstream-unreachable" || e.error === "not-forwarded";

// mayHaveLeft — запрос начали отправлять, и связь оборвалась до ответа (P-1068): он
// мог дойти. В счёт личного, ушедшего в облако, он идёт.
// noteText — что шлюз дописал сотруднику под ответом (п. 109): кто ответил, что личного облако
// не видело (п. 163) или к чему у помощника с базами не было доступа (п. 157).
function noteText(d) {
  if (!d.answer_note) return "";
  const moved = routeOf(d) === "local" && !reasons(d).includes("route");
  return "да: шлюз дописал сотруднику, " + (moved ? "что ответила своя модель" : d.labelled ? "что личное в облако не ушло" : "к каким системам у помощника не было доступа") + "; выше — ответ модели без пометки";
}

const mayHaveLeft = (e) => e.error === "upstream-broke-off";

// foundText — что нашлось, коротко: «ИИН ×2, телефон».
const foundText = (d) => finds(d).map((x) => kindShort(x.kind) + (x.n > 1 ? " ×" + x.n : "")).join(", ");

// NOT_LET — почему шлюз не пропустил запрос, коротко.
const NOT_LET = { limit: "предел в сутки", tokens: "предел токенов в сутки", "no-tools": "у помощника нет его систем" };

// gateNote — что шлюз сделал с запросом, коротко: подпись под «шлюз».
function gateNote(d) {
  const route = routeOf(d);
  if (route === "refused" && d.withheld) return "не пропустил: нашёл " + (foundText(d) || "то, чего не прочесть");
  if (route === "refused") return "не пропустил: " + (own(NOT_LET, (d.policy || {}).refused) || "нет правила");
  if (d.seen) {
    const f = finds(d);
    return "не на пути: записал по " + (byBrowser(d) ? "расширению браузера" : "телеметрии клиента") + (f.length ? "; нашёл: " + f.map((x) => kindShort(x.kind) + (x.n > 1 ? " ×" + x.n : "")).join(", ") : "");
  }
  if (route === "cloud") {
    const f = finds(d);
    if (d.labelled) return "пропустил" + (ruleText(d) ? ": " + ruleText(d) : "") + "; закрыл метками: " + foundText(d);
    return "пропустил" + (ruleText(d) ? ": " + ruleText(d) : "") + (f.length ? "; нашёл: " + f.map((x) => kindShort(x.kind) + (x.n > 1 ? " ×" + x.n : "")).join(", ") : "");
  }
  if (route !== "local") return "";
  const parts = [];
  if (reasons(d).includes("route")) parts.push("к своей модели" + (ruleText(d) ? ", " + ruleText(d) : ""));
  if (reasons(d).includes("task")) parts.push("служебный запрос чата: к своей модели, не в счёт");
  const f = finds(d);
  if (f.length) parts.push("нашёл: " + f.map((x) => kindShort(x.kind) + (x.n > 1 ? " ×" + x.n : "")).join(", "));
  if (reasons(d).some((k) => NOREAD.includes(k))) parts.push("не прочёл запрос");
  if (d.sticky) parts.push("тот же разговор");
  if (d.down) parts.push(d.down.sticky ? "разговор уже у своей модели" : "облако не отвечало: к своей модели");
  return parts.join("; ") || "нашёл личное";
}

// exposedChips — какое личное ушло в облако; нажатие — список всех запросов, с
// которыми ушло такое же.
function exposedChips(d) {
  const fs = el("div", { class: "finds" });
  for (const x of finds(d)) {
    const b = el("button", { type: "button", class: "chip seen", title: "показать все запросы, с которыми это ушло в облако" }, kindLong(x.kind) + (x.n > 1 ? " × " + x.n : ""));
    b.onclick = () => showWhy(x.kind, "exposed");
    fs.append(b);
  }
  return fs;
}

function pathOf(d) {
  const route = routeOf(d);
  const p = el("div", { class: "path" },
    el("span", { class: "node", text: d.user }), arrow(),
    el("span", { class: "node" }, "шлюз", el("small", { text: gateNote(d) })), arrow());
  if (route === "refused") {
    p.append(el("span", { class: "node refused", text: "не отправлен" }));
  } else if (route === "local") {
    p.append(el("span", { class: "node local" }, "локальная модель", el("small", { text: d.upstream || "" })),
      el("span", { class: "node skipped", text: "облако" }));
  } else if (solo()) {
    p.replaceChildren(el("span", { class: "node", text: d.user }), arrow(), el("span", { class: "node", text: progOf(d) || "программа" }), arrow(),
      el("span", { class: "node cloud" }, "облако", el("small", { text: modelOf(d) })));
  } else if (route === "cloud" && d.seen) {
    p.replaceChildren(el("span", { class: "node", text: d.user }), arrow(),
      el("span", { class: "node cloud" }, byBrowser(d) ? "сайт ИИ" : "облако", el("small", { text: byBrowser(d) ? siteOf(d) + ", из браузера, мимо шлюза" : "напрямую, мимо шлюза" })),
      el("span", { class: "node skipped" }, "шлюз", el("small", { text: gateNote(d) })));
  } else if (route === "cloud") {
    p.append(el("span", { class: "node cloud" }, "облако", el("small", { text: d.upstream || "" })));
  } else {
    p.append(el("span", { class: "node", text: "неизвестно: квитанции запроса нет" }));
  }
  return p;
}

// linkedReq — кнопка к запросу c, с которым связан открытый d: из него — «назад».
function linkedReq(d, c, text) {
  const b = el("button", { type: "button", class: "cause" }, el("span", { class: "when", text: text + " · открыть" }), withHidden(el("span", { class: "ctext" }), c.text || "—"));
  b.onclick = () => { state.trail.push(d.req); showDetail(c.req); };
  return b;
}

// downText — почему запрос у локальной модели, если облако не отвечало (п. 148).
function downText(d) {
  if (d.down.sticky) return "Этому разговору уже отвечала локальная модель, пока облако не отвечало. Облако не примет историю с её ответами, поэтому разговор остаётся у неё до конца. Новый разговор снова начнётся в облаке.";
  const code = /^status (\d+)$/.exec(d.down.why || "");
  const how = code ? "отказывало (" + code[1] + ")" : d.down.why === "overloaded" ? "отказывало: модель перегружена" : "было недоступно: ответа от него шлюз не получил";
  return (d.down.of ? "Запрос сначала ушёл в облако, и оно на него не ответило. " : "") + "Облако " + how + ", поэтому на запрос ответила локальная модель." + (d.checked ? " Личного в нём шлюз не нашёл." : "");
}

// whyOf — почему запрос ушёл туда, куда ушёл: что нашлось (нажатая находка —
// список всех запросов с ней), чего шлюз не прочёл, из-за какого запроса
// разговор держится у локальной модели.
function whyOf(d) {
  const route = routeOf(d);
  if (route === "refused") {
    const box = el("div", { class: "why-box refused" }, el("p", { text: refusalText(d) }));
    if (d.withheld) box.append(el("div", { class: "finds" }, ...(d.found || []).map((x) => el("span", { class: "chip", text: kindLong(x.kind) + (x.n > 1 ? " × " + x.n : "") }))));
    box.append(el("p", { text: "Текст ниже — что сотрудник пытался отправить; к модели он не ушёл." }));
    return box;
  }
  if (solo()) {
    if (!finds(d).length) return null;
    return el("div", { class: "why-box exposed" }, el("p", { text: "В том, что программа отправила модели за этот вопрос (сам вопрос, прочитанные файлы, команды), есть личное:" }),
      exposedChips(d), el("p", { text: "В тексте ниже найденное — под плашкой «скрыто»: само значение журнал не хранит." }));
  }
  if (route === "cloud" && d.seen) {
    const box = el("div", { class: "why-box " + (finds(d).length ? "exposed" : "cloud") }, el("p", {
      text: byBrowser(d)
        ? "Сотрудник отправил это на сайте ИИ (" + siteOf(d) + ") из браузера. Расширение браузера передало шлюзу текст и приложенные файлы в миг отправки. Остановить такой запрос или увести к своей модели шлюз не может — только записать."
        : "Запрос ушёл в облако напрямую, мимо шлюза: машина сотрудника настроена в режиме наблюдения, и шлюз знает о запросе по телеметрии клиента (" + d.seen + "). Остановить такой запрос или увести к своей модели шлюз не может — только записать.",
    }));
    const f = finds(d);
    if (f.length) {
      box.append(el("p", { text: byBrowser(d) ? "В тексте и файлах, которые сотрудник отправил, шлюз нашёл:" : "В том, что клиент отправил модели за этот вопрос (текст вопроса, прочитанные файлы, аргументы инструментов), шлюз нашёл:" }));
      box.append(exposedChips(d));
      box.append(el("p", { text: "В тексте ниже найденное — под плашкой «скрыто»: само значение в квитанцию не попало." }));
    } else {
      box.append(el("p", { text: byBrowser(d) ? "Проверка личного в тексте и файлах, которые сотрудник отправил, ничего не нашла." : "Проверка личного в том, что клиент отправил модели, ничего не нашла." }));
    }
    return box;
  }
  if (route === "cloud" && d.labelled && !neverLeft(d)) {
    const box = el("div", { class: "why-box cloud" }, el("p", {
      text: "Запрос ушёл в облако, а личное в нём шлюз закрыл метками, такими как [ИИН-1]: самих значений облако не видело. Закрыто в вопросе, в прошлых ходах разговора и в том, что прочитали инструменты:",
    }));
    const fs = el("div", { class: "finds" });
    for (const x of finds(d)) {
      const b = el("button", { type: "button", class: "chip hid", title: "показать все запросы, в которых это закрыто метками" }, kindLong(x.kind) + (x.n > 1 ? " × " + x.n : ""));
      b.onclick = () => showWhy(x.kind, "labelled");
      fs.append(b);
    }
    box.append(fs, el("p", { text: (d.restored ? "В ответ, который получил сотрудник, шлюз вернул настоящие значения: " + num(d.restored) + ". " : "") + "В тексте ниже — метки, как их видело облако: значений журнал не хранит." }));
    if (mayHaveLeft(d)) box.append(el("p", { text: "Связь оборвалась до ответа: дошёл запрос или нет, шлюз не знает." }));
    if (ruleText(d)) box.append(el("p", { text: "Пропустили правила шлюза: " + ruleText(d) + "." }));
    return box;
  }
  if (route === "cloud" && neverLeft(d)) {
    const lost = d.error === "upstream-unreachable";
    const f = finds(d), box = el("div", { class: "why-box cloud" }, el("p", {
      text: (lost ? "Соединиться с моделью шлюз не смог, и запрос к ней не ушёл."
        : "Шлюз запрос не отправил: его квитанция не сохранилась на диск, или сотрудник прервал запрос раньше, чем шлюз соединился с моделью.")
        + (f.length ? " Личное в нём шлюз нашёл:" : ""),
    }));
    if (f.length) box.append(el("div", { class: "finds" }, ...f.map((x) => el("span", { class: "chip", text: kindLong(x.kind) + (x.n > 1 ? " × " + x.n : "") }))));
    // Прежний шлюз так же записывал и связь, которая оборвалась посреди запроса
    // (P-1068), а какой шлюз писал квитанцию, она не говорит.
    if (lost && f.length && !d.labelled) box.append(el("p", { text: "Шлюз версии 0.11.0 и более ранних записывал так же и запрос, на котором связь оборвалась: такой мог и дойти." }));
    return box;
  }
  if (route === "cloud" && mayHaveLeft(d)) {
    const f = finds(d), box = el("div", { class: "why-box " + (f.length ? "exposed" : "cloud") }, el("p", {
      text: "Шлюз начал отправлять запрос в облако, и связь оборвалась до ответа: дошёл запрос или нет, шлюз не знает."
        + (f.length ? " Своей модели у этого маршрута нет, и личное, которое шлюз нашёл, могло уйти:" : d.checked ? " Личного в нём шлюз не нашёл." : ""),
    }));
    if (f.length) box.append(exposedChips(d), el("p", { text: "В тексте ниже найденное — под плашкой «скрыто»: само значение в квитанцию не попало." }));
    if (ruleText(d)) box.append(el("p", { text: "Пропустили правила шлюза: " + ruleText(d) + "." }));
    return box;
  }
  if (route === "cloud" && finds(d).length) {
    const box = el("div", { class: "why-box exposed" }, el("p", {
      text: "Запрос ушёл в облако с личным: шлюз нашёл его, но своей модели у этого маршрута нет, и увести запрос было некуда. Шлюз передал его как есть и записал, что в нём было — в вопросе, в прошлых ходах разговора и в том, что прочитал агент:",
    }));
    box.append(exposedChips(d), el("p", { text: "В тексте ниже найденное — под плашкой «скрыто»: само значение в квитанцию не попало." }));
    if (ruleText(d)) box.append(el("p", { text: "Пропустили правила шлюза: " + ruleText(d) + "." }));
    return box;
  }
  if (route === "cloud") {
    const box = el("div", { class: "why-box cloud" }, el("p", {
      text: d.checked ? "Шлюз проверил запрос на личное и ничего не нашёл — запрос ушёл в облако."
        : d.gate_route && !d.answered ? "Запрос ушёл в облако, ответа ещё нет. Шлюз проверяет его на личное целиком, пока модель отвечает, и что нашлось — скажет вместе с ответом."
        : d.gate_route ? "Этот запрос шлюз на личное не проверил: проверка выключена, тело пришло сжатым или не прочиталось. Он ушёл в облако как есть."
        : d.upstream ? "Шлюз не перенаправил запрос к локальной модели: проверка личного ничего не нашла или на этом маршруте не включена."
          : "Квитанция шлюза до 01.12: проверки личного тогда не было, запрос ушёл по своему маршруту.",
    }));
    if (ruleText(d)) box.append(el("p", { text: "Пропустили правила шлюза: " + ruleText(d) + "." }));
    return box;
  }
  if (route !== "local") return null;
  const box = el("div", { class: "why-box local" });
  if (reasons(d).includes("route")) box.append(el("p", { text: "Маршрут ведёт к модели на своём сервере: запрос из офиса не выходил." + (ruleText(d) ? " Пропустили правила шлюза: " + ruleText(d) + "." : "") }));
  if (reasons(d).includes("task")) box.append(el("p", { text: "Служебный запрос чата" + (d.class ? " (" + d.class + ")" : "") + ": заголовок разговора, метки или продолжения. Это не вопрос сотрудника: шлюз отправил его к локальной модели маршрута, а не в облако, и в счёт предела в сутки он не идёт." }));
  const f = finds(d);
  if (f.length) {
    box.append(el("p", { text: "Шлюз нашёл в запросе личное — поэтому запрос ушёл к локальной модели и в облако не попал:" }));
    const fs = el("div", { class: "finds" });
    for (const x of f) {
      const b = el("button", { type: "button", class: "chip", title: "показать все запросы, где нашёлся " + kindLong(x.kind) },
        kindLong(x.kind) + (x.n > 1 ? " × " + x.n : ""));
      b.onclick = () => showWhy(x.kind);
      fs.append(b);
    }
    box.append(fs);
    box.append(el("p", { text: "В тексте ниже найденное — под плашкой «скрыто»: само значение в квитанцию не попало." }));
  }
  const rs = reasons(d);
  if (rs.includes("compressed")) box.append(el("p", { text: "Запрос пришёл сжатым: шлюзу его не прочесть, и он отправил его к локальной модели — на всякий случай." }));
  if (rs.includes("unreadable")) box.append(el("p", { text: "Запрос не читается (не JSON): проверить его нельзя, поэтому — к локальной модели." }));
  if (rs.includes("private") && !f.length) box.append(el("p", { text: "Шлюз нашёл в запросе личное — какое, квитанция не говорит." }));
  if (d.sticky) {
    box.append(el("p", { text: "В самом запросе личного нет. Но этот разговор уже уходил к локальной модели, а её ответы могли пересказать найденное, — поэтому шлюз держит разговор у неё (по умолчанию сутки)." }));
    if (d.cause) box.append(linkedReq(d, d.cause, "Из-за запроса " + when(d.cause.time) + " — " + reasonsText(d.cause.local)));
    else box.append(el("p", { text: "Запрос, с которого это началось, страница не нашла: он раньше прочитанных квитанций." }));
  }
  if (d.down) {
    box.append(el("p", { text: downText(d) }));
    if (d.cause) box.append(linkedReq(d, d.cause, d.down.of ? "Попытка в облако, " + when(d.cause.time) : "Началось с запроса " + when(d.cause.time)));
  }
  return box;
}

// ЗАДАЧИ (вкладка, п. 126): список задач, названных в запросах, и страница
// одной — кто над ней работал, какие модели и сколько токенов, сеансы, отказы,
// что агенты сделали в базах, — а под ней лента её запросов. Номер — со слов
// человека, и об этом страница говорит.

// tok — токены коротко: 850, 12 тыс., 3,4 млн.
function tok(n) {
  n = n || 0;
  if (n < 10000) return num(n);
  if (n < 1e6) return num(Math.round(n / 1000)) + " тыс.";
  return (n / 1e6).toLocaleString("ru-RU", { maximumFractionDigits: 1 }) + " млн";
}
// tokens — «вход / выход». Вход — весь, вместе с тем, что модель взяла из
// кэша: у Claude Code это почти весь вход, а API считает его отдельно.
const tokensIn = (s) => (s.tokens_in || 0) + (s.tokens_cache || 0);
const tokens = (s) => tok(tokensIn(s)) + " / " + tok(s.tokens_out);
const tokensNote = (s) => "вход " + num(tokensIn(s)) + (s.tokens_cache ? ", из них через кэш модели " + num(s.tokens_cache) : "") + "; выход " + num(s.tokens_out);

// troubles — отказы и сбои счёта s одной строкой; нет их — пусто.
function troubles(s) {
  const box = el("span", {});
  if (s.refused) box.append(el("span", { class: "badmark", text: "отказов: " + num(s.refused) }));
  if (s.refused && s.errors) box.append(" · ");
  if (s.errors) box.append(el("span", { class: "warnmark", text: "сбоев: " + num(s.errors) }));
  return box;
}

// Страница задачи — по адресу «#task=PAY-142»: ссылку на неё можно положить в
// саму задачу, а «назад» браузера её закрывает.
function taskOfHash() {
  const m = /^#task=(.+)$/.exec(location.hash);
  try { return m ? decodeURIComponent(m[1]) : ""; } catch (e) { return ""; }
}
function openTask(id) {
  if (taskOfHash() === id) showTask(id); else location.hash = "task=" + encodeURIComponent(id);
}

// showTask — страница задачи id; "" — назад, к тому, откуда её открыли.
// Страница — вся задача: прежний отбор на это время снят и возвращается.
function showTask(id) {
  $("detail").hidden = true;
  if (id) {
    if (!state.ticket) {
      state.back = { tab: state.tab, user: state.user, route: state.route, why: state.why, dept: state.dept, session: state.session, q: $("q").value, from: $("from").value, to: $("to").value };
    }
    Object.assign(state, { tab: "tickets", ticket: id, user: "", route: "", why: "", dept: "", session: null });
    $("q").value = ""; $("from").value = ""; $("to").value = "";
  } else {
    if (!state.ticket) return;
    const b = state.back || { tab: "tickets", user: "", route: "", why: "", dept: "", session: null, q: "", from: "", to: "" };
    Object.assign(state, { ticket: "", back: null, tab: b.tab, user: b.user, route: b.route, why: b.why, dept: b.dept, session: b.session });
    $("q").value = b.q; $("from").value = b.from; $("to").value = b.to;
  }
  $("dept").value = state.dept;
  $("ticket").textContent = "";
  state.usersAt = 0;
  arrange();
  showTabs();
  refresh(true);
}

// showSession — лента одного сеанса (номер сеанса даёт клиент, поэтому с ним —
// и сотрудник). На странице задачи — его запросы по этой задаче.
function showSession(user, session) {
  closeDetail();
  state.session = { user, session };
  if (state.tab !== "requests" && !state.ticket) { state.tab = "requests"; arrange(); }
  state.route = ""; state.why = ""; $("q").value = "";
  refresh(true);
}

// readSoFar — сколько прочитано: сдвинулось — есть новое. У своего журнала
// счёта квитанций нет: его меняют число своих запросов и время последнего.
const readSoFar = (st) => [st.receipts, st.requests, st.last].join("|");

// refreshTickets — опрос списка задач: счёт — по всем запросам с номерами (на
// полумиллионе запросов в базе — почти секунда), поэтому заново — когда
// прочитано новое, и не чаще раза в четверть минуты.
async function refreshTickets(full) {
  if (full) state.gen++;
  else if (state.busy) return;
  const gen = state.gen;
  state.busy = true;
  try {
    const st = await api("/api/status");
    if (gen !== state.gen) return;
    if (full || (readSoFar(st) !== state.receipts && Date.now() - state.tix.at > 15000)) {
      const [rows, users] = await Promise.all([api("/api/tickets?" + common(true)), api("/api/users")]);
      if (gen !== state.gen) return;
      state.receipts = readSoFar(st); state.tix.at = Date.now();
      state.users = users; state.usersAt = Date.now();
      renderUsers(users);
      renderTickets(rows);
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

function renderTickets(rows) {
  const sig = JSON.stringify(rows);
  if (sig === state.tix.sig) return;
  state.tix.sig = sig;
  const tb = $("t-rows");
  tb.textContent = "";
  for (const t of rows) {
    const who = t.people.slice(0, 5).join(", ") + (t.people.length > 5 ? " и ещё " + (t.people.length - 5) : "");
    const tr = el("tr", {}, el("td", {}, el("b", { text: t.ticket })), el("td", { title: t.people.join(", "), text: who }), el("td", { text: t.sessions ? num(t.sessions) : "—" }), el("td", { text: num(t.requests) }),
      el("td", { title: tokensNote(t), text: tokens(t) }), el("td", {}, troubles(t)), el("td", { text: when(t.last) }));
    tr.onclick = () => openTask(t.ticket);
    tb.append(labelled(tr, ["Задача", "Кто работал", "Сеансов", "Запросов", "Токены: вход / выход", "Отказы и сбои", "Последний запрос"]));
  }
  const filtered = state.user || state.dept || $("q").value.trim() || $("from").value || $("to").value;
  $("t-empty").hidden = rows.length > 0;
  $("t-empty").textContent = filtered ? "Под этот отбор задач нет."
    : state.me && state.me.own ? (ownAgents().length ? "В ваших запросах и запросах ваших агентов номеров задач нет." : "В ваших запросах номеров задач нет.")
    : state.me && !state.me.all ? "В запросах сотрудников ваших отделов номеров задач нет."
    : "Номеров задач в запросах пока нет.";
}

// labelled — ячейки строки с именами своих столбцов: на узком экране шапки
// таблицы нет, и числа без имени ничего не говорят (app.css).
function labelled(tr, head) {
  [...tr.children].forEach((td, i) => { if (td.textContent) td.dataset.label = head[i]; });
  return tr;
}

// renderTask — сводка задачи над лентой её запросов.
function renderTask(p) {
  const sig = JSON.stringify([p, state.session]);
  if (sig === state.tix.sig) return;
  state.tix.sig = sig;
  const box = $("ticket");
  box.textContent = "";
  const back = el("button", { type: "button", class: "linklike", text: state.back && state.back.tab !== "tickets" ? "← назад" : "← все задачи" });
  back.onclick = () => { location.hash = ""; };
  box.append(back, el("h2", { class: "ttitle", text: "Задача " + state.ticket }));
  if (p.gone) {
    box.append(el("p", { class: "aempty", text: $("from").value || $("to").value || state.user || state.dept ? "Под этот отбор запросов по задаче нет." : "Запросов с таким номером среди видимых вам нет." }));
    return;
  }
  box.append(el("p", { class: "hint", text: "По тексту запросов: номер назвал сотрудник, и он мог ошибиться или взяться за новую задачу, не назвав её."
    + (state.me && state.me.own ? (ownAgents().length ? " Показаны только ваши запросы и запросы ваших агентов." : " Показаны только ваши запросы.") : state.me && !state.me.all ? " Показаны только сотрудники ваших отделов." : "") }));

  const tiles = el("div", { class: "tiles" });
  const tile = (n, what, note, click) => {
    const t = el(click ? "button" : "div", { class: "tile", title: note || "" }, el("b", { text: n }), el("span", { text: what }));
    if (click) { t.type = "button"; t.onclick = click; }
    tiles.append(t);
  };
  tile(num(p.requests), plural(p.requests, "запрос", "запроса", "запросов"), "в облако " + num(p.cloud) + ", к локальной модели " + num(p.local) + ", не пропущено " + num(p.refused));
  const talks = p.sessions.filter((s) => s.session).length + (p.more_sessions || 0);
  tile(num(talks), plural(talks, "сеанс", "сеанса", "сеансов"));
  tile(tok(tokensIn(p)), "токенов на входе", tokensNote(p));
  tile(tok(p.tokens_out), "токенов на выходе", tokensNote(p));
  tile(num(p.refused), plural(p.refused, "отказ шлюза", "отказа шлюза", "отказов шлюза"), p.refused ? "показать запросы, которые не пропустили правила" : "", p.refused ? () => { state.session = null; state.route = state.route === "refused" ? "" : "refused"; refresh(true); } : null);
  if (p.errors) tile(num(p.errors), plural(p.errors, "сбой", "сбоя", "сбоев"));
  const acts = p.actions.length + (p.more_actions || 0) + (p.unread_actions || 0);
  const stopped = p.actions.filter((a) => a.outcome === "refused").length;
  if (acts) tile(num(acts), plural(acts, "действие", "действия", "действий") + " в базах" + (stopped ? ", остановлено " + num(stopped) : ""), "сервер баз (esmcp) остановил действие до фиксации: предел строк, правило");
  box.append(tiles);

  const table = (title, head, rows) => el("div", { class: "part" }, el("h3", { text: title }),
    el("table", { class: "ptable" }, el("thead", {}, el("tr", {}, ...head.map((h) => el("th", { text: h })))), el("tbody", {}, ...rows.map((tr) => labelled(tr, head)))));
  box.append(el("div", { class: "parts" },
    table("Кто работал", ["Сотрудник", "Запросов", "Токены: вход / выход", "Отказы и сбои"], p.people.map((u) => el("tr", {},
      el("td", {}, u.user, u.owner ? el("small", { text: "агент, отвечает " + u.owner }) : u.department ? el("small", { text: u.department }) : null),
      el("td", { text: num(u.requests) }), el("td", { title: tokensNote(u), text: tokens(u) }), el("td", {}, troubles(u))))),
    table("Модели", ["Модель", "Запросов", "Токены: вход / выход", "Отказы и сбои"], p.models.map((m) => el("tr", {},
      el("td", { text: m.model }), el("td", { text: num(m.requests) }), el("td", { title: tokensNote(m), text: tokens(m) }), el("td", {}, troubles(m)))))));

  const on = (s) => state.session && state.session.user === s.user && state.session.session === s.session;
  const sessions = table("Сеансы", ["Начало", "Сотрудник", "Первый вопрос по задаче", "Запросов", "Токены: вход / выход", "Отказы и сбои"], p.sessions.map((s) => {
    const tr = el("tr", { class: on(s) ? "on" : "" },
      el("td", { text: when(s.first) }),
      el("td", {}, s.user, s.client ? el("small", { title: "со слов клиента, не доказательство", text: programName(s.client) }) : null),
      el("td", {}, withHidden(el("div", { class: "clip" }), s.text || (s.session ? "вопроса среди запросов задачи нет" : "без сеанса")), s.questions > 1 ? el("small", { text: "и ещё " + (s.questions - 1) + " " + plural(s.questions - 1, "вопрос", "вопроса", "вопросов") }) : null),
      el("td", { text: num(s.requests) }), el("td", { title: tokensNote(s), text: tokens(s) }), el("td", {}, troubles(s)));
    if (s.session) {
      tr.title = on(s) ? "показать все сеансы задачи" : "показать запросы этого сеанса";
      tr.onclick = () => { if (on(s)) { state.session = null; refresh(true); } else showSession(s.user, s.session); };
    } else {
      tr.className = "plain";
    }
    return tr;
  }));
  sessions.classList.add("sessions");
  if (p.more_sessions) sessions.append(el("p", { class: "hint", text: "И ещё сеансов: " + num(p.more_sessions) + " — выберите даты или сотрудника." }));
  box.append(sessions);

  if (acts) {
    const did = el("div", { class: "part" }, el("h3", { text: "Действия в базах" }), ...p.actions.map(actLine));
    if (p.more_actions) did.append(el("p", { class: "hint", text: "И ещё действий: " + num(p.more_actions) + " — раньше показанных." }));
    if (p.unread_actions) did.append(el("p", { class: "hint", text: "Действий, чьих квитанций среди видимых нет: " + num(p.unread_actions) + "." }));
    box.append(did);
  }
  box.append(el("h3", { text: "Лента запросов" }));
}

// actLine — действие в базе одной строкой: исход, где, зачем, что и сколько
// строк; нажатое открывает карточку действия.
function actLine(a) {
  const [word, kind] = outcomeOf(a);
  const b = el("button", { type: "button", class: "actline a-" + (kind === "muted" ? "none" : kind) },
    el("span", { class: kind === "ok" ? "okmark" : kind === "bad" ? "badmark" : kind === "warn" ? "warnmark" : "tag", text: (kind === "ok" ? "✓ " : "") + word }),
    el("span", { class: "tag", text: a.source }),
    el("span", { text: a.reason || (a.undoes ? "откат действия" : "причина не названа") }),
    el("small", { text: [when(a.time), agentOf(a), !isRecord(a) && rowsOf(a) ? "строк: " + rowsOf(a) : "", checkedOf(a), causeOf(a), approvalOf(a), a.undo && a.undo.outcome === "committed" ? "отменено" : ""].filter(Boolean).join(" · ") }),
    a.what ? el("small", { class: "calls", text: a.what }) : null);
  b.onclick = () => showAction(a.ref);
  return b;
}

// askedFor — за каким вопросом человека шло действие: номер действия шлюз
// записал в квитанцию запроса, который принёс модели его результат.
function askedFor(d) {
  const box = el("div", { class: "from" }, el("h3", { text: "Запрос сотрудника, за которым шло действие" }));
  const f = d.from;
  if (!f) {
    box.append(el("p", { class: "hint", text: "Среди видимых его нет: агент обращался к модели мимо шлюза, или запрос раньше прочитанных квитанций." }));
    return box;
  }
  if (f.ticket) box.append(el("div", { class: "ticket" }, taskChip(f.ticket), el("small", { text: "по тексту запроса" })));
  if (f.question) {
    const q = el("button", { type: "button", class: "cause" },
      el("span", { class: "when", text: f.user + ", " + when(f.question.time) + " · открыть" }), withHidden(el("span", { class: "ctext" }), f.question.text));
    q.onclick = () => { state.trail = []; showDetail(f.question.req); };
    box.append(q);
  }
  if (f.asked) box.append(el("p", { class: "hint", text: "Результата действия модель не получила: ответ в чате остановили или он оборвался. Запрос найден по разговору." }));
  const c = el("button", { type: "button", class: "linklike", text: (f.question ? "Шаг" : "Запрос") + (f.asked ? ", в ответ на который модель попросила действие: " : ", который принёс модели результат действия: ") + when(f.time) + " · открыть" });
  c.onclick = () => { state.trail = []; showDetail(f.req); };
  box.append(el("p", {}, c));
  return box;
}

// ДЕЙСТВИЯ В БАЗАХ (вкладка): что агенты сделали в PostgreSQL, 1С и системах с
// HTTP API через серверы esmcp, по их квитанциям (/api/actions). Строка — действие: кто,
// где, причина со слов агента, что выполнялось, сколько строк и чем
// кончилось. Вкладка есть, когда у esview названы источники ("actions").

// OUTCOMES — исход действия: слово и вид метки. CAUSES — почему сервер
// остановил действие. Неизвестное показано как записано.
const OUTCOMES = {
  committed: ["выполнено", "ok"],
  refused: ["остановлено", "bad"],
  failed: ["ошибка, отменено", "bad"],
  unknown: ["неизвестно", "warn"],
  pending: ["исхода нет", "muted"],
  escaped: ["вышло из-под контроля", "bad"],
};
const CAUSES = {
  "row-limit": "меняло больше строк, чем можно за одно действие",
  "window-rows": "превышен предел строк за окно времени",
  "read-limit": "превышен предел чтения за окно времени: ответ агенту не отдан",
  "rate": "слишком много действий в минуту",
  "timeout": "шло дольше предела и отменено",
  "unknown": "связь оборвалась на фиксации: могло выполниться",
  "cannot-tell": "исход оборванного действия не узнать",
  "cancelled": "клиент отказался от вызова",
  "role": "учётная запись сервера в базе не своя",
  "escaped": "SQL агента сам закрыл транзакцию сервера",
  "no-intent": "выполнено без квитанции намерения",
  "no-rule": "ни одно правило не пускает этого сотрудника к базе",
  "read-only": "по правилу сотруднику здесь можно только читать",
  "no-undo": "правило не даёт сотруднику откатывать действия",
  "needs-approval": "нужно одобрение человека",
  "not-approved": "одобрение, которое назвал агент, не годится",
  "denied": "запретил человек",
  "repeated": "такое же изменение уже послано, и чем оно кончилось, агент мог не узнать",
  "asked-again": "ответ в чате попросили заново, а прежний данные уже изменил",
  "stopped": "агентов остановили люди",
};
// BY_RULES — отказы по правилам (п. 118): сервер ничего не выполнял.
const BY_RULES = new Set(["no-rule", "read-only", "no-undo"]);
// policyOf — по каким правилам сервер пустил вызов: «правило 2 · версия
// 1a2b3c4d5e6f»; у сервера без правил — "".
const policyOf = (e) => !e.policy ? "" : (e.policy.rule ? "правило " + e.policy.rule : "ни одно правило не подошло") + " · версия " + e.policy.version.slice(0, 12);
// isRecord — изменение одной записи в системе с HTTP API: строк в нём нет, а
// откатить посланное нельзя, и слова об исходе у него свои (RECORD).
const isRecord = (e) => e.kind === "change";
const RECORD = { "window-rows": "превышен предел записей за окно времени", "unknown": "ясного ответа системы нет: могло выполниться" };
const outcomeOf = (e) => (isRecord(e) && e.outcome === "failed" ? ["не сделано", "bad"] : own(OUTCOMES, e.outcome) || [e.outcome || "исхода нет", "muted"]);
const causeOf = (e) => (e.cause ? ((isRecord(e) && own(RECORD, e.cause)) || own(CAUSES, e.cause) || e.cause) + (e.by ? ": " + e.by : "") : "");
const opOf = (op) => own(OPS, op) || op;
const OPS = { create: "создано", update: "изменено", mark: "помечено", delete: "удалено", post: "проведено", unpost: "распроведено" };

// rowsOf — сколько строк затронуло действие; у остановленного и отменённого
// — сколько оно меняло до отката. «Не изменены» — только там, где сервер
// откатил сам: у исхода «неизвестно» (связь оборвалась на фиксации) и у
// прочих строки могли и измениться (P-719).
function rowsOf(e) {
  if (e.rows_unknown) return "неизвестно";
  if (!e.rows) return "";
  const n = num(e.rows);
  if (e.outcome === "committed" || e.outcome === "pending") return n;
  if (e.outcome === "refused" || e.outcome === "failed") return n + " (не изменены)";
  return n + " (изменены ли — неизвестно)";
}

// checkedOf — что показала запись, прочтённая после изменения, когда это не
// просто «сделано».
function checkedOf(e) {
  if (!isRecord(e)) return "";
  if (e.seen === "other") return e.outcome === "committed" ? "сейчас в записи стоит иное" : "в записи стоит иное";
  if (e.seen === "unread") return "запись после изменения не прочиталась";
  return e.outcome === "committed" && e.settled_by ? "ответа не было: выяснено по записи" : "";
}

// changesOf — изменения 1С одной строкой: «создано 2, проведено 1».
function changesOf(e) {
  const n = new Map();
  for (const c of e.changes || []) n.set(c.op, (n.get(c.op) || 0) + 1);
  const parts = [...n].map(([op, k]) => opOf(op) + " " + k);
  if (e.changes_more) parts.push("и ещё " + e.changes_more);
  return parts.join(", ");
}

// agentOf — кто действовал, одной фразой. Через сервер MCP действует агент, а в
// квитанции — имя, с чьим токеном он пришёл; у личного токена и у вызова из чата
// это имя человека (of_person — по списку сотрудников).
const agentOf = (e) => e.of_person ? "агент сотрудника " + e.agent : e.agent || "—";

// actorOf — то же подписью под именем: без неё строка читалась бы так, будто
// менял базу сам человек. esundo запускает человек.
function actorOf(e) {
  if (e.tool === "esundo") return el("small", { text: "действовал сам человек, программой esundo" });
  if (e.owner) return el("small", { text: "агент, отвечает " + e.owner });
  if (e.via) return el("small", { title: "человек просил в чате, а вызов сделала модель, которая ему там отвечает", text: "действовала модель чата" });
  return e.of_person
    ? el("small", { title: "вызов пришёл через сервер MCP с личным токеном " + e.agent + ": выполнял его агент, а не сам человек", text: "действовал агент этого человека" })
    : el("small", { text: "действовал агент" });
}

// undoneOf — что стало с действием потом: его откат и чем он кончился. У
// esundo квитанции исхода нет — откат «начат», а выполнен ли, скажет база.
function undoneOf(e) {
  const u = e.undo;
  if (!u) return "";
  const who = agentOf(u) + (u.tool === "esundo" ? " (человек, esundo)" : "") + (u.source !== e.source ? " · по квитанциям «" + u.source + "»" : "");
  if (u.outcome === "committed") return "↩ отменено: " + who + ", " + when(u.time);
  if (u.outcome === "pending") return "↩ откат начат: " + who + ", " + when(u.time) + " — исхода в квитанциях нет";
  return "↩ откат не прошёл (" + outcomeOf(u)[0] + "): " + who + ", " + when(u.time);
}

// approvalOf — одобрение человеком (п. 127) одной строкой: кто разрешил — у
// действия, которое по нему пошло; чем кончилось — у остановленного до
// решения. Решают на странице esapprove, и сами решения здесь не видны.
function approvalOf(e) {
  if (e.approved) return (e.outcome === "refused" || e.outcome === "failed" ? "шло по одобрению — " : "одобрение — ") + e.approved.by;
  if (!e.ask) return "";
  if (e.ran) return "→ одобрено, " + when(e.ran.time) + ": " + outcomeOf(e.ran)[0];
  if (e.void) return "запрос не действует: сервер подняли из копии";
  return e.ask.same ? "то же самое уже ждёт решения" : "";
}

function aparams(before) {
  const p = new URLSearchParams();
  if (state.dept) p.set("department", state.dept);
  if (state.user) p.set("user", state.user);
  if ($("q").value.trim()) p.set("q", $("q").value.trim());
  if ($("from").value) p.set("from", dayStart($("from").value, 0));
  if ($("to").value) p.set("to", dayStart($("to").value, 1));
  if (state.acts.source) p.set("source", state.acts.source);
  if (state.acts.outcome) p.set("outcome", state.acts.outcome);
  if (before) p.set("before", before);
  p.set("limit", String(PAGE));
  return p.toString();
}

// ФАЙЛЫ (esme, п. 135): что вызов инструмента сделал с файлами человека и чем
// это вернуть. Строка и карточка — свои: слова о базе здесь не о том.
const FILE_OPS = { deleted: ["−", "стёрт", "bad"], modified: ["~", "изменён", "warn"], created: ["+", "создан", "ok"] };
const didCounts = (d) => [["deleted", d.deleted], ["modified", d.modified], ["created", d.created]].filter(([, n]) => n);
const didWords = (d) => didCounts(d).map(([op, n]) => ({ deleted: "стёрто", modified: "изменено", created: "создано" }[op]) + ": " + num(n)).join(", ") || "служебные файлы git";
const noEnd = (e) => e.outcome === "unknown";
function filesRow(e, fresh) {
  const d = e.did, undone = e.undo && e.undo.outcome === "committed";
  const tr = el("tr", { class: (noEnd(e) ? "a-warn" : d.deleted ? "a-bad" : "a-none") + (fresh ? " fresh" : "") });
  const what = el("td", {}, el("div", { class: "calls cmd", title: e.what || e.tool, text: e.what || (e.undoes ? "Возврат файлов" : "Правка файла (" + e.tool + ")") }));
  const names = d.files.filter((f) => f.op !== "created").concat(d.files.filter((f) => f.op === "created")).slice(0, 4).map((f) => f.path);
  const more = d.deleted + d.modified + d.created - names.length || 0;
  what.append(el("span", { class: "sub", text: names.join(", ") + (more > 0 ? " и ещё " + num(more) : "") }));
  if (e.undoes) what.append(el("span", { class: "sub", text: "↩ возвращает то, что сделало изменение " + e.undoes.replace(/^change-/, "") }));
  const counts = el("td", {});
  for (const [op, n] of didCounts(d)) counts.append(el("span", { class: "fcount " + FILE_OPS[op][2], title: FILE_OPS[op][1], text: FILE_OPS[op][0] + num(n) }), " ");
  const out = el("td", {}, undone ? el("span", { class: "okmark", text: "↩ возвращено" }) : noEnd(e) ? el("span", { class: "warnmark", text: "конец неизвестен" }) : el("span", { class: "tag", text: "сделано" }));
  if (!e.intact) out.append(el("small", { class: "problem", text: "⚠ квитанция не цела" }));
  tr.append(el("td", { text: when(e.time) }), el("td", { text: e.undoes ? "вы" : programName(e.client) || "агент" }), el("td", {}, el("small", { text: d.dir })), what, counts, out);
  tr.onclick = () => showAction(e.ref);
  return tr;
}
function filesCard(d) {
  const body = $("detail-body"), did = d.did, undone = d.undo && d.undo.outcome === "committed";
  body.textContent = "";
  body.append(el("h2", { text: (d.undoes ? "Возврат файлов" : programName(d.client) || "Агент") + " · " + when(d.time) }));
  if (!d.intact) body.append(el("p", { class: "problem", text: "⚠ Квитанция не цела: " + problemRu(d.problem) }));
  if (d.full) body.append(el("h3", { text: "Команда" }), el("pre", { text: d.full }));
  else if (!d.undoes) body.append(el("p", { class: "note", text: "Файл правил сам инструмент агента: " + d.tool + "." }));
  const box = el("div", { class: "why-box " + (undone ? "ok" : noEnd(d) ? "warn" : did.deleted ? "bad" : "muted") });
  box.append(el("p", { text: "Папка " + did.dir + ". " + didWords(did).replace(/^./, (c) => c.toUpperCase()) + "." }));
  if (noEnd(d)) box.append(el("p", { text: "Чем кончился вызов, программа не сказала: его прервали, запретили, или он ушёл в фон. В это время файлы могли менять и вы сами." }));
  if (undone) box.append(el("p", { text: "Файлы уже возвращены: " + when(d.undo.time) + "." }));
  body.append(box);
  if (did.how) {
    const copy = el("button", { type: "button", class: "linklike", text: "скопировать" });
    copy.onclick = async () => { try { await navigator.clipboard.writeText(did.how); copy.textContent = "скопировано"; } catch (e) { copy.textContent = "выделите и скопируйте"; } };
    body.append(el("p", { class: "resume" }, d.undoes ? "Отменить этот возврат: " : "Вернуть, как было: ", el("code", { text: did.how }), " ", copy, el("br"), "Команда сначала покажет, что вернётся; файлы, которые с тех пор изменились, она не тронет."));
  }
  const talk = talkOf(d.client === "codex" ? "openai" : "anthropic", d.session);
  if (talk) body.append(el("p", { class: "resume" }, "Разговор, в котором это сделано: ", el("code", { text: talk })));
  if (d.undoes_ref) {
    const b = el("button", { type: "button", class: "linklike", text: "↩ Возвращает изменение " + d.undoes.replace(/^change-/, "") + " · открыть" });
    b.onclick = () => showAction(d.undoes_ref);
    body.append(el("p", {}, b));
  }
  const ul = el("ul", { class: "files" });
  for (const f of did.files) {
    const [sign, word, kind] = own(FILE_OPS, f.op) || ["", f.op, ""];
    ul.append(el("li", {}, el("span", { class: "fcount " + kind, title: word, text: sign }), " ", el("span", { text: f.path }), f.size ? el("small", { text: " " + sizeOf(f.size) }) : null,
      f.no_copy ? el("small", { class: "problem", text: " копии нет: " + (own(NO_COPY, f.no_copy) || f.no_copy) }) : null));
  }
  if (did.more) ul.append(el("li", { text: "… и ещё " + num(did.more) }));
  body.append(el("h3", { text: "Файлы" }), ul);
  $("detail").hidden = false;
  $("detail").querySelector(".card").scrollTop = 0;
}
const NO_COPY = {
  "a folder of dependencies or a cache: it is not copied": "папка зависимостей или кэш — её ставят заново",
  "over the size limit of one file": "файл больше предела",
  "it could not be read": "файл не прочитался",
  "it is on another disk": "на другом диске",
  "the folder outgrew the limits": "папка переросла пределы",
};

function actionRow(e, fresh) {
  if (e.did) return filesRow(e, fresh);
  const [word, kind] = outcomeOf(e);
  const tr = el("tr", { class: "a-" + (kind === "muted" ? "none" : kind) + (fresh ? " fresh" : "") });
  const what = el("td", {}, el("div", { class: "reason" + (e.reason ? "" : " none"), text: e.reason || (e.undoes ? "откат действия" : "причина не названа") }));
  if (e.from && e.from.ticket) what.prepend(el("div", { class: "ticket" }, taskChip(e.from.ticket, "задача — по тексту запроса, за которым шло действие")));
  // Длина целого — в байтах: с длиной строки её не сравнить, и целый SQL с
  // русскими словами выглядел обрезанным (P-927).
  if (e.what) what.append(el("div", { class: "calls", title: e.what, text: e.what + (e.kind !== "ops" && e.what_len > new TextEncoder().encode(e.what).length ? " …" : "") }));
  if (e.undoes) what.append(el("span", { class: "sub", text: "↩ возвращает действие " + e.undoes }));
  const ch = changesOf(e);
  if (ch) what.append(el("span", { class: "sub", text: ch }));
  const mark = el("span", { class: kind === "ok" ? "okmark" : kind === "bad" ? "badmark" : kind === "warn" ? "warnmark" : "tag", text: (kind === "ok" ? "✓ " : "") + word });
  const out = el("td", {}, mark);
  for (const cause of [causeOf(e), checkedOf(e)]) if (cause) out.append(el("small", { text: cause }));
  for (const later of [approvalOf(e), undoneOf(e)]) if (later) out.append(el("span", { class: "undone", text: later }));
  if (!e.intact) out.append(el("small", { class: "problem", text: "⚠ квитанция не цела" }));
  tr.append(
    el("td", { text: when(e.time) }),
    el("td", {}, el("div", { text: e.agent || "—" }), viaMark(e), actorOf(e), el("small", { text: e.via ? "" : e.client || "" })),
    el("td", {}, el("span", { class: "tag", text: e.source }), el("small", { text: e.tool + (e.xid ? " · транзакция " + e.xid : "") + (e.policy && e.policy.rule ? " · правило " + e.policy.rule : "") })),
    what,
    el("td", { text: isRecord(e) ? "1 запись" : rowsOf(e) }),
    out);
  tr.onclick = () => showAction(e.ref);
  return tr;
}

function renderActions(rows, full) {
  const a = state.acts;
  const known = a.known;
  a.known = new Set(rows.map((e) => e.ref));
  const sig = JSON.stringify(rows);
  if (!full && sig === a.sig) return;
  a.rows = rows;
  const tb = $("a-rows");
  tb.textContent = "";
  for (const e of rows) {
    // Строка, которую не удалось нарисовать, не оставляет вкладку пустой.
    try { tb.append(actionRow(e, !full && known && !known.has(e.ref))); }
    catch (err) { tb.append(el("tr", {}, el("td", { colspan: "6", class: "problem", text: "строку действия " + e.id + " не показать: " + err.message }))); }
  }
  a.sig = sig;
  $("a-more").hidden = !a.more;
  const filtered = state.user || a.source || a.outcome || $("q").value.trim() || $("from").value || $("to").value || state.dept;
  $("a-empty").hidden = rows.length > 0;
  $("a-empty").textContent = filtered ? "Под этот отбор действий нет."
    : state.me && state.me.personal ? "Агенты ещё ничего не сделали с вашими файлами. Codex о них говорит, когда вы разрешите ему хуки (он спросит сам, или /hooks)."
    : state.me && !state.me.all ? "Действий сотрудников ваших отделов нет. Агента, которого нет в списке сотрудников, видит тот, кто видит всех."
    : "Действий пока нет: серверы ещё ничего не записали или их файлы квитанций пусты.";
  const who = $("a-who");
  who.textContent = "";
  if (state.user) who.append("Сотрудник: " + state.user + ". ");
  who.append((state.me && state.me.personal ? "Показано изменений: " : "Показано действий: ") + num(rows.length));
}

// Чтения агентов сводкой за неделю: квитанция о каждом пишется, когда её просит
// правило (log_reads или предел чтения).
function renderReads(list) {
  $("a-reads").hidden = !list.length;
  if (!list.length) return;
  const sum = (k) => list.reduce((n, r) => n + r[k], 0);
  $("a-reads-sum").textContent = "Чтения за 7 дней: " + num(sum("reads")) + " · строк: " + num(sum("rows")) + " · " + sizeOf(sum("bytes"));
  const tb = $("a-reads-rows");
  tb.textContent = "";
  for (const r of list) {
    tb.append(el("tr", {},
      el("td", { text: agentOf(r) }),
      el("td", {}, el("span", { class: "tag", text: r.source })),
      el("td", { "data-label": "Чтений" }, num(r.reads), r.failed ? el("small", { text: "не удалось: " + num(r.failed) }) : null),
      el("td", { "data-label": "Строк", text: num(r.rows) }),
      el("td", { "data-label": "Объём", text: sizeOf(r.bytes) }),
      el("td", { "data-label": "Самый плотный час", text: "до " + num(r.hour_rows) + " строк, " + sizeOf(r.hour_bytes) })));
  }
}

// Сводка вкладки: источники и исходы — это и отбор.
function renderActionChips(st) {
  const a = state.acts;
  const box = $("a-chips");
  box.textContent = "";
  const chip = (text, on, click, title) => {
    const b = el("button", { type: "button", class: "chip", "aria-pressed": String(on), title: title || "" }, text);
    b.onclick = click;
    box.append(b);
  };
  if (st.sources.length > 1) {
    chip("Все базы", !a.source, () => { a.source = ""; refresh(true); });
    for (const s of st.sources) {
      chip(s.name + " · " + num(s.actions), a.source === s.name, () => { a.source = a.source === s.name ? "" : s.name; refresh(true); },
        "квитанций: " + num(s.receipts) + (s.not_intact ? ", не целы: " + num(s.not_intact) : ""));
    }
    box.append(el("span", { class: "sep" }));
  }
  chip("Все исходы", !a.outcome, () => { a.outcome = ""; refresh(true); });
  for (const o of ["committed", "refused", "failed", "unknown", "pending"]) {
    chip(OUTCOMES[o][0], a.outcome === o, () => { a.outcome = a.outcome === o ? "" : o; refresh(true); });
  }
}

function renderActionsStatus(st) {
  const box = $("status");
  box.textContent = "";
  renderRestored(st.restored);
  if (state.me && state.me.own) { box.append(state.me.personal ? "Что агенты сделали с вашими файлами: копии — на этом компьютере" : ownAgents().length ? "Действия ваших агентов в базах" : "Действия вашего агента в базах"); return; }
  box.append("Серверов: " + num(st.sources.length) + " · квитанций: " + num(st.receipts) + " · действий: " + num(st.actions) + " · ");
  box.append(st.not_intact ? el("span", { class: "bad", text: "при чтении файлов не целы: " + num(st.not_intact) })
    : el("span", { class: "ok", text: "при чтении файлов все целы" }));
  box.append(" · последняя: " + when(st.last));
  $("n-actions").textContent = st.actions ? "· " + num(st.actions) : "";
}

// refreshActions — опрос вкладки действий: список невелик и рисуется заново,
// когда изменился; новое подсвечивается.
async function refreshActions(full) {
  if (full) state.gen++;
  else if (state.busy) return;
  const gen = state.gen;
  const a = state.acts;
  state.busy = true;
  try {
    const stale = full || Date.now() - state.usersAt > 30000;
    const [page, users] = await Promise.all([api("/api/actions?" + aparams()), stale ? api("/api/users") : null]);
    if (gen !== state.gen) return;
    if (users) { state.users = users; renderUsers(users); state.usersAt = Date.now(); }
    let rows = page.actions;
    const fresh = new Set(rows.map((e) => e.ref));
    if (full || a.rows.length <= PAGE || !a.rows.some((e) => fresh.has(e.ref))) {
      // Первая страница — весь список: есть ли дальше, говорит её длина. Так
      // и при опросе: список, открытый короче страницы, дорастал до неё, а
      // «Показать ещё» не появлялось (P-722). И так же, когда за один опрос
      // пришло больше страницы нового: дочитанное раньше с ней не сходится,
      // между ними дыра — оно сбрасывается.
      a.more = rows.length === PAGE;
    } else {
      // Дочитанное «Показать ещё» остаётся под свежей первой страницей.
      rows = rows.concat(a.rows.filter((e) => !fresh.has(e.ref)));
    }
    renderActionChips(page.status);
    renderActions(rows, full);
    renderActionsStatus(page.status);
    renderReads(page.reads || []);
    live(true);
  } catch (e) {
    if (e.message !== "unauthorized") live(false, e);
  } finally {
    if (gen === state.gen) state.busy = false;
  }
}

async function moreActions() {
  const a = state.acts;
  const last = a.rows[a.rows.length - 1];
  if (!last) return;
  const gen = state.gen;
  const page = await api("/api/actions?" + aparams(last.ref));
  if (gen !== state.gen || a.rows[a.rows.length - 1] !== last) return;
  a.more = page.actions.length === PAGE;
  renderActions(a.rows.concat(page.actions), true);
}

// Карточка действия: кто → сервер → база, чем кончилось и почему, что
// выполнялось целиком, что изменилось, был ли откат.
async function showAction(id) {
  let d;
  try { d = await api("/api/actions/" + encodeURIComponent(id)); } catch (e) { return; }
  if (d.did) { filesCard(d); return; }
  const body = $("detail-body");
  body.textContent = "";
  const [word, kind] = outcomeOf(d);
  body.append(el("h2", { text: agentOf(d) + " · " + when(d.time) }));
  if (!d.intact) body.append(el("p", { class: "problem", text: "⚠ Квитанция не цела: " + problemRu(d.problem) }));
  const person = d.tool === "esundo"; // откат делает человек, не агент
  body.append(el("div", { class: "path" },
    el("span", { class: "node" }, agentOf(d), el("small", { text: person ? "человек" : d.via ? "через чат" : d.client || (d.of_person ? "с личным токеном" : "агент") })), arrow(),
    el("span", { class: "node" }, person ? "esundo" : "сервер esmcp", el("small", { text: person ? "откат" : d.tool })), arrow(),
    el("span", { class: "node" + (kind === "ok" ? " local" : "") }, d.source, el("small", { text: word }))));
  const box = el("div", { class: "why-box " + (isRecord(d) && d.outcome === "committed" && d.seen !== "new" ? "warn" : kind) });
  const cause = causeOf(d);
  box.append(el("p", { text: isRecord(d) ? recordStory(d, cause) : d.outcome === "committed" ? "Действие выполнено и зафиксировано в базе." + (d.rows ? " Изменено строк: " + num(d.rows) + "." : "")
    : d.outcome === "refused" && BY_RULES.has(d.cause) ? "Сервер не выполнял вызов: так решили правила. В базе ничего не изменилось. Причина: " + cause + "."
    : d.outcome === "refused" ? "Сервер остановил действие до фиксации: в базе ничего не изменилось." + (cause ? " Причина: " + cause + "." : "")
    : d.outcome === "failed" ? "Действие не выполнено и отменено: в базе ничего не изменилось." + (cause ? " Причина: " + cause + "." : "")
    : d.outcome === "unknown" ? "Чем кончилось действие, сервер не знает" + (cause ? ": " + cause : "") + ". Проверьте транзакцию в базе."
    : d.outcome === "pending" ? (d.tool === "esundo" ? "Это откат, который делает человек программой esundo: она пишет квитанцию перед откатом, а исхода не пишет."
      : "Квитанции исхода нет: сервер остановился посреди действия или оно ещё идёт.")
    : "Исход: " + word + (cause ? " (" + cause + ")" : "") + "." }));
  if (d.error) box.append(el("p", { text: "Сервер ответил агенту: " + d.error }));
  body.append(box);
  if (d.undo) {
    const b = el("button", { type: "button", class: "linklike", text: undoneOf(d) + " · открыть" });
    b.onclick = () => showAction(d.undo.ref);
    body.append(el("p", {}, b));
  }
  // Остановленное до решения и пошедшее по нему — два действия: из каждого
  // видно другое.
  const other = (text, ref) => {
    if (!ref) { body.append(el("p", { class: "hint", text })); return; }
    const b = el("button", { type: "button", class: "linklike", text: text + " · открыть" });
    b.onclick = () => showAction(ref);
    body.append(el("p", {}, b));
  };
  if (d.approved) other("Действие одобрил человек: " + d.approved.by + ". До решения оно было остановлено под номером " + d.approved.id, d.approved_ref);
  if (d.ask && d.ran) other("Человек одобрил, и агент повторил: действие " + d.ran.id + ", " + outcomeOf(d.ran)[0], d.ran.ref);
  else if (d.ask && d.void) other("Запрос больше не действует: сервер с тех пор подняли из копии. Выполнил ли его агент до поломки, здесь не видно — смотрите в хранилище улик или в самой системе");
  else if (d.ask && d.ask.same) other("То же самое уже ждало решения под номером " + d.ask.same);
  else if (d.ask) other("Решают на странице одобрений: без человека по этому правилу можно изменить строк — " + num(d.ask.over));
  if (d.undoes && d.undoes_ref) {
    const b = el("button", { type: "button", class: "linklike", text: "↩ Это откат действия " + d.undoes + " · открыть" });
    b.onclick = () => showAction(d.undoes_ref);
    body.append(el("p", {}, b));
  } else if (d.undoes) {
    body.append(el("p", { class: "hint", text: "↩ Это откат действия " + d.undoes + " (его квитанций среди прочитанного нет)" }));
  }
  if (!person) body.append(askedFor(d));
  body.append(el("h3", { text: person ? "Причина (со слов человека)" : "Причина (со слов агента)" }), el("pre", { text: d.reason || "не названа" }));
  if (d.change) body.append(el("h3", { text: "Изменение записи" }), recordTable(d));
  else if (d.full) {
    body.append(el("h3", { text: d.kind === "sql" ? "SQL" : d.kind === "query" ? "Запрос 1С" : isRecord(d) ? "Изменение записи" : "Операции 1С" }), el("pre", { text: pretty(d.kind, d.full) }));
  }
  if (d.tags && d.tags.length) body.append(el("h3", { text: "Ответ базы по командам" }), el("pre", { text: d.tags.join("\n") }));
  if (d.changes && d.changes.length) {
    const ul = el("ul", { class: "changes" });
    for (const c of d.changes) ul.append(el("li", { text: opOf(c.op) + ": " + c.type + (c.presentation ? " — " + c.presentation : "") + (c.ref ? " (" + c.ref + ")" : "") }));
    if (d.changes_more) ul.append(el("li", { text: "… и ещё " + d.changes_more }));
    body.append(el("h3", { text: "Что изменилось в 1С" }), ul);
  }
  const dl = el("dl");
  const kv = (k, v) => { if (v !== undefined && v !== null && v !== "" && v !== 0) dl.append(el("dt", { text: k }), el("dd", { text: String(v) })); };
  kv("Через", d.via ? "чат: сотрудника назвала служба " + d.via : "");
  kv("Где", d.source); kv("Инструмент", d.tool); kv("Исход", word + (own(OUTCOMES, d.outcome) ? " (" + d.outcome + ")" : ""));
  kv("Причина остановки", cause && cause + " (" + d.cause + ")"); if (!isRecord(d)) kv(d.kind === "sql" || d.xid ? "Строк" : "Объектов", rowsOf(d)); kv("Транзакция", d.xid);
  kv("Пользователь 1С", d.user_1c); kv("Клиент агента (с его слов)", d.client); kv("За агента отвечает", d.owner); kv("Правила", policyOf(d)); kv("Начато", when(d.time)); kv("Исход записан", d.settled ? when(d.ended) : "");
  kv("Цепочка квитанций", d.gateway); kv("Номер действия", d.id); kv("Примечание", d.note);
  if (!d.intact) kv("Проверка (как записана)", d.problem);
  body.append(el("h3", { text: "Подробности" }), dl);
  $("detail").hidden = false;
  $("detail").querySelector(".card").scrollTop = 0;
}

// recordStory — чем кончилось изменение записи в системе с HTTP API: не
// транзакция — ничего не откатывается, и «в базе» тут ни при чём.
function recordStory(d, cause) {
  const why = cause ? " Причина: " + cause + "." : "";
  switch (d.outcome) {
  case "committed":
    if (d.settled_by) return "Изменение сделано. Ответа системы не было, и сервер выяснил это по записи: новые значения на месте.";
    return d.seen === "other" ? "Система ответила, что изменение сделано, но в записи стоит иное (ниже): так решила её автоматика или человек, или эти поля она серверу не дала изменить."
      : d.seen === "unread" ? "Система ответила, что изменение сделано. Прочитать запись снова не вышло, и с ней это не сверено."
      : "Изменение сделано: система ответила «сделано», и сервер увидел новые значения в записи.";
  case "refused": return BY_RULES.has(d.cause) ? "Сервер не выполнял вызов: так решили правила. В систему ничего не ушло." + why
    : "Сервер остановил изменение до отправки: в системе ничего не изменилось." + why;
  case "failed": return "Изменение не сделано: в системе всё как было." + why;
  case "unknown": return "Сделано ли изменение, сервер не знает" + (cause ? ": " + cause : "") + ". Проверьте запись в системе; повторять изменение нельзя.";
  case "pending": return "Квитанции исхода нет: сервер остановился посреди изменения или оно ещё идёт.";
  }
  return "Исход: " + d.outcome + (cause ? " (" + cause + ")" : "") + ".";
}

// recordTable — поля записи: что было, что просил агент и, если после
// изменения стоит иное, — что там оказалось.
function recordTable(d) {
  const ch = d.change, now = new Map((ch.now || []).map((f) => [f.name, f.value]));
  const cell = (cls, v) => el("td", { class: cls }, v === null || v === undefined || v === "" ? el("span", { class: "none", text: "пусто" }) : v);
  const read = ch.read; // вызов остановлен раньше чтения записи — прежних значений никто не знает
  const head = el("tr", {}, el("th", { text: "Поле" }), read ? el("th", { text: "Было" }) : null, el("th", { text: d.outcome === "committed" && !now.size ? "Стало" : "Просил агент" }), now.size ? el("th", { text: "Оказалось" }) : null);
  const rows = el("tbody", {});
  for (const f of ch.fields) {
    rows.append(el("tr", {}, el("th", { text: f.name }), read ? cell("was", f.before) : null, cell("will", f.after), now.size ? (now.has(f.name) ? cell("now", now.get(f.name)) : el("td", { text: "то же" })) : null));
  }
  return el("div", {}, el("p", { class: "rec", text: ch.system + (ch.record ? ": " + ch.record : "") }), ch.fields.length ? el("table", { class: "record" }, el("thead", {}, head), rows) : null);
}

// pretty — операции 1С отступами; SQL и запрос — как записаны.
function pretty(kind, text) {
  if (kind !== "ops") return text;
  try { return JSON.stringify(JSON.parse(text), null, 2); } catch (e) { return text; }
}

// setTab — вкладка: запросы к моделям, задачи или действия в базах. Отбор по
// сотруднику, отделу, словам и датам — общий.
function setTab(tab) {
  if (location.hash) history.replaceState(null, "", location.pathname + location.search); // страница задачи закрыта
  state.ticket = ""; state.back = null;
  state.tab = tab;
  if (tab !== "requests") state.session = null;
  arrange();
  refresh(true);
}

// arrange — что на экране при этой вкладке. Страница задачи — сводка по ней и
// под ней та же лента запросов.
function arrange() {
  const tab = state.tab, feed = tab === "requests" || !!state.ticket;
  for (const t of ["requests", "tickets", "actions", "settings", "report"]) $("tab-" + t).setAttribute("aria-pressed", String(t === tab));
  $("routes").hidden = tab !== "requests";
  $("who").hidden = !feed; $("requests").hidden = !feed;
  $("tickets").hidden = tab !== "tickets" || !!state.ticket;
  $("ticket").hidden = !state.ticket;
  $("actions").hidden = tab !== "actions";
  $("settings").hidden = tab !== "settings";
  $("report").hidden = tab !== "report";
  // Смен немного, и люди в них — не отправители, а у отчёта свой отбор.
  const alone = tab === "settings" || tab === "report";
  $("filters").hidden = alone;
  $("app").classList.toggle("alone", alone);
  if (!feed) $("more").hidden = true;
  $("q").placeholder = tab === "actions" ? (solo() ? "Поиск по командам и именам файлов" : "Поиск по причине, SQL, операциям, ошибке, номеру транзакции")
    : tab === "tickets" && !state.ticket ? "Поиск по номеру задачи"
    : state.me && state.me.own ? "Поиск по своим вопросам, ответам и командам" : "Поиск по вопросам, ответам и командам";
  state.receipts = ""; // сводка — заново, когда к ней вернутся
  state.tix.sig = "";
}

// showTabs — вкладки: задачи — когда в квитанциях есть номера, действия —
// когда у esview названы их источники. Выбирать не из чего — вкладок нет.
function showTabs(st) {
  if (st) { state.tix.any = !!st.tickets; state.sets = !!st.settings; }
  const acts = !!(state.me && state.me.actions);
  $("tab-actions").hidden = !acts;
  $("tab-tickets").hidden = !state.tix.any && state.tab !== "tickets";
  $("tab-settings").hidden = !state.sets && state.tab !== "settings"; // видит их тот, кто видит всех
  $("tab-report").hidden = !state.me || state.me.own || state.me.personal; // о себе одном отчёта нет
  $("tabs").hidden = !acts && $("tab-tickets").hidden && $("tab-settings").hidden && $("tab-report").hidden;
}

function showLogin(msg) {
  $("app").hidden = true; $("login").hidden = false; $("live").hidden = true; $("me").hidden = true;
  if (msg) { $("login-error").textContent = msg; $("login-error").hidden = false; }
  clearInterval(state.timer);
  // Журнал одного человека: токена он не вводит — его открывает команда.
  fetch("/api/me").then((r) => r.json()).then((j) => { if (/command esme/.test(j.error || "")) $("login-hint").textContent = "Это журнал esme. Откройте его командой esme: она входит сама."; }).catch(() => {});
}

// whoami — кто смотрит: имя в шапке и отбор по видимым отделам. Список
// сотрудников с отделами — у esview с личными токенами (шаг 2.3); с общим
// токеном отделов нет, и отбора тоже.
async function whoami() {
  try { state.me = await api("/api/me"); } catch (e) { return; }
  const me = $("me");
  const own = state.me.own, agents = ownAgents().length > 0;
  document.body.classList.toggle("own", own && !agents);
  document.body.classList.toggle("personal", solo());
  $("title").textContent = own ? "Мои запросы к ИИ" : "Запросы сотрудников к ИИ";
  document.title = $("title").textContent + (solo() ? " — esme" : " — esview");
  $("th-who").textContent = !own ? "Сотрудник" : agents ? "Кто" : "Откуда";
  $("people").textContent = own ? "Вы и ваши агенты" : "Сотрудники";
  $("tab-actions-name").textContent = state.me.personal ? "Файлы" : "Действия в базах";
  $("a-chips").hidden = !!state.me.personal;
  me.textContent = "Вы: " + state.me.viewer + (state.me.personal ? " · журнал ведётся на этом компьютере и никуда не уходит" : own ? " · здесь только ваши запросы" + (agents ? " и запросы ваших агентов" : "") + " — то же, что видит о них ваш руководитель"
    : state.me.all ? " · видите всех" : " · видите: " + state.me.departments.join(", ") + (agents ? ", свои запросы и запросы своих агентов" : " и свои запросы"));
  me.hidden = false;
  const sel = $("dept");
  sel.textContent = "";
  sel.append(el("option", { value: "", text: state.me.all ? "Все отделы" : "Все мои отделы" }));
  for (const d of state.me.departments) sel.append(el("option", { value: d, text: d }));
  sel.value = state.dept;
  // Отбор — когда есть из чего выбрать: всем видно хоть один отдел, или
  // своих отделов больше одного.
  sel.hidden = state.me.departments.length === 0 || (!state.me.all && state.me.departments.length < 2);
  arrange(); // подсказка поиска у своего журнала другая
  showTabs();
  if (!state.me.actions && state.tab === "actions") setTab("requests");
}

// enter — вход по ссылке с одноразовым билетом (#pass=…): её открывает
// программа, у которой есть токен этого человека (essetup -journal). Билет
// страница меняет на токен и из адреса убирает.
async function enter() {
  const m = /^#pass=([0-9A-Za-z_-]{16,128})$/.exec(location.hash);
  if (!m) { if (token()) start(); else showLogin(); return; }
  history.replaceState(null, "", location.pathname + location.search);
  try {
    const r = await fetch("/api/passes/redeem", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ pass: m[1] }) });
    if (!r.ok) { showLogin(r.status === 410 ? "Ссылка для входа уже сработала или устарела: она действует минуту и один раз. Откройте журнал той же командой ещё раз." : "Войти по ссылке не вышло: " + r.status); return; }
    sessionStorage.setItem("esview-token", (await r.json()).token);
  } catch (e) { showLogin("Войти по ссылке не вышло: " + e.message); return; }
  // Ссылку открыли там, где страница уже работала: всё прочитанное ею —
  // прежнего смотрящего. Начать заново, а не дочищать.
  if (state.me) { location.reload(); return; }
  start();
}

async function start() {
  $("login").hidden = true; $("live").hidden = false;
  // Чей это журнал — до первой отрисовки: свой выглядит иначе.
  await whoami();
  if (!token() || !$("login").hidden) return; // токен не подошёл
  $("app").hidden = false;
  if (taskOfHash()) { state.tab = "tickets"; showTask(taskOfHash()); } else refresh(true); // по ссылке: «назад» — к списку задач
  clearInterval(state.timer);
  state.timer = setInterval(() => { if (!document.hidden) refresh(false); }, POLL);
  openHash();
}

$("login-form").onsubmit = (ev) => { ev.preventDefault(); sessionStorage.setItem("esview-token", $("token").value.trim()); start(); };
$("filters").onsubmit = (ev) => { ev.preventDefault(); refresh(true); };
$("q").oninput = () => { clearTimeout(state.qt); state.qt = setTimeout(() => refresh(true), 300); };
$("from").onchange = () => refresh(true);
$("dept").onchange = () => { state.dept = $("dept").value; state.user = ""; state.usersAt = 0; refresh(true); };
$("to").onchange = () => refresh(true);
$("reset").onclick = () => { $("q").value = ""; $("from").value = ""; $("to").value = ""; state.user = ""; state.route = ""; state.why = ""; state.session = null; state.dept = ""; $("dept").value = ""; state.acts.source = ""; state.acts.outcome = ""; refresh(true); };
$("tab-requests").onclick = () => setTab("requests");
$("tab-tickets").onclick = () => setTab("tickets");
$("tab-actions").onclick = () => setTab("actions");
$("tab-settings").onclick = () => setTab("settings");
$("tab-report").onclick = () => setTab("report");
$("rep-month").onchange = () => { state.month = $("rep-month").value; refresh(true); };
$("rep-dept").onchange = () => { state.repDept = $("rep-dept").value; refresh(true); };
$("rep-print").onclick = () => window.print();
$("a-more").onclick = () => moreActions();
$("r-cloud").onclick = () => pickRoute("cloud");
$("r-local").onclick = () => pickRoute("local");
$("r-refused").onclick = () => pickRoute("refused");
$("r-exposed").onclick = () => pickRoute("exposed");
$("r-labelled").onclick = () => pickRoute("labelled");
$("more").onclick = () => loadMore();
$("close").onclick = closeDetail;
$("lang").onclick = () => { $("lang").hash = location.hash; }; // открытый запрос или задача — те же
$("detail").onclick = (ev) => { if (ev.target === $("detail")) closeDetail(); };
document.addEventListener("keydown", (ev) => { if (ev.key === "Escape") closeDetail(); });
window.addEventListener("hashchange", () => {
  if (/^#pass=/.test(location.hash)) enter();
  else if (token()) { showTask(taskOfHash()); openHash(); } // карточка запроса — поверх списка
});
document.addEventListener("visibilitychange", () => { if (!document.hidden && token()) refresh(false); });

enter();
