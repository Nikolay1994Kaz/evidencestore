// Страница руководителя: запросы сотрудников к ИИ по квитанциям шлюза.
// Данные — из API esview с токеном из этой вкладки; текст запросов и
// ответов вставляется только как текст (textContent), не как разметка.
"use strict";

const state = { user: "", rows: [], more: false, timer: null };
const $ = (id) => document.getElementById(id);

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

function outcome(e) {
  if (e.local) return el("span", { class: "tag", text: "локально: " + e.local });
  if (!e.answered) return el("span", { class: "tag", text: "нет ответа" });
  if (e.error) return el("span", { class: "badmark", text: e.error });
  if (e.status >= 400) return el("span", { class: "badmark", text: String(e.status) });
  if (e.tool_uses && e.tool_uses.length) return el("span", { class: "tag", text: "→ " + e.tool_uses.join(", ") });
  return el("span", { class: "okmark", text: "✓" });
}

function questionOf(e) {
  if (e.unparsed) return e.encoding ? "сжатое тело (" + e.encoding + "), текст не прочитан" : "тело не разобрано";
  if (e.text) return e.text;
  if (e.tool_results) return "[результаты инструментов: " + e.tool_results + "]";
  return "—";
}

async function loadStatus() {
  const s = await api("/api/status");
  const box = $("status");
  box.textContent = "";
  box.append("Квитанций: " + num(s.receipts) + " · запросов: " + num(s.requests) + " · ");
  box.append(s.not_intact ? el("span", { class: "bad", text: "не целы: " + num(s.not_intact) }) : el("span", { class: "ok", text: "все целы" }));
  box.append(" · последняя: " + when(s.last) + " · обновлено " + new Date().toLocaleTimeString("ru-RU"));
}

async function loadUsers() {
  const users = await api("/api/users");
  const ul = $("users");
  ul.textContent = "";
  const all = el("li", { class: state.user === "" ? "on" : "" }, el("div", { class: "name", text: "Все" }));
  all.onclick = () => pick("");
  ul.append(all);
  for (const u of users) {
    const li = el("li", { class: state.user === u.user ? "on" : "" },
      el("div", { class: "name", text: u.user }),
      el("div", { class: "meta", text: num(u.requests) + " запр. · " + ago(u.last) + (u.errors ? " · ошибок " + u.errors : "") }));
    li.onclick = () => pick(u.user);
    ul.append(li);
  }
}

function query(before) {
  const p = new URLSearchParams();
  if (state.user) p.set("user", state.user);
  if ($("q").value.trim()) p.set("q", $("q").value.trim());
  if ($("from").value) p.set("from", $("from").value);
  if ($("to").value) p.set("to", $("to").value);
  if (before) p.set("before", before);
  p.set("limit", "100");
  return "/api/requests?" + p.toString();
}

async function loadRows(append) {
  const before = append && state.rows.length ? state.rows[state.rows.length - 1].req : "";
  const rows = await api(query(before));
  state.rows = append ? state.rows.concat(rows) : rows;
  state.more = rows.length === 100;
  render();
}

function render() {
  const tb = $("rows");
  tb.textContent = "";
  for (const e of state.rows) {
    const tr = el("tr", {},
      el("td", { text: when(e.time) }),
      el("td", { text: e.user }),
      el("td", { text: e.model || e.api || "" }),
      el("td", {}, el("div", { class: "clip", text: questionOf(e) })),
      el("td", {}, el("div", { class: "clip", text: e.answer || "" })),
      el("td", {}, outcome(e), e.intact ? null : el("div", { class: "badmark", text: "⚠ не цела" })));
    tr.onclick = () => showDetail(e.req);
    tb.append(tr);
  }
  $("more").hidden = !state.more;
  $("who").textContent = (state.user ? "Сотрудник: " + state.user + ". " : "") + "Показано: " + state.rows.length;
}

async function showDetail(req) {
  const d = await api("/api/requests/" + encodeURIComponent(req));
  const body = $("detail-body");
  body.textContent = "";
  body.append(el("h2", { text: d.user + " · " + when(d.time) }));
  if (!d.intact) body.append(el("p", { class: "problem", text: "⚠ Квитанция не цела: " + (d.problem || "") }));
  body.append(el("h3", { text: "Вопрос" }), el("pre", { text: questionOf(d) }));
  const full = el("details", {}, el("summary", { text: "Весь текст запроса, как его записал шлюз (со служебными блоками клиента)" }), el("pre", { text: d.prompt || "" }));
  body.append(full);
  body.append(el("h3", { text: "Ответ модели" }), el("pre", { text: d.answer_full || d.answer || (d.answered ? "—" : "ответа нет") }));
  const dl = el("dl");
  const row = (k, v) => { if (v !== undefined && v !== null && v !== "" && v !== 0) dl.append(el("dt", { text: k }), el("dd", { text: String(v) })); };
  row("Куда ушёл", d.local ? "локальная модель " + (d.upstream || "") + " — " + d.local : (d.upstream || ""));
  row("Модель", d.model); row("Путь", (d.api || "") + " " + (d.path || "")); row("Сеанс", d.session); row("Класс", d.class);
  row("Инструменты (просила модель)", (d.tool_uses || []).join(", ")); row("Результатов инструментов", d.tool_results);
  row("Сообщений в разговоре", d.messages); row("Токенов вход / выход", d.tokens_in || d.tokens_out ? num(d.tokens_in) + " / " + num(d.tokens_out) : "");
  row("Время ответа, мс", d.ms); row("Статус", d.status); row("Ответ дошёл до конца", d.answered ? (d.complete ? "да" : "нет") : "");
  row("Текст обрезан шлюзом", d.prompt_cut ? "да" : ""); row("Номер запроса", d.req); row("Примечание", d.note);
  body.append(el("h3", { text: "Подробности" }), dl);
  $("detail").hidden = false;
}

function pick(user) { state.user = user; refresh(true); }

async function refresh(full) {
  try {
    await loadStatus();
    await loadUsers();
    if (full || state.rows.length <= 100) await loadRows(false);
  } catch (e) { if (e.message !== "unauthorized") $("status").textContent = "Ошибка: " + e.message; }
}

function showLogin(msg) {
  $("app").hidden = true; $("login").hidden = false;
  if (msg) { $("login-error").textContent = msg; $("login-error").hidden = false; }
  clearInterval(state.timer);
}

function start() {
  $("login").hidden = true; $("app").hidden = false;
  refresh(true);
  clearInterval(state.timer);
  state.timer = setInterval(() => refresh(false), 5000);
}

$("login-form").onsubmit = (ev) => { ev.preventDefault(); sessionStorage.setItem("esview-token", $("token").value.trim()); start(); };
$("filters").onsubmit = (ev) => { ev.preventDefault(); refresh(true); };
$("q").oninput = () => { clearTimeout(state.qt); state.qt = setTimeout(() => refresh(true), 300); };
$("from").onchange = () => refresh(true);
$("to").onchange = () => refresh(true);
$("reset").onclick = () => { $("q").value = ""; $("from").value = ""; $("to").value = ""; state.user = ""; refresh(true); };
$("more").onclick = () => loadRows(true);
$("close").onclick = () => { $("detail").hidden = true; };
$("detail").onclick = (ev) => { if (ev.target === $("detail")) $("detail").hidden = true; };
document.addEventListener("keydown", (ev) => { if (ev.key === "Escape") $("detail").hidden = true; });

if (token()) start(); else showLogin();
