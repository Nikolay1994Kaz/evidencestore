#!/usr/bin/env node
// Сотрудник в Open WebUI — настоящим браузером: Chrome без окна, протокол
// отладки (CDP) через WebSocket из Node, без пакетов.
//
//   node browser.mjs ask   ФАЙЛ_ВХОДА "вопрос" [--chat ID] [--model ИМЯ] [--wait-tasks С]
//   node browser.mjs shot  АДРЕС ФАЙЛ.png [--token ФАЙЛ] [--wait С]
//
// ФАЙЛ_ВХОДА — две строки: почта и пароль (как ~/es-test-chat/user-*.txt).
// ask входит через страницу входа, открывает новый разговор (или --chat; в
// новом — модель --model, через ?models= в адресе, как ссылка Open WebUI),
// пишет вопрос в поле и жмёт Enter, ждёт ответ, затем — служебные запросы
// Open WebUI (заголовок, метки, продолжения) до --wait-tasks секунд, и печатает
// JSON: номер разговора, ответ, заголовок, метки, текст ошибок на экране.
// shot открывает адрес (страницу руководителя — с токеном в поле входа) и
// снимает экран; печатает видимый текст страницы.
//
//   CHAT=http://127.0.0.1:3000  CHROME=google-chrome  HEADED=1 (с окном)
import { spawn } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync, rmSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const CHAT = process.env.CHAT || "http://127.0.0.1:3000";
const CHROME = process.env.CHROME || "google-chrome";
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function launch() {
  const dir = mkdtempSync(join(process.env.TMPDIR || tmpdir(), "owui-chrome-"));
  const args = ["--remote-debugging-port=0", `--user-data-dir=${dir}`, "--no-first-run",
    "--no-default-browser-check", "--disable-gpu", "--window-size=1400,1000", "about:blank"];
  if (!process.env.HEADED) args.unshift("--headless=new");
  const proc = spawn(CHROME, args, { stdio: "ignore" });
  const portFile = join(dir, "DevToolsActivePort");
  for (let i = 0; i < 100 && !existsSync(portFile); i++) await sleep(100);
  const port = readFileSync(portFile, "utf8").split("\n")[0];
  let target;
  for (let i = 0; i < 50 && !target; i++) {
    const list = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json();
    target = list.find((t) => t.type === "page");
    if (!target) await sleep(100);
  }
  const ws = new WebSocket(target.webSocketDebuggerUrl);
  await new Promise((ok, bad) => { ws.onopen = ok; ws.onerror = bad; });
  let id = 0;
  const waiting = new Map();
  ws.onmessage = (ev) => {
    const m = JSON.parse(ev.data);
    if (m.id && waiting.has(m.id)) {
      const { ok, bad } = waiting.get(m.id);
      waiting.delete(m.id);
      if (m.error) bad(new Error(`${m.error.message}`)); else ok(m.result);
    }
  };
  const send = (method, params = {}) => new Promise((ok, bad) => {
    const n = ++id;
    waiting.set(n, { ok, bad });
    ws.send(JSON.stringify({ id: n, method, params }));
  });
  const close = () => { try { ws.close(); } catch {} proc.kill(); setTimeout(() => rmSync(dir, { recursive: true, force: true }), 500); };
  await send("Page.enable");
  await send("Runtime.enable");
  return { send, close };
}

async function evaluate(b, expr) {
  const r = await b.send("Runtime.evaluate", { expression: expr, awaitPromise: true, returnByValue: true });
  if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description || r.exceptionDetails.text);
  return r.result.value;
}

async function waitFor(b, expr, seconds, what) {
  const end = Date.now() + seconds * 1000;
  for (;;) {
    let v;
    try { v = await evaluate(b, expr); } catch { v = null; }
    if (v) return v;
    if (Date.now() > end) throw new Error(`не дождался: ${what}`);
    await sleep(300);
  }
}

async function go(b, url) {
  await b.send("Page.navigate", { url });
  await waitFor(b, "document.readyState === 'complete'", 30, `загрузка ${url}`);
}

// Поле ввода Svelte: значение через сеттер элемента и событие input.
const setInput = (sel, value) => `(() => {
  const el = document.querySelector(${JSON.stringify(sel)});
  if (!el) return false;
  const set = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set;
  set.call(el, ${JSON.stringify(value)});
  el.dispatchEvent(new Event('input', { bubbles: true }));
  el.dispatchEvent(new Event('change', { bubbles: true }));
  return true;
})()`;

async function signIn(b, email, password) {
  await go(b, `${CHAT}/auth`);
  await waitFor(b, "!!document.querySelector('input[type=password]')", 60, "страница входа");
  await evaluate(b, setInput("input[type=email], input[name=email], input[autocomplete=email]", email));
  await evaluate(b, setInput("input[type=password]", password));
  await evaluate(b, "(document.querySelector('button[type=submit]') || [...document.querySelectorAll('button')].find(x => /sign in|войти/i.test(x.textContent))).click(), true");
  await waitFor(b, "!!localStorage.token && !location.pathname.startsWith('/auth')", 30, "вход");
}

// Разговор, открытый в адресе, — через API Open WebUI с токеном страницы.
const thisChat = `fetch(${JSON.stringify(CHAT + "/api/v1/chats/")} + location.pathname.split('/')[2], {headers: {Authorization: 'Bearer ' + localStorage.token}}).then(r => r.json())`;

const toasts = `[...document.querySelectorAll('[data-sonner-toast], .toast, [role=alert]')].map(x => x.innerText.trim()).filter(Boolean)`;

async function ask(loginFile, text, opts) {
  const [email, password] = readFileSync(loginFile, "utf8").split("\n").map((s) => s.trim());
  const b = await launch();
  try {
    await signIn(b, email, password);
    await go(b, opts.chat ? `${CHAT}/c/${opts.chat}` : opts.model ? `${CHAT}/?models=${encodeURIComponent(opts.model)}` : `${CHAT}/`);
    await waitFor(b, "!!document.querySelector('#chat-input')", 60, "поле вопроса");
    await sleep(1500); // список моделей
    const model = await evaluate(b, `(() => { const x = document.querySelector('#model-selector-0-button, [aria-label="Select a model"]'); return x ? x.innerText.trim() : ''; })()`);
    await evaluate(b, "document.querySelector('#chat-input').focus(), true");
    await b.send("Input.insertText", { text });
    await sleep(300);
    for (const type of ["keyDown", "keyUp"]) {
      await b.send("Input.dispatchKeyEvent", { type, key: "Enter", code: "Enter", windowsVirtualKeyCode: 13, nativeVirtualKeyCode: 13 });
    }
    const t0 = Date.now();
    // Разговор появляется в адресе; ответ готов, когда у последнего сообщения
    // ассистента done (так его держит сам Open WebUI).
    let chatId = opts.chat;
    let errors = [];
    try {
      chatId = await waitFor(b, "(location.pathname.match(/^\\/c\\/([^/]+)/) || [])[1] || ''", 60, "номер разговора");
    } catch (e) {
      errors = await evaluate(b, toasts);
      return { email, model, chat: null, answer: null, errors, note: String(e.message) };
    }
    const last = `(async () => { const c = await ${thisChat};
      const ms = Object.values(c.chat?.history?.messages || {}).filter(m => m.role === 'assistant').sort((a, b) => a.timestamp - b.timestamp);
      return ms.length ? ms[ms.length - 1] : null; })()`;
    let msg = null;
    const end = Date.now() + (opts.answerWait || 300) * 1000;
    while (Date.now() < end) {
      try { msg = await evaluate(b, last); } catch { msg = null; }
      if (msg && (msg.done || msg.error)) break;
      errors = await evaluate(b, toasts);
      await sleep(1000);
    }
    const answerMs = Date.now() - t0;
    // Служебные запросы: заголовок, метки, продолжения — после ответа.
    let chat = null;
    const tEnd = Date.now() + (opts.waitTasks ?? 120) * 1000;
    while (Date.now() < tEnd) {
      chat = await evaluate(b, thisChat);
      const tags = chat?.meta?.tags || [];
      const fu = msg ? (chat?.chat?.history?.messages?.[msg.id]?.followUps || []) : [];
      if (chat?.title && chat.title !== "New Chat" && tags.length && fu.length) break;
      await sleep(2000);
    }
    errors = [...new Set([...errors, ...(await evaluate(b, toasts))])];
    const screen = await evaluate(b, "document.querySelector('#messages-container')?.innerText.slice(-1500) || ''");
    return {
      email, model, chat: chatId, answer_ms: answerMs, answer: msg?.content ?? null, error: msg?.error ?? null,
      title: chat?.title ?? null, tags: (chat?.meta?.tags) || [],
      follow_ups: msg ? (chat?.chat?.history?.messages?.[msg.id]?.followUps || []) : [],
      errors, screen,
    };
  } finally {
    b.close();
  }
}

async function shot(url, file, opts) {
  const b = await launch();
  try {
    await go(b, url);
    if (opts.token) {
      const token = readFileSync(opts.token, "utf8").trim();
      await waitFor(b, "!!document.querySelector('input[type=password], input[type=text]')", 30, "поле токена");
      await evaluate(b, setInput("input[type=password], input[type=text]", token));
      await evaluate(b, "(document.querySelector('button[type=submit]') || document.querySelector('form button') || document.querySelector('button')).click(), true");
    }
    await sleep((opts.wait ?? 3) * 1000);
    const png = await b.send("Page.captureScreenshot", { format: "png", captureBeyondViewport: true });
    writeFileSync(file, Buffer.from(png.data, "base64"));
    return { file, text: await evaluate(b, "document.body.innerText") };
  } finally {
    b.close();
  }
}

function flags(argv) {
  const o = {};
  for (let i = 0; i < argv.length; i++) {
    if (argv[i].startsWith("--")) { o[argv[i].slice(2).replace(/-(.)/g, (_, c) => c.toUpperCase())] = argv[i + 1]; i++; }
  }
  for (const k of ["waitTasks", "wait", "answerWait"]) if (o[k] !== undefined) o[k] = Number(o[k]);
  return o;
}

const [cmd, a1, a2, ...rest] = process.argv.slice(2);
try {
  let out;
  if (cmd === "ask") out = await ask(a1, a2, flags(rest));
  else if (cmd === "shot") out = await shot(a1, a2, flags(rest));
  else { console.error("Использование: browser.mjs ask ФАЙЛ_ВХОДА ВОПРОС | shot АДРЕС ФАЙЛ.png"); process.exit(2); }
  console.log(JSON.stringify(out, null, 1));
  process.exit(0);
} catch (e) {
  console.error("ОШИБКА:", e.message);
  process.exit(1);
}
