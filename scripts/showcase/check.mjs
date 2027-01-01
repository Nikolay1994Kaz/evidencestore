// Витрина в настоящем Chrome. Зовёт её check.sh.
// node check.mjs CHROME ПАПКА_ВИТРИНЫ [ПАПКА_ДЛЯ_СНИМКОВ]
// Node 22 или новее (WebSocket).
import { spawn } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
const [chrome, dir, shots] = process.argv.slice(2);
const home = fs.mkdtempSync(path.join(os.tmpdir(), "showcase-"));
const sleep = (ms) => new Promise((ok) => setTimeout(ok, ms));
const problems = [];
const must = (ok, what) => { console.log((ok ? "ok    " : "FAIL  ") + what); if (!ok) problems.push(what); };

// Хостинг файлов: витрина лежит в подпапке, как у GitHub Pages, и ничего, кроме файлов, он не умеет.
const TYPES = { ".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8", ".svg": "image/svg+xml", ".gz": "application/gzip" };
const missed = [];
const server = http.createServer((q, a) => {
  const p = new URL(q.url, "http://x").pathname;
  const name = p.startsWith("/evidencestore/") ? path.join(dir, p.slice(15) + (p.endsWith("/") ? "index.html" : "")) : "";
  if (!name || !path.resolve(name).startsWith(path.resolve(dir)) || !fs.existsSync(name)) { missed.push(q.method + " " + q.url); a.writeHead(404).end(); return; }
  a.writeHead(200, { "Content-Type": TYPES[path.extname(name)] || "application/octet-stream" }).end(fs.readFileSync(name));
});
await new Promise((ok) => server.listen(0, "127.0.0.1", ok));
const base = `http://127.0.0.1:${server.address().port}/evidencestore/`;
const browser = spawn(chrome, ["--headless=new", "--no-sandbox", "--disable-gpu", "--no-first-run", "--remote-debugging-port=0", "--user-data-dir=" + home, "--window-size=1280,1000", "about:blank"], { stdio: ["ignore", "ignore", "pipe"] });

async function main() {
  const url = await new Promise((ok, fail) => {
    let text = "";
    browser.stderr.on("data", (b) => { text += b; const m = /DevTools listening on (ws:\S+)/.exec(text); if (m) ok(m[1]); });
    browser.on("exit", (c) => fail(new Error("Chrome вышел: " + c + "\n" + text)));
    setTimeout(() => fail(new Error("Chrome не ответил за 30 с\n" + text)), 30000);
  });
  const ws = new WebSocket(url);
  await new Promise((ok, fail) => { ws.onopen = ok; ws.onerror = () => fail(new Error("нет связи с " + url)); });
  let seq = 0, loaded = null;
  const pending = new Map(), loads = [], logs = [];
  ws.onmessage = (m) => {
    const msg = JSON.parse(m.data);
    if (msg.id) { const p = pending.get(msg.id); pending.delete(msg.id); if (msg.error) p.fail(new Error(JSON.stringify(msg.error))); else p.ok(msg.result); return; }
    if (msg.method === "Page.loadEventFired" && loaded) loaded();
    if (msg.method === "Network.requestWillBeSent") loads.push(msg.params.request.url);
    if (msg.method === "Runtime.consoleAPICalled") logs.push("console: " + msg.params.args.map((a) => a.value ?? a.description).join(" "));
    if (msg.method === "Runtime.exceptionThrown") logs.push("exception: " + (msg.params.exceptionDetails.exception?.description || msg.params.exceptionDetails.text));
    if (msg.method === "Log.entryAdded") logs.push(msg.params.entry.source + ": " + msg.params.entry.text + " " + (msg.params.entry.url || ""));
  };
  const cdp = (method, params = {}, sessionId) => new Promise((ok, fail) => { const id = ++seq; pending.set(id, { ok, fail }); ws.send(JSON.stringify({ id, method, params, sessionId })); });
  const { targetId } = await cdp("Target.createTarget", { url: "about:blank" });
  const { sessionId: s } = await cdp("Target.attachToTarget", { targetId, flatten: true });
  for (const d of ["Page", "Runtime", "DOM", "Network", "Log"]) await cdp(d + ".enable", {}, s);
  const js = async (expression) => {
    const r = await cdp("Runtime.evaluate", { expression, returnByValue: true, awaitPromise: true }, s);
    if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description || r.exceptionDetails.text);
    return r.result.value;
  };
  const until = async (what, expression, seconds = 60) => {
    for (let i = 0; i < 10 * seconds; i++) { if (await js(expression).catch(() => false)) return; await sleep(100); }
    throw new Error(`за ${seconds} с не дождались: ` + what + "\n" + (await js("location.href + '\\n' + document.documentElement.outerHTML.slice(0, 300) + '\\n' + (document.body ? document.body.innerText : '')")).slice(0, 1800) + "\n" + logs.join("\n"));
  };
  const shot = async (name) => { if (shots) fs.writeFileSync(path.join(shots, name + ".png"), Buffer.from((await cdp("Page.captureScreenshot", {}, s)).data, "base64")); };
  const text = (q) => js(`(document.querySelector(${JSON.stringify(q)}) || {}).innerText || ""`);
  const click = (q) => js(`document.querySelector(${JSON.stringify(q)}).click()`);
  const open = async (to) => {
    const done = new Promise((ok) => { loaded = ok; });
    await cdp("Page.navigate", { url: base + to }, s);
    await done;
    await up();
  };
  const up = async () => {
    await until("витрина открылась", "document.querySelector('#sc-bar').dataset.ready || document.querySelector('#sc-bar').dataset.failed");
    const failed = await js("document.querySelector('#sc-bar').dataset.failed || ''");
    if (failed) throw new Error("витрина не открылась: " + failed + "\n" + logs.join("\n"));
    await until("список нарисован", "document.querySelectorAll('#rows tr').length > 3 && document.querySelector('#live-text').innerText.length > 3");
  };
  // as выбирает, чьими глазами смотреть; страница при этом открывается заново.
  const as = async (who) => {
    const done = new Promise((ok) => { loaded = ok; });
    await js(`(() => { const w = document.querySelector('#sc-who'); w.value = ${JSON.stringify(who)}; w.dispatchEvent(new Event('change')); })()`);
    await done;
    await up();
  };
  // Вкладки: подпись → что на ней должно быть.
  const tab = async (id, what, expression) => { await click("#tab-" + id); await until(what, expression, 15); await shot(lang + "-" + id); must(true, lang + ": " + what); };
  const all = async (words) => {
    await shot(lang + "-requests");
    must(words.intact.test(await text("#status")), `${lang}: журнал прочитан и цел: ` + (await text("#status")));
    must((await js("document.querySelectorAll('#users li').length")) > 9 && (await js("document.querySelectorAll('#silent-list li').length")) === 1, lang + ": люди офиса и один молчащий");
    await tab("tickets", "задачи", "document.querySelectorAll('#t-rows tr').length > 5");
    await tab("actions", "действия в базах", "document.querySelectorAll('#a-rows tr').length > 20");
    await tab("settings", "правила и люди", "document.querySelectorAll('#set-list .set').length >= 5");
    await tab("report", "отчёт за месяц", "document.querySelectorAll('#rep-body table').length >= 6");
    must(words.report.every((w) => w.test(reportText)) || (reportText = await text("#rep-body"), words.report.every((w) => w.test(reportText))), lang + ": в отчёте — ушедшее личное, изменения, остановка и отмена");
    await click("#tab-requests");
  };
  let lang = "ru", reportText = "";

  const began = Date.now();
  await open("");
  console.log("      открылась за " + ((Date.now() - began) / 1000).toFixed(1) + " с");
  await all({ intact: /запросов: [4-9]\d\d .*все целы/s, report: [/Личное ушло в облако как есть в/, /Агенты сделали \d+ изменени/, /остановка всех агентов/, /отменено: 1/, /Журнал цел/] });
  await js("location.hash = '#req=' + document.querySelector('#rows tr').dataset.req");
  await until("карточка запроса", "!document.querySelector('#detail').hidden && document.querySelector('#detail-body pre')", 10);
  await click("#close");
  // Пока страница открыта, в офисе спрашивают дальше.
  const before = await js("document.querySelector('#rows tr').dataset.req");
  await until("новый запрос пришёл сам", `document.querySelector('#rows tr').dataset.req !== ${JSON.stringify(before)}`, 75);
  must(true, "ru: новое приходит само");

  await as("showcase-manager");
  must(/petrova/.test(await text("#me")) && /Продажи/.test(await text("#me")) && (await js("[...document.querySelectorAll('#users li .meta')].every((m) => /Продажи/.test(m.textContent))")), "ru: руководитель продаж видит свой отдел");
  await as("showcase-employee");
  must(/ivanov/.test(await text("#me")) && (await js("document.querySelector('#tab-report').hidden && document.querySelector('#title').innerText")) === "Мои запросы к ИИ", "ru: сотрудник видит себя, и отчёта у него нет");

  // Другой язык — ссылкой самой страницы; кем смотрели, тем и остались.
  const moved = new Promise((ok) => { loaded = ok; });
  await click("#lang");
  await moved;
  await up();
  lang = "en";
  must((await js("document.documentElement.lang")) === "en" && (await text("#title")) === "My requests to AI", "ссылка «English» открывает страницу по-английски");
  await as("showcase-director");
  await all({ intact: /requests: [4-9]\d\d .*all intact/s, report: [/Private data went to the cloud as it was in/, /Agents made \d+ changes/, /stopped all agents/, /undone: 1/, /The journal is intact/] });
  // Русского на ней не остаётся: ни на вкладках, ни в карточках, ни в подсказках.
  const russian = async (where) => {
    const left = await js(`(() => { const out = [], ru = /[А-Яа-яЁё]{2,}/; const w = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
      while (w.nextNode()) { const t = w.currentNode.textContent; if (ru.test(t) && !/Русский|Тапсырыс/.test(t)) out.push(t.trim().slice(0, 80)); }
      for (const e of document.querySelectorAll('[title],[placeholder],[aria-label]')) for (const a of ['title', 'placeholder', 'aria-label']) { const t = e.getAttribute(a) || ''; if (ru.test(t) && !/Тапсырыс/.test(t)) out.push(a + ': ' + t.slice(0, 80)); }
      return out.slice(0, 8); })()`);
    must(left.length === 0, "en: " + where + " — без русских слов" + (left.length ? ": " + left.join(" | ") : ""));
  };
  await russian("страница");
  for (const kind of ["local", "refused", "cloud", "exposed", "labelled"]) {
    await click("#r-" + kind);
    // Кнопка нажата сразу, а строки ещё прежние: ждать, пока страница их не сменит (state — её же).
    await until("отбор " + kind, `document.querySelector('#r-${kind}').getAttribute('aria-pressed') === 'true' && !state.busy && document.querySelectorAll('#rows tr').length > 0`, 10);
    await click("#rows tr");
    await until("карточка", "!document.querySelector('#detail').hidden && document.querySelector('#detail-body dl')", 10);
    await russian("запрос: " + kind);
    if (kind === "labelled") must(/private data did not go to the cloud/.test(await text("#detail-body")), "en: карточка говорит, о чём пометка шлюза");
    await click("#close");
    await click("#r-" + kind);
  }
  await click("#tab-actions");
  await until("действия", "document.querySelectorAll('#a-rows tr').length > 20", 10);
  for (const [name, find] of [["остановлено правилом", "stopped"], ["выполнено", "done"]]) {
    await js(`[...document.querySelectorAll('#a-rows tr')].find((r) => r.innerText.includes(${JSON.stringify(find)})).click()`);
    await until("карточка действия", "!document.querySelector('#detail').hidden && document.querySelector('#detail-body dl')", 10);
    await russian("действие: " + name);
    await click("#close");
  }

  await click("#sc-forge");
  await until("подмена видна", "!document.querySelector('#detail').hidden && /The receipt is not intact/.test(document.querySelector('#detail-body').innerText)", 15);
  await shot("en-forged");
  must(/50%/.test(await text("#detail-body")) && /no longer fits/.test(await text("#sc-bar")), "en: подменённая запись не цела, и сказано почему");
  await click("#close");
  await until("и в списке", "/not intact when the files were read: [12]/.test(document.querySelector('#status').innerText) && /not intact/.test(document.querySelector('#rows tr').innerText)", 15);

  const out = loads.filter((u) => !u.startsWith(base) && !u.startsWith("blob:") && !u.startsWith("data:"));
  must(out.length === 0, "страница никуда, кроме своих файлов, не ходит" + (out.length ? ": " + out.join(", ") : ""));
  must(missed.length === 0, "все её файлы на месте" + (missed.length ? ": " + missed.join(", ") : ""));
  must(logs.length === 0, "ни ошибок, ни запретов" + (logs.length ? ":\n" + logs.join("\n") : ""));
}

let code = 1;
try {
  await main();
  code = problems.length ? 1 : 0;
} catch (e) {
  console.error(e.message);
}
browser.kill();
server.close();
await new Promise((ok) => (browser.exitCode === null && browser.signalCode === null ? browser.on("exit", ok) : ok()));
for (let i = 0; i < 25; i++) {
  try { fs.rmSync(home, { recursive: true, force: true }); break; } catch (e) { await sleep(200); }
}
process.exit(code);
