// Страница проверки доказательства в настоящем Chrome, как её откроет человек: с
// диска, без сервера и без сети. Зовёт её check.sh.
// node check.mjs CHROME СТРАНИЦА ПАПКА_С_ДОКАЗАТЕЛЬСТВАМИ [СНИМОК.png]
// Node 22 или новее (WebSocket).
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
const [chrome, page, dir, shot] = process.argv.slice(2);
const home = fs.mkdtempSync(path.join(os.tmpdir(), "verifypage-"));
const browser = spawn(chrome, ["--headless=new", "--no-sandbox", "--disable-gpu", "--no-first-run", "--remote-debugging-port=0", "--user-data-dir=" + home, "--lang=ru", "about:blank"], { stdio: ["ignore", "ignore", "pipe"], env: { ...process.env, LANGUAGE: "ru" } });
const sleep = (ms) => new Promise((ok) => setTimeout(ok, ms));
const problems = [];
const must = (ok, what) => { console.log((ok ? "ok    " : "FAIL  ") + what); if (!ok) problems.push(what); };

async function main() {
  const url = await new Promise((ok, fail) => {
    let text = "";
    browser.stderr.on("data", (b) => { text += b; const m = /DevTools listening on (ws:\S+)/.exec(text); if (m) ok(m[1]); });
    browser.on("exit", (c) => fail(new Error("Chrome вышел: " + c + "\n" + text)));
    setTimeout(() => fail(new Error("Chrome не ответил за 30 с\n" + text)), 30000);
  });
  const ws = new WebSocket(url);
  await new Promise((ok, fail) => { ws.onopen = ok; ws.onerror = () => fail(new Error("нет связи с " + url)); });
  let seq = 0;
  const pending = new Map(), loads = [], logs = [];
  ws.onmessage = (m) => {
    const msg = JSON.parse(m.data);
    if (msg.id) { const p = pending.get(msg.id); pending.delete(msg.id); if (msg.error) p.fail(new Error(JSON.stringify(msg.error))); else p.ok(msg.result); return; }
    if (msg.method === "Network.requestWillBeSent") loads.push(msg.params.request.url);
    if (msg.method === "Runtime.consoleAPICalled") logs.push("console: " + msg.params.args.map((a) => a.value ?? a.description).join(" "));
    if (msg.method === "Runtime.exceptionThrown") logs.push("exception: " + (msg.params.exceptionDetails.exception?.description || msg.params.exceptionDetails.text));
    if (msg.method === "Log.entryAdded") logs.push(msg.params.entry.source + ": " + msg.params.entry.text);
  };
  const cdp = (method, params = {}, sessionId) => new Promise((ok, fail) => { const id = ++seq; pending.set(id, { ok, fail }); ws.send(JSON.stringify({ id, method, params, sessionId })); });
  const { targetId } = await cdp("Target.createTarget", { url: "about:blank" });
  const { sessionId: s } = await cdp("Target.attachToTarget", { targetId, flatten: true });
  for (const d of ["Page", "Runtime", "DOM", "Network", "Log"]) await cdp(d + ".enable", {}, s);
  await cdp("Network.emulateNetworkConditions", { offline: true, latency: 0, downloadThroughput: 0, uploadThroughput: 0 }, s);
  await cdp("Emulation.setLocaleOverride", { locale: "ru-RU" }, s);
  const js = async (expression) => {
    const r = await cdp("Runtime.evaluate", { expression, returnByValue: true, awaitPromise: true }, s);
    if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description || r.exceptionDetails.text);
    return r.result.value;
  };
  const until = async (what, expression) => {
    for (let i = 0; i < 300; i++) { if (await js(expression)) return; await sleep(100); }
    throw new Error("за 30 с не дождались: " + what + "\n" + (await js("document.body.innerText")) + "\n" + logs.join("\n"));
  };
  // put кладёт файлы в поле выбора, как после «Выбрать файлы»; ответ — итоги:
  // [вид, заголовок, текст] каждого доказательства. Прежние итоги помечены: файл
  // страница читает не сразу, и до начала новой проверки они ещё на месте.
  const cards = () => js("[...document.querySelectorAll('.card')].map((c) => [c.className, c.querySelector('h2')?.textContent || '', c.innerText])");
  const put = async (files, wait = 1) => {
    await js("for (const c of document.querySelectorAll('.card')) c.dataset.old = '1'");
    const { root } = await cdp("DOM.getDocument", {}, s);
    const { nodeId } = await cdp("DOM.querySelector", { nodeId: root.nodeId, selector: "#files" }, s);
    await cdp("DOM.setFileInputFiles", { files: files.map((f) => path.resolve(f)), nodeId }, s);
    if (wait) await until("итог", `document.querySelectorAll('.card:not([data-old])').length === ${wait} && !document.querySelector('.busy')`);
    else await sleep(300);
    return cards();
  };
  const clear = async () => { await js("document.getElementById('clear').click()"); await until("пусто", "!document.querySelector('.card')"); };
  const at = (n) => path.join(dir, n);

  const loaded = new Promise((ok) => { const was = ws.onmessage; ws.onmessage = (m) => { was(m); if (JSON.parse(m.data).method === "Page.loadEventFired") ok(); }; });
  await cdp("Page.navigate", { url: "file://" + path.resolve(page) }, s);
  await loaded;
  await until("программа готова", "document.getElementById('version').textContent.startsWith('esverify ')");
  await js("document.documentElement.lang === 'ru' || document.getElementById('lang').click()");
  must((await js("document.title")).startsWith("Проверка доказательства"), "страница по-русски");

  // Доказательство без ключа: страница говорит, чего не хватает, и не судит.
  await put([at("proof.json")], 0);
  await until("чего не хватает", "/Не хватает: открытого ключа/.test(document.getElementById('said').textContent)");
  must((await cards()).length === 0 && /Не хватает: открытого ключа/.test(await js("document.getElementById('said').textContent")), "без ключа хранилища итога нет");
  let [c] = await put([at("store.pub")]);
  must(/ none$/.test(c[0]) && c[1] === "Служба времени незнакома", "без корня службы времени — не «прошло» и не «подделка»: " + c[1]);
  [c] = await put([at("tsa-root.crt")]);
  must(/ ok$/.test(c[0]) && c[1] === "Проверку прошло" && c[2].includes("COMMAND=/usr/bin/rm /var/log/auth.log") && c[2].includes("«web-1» под номером 2") && c[2].includes(fs.readFileSync(at("store.pub"), "utf8").trim()), "настоящее доказательство прошло, запись и ключ показаны");
  if (shot) fs.writeFileSync(shot, Buffer.from((await cdp("Page.captureScreenshot", { captureBeyondViewport: true }, s)).data, "base64"));
  must(!/[a-z]{4,} [a-z]{4,}/i.test(c[2].replace(/^2026.*$/m, "").replace(/esverify|UTC/g, "")), "у настоящего доказательства все слова русские");
  // Отчёт самой программы — по нажатию.
  await js("document.querySelector('.card summary').click()");
  await until("отчёт", "/^VERIFIED/.test(document.querySelector('.card details pre').textContent)");
  must(true, "отчёт программы открывается");
  await js("document.getElementById('lang').click()");
  await until("по-английски", "document.querySelector('.card h2')?.textContent === 'The proof holds'");
  must((await js("document.documentElement.lang")) === "en", "по-английски — тоже");
  await js("document.getElementById('lang').click()");
  await until("снова по-русски", "document.querySelector('.card h2')?.textContent === 'Проверку прошло'");

  // Подделка: один байт записи.
  const forged = path.join(home, "forged.json");
  const b = JSON.parse(fs.readFileSync(at("proof.json"), "utf8"));
  const ev = Buffer.from(b.evidence, "base64");
  ev[60] ^= 1;
  fs.writeFileSync(forged, JSON.stringify({ ...b, evidence: ev.toString("base64") }));
  await clear();
  [c] = await put([forged, at("store.pub"), at("tsa-root.crt")]);
  must(/ bad$/.test(c[0]) && c[1] === "Проверку не прошло" && !c[2].includes("auth.log"), "подделка не прошла, и записи из неё не показано");
  // Чужой ключ.
  await js("(() => { const k = document.getElementById('key'); k.value = (k.value[0] === 'A' ? 'B' : 'A') + k.value.slice(1); k.dispatchEvent(new Event('input')); })()");
  await clear();
  await put([at("proof.json"), at("tsa-root.crt")], 0);
  await js("(() => { const k = document.getElementById('key'); k.value = 'A'.repeat(43); k.dispatchEvent(new Event('input')); })()");
  await until("итог", "document.querySelector('.card') && !document.querySelector('.busy')");
  [c] = await cards();
  must(/ bad$/.test(c[0]) && c[2].includes("Подпись сделана не этим ключом"), "с чужим ключом не прошло, и сказано почему");
  // Несколько разом: закрытая запись и два окна.
  await clear();
  const many = await put([at("proof-closed.json"), at("source.json"), at("window.json"), at("store.pub"), at("tsa-root.crt")], 3);
  must(many.every((x) => / ok$/.test(x[0])), "закрытая запись и два окна прошли");
  must(many[0][2].includes("Текст записи в этом пакете закрыт"), "о закрытой записи сказано");
  must([many[1], many[2]].every((x) => x[2].includes("Открыто записей: 3 из 3") && x[2].includes("договор № 4411 изменён")), "записи окна показаны");
  // Не то и мусор.
  await clear();
  const junk = path.join(home, "junk.json"), text = path.join(home, "договор.txt");
  fs.writeFileSync(junk, '{"v":4,"evidence":');
  fs.writeFileSync(text, "просто текст");
  [c] = await put([junk, text, at("store.pub")]);
  must(/ bad$/.test(c[0]) && (await js("document.getElementById('said').textContent")).includes("договор.txt"), "мусор не прошёл, чужой файл назван");
  // Файл, который не читается (так браузер отдаёт брошенную папку), остальным не
  // мешает.
  await clear();
  await js(`(async () => { const d = new DataTransfer(); d.items.add(new File(["x"], "папка")); const f = d.files[0]; f.arrayBuffer = () => Promise.reject(new Error("not readable"));
    const e = new DragEvent("drop", { dataTransfer: d, bubbles: true, cancelable: true }); Object.defineProperty(e.dataTransfer, "files", { value: [f] }); document.getElementById("drop").dispatchEvent(e); })()`);
  await until("о папке сказано", "document.getElementById('said').textContent.includes('«папка»')");
  must(true, "брошенная папка названа");
  // Брошенные файлы — то же, что выбранные.
  await clear();
  const drop = (names) => js(`(async () => { const d = new DataTransfer(); for (const [n, b] of ${JSON.stringify(names.map((n) => [n, fs.readFileSync(at(n)).toString("base64")]))}) d.items.add(new File([Uint8Array.from(atob(b), (c) => c.charCodeAt(0))], n)); document.getElementById('drop').dispatchEvent(new DragEvent('drop', { dataTransfer: d, bubbles: true, cancelable: true })); })()`);
  await drop(["proof.json", "store.pub", "tsa-root.crt"]);
  await until("итог", "document.querySelector('.card h2')?.textContent === 'Проверку прошло'");
  must(true, "файлы можно перетащить");

  const out = loads.filter((u) => !u.startsWith("file://" + path.resolve(page)) && !u.startsWith("blob:") && !u.startsWith("data:"));
  must(out.length === 0, "страница ничего не загружает и не отправляет" + (out.length ? ": " + out.join(", ") : ""));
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
await new Promise((ok) => (browser.exitCode === null && browser.signalCode === null ? browser.on("exit", ok) : ok()));
// Процессы Chrome кончаются вслед за главным и ещё пишут в папку: «не пуста» —
// не провал проверки. Не убралась и за пять секунд — останется во временных.
for (let i = 0; i < 25; i++) {
  try { fs.rmSync(home, { recursive: true, force: true }); break; } catch (e) { await new Promise((ok) => setTimeout(ok, 200)); }
}
process.exit(code);
