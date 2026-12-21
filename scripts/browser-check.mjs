// Drives Chrome over the DevTools protocol the way a person would, for
// scripts/browser-check.sh: waits for the evidencestore extension, then on the
// stand-in chatgpt.com types a message and presses Enter, attaches files
// (with the page's file input and with one the page keeps out of the DOM),
// types and clicks the send button; on the stand-in claude.ai types in a
// contenteditable box and presses Enter. Every event is a real input event of
// the browser (isTrusted). Node 22 or newer (WebSocket).
// Usage: node browser-check.mjs WS_URL EXTENSION_ID FILE...
const [wsUrl, extId, ...files] = process.argv.slice(2);
const ws = new WebSocket(wsUrl);
let seq = 0;
const pending = new Map();
const listeners = new Set();
const logs = [];
ws.onmessage = (m) => {
  const msg = JSON.parse(m.data);
  if (msg.id && pending.has(msg.id)) {
    const { ok, fail } = pending.get(msg.id);
    pending.delete(msg.id);
    if (msg.error) fail(new Error(JSON.stringify(msg.error)));
    else ok(msg.result);
    return;
  }
  for (const l of listeners) l(msg);
};
const cdp = (method, params = {}, sessionId) => new Promise((ok, fail) => {
  const id = ++seq;
  pending.set(id, { ok, fail });
  ws.send(JSON.stringify({ id, method, params, sessionId }));
});
const next = (method, sessionId, ms = 15000) => new Promise((ok, fail) => {
  const l = (m) => {
    if (m.method === method && (!sessionId || m.sessionId === sessionId)) {
      listeners.delete(l);
      clearTimeout(t);
      ok(m.params);
    }
  };
  const t = setTimeout(() => { listeners.delete(l); fail(new Error("no " + method + " in " + ms + " ms")); }, ms);
  listeners.add(l);
});
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
listeners.add((m) => {
  if (m.method === "Runtime.consoleAPICalled") logs.push("console." + m.params.type + ": " + m.params.args.map((a) => a.value ?? a.description).join(" "));
  if (m.method === "Runtime.exceptionThrown") logs.push("exception: " + (m.params.exceptionDetails.exception?.description || m.params.exceptionDetails.text));
});

async function main() {
  await new Promise((ok, fail) => { ws.onopen = ok; ws.onerror = () => fail(new Error("no connection to " + wsUrl)); });
  // The extension: its service worker is up (policy installs take a while).
  let worker;
  for (let i = 0; i < 120 && !worker; i++) {
    const { targetInfos } = await cdp("Target.getTargets");
    worker = targetInfos.find((t) => t.type === "service_worker" && t.url.startsWith("chrome-extension://" + extId + "/"));
    if (!worker) await sleep(500);
  }
  if (!worker) throw new Error("the extension " + extId + " did not start in a minute");
  console.log("extension up:", worker.url);
  let sw = "";
  try {
    ({ sessionId: sw } = await cdp("Target.attachToTarget", { targetId: worker.targetId, flatten: true }));
    await cdp("Runtime.enable", {}, sw);
  } catch (e) {
    console.log("no access to the extension's log:", e.message);
  }
  const inWorker = async (expression) => (await cdp("Runtime.evaluate", { expression, returnByValue: true, awaitPromise: true }, sw)).result.value;

  const open = async (url) => {
    const { targetId } = await cdp("Target.createTarget", { url });
    const { sessionId } = await cdp("Target.attachToTarget", { targetId, flatten: true });
    for (const d of ["Page", "Runtime", "DOM"]) await cdp(d + ".enable", {}, sessionId);
    for (let i = 0; i < 100; i++) {
      const r = await cdp("Runtime.evaluate", { expression: "document.readyState === 'complete' && !!document.getElementById('box')", returnByValue: true }, sessionId);
      if (r.result.value) break;
      await sleep(100);
    }
    await sleep(300);
    return sessionId;
  };
  const evaluate = async (s, expression) => (await cdp("Runtime.evaluate", { expression, returnByValue: true, awaitPromise: true }, s)).result.value;
  const click = async (s, selector) => {
    const r = await evaluate(s, `(() => { const r = document.querySelector(${JSON.stringify(selector)}).getBoundingClientRect(); return [r.x + r.width / 2, r.y + r.height / 2]; })()`);
    for (const type of ["mouseMoved", "mousePressed", "mouseReleased"]) {
      await cdp("Input.dispatchMouseEvent", { type, x: r[0], y: r[1], button: "left", clickCount: 1 }, s);
    }
  };
  const type = async (s, text) => {
    await evaluate(s, "document.getElementById('box').focus()");
    await cdp("Input.insertText", { text }, s);
  };
  const enter = async (s) => {
    for (const t of ["keyDown", "keyUp"]) {
      await cdp("Input.dispatchKeyEvent", { type: t, key: "Enter", code: "Enter", windowsVirtualKeyCode: 13, nativeVirtualKeyCode: 13, ...(t === "keyDown" ? { text: "\r" } : {}) }, s);
    }
  };
  const pick = async (s, selector, paths) => {
    await cdp("Page.setInterceptFileChooserDialog", { enabled: true }, s);
    const opened = next("Page.fileChooserOpened", s);
    await click(s, selector);
    const { backendNodeId } = await opened;
    await cdp("DOM.setFileInputFiles", { files: paths, backendNodeId }, s);
  };

  const gpt = await open("https://chatgpt.com/c/6761-abc?model=x");
  await type(gpt, "Проверь договор клиента, ИИН 900101300017");
  await enter(gpt);
  await sleep(1000);
  await pick(gpt, "#file", files.slice(0, 2));
  await pick(gpt, "#attach", files.slice(2));
  console.log("the page's own input took:", await evaluate(gpt, "Array.from(document.getElementById('file').files, (f) => f.name).join(', ')"),
    "| the detached one:", await evaluate(gpt, "(window.detached || []).join(', ')"));
  await sleep(1500); // the extension reads and hashes the files
  await type(gpt, "Сделай ТКП по этому шаблону");
  await click(gpt, "#send");
  await sleep(1000);
  console.log("sent on chatgpt.com:", await evaluate(gpt, "Array.from(document.querySelectorAll('#sent li'), (l) => l.textContent).join(' | ')"));

  const claude = await open("https://claude.ai/chat/42");
  await type(claude, "Позвони клиенту: +7 701 123 45 67");
  await enter(claude);
  await sleep(1000);
  console.log("sent on claude.ai:", await evaluate(claude, "Array.from(document.querySelectorAll('#sent li'), (l) => l.textContent).join(' | ')"));
  await sleep(1500);

  // The gateway does not answer (an address nobody listens at): what was
  // sent waits in the extension's memory and goes once the gateway answers.
  if (!sw) throw new Error("no access to the extension: the gateway's silence is not checked");
  await inWorker(`chrome.storage.session.set({ cfg: { gateway: "https://localhost:1", token: "estk_none", at: Date.now() } })`);
  await type(claude, "Сообщение, пока шлюз молчал");
  await enter(claude);
  await sleep(1500);
  const waiting = await inWorker(`chrome.storage.session.get("queue").then((r) => (r.queue || []).length)`);
  const every = await inWorker(`chrome.alarms.get("retry").then((a) => (a ? a.periodInMinutes : 0))`);
  console.log("waiting while the gateway is silent:", waiting, "| sent again every", every, "min");
  if (waiting !== 1 || every !== 1) throw new Error("the sending did not wait for the gateway");
  await inWorker(`chrome.storage.session.remove("cfg").then(() => retry())`);
  await sleep(1500);
  const left = await inWorker(`chrome.storage.session.get("queue").then((r) => (r.queue || []).length)`);
  if (left !== 0) throw new Error(left + " sendings still waiting after the gateway answered");
}

main().then(() => {
  for (const l of logs) console.log("extension", l);
  process.exit(0);
}, (e) => {
  for (const l of logs) console.log("extension", l);
  console.error("error:", e.message);
  process.exit(1);
});
