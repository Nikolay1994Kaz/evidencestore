// evidencestore: passes what content.js saw being sent on an AI chat site to
// the company's gateway. The gateway's address and the person's token come
// from essetup on this computer, through native messaging; they stay in
// memory only (storage.session), never on disk. A sending the gateway did not
// take waits in memory and is sent again every minute, until the browser
// closes.
"use strict";
const HOST = "evidencestore.browser";
const SENT = "/browser/v1/sent";
const KEEP = 50; // sendings waiting for the gateway, at most
const FRESH = 60 * 60 * 1000; // ms the address and token are taken as they are

async function config(renew) {
  if (!renew) {
    const { cfg } = await chrome.storage.session.get("cfg");
    if (cfg && Date.now() - cfg.at < FRESH) return cfg;
  }
  const r = await chrome.runtime.sendNativeMessage(HOST, { get: "config" });
  if (!r || typeof r.gateway !== "string" || typeof r.token !== "string" || !r.gateway || !r.token) {
    throw new Error((r && r.error) || "essetup gave no gateway");
  }
  const cfg = { gateway: r.gateway.replace(/\/+$/, ""), token: r.token, at: Date.now() };
  await chrome.storage.session.set({ cfg });
  return cfg;
}

async function deliver(ev) {
  let cfg = await config(false);
  let resp = await post(cfg, ev);
  if (resp.status === 401 || resp.status === 403) {
    cfg = await config(true); // the token was renewed: essetup has the new one
    resp = await post(cfg, ev);
  }
  if (!resp.ok && resp.status !== 400 && resp.status !== 413) throw new Error("the gateway answered " + resp.status);
}

function post(cfg, ev) {
  return fetch(cfg.gateway + SENT, {
    method: "POST",
    headers: { "content-type": "application/json", "x-es-token": cfg.token },
    body: JSON.stringify(ev),
    credentials: "omit",
    cache: "no-store",
  });
}

function browserName() {
  const brands = (navigator.userAgentData && navigator.userAgentData.brands) || [];
  const b = brands.find((x) => !/not.?a.?brand|chromium/i.test(x.brand)) || brands.find((x) => /chromium/i.test(x.brand));
  return b ? b.brand + " " + b.version : "";
}

async function send(ev) {
  try {
    await deliver(ev);
  } catch (e) {
    const { queue = [] } = await chrome.storage.session.get("queue");
    queue.push(ev);
    await chrome.storage.session.set({ queue: queue.slice(-KEEP) });
  }
}

async function retry() {
  const { queue = [] } = await chrome.storage.session.get("queue");
  if (!queue.length) return;
  await chrome.storage.session.set({ queue: [] });
  for (const ev of queue) await send(ev);
}

chrome.runtime.onMessage.addListener((msg, sender) => {
  if (!msg || msg.kind !== "sent" || !sender.tab || !sender.url) return;
  const url = new URL(sender.url);
  send({
    site: url.hostname,
    page: url.pathname,
    text: typeof msg.text === "string" ? msg.text : "",
    files: Array.isArray(msg.files) ? msg.files : [],
    at: msg.at,
    version: chrome.runtime.getManifest().version,
    browser: browserName(),
  });
});

chrome.alarms.onAlarm.addListener((a) => { if (a.name === "retry") retry(); });
chrome.runtime.onStartup.addListener(() => chrome.alarms.create("retry", { periodInMinutes: 1 }));
chrome.runtime.onInstalled.addListener(() => chrome.alarms.create("retry", { periodInMinutes: 1 }));
