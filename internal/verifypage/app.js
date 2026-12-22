// Страница проверки доказательства: берёт файлы, узнаёт их по содержимому и
// показывает словами, что сказала программа esverify. Ничего сама не решает:
// вердикт — её, до последнего пункта.
"use strict";
(() => {
  const $ = (id) => document.getElementById(id);
  const el = (tag, props = {}, ...kids) => {
    const e = document.createElement(tag);
    for (const [k, v] of Object.entries(props)) {
      if (k === "text") e.textContent = v;
      else if (k === "class") e.className = v;
      else if (k.startsWith("on")) e[k] = v;
      else e.setAttribute(k, v);
    }
    e.append(...kids.filter((k) => k !== null && k !== undefined));
    return e;
  };
  const roots = JSON.parse($("roots").textContent);

  // T — слова страницы. Пункты и примечания программы — CHECKS и NOTES ниже.
  const T = {
    ru: {
      lang: "English", title: "Проверка доказательства",
      lead: "Положите сюда файлы, которые вам передали, и страница скажет, сходится ли доказательство. Файлы никуда не уходят: проверка идёт в этом окне и работает без интернета.",
      drop: "Перетащите файлы сюда", pick: "Выбрать файлы", or: "или", clear: "Убрать всё",
      proof: "Доказательство", proofHint: "файл proof.json — от того, кто доказывает",
      key: "Открытый ключ хранилища", keyHint: "Файл store.pub или 43 знака. Возьмите его из договора, с сайта, по телефону — но не вместе с доказательством: кто подделывает одно, приложит и ключ к нему.",
      keyPlace: "вставьте ключ сюда", keyBad: "это не ключ: в нём 43 знака латиницей, цифры, «+» и «/»",
      tsa: "Служба времени", tsaHint: "Здесь уже есть корни: {names}. Для другой службы добавьте её корневой сертификат.", tsaMore: "Добавлены: {names}.",
      need: "Не хватает: {what}.", needProof: "доказательства", needKey: "открытого ключа хранилища", and: " и ",
      unknown: "Не узнала файл «{name}»: странице нужны пакет доказательства, ключ хранилища и сертификаты службы времени.",
      loading: "Готовлю проверку…", working: "Проверяю…", broken: "Проверка в этом браузере не запустилась: {why}. Обновите браузер или возьмите программу esverify.",
      ok: "Проверку прошло", bad: "Проверку не прошло", none: "Проверить не вышло", stranger: "Служба времени незнакома",
      strangerText: "Остальное сошлось, но на доказательство это пока не тянет: время записи заверила служба, которой страница не знает.",
      badText: "Принять это как доказательство нельзя: в нём что-то не сходится.",
      okRecord: "Хранилище приняло эту запись от источника «{source}» под номером {seq}, и с тех пор в ней не изменился ни один знак.",
      when: "Когда принята", between: "Не раньше {from} и не позже {to}: до и после записи в цепи хранилища стоят метки службы времени.",
      until: "Не позже {to}: после записи в цепи хранилища стоит метка службы времени. Метки до неё нет, и нижней границы — тоже.",
      since: "Не раньше {from}. Метки службы времени после записи нет, и верхней границы — тоже.",
      record: "Запись", closed: "Текст записи в этом пакете закрыт: ключа к ней в нём нет. Хранилище отдаёт его с параметром -dek.",
      binary: "Это не текст, байтов: {n}.", save: "Скачать как есть", saveAll: "Скачать все записи", report: "Отчёт программы esverify", saveReport: "Скачать отчёт",
      okSource: "Хранилище приняло от источника «{source}» за это окно записей: {n}. Пакет держит их все: пропущенная или добавленная нашлась бы.",
      okWindow: "За это окно хранилище приняло записей: {n}, источников: {s}. Пакет держит их все: пропущенная или добавленная нашлась бы.",
      window: "Окно", windowText: "С {from} по {to} — по времени приёма хранилища. Его края заверены метками службы времени.",
      windowOwn: "Окно названо в самом пакете: проверьте, что оно — то, о котором вы спрашивали.",
      subject: "Открыты записи под меткой «{value}» ({field}): {n}.", records: "Записи", opened: "Открыто записей: {n} из {all}.", more: "Показаны первые {n}.", sources: "Источники", perSource: "{name} — записей: {n}",
      checks: "Что проверено", not: "Чего это не доказывает", whose: "Чьё хранилище",
      whoseText: "Проверено ключом {key}. Сверьте его с ключом, который вам дали другим путём: доказательство говорит о хранилище с этим ключом, и только о нём.",
      footer: "Эту страницу берите из выпуска проекта и сверяйте её сумму с SHA256SUMS — не берите её у того, кто прислал доказательство.", more2: "Свидетелей, печати, списки отзыва и сделки проверяет сама программа esverify.",
      releases: "Выпуски evidencestore", old: "Этот браузер старый для страницы: ей нужны WebAssembly и DecompressionStream.",
    },
    en: {
      lang: "Русский", title: "Check a proof",
      lead: "Put the files you were given here, and the page says whether the proof holds. The files go nowhere: the check runs in this window and works without the internet.",
      drop: "Drop the files here", pick: "Choose files", or: "or", clear: "Clear all",
      proof: "The proof", proofHint: "the file proof.json, from whoever proves",
      key: "The store's public key", keyHint: "The file store.pub, or its 43 characters. Take it from the contract, a website or a phone call, but not along with the proof: whoever forges one will attach a key to match.",
      keyPlace: "paste the key here", keyBad: "this is not a key: it has 43 Latin letters, digits, “+” and “/”",
      tsa: "The time-stamp authority", tsaHint: "The roots here already: {names}. For another one, add its root certificate.", tsaMore: "Added: {names}.",
      need: "Still missing: {what}.", needProof: "the proof", needKey: "the store's public key", and: " and ",
      unknown: "The file “{name}” is not one the page knows: it takes a proof bundle, the store's key and the certificates of a time-stamp authority.",
      loading: "Getting ready…", working: "Checking…", broken: "The check did not start in this browser: {why}. Update the browser, or use the program esverify.",
      ok: "The proof holds", bad: "The proof does not hold", none: "It could not be checked", stranger: "An unknown time-stamp authority",
      strangerText: "The rest agrees, but this is no proof yet: the time of the record is certified by an authority the page does not know.",
      badText: "Do not take this as a proof: something in it does not agree.",
      okRecord: "The store took this record in from the source “{source}” under number {seq}, and not one character of it has changed since.",
      when: "When it was taken in", between: "Not earlier than {from} and not later than {to}: time-stamps of the authority stand in the store's chain before and after the record.",
      until: "Not later than {to}: a time-stamp of the authority stands in the store's chain after the record. There is none before it, so there is no lower bound.",
      since: "Not earlier than {from}. No time-stamp stands after the record, so there is no upper bound.",
      record: "The record", closed: "The text of the record is closed in this bundle: it carries no key to it. The store gives one with -dek.",
      binary: "It is not text; bytes: {n}.", save: "Save as it is", saveAll: "Save all records", report: "The report of esverify", saveReport: "Save the report",
      okSource: "Records the store took in from the source “{source}” in this window: {n}. The bundle holds all of them: one left out or added would show.",
      okWindow: "Records the store took in in this window: {n}, sources: {s}. The bundle holds all of them: one left out or added would show.",
      window: "The window", windowText: "From {from} to {to}, by the time the store received them. Time-stamps of the authority certify its edges.",
      windowOwn: "The bundle itself names this window: check that it is the one you asked about.",
      subject: "Open are the records under the label “{value}” ({field}): {n}.", records: "The records", opened: "Open records: {n} of {all}.", more: "The first {n} are shown.", sources: "Sources", perSource: "{name}: records {n}",
      checks: "What was checked", not: "What this does not prove", whose: "Whose store",
      whoseText: "Checked with the key {key}. Compare it with the key you were given another way: the proof speaks of the store with this key, and of no other.",
      footer: "Take this page from a release of the project and compare its sum with SHA256SUMS; do not take it from whoever sent the proof.", more2: "Witnesses, seals, revocation lists and deals are checked by the program esverify itself.",
      releases: "Releases of evidencestore", old: "This browser is too old for the page, which needs WebAssembly and DecompressionStream.",
    },
  };

  // CHECKS — пункты отчёта esverify по-русски. Чего здесь нет, показано её
  // словами; что есть все, следит тест.
  const CHECKS = JSON.parse($("checks").textContent);
  // NOTES — примечания: начало её фразы и русские слова. Прочие — как есть.
  const NOTES = JSON.parse($("notes").textContent);
  // DETAILS — подробности, у которых один вид; прочие — ошибки — её словами.
  const DETAILS = [
    [/^position (\d+)$/, "место $1"], [/^(\d+) links$/, "звеньев: $1"], [/^link (\d+)$/, "звено $1"], [/^head (\d+)$/, "голова $1"], [/^(\d+) bytes$/, "байтов: $1"],
    [/^(\d+) records$/, "записей: $1"], [/^(\d+) time-stamps$/, "меток: $1"], [/^(T[12] = .*), head (\d+)$/, "$1, голова $2"], [/^there is no time-stamp before the window$/, "меток раньше окна нет"],
  ];
  // HINTS — отчего такое бывает: по словам отказа.
  const HINTS = [
    [/unknown authority/, { ru: "Если вы сами доверяете этой службе, добавьте её корневой сертификат — взяв его у неё, а не из письма с доказательством.", en: "If you trust this authority yourself, add its root certificate, taken from the authority and not from the letter with the proof." }],
    [/the head is signed with the store key/, { ru: "Подпись сделана не этим ключом: это доказательство другого хранилища, или ключ вставлен не тот.", en: "The signature is not by this key: the proof is of another store, or this is not its key." }],
    [/the chain leaf describes this very record|the bundle parses|the record parses/, { ru: "Запись не та, что лежит в цепи хранилища: её изменили после приёма, или файл испорчен.", en: "The record is not the one in the store's chain: it was changed after intake, or the file is damaged." }],
  ];

  let lang = /^(ru|kk|be|uk|ky|uz|tg)\b/.test(navigator.language || "") ? "ru" : "en";
  const t = (k, v = {}) => T[lang][k].replace(/\{(\w+)\}/g, (m, n) => (n in v ? v[n] : m));
  const state = { proofs: new Map(), key: "", certs: new Map(), unknown: [], ready: null, run: 0, version: "" };

  const utf8 = new TextDecoder("utf-8", { fatal: true });
  const textOf = (bytes) => { try { return utf8.decode(bytes); } catch (e) { return null; } };
  const KEY = /^[A-Za-z0-9+/]{43}=?$/;

  // derKind — сертификат или список отзыва в DER: у обоих внешняя
  // последовательность держит вторую, и четвёртое поле той — срок (cert) или
  // время выпуска (crl).
  function derKind(b) {
    const head = (i) => {
      if (i + 2 > b.length) return null;
      let n = b[i + 1], at = i + 2;
      if (n & 0x80) { const k = n & 0x7f; if (k < 1 || k > 4 || at + k > b.length) return null; n = 0; for (let j = 0; j < k; j++) n = n * 256 + b[at++]; }
      return { tag: b[i], from: at, to: at + n };
    };
    const outer = head(0), inner = outer && outer.tag === 0x30 ? head(outer.from) : null;
    if (!inner || inner.tag !== 0x30) return "";
    let x = head(inner.from), tags = [];
    for (let i = 0; x && i < 5; i++) { tags.push(x.tag); x = x.to < inner.to ? head(x.to) : null; }
    if (tags[0] === 0xa0) return "cert";
    if (tags[0] !== 0x02) return "";
    return tags[3] === 0x30 ? "cert" : tags[3] === 0x17 || tags[3] === 0x18 ? "crl" : "";
  }

  // kindOf — что за файл, по содержимому: имя ничего не значит.
  function kindOf(bytes) {
    const text = textOf(bytes);
    if (text !== null) {
      const s = text.trim();
      if (KEY.test(s)) return { kind: "key", key: s };
      if (/-----BEGIN CERTIFICATE-----/.test(s)) return { kind: "cert" };
      const head = s.slice(0, 4096);
      if (head[0] === "{" && (/"evidence"\s*:/.test(head) || /"kind"\s*:\s*"(window|source)"/.test(head))) return { kind: "proof" };
      return { kind: "" };
    }
    return { kind: derKind(bytes) === "cert" ? "cert" : "" };
  }

  async function add(files) {
    state.unknown = [];
    for (const f of files) {
      let bytes;
      try { bytes = new Uint8Array(await f.arrayBuffer()); } catch (e) { state.unknown.push(f.name); continue; } // брошена папка
      const k = kindOf(bytes);
      if (k.kind === "proof") state.proofs.set(f.name, bytes);
      else if (k.kind === "key") { state.key = k.key; $("key").value = k.key; }
      else if (k.kind === "cert") state.certs.set(f.name, bytes);
      else state.unknown.push(f.name);
    }
    draw();
    check();
  }

  const names = () => [...new Set(roots.map((r) => r.name[lang]))].join(", ");
  const typed = () => $("key").value.trim();

  // draw — всё, кроме итога.
  function draw() {
    document.documentElement.lang = lang;
    document.title = t("title") + " — evidencestore";
    for (const [id, k] of [["lang", "lang"], ["title", "title"], ["lead", "lead"], ["drop-text", "drop"], ["or", "or"], ["pick", "pick"], ["clear", "clear"], ["l-proof", "proof"], ["l-key", "key"], ["l-tsa", "tsa"], ["h-key", "keyHint"], ["f-page", "footer"], ["f-more", "more2"], ["f-releases", "releases"]]) $(id).textContent = t(k);
    $("key").placeholder = t("keyPlace");
    $("h-proof").textContent = state.proofs.size ? [...state.proofs.keys()].join(", ") : t("proofHint");
    $("h-tsa").textContent = t("tsaHint", { names: names() }) + (state.certs.size ? " " + t("tsaMore", { names: [...state.certs.keys()].join(", ") }) : "");
    const bad = typed() !== "" && !KEY.test(typed());
    $("key-bad").hidden = !bad;
    $("key-bad").textContent = t("keyBad");
    for (const [id, ok] of [["s-proof", state.proofs.size > 0], ["s-key", KEY.test(typed())], ["s-tsa", true]]) $(id).classList.toggle("done", ok);
    $("clear").hidden = !state.proofs.size && !state.certs.size && !typed();
    const lack = [];
    if (!state.proofs.size) lack.push(t("needProof"));
    if (!KEY.test(typed())) lack.push(t("needKey"));
    const said = $("said");
    said.textContent = "";
    for (const n of state.unknown) said.append(el("p", { class: "warn", text: t("unknown", { name: n }) }));
    if (lack.length === 1) said.append(el("p", { text: t("need", { what: lack.join(t("and")) }) }));
    $("version").textContent = state.version;
  }

  const time = (iso) => {
    const d = new Date(iso);
    return Number.isNaN(d.getTime()) || d.getUTCFullYear() < 2 ? "" : d.toLocaleString(lang === "ru" ? "ru-RU" : "en-GB", { day: "numeric", month: "long", year: "numeric", hour: "2-digit", minute: "2-digit", second: "2-digit", timeZoneName: "short" });
  };
  // shown — текст записи: управляющие знаки видны, а не действуют.
  const shown = (s) => s.replace(/[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u200e\u200f\u202a-\u202e\u2066-\u2069]/g, (c) => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0"));
  function save(name, data) {
    const a = el("a", { href: URL.createObjectURL(new Blob([data], { type: "application/octet-stream" })), download: name });
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 60000);
  }
  const button = (text, f) => el("button", { type: "button", class: "small", text, onclick: f });
  const note = (s) => {
    if (lang !== "ru") return s;
    const n = NOTES.find((x) => s.startsWith(x.en));
    return n ? n.ru : s;
  };
  function checkRow(c) {
    const name = lang === "ru" && CHECKS[c.Name] ? CHECKS[c.Name] : c.Name;
    let detail = c.Detail || "";
    if (lang === "ru") for (const [re, to] of DETAILS) if (re.test(detail)) { detail = detail.replace(re, to); break; }
    return el("li", { class: c.OK ? "yes" : "no" }, el("span", { class: "mark", "aria-hidden": "true", text: c.OK ? "✓" : "✗" }), el("span", {}, name, detail ? el("small", { text: " — " + detail }) : null));
  }

  function bodyOf(bytes) {
    const text = textOf(bytes);
    return text === null ? el("p", { text: t("binary", { n: bytes.length }) }) : el("pre", { text: shown(text) });
  }

  // card — итог по одному доказательству.
  function card(name, r) {
    const box = el("section", { class: "card" });
    let d = null;
    try { d = JSON.parse(r.stdout); } catch (e) { /* программа не дошла до отчёта: её слова — в stderr */ }
    if (!d || typeof d.valid !== "boolean") {
      box.classList.add("none");
      box.append(el("h2", { text: t("none") }), el("p", { class: "file", text: name }), el("pre", { text: shown(r.stderr.replace(/^error: /, "").trim().split("\n").slice(0, 20).join("\n")) }));
      return box;
    }
    const checks = d.checks || [], failed = checks.filter((c) => !c.OK);
    // Не сошлось только доверие к службе времени: это не подделка, но и не
    // доказательство.
    const stranger = !d.valid && failed.length > 0 && failed.every((c) => /unknown authority/.test(c.Detail || ""));
    box.classList.add(d.valid ? "ok" : stranger ? "none" : "bad");
    box.append(el("h2", { text: t(d.valid ? "ok" : stranger ? "stranger" : "bad") }));
    if (state.proofs.size > 1) box.append(el("p", { class: "file", text: name }));
    const sect = (title, ...kids) => { const s = el("div", { class: "part" }, el("h3", { text: title }), ...kids); box.append(s); return s; };
    if (!d.valid) {
      box.append(el("p", { text: t(stranger ? "strangerText" : "badText") }), el("ul", { class: "checks" }, ...failed.map(checkRow)));
      const hint = HINTS.find(([re]) => failed.some((c) => re.test(c.Name) || re.test(c.Detail || "")));
      if (hint) box.append(el("p", { class: "hint", text: hint[1][lang] }));
    } else if (d.kind) {
      windowCard(d, r, box, sect);
    } else {
      box.append(el("p", { text: t("okRecord", { source: d.source, seq: d.seq }) }));
      const from = time(d.lower), to = time(d.upper);
      sect(t("when"), el("p", { text: t(from && to ? "between" : to ? "until" : "since", { from, to }) }));
      const body = r.out.body;
      sect(t("record"), ...(d.body_opened && body ? [bodyOf(body), button(t("save"), () => save(d.source.replace(/[^\w.-]/g, "_") + "-" + d.seq, body))] : [el("p", { text: t("closed") })]));
    }
    if (d.valid) sect(t("whose"), el("p", {}, ...t("whoseText").split("{key}").flatMap((s, i) => (i ? [el("code", { text: r.key }), s] : [s]))));
    if (failed.length < checks.length) sect(t("checks"), el("ul", { class: "checks" }, ...checks.map(checkRow)));
    if (d.valid && (d.notes || []).length) sect(t("not"), el("ul", {}, ...d.notes.map((n) => el("li", { text: note(n) }))));
    const pre = el("pre");
    const more = el("details", {}, el("summary", { text: t("report") }), pre);
    const text = async () => { if (!r.text) r.text = (await verifier.run(r.args, r.files)).stdout; return r.text; };
    more.ontoggle = async () => { if (more.open && !pre.textContent) pre.textContent = await text(); };
    more.append(button(t("saveReport"), async () => save("esverify.txt", await text())));
    box.append(more);
    return box;
  }

  // windowCard — пакет за окно времени: по одному источнику или по всем.
  function windowCard(d, r, box, sect) {
    const inWindow = d.kind === "source" ? d.records_in_window : (d.sources || []).reduce((n, s) => n + s.in_window, 0);
    box.append(el("p", { text: d.kind === "source" ? t("okSource", { source: d.source, n: inWindow }) : t("okWindow", { n: inWindow, s: (d.sources || []).filter((s) => s.in_window > 0).length }) }));
    sect(t("window"), el("p", { text: t("windowText", { from: time(d.from), to: time(d.to) }) }), d.window_from_bundle ? el("p", { class: "hint", text: t("windowOwn") }) : null);
    if (d.subject) box.append(el("p", { text: t("subject", { value: d.subject.value, field: d.subject.field, n: d.subject.opened }) }));
    if (d.kind === "window") sect(t("sources"), el("ul", {}, ...d.sources.filter((s) => s.in_window > 0).map((s) => el("li", { text: t("perSource", { name: s.name, n: s.in_window }) }))));
    const bodies = Object.entries(r.out).filter(([n]) => n.startsWith("bodies/")).map(([n, b]) => [n.slice(7), b]);
    const num = (n) => Number(n.slice(n.lastIndexOf("-") + 1));
    bodies.sort((a, b) => num(a[0]) - num(b[0]));
    const MOST = 200, part = sect(t("records"), el("p", { text: t("opened", { n: bodies.length, all: inWindow }) + (bodies.length > MOST ? " " + t("more", { n: MOST }) : "") }));
    if (!bodies.length) return;
    part.append(el("ol", { class: "bodies" }, ...bodies.slice(0, MOST).map(([n, b]) => el("li", { value: num(n) }, bodyOf(b)))));
    part.append(button(t("saveAll"), () => {
      const parts = [];
      for (const [, b] of bodies) parts.push(b, new Uint8Array([10]));
      save("records.txt", new Blob(parts));
    }));
  }

  // check — проверка всего, что положено; пока она идёт, могли положить ещё, и
  // тогда её ответ уже не нужен.
  async function check() {
    const run = ++state.run, out = $("result");
    if (!state.proofs.size || !KEY.test(typed())) { out.textContent = ""; return; }
    out.replaceChildren(el("p", { class: "busy", text: t(state.version ? "working" : "loading") }));
    try { await state.ready; } catch (e) { return; }
    if (run !== state.run) return;
    out.replaceChildren(el("p", { class: "busy", text: t("working") }));
    await new Promise((ok) => setTimeout(ok, 30)); // слово «проверяю» успевает показаться
    const key = typed();
    const cards = [];
    for (const [name, bytes] of state.proofs) {
      const files = { "proof.json": bytes }, trust = [];
      roots.forEach((c, i) => { files["root-" + i] = c.der; trust.push("/in/root-" + i); });
      [...state.certs.values()].forEach((c, i) => { files["cert-" + i] = c; trust.push("/in/cert-" + i); });
      const args = ["-proof", "/in/proof.json", "-store-key", key, "-tsa-trust", trust.join(",")];
      const many = /"kind"\s*:\s*"(window|source)"/.test((textOf(bytes.slice(0, 4096)) || new TextDecoder().decode(bytes.slice(0, 4096))));
      let r;
      try { r = await verifier.run([...args, "-json", ...(many ? ["-bodies", "/out/bodies"] : ["-body", "/out/body"])], files); } catch (e) { r = { code: -1, stdout: "", stderr: String(e), out: {} }; }
      if (run !== state.run) return;
      cards.push(card(name, Object.assign(r, { args, files, key })));
    }
    out.replaceChildren(...cards);
  }

  // Старт: программа — сжатая, в самой странице.
  const bytesOf = (b64) => Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
  for (const r of roots) r.der = bytesOf(r.der);
  async function load() {
    if (typeof WebAssembly !== "object" || typeof DecompressionStream !== "function") throw new Error(t("old"));
    const packed = bytesOf($("program").textContent.trim());
    const bytes = await new Response(new Blob([packed]).stream().pipeThrough(new DecompressionStream("gzip"))).arrayBuffer();
    await verifier.load(bytes);
    state.version = (await verifier.run(["-version"], {})).stdout.trim();
  }
  state.ready = load();
  state.ready.then(draw, (e) => { $("result").replaceChildren(el("section", { class: "card none" }, el("p", { text: t("broken", { why: e.message }) }))); });

  $("lang").onclick = () => { lang = lang === "ru" ? "en" : "ru"; draw(); check(); };
  $("pick").onclick = () => $("files").click();
  $("files").onchange = () => { add([...$("files").files]); $("files").value = ""; };
  $("key").oninput = () => { draw(); check(); };
  $("clear").onclick = () => { state.proofs.clear(); state.certs.clear(); state.unknown = []; $("key").value = ""; draw(); check(); };
  const drop = $("drop");
  let over = 0;
  document.addEventListener("dragenter", (e) => { e.preventDefault(); over++; drop.classList.add("over"); });
  document.addEventListener("dragleave", () => { if (--over <= 0) { over = 0; drop.classList.remove("over"); } });
  document.addEventListener("dragover", (e) => e.preventDefault());
  document.addEventListener("drop", (e) => { e.preventDefault(); over = 0; drop.classList.remove("over"); if (e.dataTransfer.files.length) add([...e.dataTransfer.files]); });
  draw();
})();
