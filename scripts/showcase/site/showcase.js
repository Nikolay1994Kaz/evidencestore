// Полоска витрины над страницей руководителя. Страница под ней — та же, что в esview, и
// просит данные у /api/…; здесь вместо сервера ей отвечает программа в этом же браузере
// (worker.js). Ставится раньше скриптов страницы.
"use strict";
(() => {
  const en = document.documentElement.lang === "en", root = en ? "../" : "";
  const say = (ru, english) => (en ? english : ru);

  const worker = new Worker(root + "worker.js" + (en ? "?lang=en" : ""));
  const waiting = new Map();
  let last = 0;
  worker.onmessage = ({ data: { id, value, error } }) => {
    const w = waiting.get(id);
    waiting.delete(id);
    if (error) w.no(new Error(error)); else w.ok(value);
  };
  const ask = (call, ...args) => new Promise((ok, no) => { waiting.set(++last, { ok, no }); worker.postMessage({ id: last, call, args }); });

  const real = globalThis.fetch.bind(globalThis);
  globalThis.fetch = async (url, init) => {
    if (!String(url).startsWith("/api/")) return real(url, init);
    const a = await ask("request", (init && init.method) || "GET", String(url), new Headers((init && init.headers) || {}).get("Authorization") || "");
    return new Response(a.body, { status: a.status, headers: { "Content-Type": a.type } });
  };

  // Кем смотреть: токены выдуманных людей. Страница хранит свой токен сама, здесь — только выбор.
  const KEY = "esview-token";
  const people = [["showcase-director", say("директор: видит всех", "the director: sees everybody")], ["showcase-manager", say("руководитель продаж: видит свой отдел", "the head of Sales: sees the department")],
    ["showcase-employee", say("сотрудник: видит себя", "an employee: sees only themselves")]];
  const store = { get: () => { try { return sessionStorage.getItem(KEY); } catch (e) { return ""; } }, set: (v) => { try { sessionStorage.setItem(KEY, v); } catch (e) { /* без хранилища — каждый раз директор */ } } };
  if (!people.some(([t]) => t === store.get())) store.set(people[0][0]);

  const el = (tag, props, ...kids) => { const e = Object.assign(document.createElement(tag), props); e.append(...kids); return e; };
  const note = el("span", { className: "sc-note", textContent: say("Пишу и подписываю журнал офиса за два месяца…", "Writing and signing two months of the office's journal…") });
  note.setAttribute("role", "status");
  const who = el("select", { id: "sc-who" }, ...people.map(([value, textContent]) => el("option", { value, textContent })));
  who.value = store.get() || people[0][0];
  who.onchange = () => { store.set(who.value); location.hash = ""; location.reload(); };
  const forge = el("button", { type: "button", id: "sc-forge", textContent: say("Подменить запись", "Forge a record") });
  forge.onclick = async () => {
    forge.disabled = true;
    try {
      const req = await ask("forge");
      for (const id of ["tab-requests", "reset"]) document.getElementById(id).click(); // строка — первой в списке под карточкой
      note.textContent = say("В последней записи файла «5 %» исправили на «50 %», как это сделал бы тот, у кого есть доступ к диску. Подпись больше не сходится, и страница говорит об этом.",
        "In the last record of the file “5%” was changed to “50%”, as someone with access to the disk would do it. The signature no longer fits, and the page says so.");
      location.hash = "req=" + req;
    } catch (e) { note.textContent = e.message; }
    forge.disabled = false;
  };
  const bar = el("div", { className: "sc-bar", id: "sc-bar" },
    el("b", { textContent: say("Витрина", "Demo") }),
    el("span", { textContent: say("Офис и люди выдуманы, страница настоящая: её журнал написан, подписан и проверен в вашем браузере, наружу ничего не уходит.", "The office and its people are made up, the page is real: its journal was written, signed and checked in your browser, and nothing leaves it.") }),
    el("label", {}, say("Смотреть как ", "View as "), who), forge,
    el("a", { href: "https://github.com/Nikolay1994Kaz/evidencestore" + (en ? "" : "#readme"), textContent: say("evidencestore на GitHub", "evidencestore on GitHub") }), note);
  document.body.prepend(bar);
  const first = performance.now();
  ask("request", "GET", "/api/me", "Bearer " + (store.get() || people[0][0])).then(() => { note.textContent = ""; bar.dataset.ready = String(Math.round(performance.now() - first)); },
    (e) => { note.textContent = say("Витрина не открылась: нужен браузер посвежее. ", "The demo did not open: it needs a newer browser. ") + e.message; note.classList.add("sc-bad"); bar.dataset.failed = e.message; });
})();
