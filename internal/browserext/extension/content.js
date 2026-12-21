// evidencestore: what a person sends on an AI chat site — the text and the
// files attached to it — at the moment of sending. Nothing is shown on the
// page and nothing is stopped: background.js passes what was seen to the
// company's gateway, which writes it in the company's journal.
//
// How sending is seen, the same way on every site: the person presses Enter
// in the message box or a button, and the box is empty right after. The text
// it held then is what was sent. Files are those attached since the last
// sending: picked, dropped or pasted.
(() => {
  "use strict";
  const MAX_TEXT = 1 << 20; // characters of the message
  const MAX_FILES = 20;
  const MAX_HASH = 32 << 20; // bytes: a larger file goes by name, type and size
  const MAX_FILE_TEXT = 256 << 10; // characters of a file's text
  const MAX_PART = 16 << 20; // bytes of one unpacked part of a .docx, .xlsx or .pptx
  const WAIT = 3000; // ms for the site to empty the box after sending
  const TEXT_NAME = /\.(txt|csv|tsv|md|json|xml|ya?ml|sql|log|ini|conf|cfg|html?|css|js|ts|py|go|java|cs|php|rb|sh|ps1|bat)$/i;
  const TEXT_TYPE = /^(text\/|application\/(json|xml|csv|sql|x-yaml|yaml|javascript|x-sh))/;
  const OFFICE_NAME = /\.(docx|xlsx|pptx)$/i;
  // The parts of a .docx, .xlsx or .pptx that hold its text: the body, headers,
  // footers, notes and comments; the words of a workbook and its sheets, where
  // a number typed as a number (an IIN, a phone) is kept; slides and their notes.
  const OFFICE_PART = /^(word\/(document|header\d*|footer\d*|footnotes|endnotes|comments)\.xml|xl\/sharedStrings\.xml|xl\/worksheets\/sheet\d+\.xml|ppt\/(slides\/slide|notesSlides\/notesSlide)\d+\.xml)$/;
  const SEND = /send|submit|отправ|жібер/i;
  const BOX = "textarea, [contenteditable='true'], [contenteditable=''], [role='textbox']";

  let box = null; // the box the person typed in last
  let files = []; // notes (promises) of the files attached since the last sending
  let armed = null; // {el, text, at}: what the box held at Enter or a press
  let timer = 0;

  const origin = (ev) => (ev.composedPath && ev.composedPath()[0]) || ev.target;
  const editable = (el) => !!el && el.nodeType === 1 && (el.tagName === "TEXTAREA" || el.isContentEditable || el.getAttribute("role") === "textbox");
  const hostOf = (el) => (el.tagName === "TEXTAREA" ? el : el.closest(BOX) || el);
  const textOf = (el) => (!el ? "" : el.tagName === "TEXTAREA" ? el.value : el.innerText || el.textContent || "").trim();
  const current = () => (box && box.isConnected ? box : document.querySelector(BOX));

  const typed = (ev) => {
    const t = origin(ev);
    if (editable(t)) box = hostOf(t);
  };
  document.addEventListener("focusin", typed, true);
  document.addEventListener("input", typed, true);

  // Enter without Shift in the box: every one of the sites sends on it.
  document.addEventListener("keydown", (ev) => {
    if (ev.key !== "Enter" || ev.shiftKey || ev.isComposing || ev.keyCode === 229) return;
    const t = origin(ev);
    if (!editable(t)) return;
    box = hostOf(t);
    arm(true);
  }, true);

  // A press on a button: sent, if the box is empty right after.
  const press = (ev) => {
    const t = origin(ev);
    const b = t && t.closest && t.closest("button, [role='button'], input[type='submit']");
    if (!b) return;
    const label = [b.getAttribute("aria-label"), b.getAttribute("data-testid"), b.getAttribute("title"), b.id].join(" ");
    arm(SEND.test(label));
  };
  document.addEventListener("pointerdown", press, true);
  document.addEventListener("click", (ev) => { if (!armed) press(ev); }, true);

  // arm — what the box holds now, before the site's own handlers run (the
  // listeners above catch the event first); sure — Enter or a send button.
  function arm(sure) {
    const el = current();
    const text = textOf(el);
    if (!text) {
      // Files alone, with an empty box: sent by Enter or by a send button.
      if (sure && files.length) report("", new Date());
      return;
    }
    armed = { el, text, at: new Date() };
    clearTimeout(timer);
    const until = Date.now() + WAIT;
    const check = () => {
      if (!armed) return;
      const now = armed.el && armed.el.isConnected ? textOf(armed.el) : textOf(document.querySelector(BOX));
      if (now === "") {
        const a = armed;
        armed = null;
        report(a.text, a.at);
      } else if (Date.now() < until) {
        timer = setTimeout(check, 150);
      } else {
        armed = null; // not sent: the box still holds the text
      }
    };
    timer = setTimeout(check, 100);
  }

  async function report(text, at) {
    const notes = (await Promise.all(files.splice(0))).filter(Boolean);
    if (!text && !notes.length) return;
    const msg = { kind: "sent", text: text.slice(0, MAX_TEXT), files: notes, at: at.toISOString() };
    try {
      chrome.runtime.sendMessage(msg).catch(() => {});
    } catch (e) {
      // the extension was updated after this page was opened: nothing to send to
    }
  }

  // Files: picked in the site's file dialog, dropped, pasted; page.js passes
  // those of file inputs the site keeps out of the page.
  const attach = (list) => {
    for (const f of Array.from(list || [])) {
      if (!(f instanceof File) || files.length >= MAX_FILES) continue;
      files.push(noteOf(f).catch(() => ({ name: f.name, type: f.type, size: f.size })));
    }
  };
  document.addEventListener("change", (ev) => {
    const t = origin(ev);
    if (t && t.tagName === "INPUT" && t.type === "file") attach(t.files);
  }, true);
  window.addEventListener("drop", (ev) => attach(ev.dataTransfer && ev.dataTransfer.files), true);
  window.addEventListener("paste", (ev) => attach(ev.clipboardData && ev.clipboardData.files), true);
  document.addEventListener("evidencestore-files", (ev) => attach(ev.detail), true);

  // noteOf — name, type, size, SHA-256 and, where it can be read, the text:
  // plain text files as they are, .docx, .xlsx and .pptx from their XML.
  async function noteOf(f) {
    const n = { name: f.name || "", type: f.type || "", size: f.size };
    if (f.size > MAX_HASH) return n;
    const buf = await f.arrayBuffer();
    n.sha256 = hex(await crypto.subtle.digest("SHA-256", buf));
    let text = "";
    if (OFFICE_NAME.test(n.name)) text = await officeText(new Uint8Array(buf));
    else if (TEXT_TYPE.test(n.type) || TEXT_NAME.test(n.name)) text = decodeText(new Uint8Array(buf, 0, Math.min(buf.byteLength, 4 * MAX_FILE_TEXT)));
    if (text) n.text = text.slice(0, MAX_FILE_TEXT);
    return n;
  }

  // decodeText — the text of a plain text file as Windows programs save it:
  // UTF-8, UTF-16 with a BOM or without (Excel's «Unicode text»), and what is
  // not UTF-8 as Windows-1251 (1C, older Excel, Notepad). Read as UTF-8 alone,
  // a Windows-1251 CSV was all question marks and UTF-16 had a zero after every
  // letter: nothing in them was found, and the file was marked as read.
  function decodeText(b) {
    if (b[0] === 0xef && b[1] === 0xbb && b[2] === 0xbf) return new TextDecoder("utf-8").decode(b.subarray(3));
    if (b[0] === 0xff && b[1] === 0xfe) return new TextDecoder("utf-16le").decode(b.subarray(2));
    if (b[0] === 0xfe && b[1] === 0xff) return new TextDecoder("utf-16be").decode(b.subarray(2));
    let even = 0, odd = 0;
    const head = Math.min(b.length, 4096);
    for (let i = 0; i < head; i++) if (b[i] === 0) i % 2 ? odd++ : even++;
    if (odd > head / 8 && even * 8 < odd) return new TextDecoder("utf-16le").decode(b);
    if (even > head / 8 && odd * 8 < even) return new TextDecoder("utf-16be").decode(b);
    try {
      // stream: a letter cut in two at the end of what is read is no error
      return new TextDecoder("utf-8", { fatal: true }).decode(b, { stream: true });
    } catch (e) {
      return new TextDecoder("windows-1251").decode(b);
    }
  }

  const hex = (buf) => Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, "0")).join("");

  // officeText — the text of a .docx, .xlsx or .pptx (OFFICE_PART).
  async function officeText(zip) {
    let out = "";
    for (const { name, xml } of await unzip(zip, (name) => OFFICE_PART.test(name))) {
      out += (name.startsWith("xl/worksheets/") ? sheetValues(xml) : xmlText(xml)) + "\n";
      if (out.length > MAX_FILE_TEXT) break;
    }
    return out;
  }

  // xmlText — the text of an XML part: a paragraph a line.
  function xmlText(xml) {
    return xml.replace(/<\/(w:p|a:p|si)>/g, "\n").replace(/<w:tab\/>/g, "\t").replace(/<[^>]+>/g, "")
      .replace(/&(lt|gt|amp|quot|apos|#\d+|#x[0-9a-f]+);/gi, (m, e) => {
        const named = { lt: "<", gt: ">", amp: "&", quot: '"', apos: "'" }[e.toLowerCase()];
        if (named) return named;
        const c = e[1] === "x" || e[1] === "X" ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10);
        return c <= 0x10ffff ? String.fromCodePoint(c) : "";
      });
  }

  // sheetValues — the values of a sheet that are not in xl/sharedStrings.xml:
  // numbers, results of formulas, inline texts; a row a line, a tab between
  // cells. A shared string's cell (t="s") holds only its number in the list.
  function sheetValues(xml) {
    let out = "";
    for (const row of xml.split("</row>")) {
      const cells = [];
      for (const m of row.matchAll(/<c\b([^>]*?)(?:\/>|>([\s\S]*?)<\/c>)/g)) {
        const t = (/\bt="(\w+)"/.exec(m[1]) || [])[1] || "n";
        if (t === "s" || t === "b" || t === "e" || !m[2]) continue;
        const v = t === "inlineStr" ? m[2] : (/<v>([^<]*)<\/v>/.exec(m[2]) || [])[1];
        if (v) cells.push(xmlText(v).trim());
      }
      if (cells.length) out += cells.join("\t") + "\n";
      if (out.length > MAX_FILE_TEXT) break;
    }
    return out;
  }

  // unzip — names and texts of the parts of a ZIP archive whose names want()
  // takes.
  async function unzip(zip, want) {
    const v = new DataView(zip.buffer, zip.byteOffset, zip.byteLength);
    let end = -1;
    for (let i = zip.length - 22; i >= Math.max(0, zip.length - 65557); i--) {
      if (v.getUint32(i, true) === 0x06054b50) { end = i; break; }
    }
    if (end < 0) return [];
    const count = v.getUint16(end + 10, true);
    let p = v.getUint32(end + 16, true);
    const out = [];
    const names = new TextDecoder();
    for (let i = 0; i < count && p + 46 <= zip.length && v.getUint32(p, true) === 0x02014b50; i++) {
      const method = v.getUint16(p + 10, true);
      const size = v.getUint32(p + 20, true);
      const full = v.getUint32(p + 24, true);
      const nl = v.getUint16(p + 28, true), xl = v.getUint16(p + 30, true), cl = v.getUint16(p + 32, true);
      const local = v.getUint32(p + 42, true);
      const name = names.decode(zip.subarray(p + 46, p + 46 + nl));
      p += 46 + nl + xl + cl;
      if (!want(name) || full > MAX_PART || local + 30 > zip.length || v.getUint32(local, true) !== 0x04034b50) continue;
      const start = local + 30 + v.getUint16(local + 26, true) + v.getUint16(local + 28, true);
      const data = zip.subarray(start, start + size);
      if (method === 0) out.push({ name, xml: new TextDecoder().decode(data) });
      else if (method === 8) out.push({ name, xml: await inflate(data) });
    }
    return out;
  }

  async function inflate(data) {
    const reader = new Blob([data]).stream().pipeThrough(new DecompressionStream("deflate-raw")).getReader();
    const chunks = [];
    let total = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.length;
      if (total > MAX_PART) { reader.cancel(); break; }
      chunks.push(value);
    }
    return new TextDecoder().decode(await new Blob(chunks).arrayBuffer());
  }
})();
