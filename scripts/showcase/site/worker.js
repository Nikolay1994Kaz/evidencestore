// Поток витрины: программа (showcase.wasm) и её файлы живут здесь, в памяти, а страница
// получает от неё ответы, будто от сервера. Наружу этот поток ничего не шлёт.
"use strict";
const fail = (code) => Object.assign(new Error(code), { code });

// Диск: путь → файл { data, size, ino, at } или папка { dir, ino, at }. Номер у каждого свой, и
// переименование его не меняет: по нему страница узнаёт повёрнутый файл.
let inode = 0;
const node = (dir) => ({ dir, data: dir ? null : new Uint8Array(1024), size: 0, ino: ++inode, at: Date.now() });
const nodes = new Map([["/", node(true)]]);
const open = new Map(); // номер открытого файла → { n, pos, append }
let next = 100;
const clean = (p) => "/" + String(p).split("/").filter((x) => x && x !== ".").join("/");
const parent = (p) => p.slice(0, p.lastIndexOf("/")) || "/";
const at = (path) => { const n = nodes.get(clean(path)); if (!n) throw fail("ENOENT"); return n; };
const file = (fd) => { const f = open.get(fd); if (!f) throw fail("EBADF"); return f; };
const place = (p) => { const d = nodes.get(parent(p)); if (!d || !d.dir) throw fail("ENOENT"); };
const stat = (n) => ({ dev: 1, ino: n.ino, mode: n.dir ? 0o040700 : 0o100600, nlink: 1, uid: 0, gid: 0, rdev: 0, size: n.size, blksize: 4096, blocks: Math.ceil(n.size / 512),
  atimeMs: n.at, mtimeMs: n.at, ctimeMs: n.at, isDirectory: () => !!n.dir });
const size = (n, to) => {
  if (to > n.data.length) { const grown = new Uint8Array(Math.max(to, 2 * n.data.length)); grown.set(n.data.subarray(0, n.size)); n.data = grown; }
  if (to < n.size) n.data.fill(0, to, n.size);
  n.size = to;
};
// call — ответ в духе Node: ошибка или значение, и не раньше, чем вернётся управление.
const call = (f) => (...args) => {
  const cb = args.pop();
  let err = null, v;
  try { v = f(...args); } catch (e) { err = e.code ? e : fail("EIO"); }
  queueMicrotask(() => (err ? cb(err) : cb(null, v)));
};
const C = { O_WRONLY: 1, O_RDWR: 2, O_CREAT: 64, O_EXCL: 128, O_TRUNC: 512, O_APPEND: 1024, O_DIRECTORY: 65536 };
const said = { 1: "", 2: "" };
const words = new TextDecoder();
const write = (fd, buf, offset, length, position) => {
  const part = buf.subarray(offset, offset + length);
  if (fd === 1 || fd === 2) { said[fd] += words.decode(part); return length; }
  const f = file(fd), to = f.append ? f.n.size : position ?? f.pos;
  if (f.n.dir) throw fail("EBADF");
  if (to + length > f.n.size) size(f.n, to + length);
  f.n.data.set(part, to);
  f.n.at = Date.now();
  if (position == null) f.pos = to + length;
  return length;
};
globalThis.fs = {
  constants: C,
  writeSync: (fd, buf) => write(fd, buf, 0, buf.length, null),
  write: call(write),
  open: call((path, flags) => {
    const p = clean(path);
    let n = nodes.get(p);
    if (n && flags & C.O_CREAT && flags & C.O_EXCL) throw fail("EEXIST");
    if (!n) {
      if (!(flags & C.O_CREAT)) throw fail("ENOENT");
      place(p);
      n = node(false);
      nodes.set(p, n);
    }
    if (flags & C.O_TRUNC && !n.dir) size(n, 0);
    open.set(++next, { n, pos: 0, append: !!(flags & C.O_APPEND) });
    return next;
  }),
  read: call((fd, buffer, offset, length, position) => {
    const f = file(fd), from = position ?? f.pos;
    if (f.n.dir) throw fail("EISDIR");
    const part = f.n.data.subarray(Math.min(from, f.n.size), Math.min(from + length, f.n.size));
    buffer.set(part, offset);
    if (position == null) f.pos = from + part.length;
    return part.length;
  }),
  close: call((fd) => { file(fd); open.delete(fd); }),
  fstat: call((fd) => stat(file(fd).n)),
  stat: call((path) => stat(at(path))),
  lstat: call((path) => stat(at(path))),
  mkdir: call((path) => { const p = clean(path); if (nodes.has(p)) throw fail("EEXIST"); place(p); nodes.set(p, node(true)); }),
  readdir: call((path) => {
    const p = clean(path);
    if (!at(p).dir) throw fail("ENOTDIR");
    return [...nodes.keys()].filter((k) => k !== "/" && parent(k) === p).map((k) => k.slice(k.lastIndexOf("/") + 1)).sort();
  }),
  rename: call((from, to) => { const n = at(from); if (n.dir) throw fail("ENOSYS"); place(clean(to)); nodes.delete(clean(from)); nodes.set(clean(to), n); }),
  unlink: call((path) => { if (at(path).dir) throw fail("EISDIR"); nodes.delete(clean(path)); }),
  utimes: call((path, atime, mtime) => { at(path).at = mtime * 1000; }),
  ftruncate: call((fd, to) => size(file(fd).n, to)),
  truncate: call((path, to) => size(at(path), to)),
  fsync: call(() => undefined),
};
for (const name of ["chmod", "chown", "fchmod", "fchown", "lchown", "link", "readlink", "rmdir", "symlink"]) globalThis.fs[name] = call(() => { throw fail("ENOSYS"); });
const none = () => { throw fail("ENOSYS"); };
globalThis.process = { getuid: () => -1, getgid: () => -1, geteuid: () => -1, getegid: () => -1, getgroups: none, pid: 1, ppid: 1, umask: none, cwd: () => "/", chdir: none };

importScripts("wasm_exec.js");

const ready = (async () => {
  globalThis.showcaseEnglish = new URLSearchParams(location.search).get("lang") === "en";
  const r = await fetch("showcase.wasm.gz");
  if (!r.ok) throw new Error("showcase.wasm.gz: " + r.status);
  const program = await new Response(r.body.pipeThrough(new DecompressionStream("gzip")), { headers: { "Content-Type": "application/wasm" } }).arrayBuffer();
  const go = new Go();
  const { instance } = await WebAssembly.instantiate(program, go.importObject);
  await new Promise((ok, no) => {
    globalThis.showcaseReady = ok;
    go.run(instance).then(() => no(new Error(said[2].trim() || "the program has ended")), no);
  });
})();

onmessage = async ({ data: { id, call: what, args } }) => {
  try {
    await ready;
    postMessage({ id, value: await globalThis.showcaseApp[what](...args) });
  } catch (e) { postMessage({ id, error: String((e && e.message) || e) }); }
};
