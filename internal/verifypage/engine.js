// Файлы для esverify, собранной в WebAssembly: они лежат в памяти этой
// страницы, и другого диска у программы нет. Ставится раньше wasm_exec.js — та
// берёт готовый globalThis.fs.
"use strict";
(() => {
  const encoder = new TextEncoder();
  let nodes = new Map(); // путь → { data: Uint8Array } или { dir: true }
  let open = new Map(); // номер открытого файла → { node, at, append }
  let next = 100;
  const std = { 1: [], 2: [] }; // что программа напечатала

  const fail = (code) => Object.assign(new Error(code), { code });
  const clean = (p) => "/" + String(p).split("/").filter((x) => x && x !== ".").join("/");
  const parent = (p) => p.slice(0, p.lastIndexOf("/")) || "/";
  const join = (parts) => {
    const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
    let at = 0;
    for (const p of parts) { out.set(p, at); at += p.length; }
    return out;
  };
  const stat = (n) => ({
    dev: 0, ino: 0, mode: n.dir ? 0o040700 : 0o100600, nlink: 1, uid: 0, gid: 0, rdev: 0, size: n.dir ? 0 : n.data.length, blksize: 4096, blocks: 1,
    atimeMs: 0, mtimeMs: 0, ctimeMs: 0, isDirectory: () => !!n.dir,
  });
  // call — ответ в духе Node: ошибка или значение, и не раньше, чем вернётся
  // управление.
  const call = (cb, f) => {
    let v;
    try { v = f(); } catch (e) { queueMicrotask(() => cb(e.code ? e : fail("EIO"))); return; }
    queueMicrotask(() => cb(null, v));
  };
  const at = (path) => {
    const n = nodes.get(clean(path));
    if (!n) throw fail("ENOENT");
    return n;
  };
  const no = (name) => { globalThis.fs[name] = (...args) => args[args.length - 1](fail("ENOSYS")); };

  globalThis.fs = {
    constants: { O_WRONLY: 1, O_RDWR: 2, O_CREAT: 64, O_EXCL: 128, O_TRUNC: 512, O_APPEND: 1024, O_DIRECTORY: 65536 },
    writeSync(fd, buf) {
      std[fd === 2 ? 2 : 1].push(buf.slice());
      return buf.length;
    },
    write(fd, buf, offset, length, position, cb) {
      const part = buf.slice(offset, offset + length);
      call(cb, () => {
        if (fd === 1 || fd === 2) { std[fd].push(part); return length; }
        const f = open.get(fd);
        if (!f || f.node.dir) throw fail("EBADF");
        const to = position === null || position === undefined ? f.at : position;
        const size = Math.max(f.node.data.length, to + length);
        if (size > f.node.data.length) {
          const grown = new Uint8Array(size);
          grown.set(f.node.data);
          f.node.data = grown;
        }
        f.node.data.set(part, to);
        if (position === null || position === undefined) f.at = to + length;
        return length;
      });
    },
    open(path, flags, mode, cb) {
      call(cb, () => {
        const p = clean(path), c = globalThis.fs.constants;
        let n = nodes.get(p);
        if (n && flags & c.O_CREAT && flags & c.O_EXCL) throw fail("EEXIST");
        if (!n) {
          if (!(flags & c.O_CREAT)) throw fail("ENOENT");
          if (!(nodes.get(parent(p)) || {}).dir) throw fail("ENOENT");
          n = { data: new Uint8Array(0) };
          nodes.set(p, n);
        }
        if (flags & c.O_TRUNC && !n.dir) n.data = new Uint8Array(0);
        open.set(++next, { node: n, path: p, at: 0 });
        return next;
      });
    },
    read(fd, buffer, offset, length, position, cb) {
      call(cb, () => {
        const f = open.get(fd);
        if (!f) throw fail("EBADF");
        if (f.node.dir) throw fail("EISDIR");
        const from = position === null || position === undefined ? f.at : position;
        const part = f.node.data.subarray(from, from + length);
        buffer.set(part, offset);
        if (position === null || position === undefined) f.at = from + part.length;
        return part.length;
      });
    },
    close(fd, cb) { call(cb, () => { if (!open.delete(fd)) throw fail("EBADF"); }); },
    fstat(fd, cb) { call(cb, () => { const f = open.get(fd); if (!f) throw fail("EBADF"); return stat(f.node); }); },
    stat(path, cb) { call(cb, () => stat(at(path))); },
    lstat(path, cb) { call(cb, () => stat(at(path))); },
    mkdir(path, perm, cb) {
      call(cb, () => {
        const p = clean(path);
        if (nodes.has(p)) throw fail("EEXIST");
        if (!(nodes.get(parent(p)) || {}).dir) throw fail("ENOENT");
        nodes.set(p, { dir: true });
      });
    },
    readdir(path, cb) {
      call(cb, () => {
        const p = clean(path);
        if (!at(p).dir) throw fail("ENOTDIR");
        return [...nodes.keys()].filter((k) => k !== "/" && parent(k) === p).map((k) => k.slice(k.lastIndexOf("/") + 1)).sort();
      });
    },
    fsync(fd, cb) { call(cb, () => undefined); },
  };
  for (const name of ["chmod", "chown", "fchmod", "fchown", "ftruncate", "lchown", "link", "readlink", "rename", "rmdir", "symlink", "truncate", "unlink", "utimes"]) no(name);
  globalThis.process = {
    getuid: () => -1, getgid: () => -1, geteuid: () => -1, getegid: () => -1, getgroups() { throw fail("ENOSYS"); }, pid: -1, ppid: -1,
    umask() { throw fail("ENOSYS"); }, cwd: () => "/", chdir() { throw fail("ENOSYS"); },
  };

  const decoder = new TextDecoder();
  let module = null;
  let busy = Promise.resolve();
  globalThis.verifier = {
    // load — программа из байтов WebAssembly.
    async load(bytes) { module = await WebAssembly.compile(bytes); },
    // run — вызов программы: args — параметры, files — { путь: байты или текст }.
    // Отвечает кодом выхода, напечатанным и файлами, которые она записала в out
    // (их имена — от этой папки). Вызовы идут по одному: файлы у них общие.
    run(args, files) {
      const job = busy.then(async () => {
        nodes = new Map([["/", { dir: true }], ["/in", { dir: true }], ["/out", { dir: true }]]);
        open = new Map();
        std[1] = []; std[2] = [];
        for (const [name, data] of Object.entries(files)) nodes.set("/in/" + name, { data: typeof data === "string" ? encoder.encode(data) : data });
        const go = new globalThis.Go();
        go.argv = ["esverify", ...args];
        let code = -1;
        go.exit = (c) => { code = c; };
        const instance = await WebAssembly.instantiate(module, go.importObject);
        await go.run(instance);
        const written = {};
        for (const [p, n] of nodes) if (p.startsWith("/out/") && !n.dir) written[p.slice(5)] = n.data;
        const result = { code, stdout: decoder.decode(join(std[1])), stderr: decoder.decode(join(std[2])), out: written };
        nodes = new Map();
        return result;
      });
      busy = job.catch(() => undefined);
      return job;
    },
  };
})();
