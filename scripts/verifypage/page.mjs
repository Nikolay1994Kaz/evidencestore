// Программа из готовой страницы без браузера: node page.mjs СТРАНИЦА ЗАДАНИЕ.json
// Задание — [{ "args": […], "files": { "имя": "путь" } }]; ответ — что сказала
// программа на каждое. Берёт из страницы ровно то, что взял бы браузер.
import fs from "node:fs";
import zlib from "node:zlib";
const write = (s) => fs.writeSync(1, s);
const quit = process.exit.bind(process);
const [page, tasks] = process.argv.slice(2);
const html = fs.readFileSync(page, "utf8");
const jobs = JSON.parse(fs.readFileSync(tasks, "utf8")).map((j) => ({ args: j.args, files: Object.fromEntries(Object.entries(j.files || {}).map(([n, p]) => [n, new Uint8Array(fs.readFileSync(p))])) }));
const scripts = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)].map((m) => m[1]);
const program = zlib.gunzipSync(Buffer.from(/<script type="text\/plain" id="program">([^<]+)</.exec(html)[1], "base64"));
if (scripts.length !== 3) throw new Error(scripts.length + " scripts in the page");
(0, eval)(scripts[0]); // engine.js: диск в памяти
(0, eval)(scripts[1]); // wasm_exec.js
await globalThis.verifier.load(program);
// Разом, как их позвала бы страница: по одному их ставит сам engine.js.
const said = await Promise.all(jobs.map((j) => globalThis.verifier.run(j.args, j.files)));
write(JSON.stringify(said.map((r) => ({ ...r, out: Object.fromEntries(Object.entries(r.out).map(([n, b]) => [n, Buffer.from(b).toString("base64")])) }))));
quit(0);
