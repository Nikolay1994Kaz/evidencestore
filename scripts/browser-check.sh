#!/usr/bin/env bash
# Проверка расширения браузера целиком (DECISIONS, п. 123): настоящий esgate
# по TLS с ключом расширения, настоящий essetup -user (host native messaging
# в профиле), настоящий Chrome; сайты ИИ — подставные (browser-mock.py), их
# имена браузер разрешает на эту машину. Человека изображает
# browser-check.mjs: печатает, жмёт Enter и кнопку, прикладывает файлы.
# Проверяются квитанции шлюза: что отправлено, с какого сайта, файлы,
# найденное скрыто.
#
#   CHROME=…/chrome scripts/browser-check.sh               расширение распакованным
#                                                          (Chrome for Testing, Chromium)
#   CHROME=google-chrome MODE=policy scripts/browser-check.sh
#                                                          по групповой политике с
#                                                          updates.xml шлюза (нужен sudo:
#                                                          /etc/opt/chrome/policies)
set -euo pipefail
CHROME=${CHROME:?CHROME: the browser to drive}
MODE=${MODE:-unpacked}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
T=$(mktemp -d)
PIDS=()
cleanup() {
	for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done
	wait 2>/dev/null || true
	if [ "$MODE" = policy ]; then sudo rm -f /etc/opt/chrome/policies/managed/evidencestore-check.json; fi
	if [ -n "${KEEP:-}" ]; then echo "kept: $T"; return; fi
	# Браузер ещё дописывает свой профиль, когда проверка уже кончилась: папка,
	# которая сразу не удалилась, — не её провал.
	rm -rf "$T" 2>/dev/null || { sleep 3; rm -rf "$T"; } || true
}
trap cleanup EXIT
port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])'; }

echo "== build"
(cd "$ROOT" && for c in esgate essetup esreceipt; do go build -o "$T/bin/$c" "./cmd/$c"; done)
cd "$T"
GW=$(port)
MOCK=$(port)
GATE="https://localhost:$GW"
bin/esgate cert -name localhost -name chatgpt.com -name claude.ai -dir tls >/dev/null
bin/esreceipt keygen -key gate.sign >/dev/null
bin/esgate users add -file users.json -name ivanov -access llm -setup ivanov.essetup -gateway "$GATE" -ca tls/office-ca.crt >/dev/null
bin/esgate browser -key browser.pem -new -gateway "$GATE" -unpacked ext | tee browser.txt
ID=$(sed -n 's/^extension ID: //p' browser.txt)
cat >gate.json <<J
{"listen": "127.0.0.1:$GW", "tls_cert": "tls/gate.crt", "tls_key": "tls/gate.key", "users_file": "users.json",
 "receipts": "receipts/gate.jsonl", "key": "gate.sign", "browser_key": "browser.pem", "collector_spools": ["spool"],
 "private": {"terms": ["Василёк"]}}
J
bin/esgate -config gate.json >gate.log 2>&1 &
PIDS+=($!)
for _ in $(seq 50); do curl -sk "$GATE/healthz" >/dev/null && break; sleep 0.2; done
curl -sk "$GATE/healthz" >/dev/null || { cat gate.log; exit 1; }

echo "== essetup -user (the person's profile)"
export HOME="$T/home"
case $MODE in
policy) UDD="$HOME/.config/google-chrome" ;;
*) UDD="$HOME/.config/chromium" ;;
esac
mkdir -p "$UDD"
SSL_CERT_FILE="$T/tls/office-ca.crt" bin/essetup -user -file ivanov.essetup -no-pause
# УЦ шлюза — в доверенные профиля (NSS), как его добавила бы политика: им
# браузер проверяет и updates.xml, и CRX. Без certutil — только
# --ignore-certificate-errors.
if command -v certutil >/dev/null; then
	mkdir -p "$HOME/.pki/nssdb"
	certutil -d "sql:$HOME/.pki/nssdb" -N --empty-password
	certutil -d "sql:$HOME/.pki/nssdb" -A -t "C,," -n "evidencestore check" -i tls/office-ca.crt
fi

python3 "$ROOT/scripts/browser-mock.py" "$MOCK" tls/gate.crt tls/gate.key &
PIDS+=($!)
mkdir files
printf 'Иванов Иван;ИИН 900101300017;+7 701 765 43 21\n' >files/clients.txt
python3 - files/template.docx <<'P'
import sys, zipfile
x = ('<?xml version="1.0" encoding="UTF-8"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>'
     '<w:p><w:r><w:t>ТКП для ТОО Ромашка на 12 млн</w:t></w:r></w:p><w:p><w:r><w:t>БИН 900101300017</w:t></w:r></w:p></w:body></w:document>')
with zipfile.ZipFile(sys.argv[1], "w", zipfile.ZIP_DEFLATED) as z:
    z.writestr("[Content_Types].xml", '<?xml version="1.0"?><Types/>')
    z.writestr("word/document.xml", x)
P
head -c 3000 /dev/urandom >files/scan.pdf
# Как их сохраняют 1С, Excel и Блокнот: Windows-1251, UTF-16 с BOM, книга
# Excel с ИИН, набранным числом (он лежит в листе, а не в общих строках).
printf 'ТОО Василёк;Караганда\n' | iconv -f UTF-8 -t WINDOWS-1251 >files/clients-1251.csv
{ printf '\xff\xfe'; printf 'Сидоров;ИИН 900101300017\n' | iconv -f UTF-8 -t UTF-16LE; } >files/ids-utf16.txt
python3 - files/ids.xlsx <<'P'
import sys, zipfile
with zipfile.ZipFile(sys.argv[1], "w", zipfile.ZIP_DEFLATED) as z:
    z.writestr("[Content_Types].xml", '<?xml version="1.0"?><Types/>')
    z.writestr("xl/sharedStrings.xml", '<?xml version="1.0" encoding="UTF-8"?><sst><si><t>Сидоров</t></si></sst>')
    z.writestr("xl/worksheets/sheet1.xml", '<?xml version="1.0" encoding="UTF-8"?><worksheet><sheetData>'
               '<row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1"><v>900101300017</v></c></row></sheetData></worksheet>')
P

ARGS=(--headless=new --no-first-run --no-default-browser-check --disable-gpu --remote-debugging-port=0
	--user-data-dir="$UDD" --ignore-certificate-errors --enable-unsafe-extension-debugging
	"--host-resolver-rules=MAP chatgpt.com:443 127.0.0.1:$MOCK, MAP claude.ai:443 127.0.0.1:$MOCK")
if [ "$MODE" = policy ]; then
	# DeveloperToolsAvailability 1 — только для проверки: без неё Chrome не пускает
	# DevTools к расширению из политики («Not allowed»), и фазу «шлюз молчал» не пройти.
	# В офисе её не ставить: запрет по умолчанию не даёт сотруднику лезть в расширение.
	sudo mkdir -p /etc/opt/chrome/policies/managed
	echo "{\"ExtensionInstallForcelist\": [\"$ID;$GATE/browser/updates.xml\"], \"DeveloperToolsAvailability\": 1}" | sudo tee /etc/opt/chrome/policies/managed/evidencestore-check.json >/dev/null
else
	ARGS+=(--load-extension="$T/ext" --disable-extensions-except="$T/ext")
fi
echo "== $CHROME ($MODE)"
"$CHROME" "${ARGS[@]}" about:blank >chrome.log 2>&1 &
PIDS+=($!)
for _ in $(seq 100); do [ -s "$UDD/DevToolsActivePort" ] && break; sleep 0.2; done
WS="ws://127.0.0.1:$(sed -n 1p "$UDD/DevToolsActivePort")$(sed -n 2p "$UDD/DevToolsActivePort")"
node "$ROOT/scripts/browser-check.mjs" "$WS" "$ID" "$T/files/clients.txt" "$T/files/template.docx" "$T/files/scan.pdf" \
	"$T/files/clients-1251.csv" "$T/files/ids-utf16.txt" "$T/files/ids.xlsx" ||
	{ echo "--- gate.log"; tail -20 gate.log; echo "--- chrome.log"; tail -20 chrome.log; exit 1; }
sleep 1

echo "== the gateway's receipts"
python3 - receipts/gate.jsonl <<'P'
import json, sys
recs = [json.loads(l) for l in open(sys.argv[1], encoding="utf-8") if l.strip()]
asks = [r["body"] for r in recs if r["step"] == "request" and r["body"].get("route") == "/browser"]
answers = {r["body"]["req"] for r in recs if r["step"] == "response"}
bad = []
def want(ok, what):
    print(("ok   " if ok else "FAIL ") + what)
    if not ok:
        bad.append(what)
for a in asks:
    s = a.get("seen", {})
    print("  ", s.get("client"), a.get("path"), repr(a.get("prompt")), [(f["name"], f.get("read", False)) for f in a.get("files", [])], s.get("found"))
want(len(asks) == 4, "four sendings recorded (Enter, the send button with files, a contenteditable box, one while the gateway was silent)")
if len(asks) == 4:
    gpt, files, claude, late = asks
    want(all(a["seen"]["by"] == "browser" and a["seen"]["version"] for a in asks), "seen by the browser extension, with its version")
    want(all(a["req"] in answers for a in asks), "each with its response receipt")
    want(gpt["seen"]["client"] == "chatgpt.com" and gpt["path"] == "/c/6761-abc", "chatgpt.com, the conversation's path without the query")
    want(gpt["prompt"] == "Проверь договор клиента, ИИН [iin]", "the IIN found and hidden in the text")
    names = [f["name"] for f in files.get("files", [])]
    want(names == ["clients.txt", "template.docx", "scan.pdf", "clients-1251.csv", "ids-utf16.txt", "ids.xlsx"], "six files: two from the page's input, four from an input kept out of the page")
    reads = {f["name"]: f.get("read", False) for f in files.get("files", [])}
    want(all(reads.get(n) for n in names if n != "scan.pdf") and not reads.get("scan.pdf"), "the text of .txt, .csv, .docx and .xlsx checked, the PDF by name, size and hash")
    found = {f["kind"]: f["n"] for f in files["seen"].get("found", [])}
    want(found.get("iin", 0) >= 4 and found.get("phone", 0) >= 1, "the IINs in the files (UTF-8, .docx, UTF-16, a number in .xlsx) and the phone found")
    want(found.get("term", 0) >= 1, "the company's word in a Windows-1251 CSV found")
    want(all(len(f.get("sha256", "")) == 64 for f in files["files"]), "the hash of each file")
    want(claude["seen"]["client"] == "claude.ai" and claude["prompt"] == "Позвони клиенту: [phone]", "claude.ai, the phone hidden")
    want(late["prompt"] == "Сообщение, пока шлюз молчал" and late["seen"]["client"] == "claude.ai", "what was sent while the gateway was silent came when it answered")
raw = open(sys.argv[1], encoding="utf-8").read()
want("900101300017" not in raw and "701 123 45 67" not in raw, "no IIN or phone in the receipts file")
sys.exit(1 if bad else 0)
P
echo "== done: the extension $ID records what is sent"
