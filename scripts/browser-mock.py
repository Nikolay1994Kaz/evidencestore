#!/usr/bin/env python3
"""A stand-in for AI chat sites, for scripts/browser-check.sh.

Serves, over HTTPS, a page that behaves like a chat site's: a message box
that the page empties when it sends (Enter or the send button), a file input
in the page and a button that opens a file input the page keeps out of the
DOM. chatgpt.com gets a <textarea>, claude.ai a contenteditable box.
Usage: browser-mock.py PORT CERT KEY
"""
import http.server
import ssl
import sys

PAGE = """<!doctype html><meta charset="utf-8"><title>chat</title>
<h1>%(site)s</h1>
%(box)s
<button id="send" aria-label="Send prompt" data-testid="send-button">send</button>
<input id="file" type="file" multiple>
<button id="attach">attach</button>
<ul id="sent"></ul>
<script>
const box = document.getElementById("box");
const ce = box.isContentEditable;
const read = () => ce ? box.innerText : box.value;
const empty = () => { if (ce) box.innerHTML = "<p><br></p>"; else box.value = ""; };
function send() {
  const t = read().trim();
  if (!t) return;
  empty();
  const li = document.createElement("li");
  li.textContent = t;
  document.getElementById("sent").append(li);
}
box.addEventListener("keydown", (e) => { if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); send(); } });
document.getElementById("send").addEventListener("click", send);
document.getElementById("attach").addEventListener("click", () => {
  const i = document.createElement("input");
  i.type = "file";
  i.multiple = true;
  i.onchange = () => { window.detached = Array.from(i.files, (f) => f.name); };
  i.click();
});
</script>
"""

BOXES = {
    "chatgpt.com": '<textarea id="box" rows="3" cols="60"></textarea>',
    "claude.ai": '<div id="box" contenteditable="true" style="border:1px solid #888;min-height:3em"><p><br></p></div>',
}


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        site = (self.headers.get("Host") or "").split(":")[0]
        if site not in BOXES:
            self.send_error(404)
            return
        body = (PAGE % {"site": site, "box": BOXES[site]}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def main():
    port, cert, key = int(sys.argv[1]), sys.argv[2], sys.argv[3]
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", port), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
