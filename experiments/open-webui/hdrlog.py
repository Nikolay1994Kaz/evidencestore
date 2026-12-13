#!/usr/bin/env python3
"""Прослойка между шлюзом и моделью: пишет, какие заголовки дошли до модели.

    esgate → hdrlog.py (127.0.0.1:11435) → Ollama (127.0.0.1:11434)

Каждый запрос — строка JSON в файле журнала: время, метод, путь и заголовки
запроса (значения Authorization и x-es-token не пишутся — только что они
были). Ответ модели идёт клиенту как есть, потоком.

С MODEL прослойка ещё и подменяет модель в теле запроса, как LiteLLM перед
локальной моделью: запрос, который шлюз увёл с облачного маршрута по
`private`, приходит с именем облачной модели, а Ollama знает только свои.

Та же прослойка перед шлюзом (UPSTREAM — адрес esgate) пишет, какие заголовки
шлёт сам Open WebUI: так проверяется, во что он разворачивает {{USER_GROUPS}}.

    python3 hdrlog.py LISTEN UPSTREAM LOG [MODEL]
    python3 hdrlog.py 127.0.0.1:11435 http://127.0.0.1:11434 headers.jsonl
    python3 hdrlog.py 127.0.0.1:11437 http://127.0.0.1:11434 private.jsonl qwen3:4b-instruct
"""
import http.client
import http.server
import json
import sys
import threading
import time
import urllib.parse

HOP = {"connection", "keep-alive", "proxy-connection", "transfer-encoding", "te", "trailer", "upgrade", "host"}
SECRET = {"authorization", "x-es-token"}


def main():
    listen, upstream, log = sys.argv[1], sys.argv[2], sys.argv[3]
    model = sys.argv[4] if len(sys.argv) > 4 else ""
    host, port = listen.rsplit(":", 1)
    up = urllib.parse.urlsplit(upstream)
    lock = threading.Lock()

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):
            pass

        def handle_any(self):
            n = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(n) if n else b""
            heads = {}
            for k, v in self.headers.items():
                heads[k] = "<есть>" if k.lower() in SECRET else v
            line = {"time": time.strftime("%Y-%m-%dT%H:%M:%S"), "method": self.command,
                    "path": self.path, "headers": heads}
            if model and body:
                try:
                    req = json.loads(body)
                    line["model"] = req.get("model")
                    req["model"] = model
                    body = json.dumps(req, ensure_ascii=False).encode()
                except ValueError:
                    pass
            with lock, open(log, "a", encoding="utf-8") as f:
                f.write(json.dumps(line, ensure_ascii=False) + "\n")
            conn = http.client.HTTPConnection(up.hostname, up.port or 80, timeout=600)
            fwd = {k: v for k, v in self.headers.items() if k.lower() not in HOP and k.lower() != "content-length"}
            fwd["Content-Length"] = str(len(body))
            conn.request(self.command, self.path, body=body, headers=fwd)
            resp = conn.getresponse()
            self.send_response(resp.status, resp.reason)
            for k, v in resp.getheaders():
                if k.lower() not in HOP and k.lower() != "content-length":
                    self.send_header(k, v)
            self.send_header("Transfer-Encoding", "chunked")
            self.send_header("Connection", "close")
            self.end_headers()
            while True:
                chunk = resp.read1(65536)
                if not chunk:
                    break
                self.wfile.write(b"%x\r\n%s\r\n" % (len(chunk), chunk))
                self.wfile.flush()
            self.wfile.write(b"0\r\n\r\n")
            self.wfile.flush()
            conn.close()
            self.close_connection = True

        do_GET = do_POST = do_PUT = do_DELETE = handle_any

    srv = http.server.ThreadingHTTPServer((host, int(port)), Handler)
    srv.daemon_threads = True
    srv.serve_forever()


if __name__ == "__main__":
    main()
