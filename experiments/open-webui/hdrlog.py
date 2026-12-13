#!/usr/bin/env python3
"""Прослойка между шлюзом и моделью: пишет, какие заголовки дошли до модели.

    esgate → hdrlog.py (127.0.0.1:11435) → Ollama (127.0.0.1:11434)

Каждый запрос — строка JSON в файле журнала: время, метод, путь и заголовки
запроса (значения Authorization и x-es-token не пишутся — только что они
были). Ответ модели идёт клиенту как есть, потоком.

    python3 hdrlog.py LISTEN UPSTREAM LOG
    python3 hdrlog.py 127.0.0.1:11435 http://127.0.0.1:11434 headers.jsonl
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
            with lock, open(log, "a", encoding="utf-8") as f:
                f.write(json.dumps({"time": time.strftime("%Y-%m-%dT%H:%M:%S"), "method": self.command,
                                    "path": self.path, "headers": heads}, ensure_ascii=False) + "\n")
            conn = http.client.HTTPConnection(up.hostname, up.port or 80, timeout=600)
            fwd = {k: v for k, v in self.headers.items() if k.lower() not in HOP}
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
