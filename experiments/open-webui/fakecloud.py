#!/usr/bin/env python3
"""Подставное облако: API в формате OpenAI, отвечает само, без модели.

    esgate (маршрут /cloud) → fakecloud.py (127.0.0.1:11436)

Стоит на месте облачной модели, чтобы проверять правила шлюза и повышение
уровня без настоящего ключа и без расходов. GET /v1/models — одна модель
MODEL; POST /v1/chat/completions — ответ «Ответ подставного облака №N», потоком
(stream) или целиком. Каждый запрос — строка JSON в файле журнала: время,
путь, модель, последний вопрос пользователя (первые 300 знаков) и имена
заголовков. По журналу видно, что дошло до «облака», а что нет: личное, которое
шлюз увёл к локальной модели, и запросы, которые он не пустил.

    python3 fakecloud.py LISTEN MODEL LOG
    python3 fakecloud.py 127.0.0.1:11436 cloud-gpt cloud.jsonl
"""
import http.server
import itertools
import json
import sys
import threading
import time

SECRET = {"authorization", "x-es-token"}


def last_question(req):
    for m in reversed(req.get("messages") or []):
        if m.get("role") != "user":
            continue
        c = m.get("content")
        if isinstance(c, list):
            c = " ".join(p.get("text", "") for p in c if isinstance(p, dict))
        return str(c)[:300]
    return ""


def main():
    listen, model, log = sys.argv[1], sys.argv[2], sys.argv[3]
    host, port = listen.rsplit(":", 1)
    lock = threading.Lock()
    numbers = itertools.count(1)

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):
            pass

        def reply(self, status, obj):
            data = json.dumps(obj, ensure_ascii=False).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            if self.path.rstrip("/") == "/v1/models":
                self.reply(200, {"object": "list", "data": [
                    {"id": model, "object": "model", "created": 0, "owned_by": "fakecloud"}]})
                return
            self.reply(404, {"error": {"message": "no such path", "type": "invalid_request_error"}})

        def do_POST(self):
            n = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(n) if n else b""
            if self.path.rstrip("/") != "/v1/chat/completions":
                self.reply(404, {"error": {"message": "no such path", "type": "invalid_request_error"}})
                return
            try:
                req = json.loads(body)
            except ValueError:
                self.reply(400, {"error": {"message": "the body is not JSON", "type": "invalid_request_error"}})
                return
            no = next(numbers)
            with lock, open(log, "a", encoding="utf-8") as f:
                f.write(json.dumps({
                    "time": time.strftime("%Y-%m-%dT%H:%M:%S"), "n": no, "path": self.path,
                    "model": req.get("model"), "stream": bool(req.get("stream")),
                    "question": last_question(req),
                    "headers": sorted(k for k in self.headers.keys() if k.lower() not in SECRET),
                }, ensure_ascii=False) + "\n")
            text = f"Ответ подставного облака №{no}."
            rid, created = f"chatcmpl-fake{no}", int(time.time())
            if not req.get("stream"):
                self.reply(200, {
                    "id": rid, "object": "chat.completion", "created": created, "model": req.get("model"),
                    "choices": [{"index": 0, "message": {"role": "assistant", "content": text},
                                 "finish_reason": "stop"}],
                    "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
                })
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "close")
            self.end_headers()

            def event(delta, finish=None):
                chunk = {"id": rid, "object": "chat.completion.chunk", "created": created,
                         "model": req.get("model"),
                         "choices": [{"index": 0, "delta": delta, "finish_reason": finish}]}
                self.wfile.write(b"data: " + json.dumps(chunk, ensure_ascii=False).encode() + b"\n\n")
                self.wfile.flush()

            event({"role": "assistant", "content": ""})
            for word in text.split(" "):
                event({"content": word + " "})
            event({}, "stop")
            self.wfile.write(b"data: [DONE]\n\n")
            self.wfile.flush()
            self.close_connection = True

    srv = http.server.ThreadingHTTPServer((host, int(port)), Handler)
    srv.daemon_threads = True
    srv.serve_forever()


if __name__ == "__main__":
    main()
