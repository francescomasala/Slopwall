#!/usr/bin/env python3
"""Fake Claude Messages API for tests: fake_api.py REPLIES.json REQUESTS.jsonl [PORT]

Prints its base URL (use it as api_url), then plays REPLIES in order, one per request, and appends each request to
REQUESTS as {"path", "headers" (lower-case names), "body"}. A reply is one of:
  {"stop_reason": "end_turn", "content": [...]}     a message, sent with status 200
  {"status": 529, "message": "Overloaded"}          an API error
  {"status": 302, "raw": "text", "headers": {...}}  anything else, as is
Any of them can have "delay": seconds. With no replies left it answers 500.
"""
import json
import sys
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

replies = json.load(open(sys.argv[1]))
TYPES = {400: "invalid_request_error", 401: "authentication_error", 404: "not_found_error",
         429: "rate_limit_error", 529: "overloaded_error"}


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        with open(sys.argv[2], "a") as log:
            headers = {k.lower(): v for k, v in self.headers.items()}
            log.write(json.dumps({"path": self.path, "headers": headers, "body": body}) + "\n")
        reply = replies.pop(0) if replies else {"status": 500, "message": "fake_api: no replies left"}
        time.sleep(reply.get("delay", 0))
        status = reply.get("status", 200)
        if "raw" in reply:
            data = reply["raw"]
        elif status != 200:
            data = json.dumps({"type": "error", "request_id": "req_fake", "error": {
                "type": TYPES.get(status, "api_error"), "message": reply["message"]}})
        else:
            data = json.dumps({"id": "msg_fake", "type": "message", "role": "assistant", "model": body["model"],
                               "content": reply["content"], "stop_reason": reply["stop_reason"], "stop_sequence": None,
                               "usage": {"input_tokens": 1, "output_tokens": 1}})
        self.send_response(status)
        for name, value in {"Content-Type": "application/json", **reply.get("headers", {})}.items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(data.encode())))
        self.end_headers()
        self.wfile.write(data.encode())

    def log_message(self, *args):
        pass


server = HTTPServer(("127.0.0.1", int(sys.argv[3]) if len(sys.argv) > 3 else 0), Handler)
print(f"http://127.0.0.1:{server.server_port}", flush=True)
server.serve_forever()
