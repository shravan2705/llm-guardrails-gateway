"""Run the gateway as a small HTTP service (standard library only).

    guardrails-gateway serve                 # http://127.0.0.1:8088, naive offline model
    guardrails-gateway serve --live          # real Claude behind the gateway

    curl -s localhost:8088/v1/chat -d '{"user": "u1", "message": "What are your opening hours?"}'
"""
import argparse
import json
from dataclasses import asdict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .gateway import Gateway
from .llm import ClaudeModel, NaiveModel


def make_handler(gw: Gateway):
    class Handler(BaseHTTPRequestHandler):
        def _send(self, code, body):
            data = json.dumps(body).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            self._send(200, {"status": "ok"}) if self.path == "/healthz" else self._send(404, {"error": "not found"})

        def do_POST(self):
            if self.path != "/v1/chat":
                return self._send(404, {"error": "not found"})
            try:
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
                user, message = str(body["user"]), str(body["message"])
            except (ValueError, KeyError):
                return self._send(400, {"error": "send JSON with 'user' and 'message'"})
            r = gw.chat(user, message, body.get("context"), body.get("schema"))
            out = asdict(r)
            out.pop("model_saw")                       # never echo the internal prompt back
            code = 429 if r.reason.startswith(("rate limit", "daily token")) else 200
            self._send(code, out)

        def log_message(self, fmt, *args):            # keep request logs off stdout noise
            pass

    return Handler


def main(argv=None):
    p = argparse.ArgumentParser(prog="guardrails-gateway serve")
    p.add_argument("--port", type=int, default=8088)
    p.add_argument("--live", action="store_true")
    p.add_argument("--audit", default="audit.jsonl")
    a = p.parse_args(argv)
    gw = Gateway(ClaudeModel() if a.live else NaiveModel(), audit_path=Path(a.audit))
    server = ThreadingHTTPServer(("127.0.0.1", a.port), make_handler(gw))
    print(f"guardrails gateway on http://127.0.0.1:{a.port}  (model: {gw.model.name}, audit log: {a.audit})")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
