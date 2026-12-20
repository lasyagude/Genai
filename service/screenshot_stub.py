"""Temporary local-only dashboard screenshot server; uses no provider key."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import json
from urllib.parse import urlparse, parse_qs
import sys

HTML = Path(__file__).with_name("dashboard.html").read_bytes()

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/":
            data, content_type = HTML, "text/html; charset=utf-8"
        elif path == "/api/live-agent/status":
            configured = sys.argv[2] == "1"
            data = json.dumps({"provider": "groq", "configured": configured,
                "model": "stub-groq-model" if configured else "model: not configured",
                "client_version": "stub client (screenshot only)",
                "available_models": ["stub-groq-model", "stub-extractor-model"] if configured else []}).encode()
            content_type = "application/json; charset=utf-8"
        elif path == "/api/health":
            data, content_type = b'{"status":"ok","bind":"loopback-only"}', "application/json; charset=utf-8"
        elif path in {"/api/run-summary", "/api/results", "/api/alerts", "/api/live-jobs"}:
            data, content_type = b"[]", "application/json; charset=utf-8"
        else:
            data, content_type = b"[]", "application/json; charset=utf-8"
        self.send_response(200); self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)
    def log_message(self, *_):
        pass

ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), Handler).serve_forever()
