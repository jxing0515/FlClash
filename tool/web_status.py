"""Serve the web probe beside headless.sh, through SSH local forwarding only."""
import http.server
import json
from pathlib import Path
import subprocess
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent
WEB = ROOT / "web"
ADDRESS = ("127.0.0.1", 18765)


class Handler(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=WEB, **kwargs)

    def list_directory(self, path):
        self.send_error(404)

    def do_GET(self):
        if self.headers.get("Host") != "%s:%d" % ADDRESS:
            return self.send_error(403)
        if urlsplit(self.path).path != "/api/status":
            return super().do_GET()
        if self.headers.get("X-FlClash") != "status":
            return self.send_error(403)
        try:
            raw = subprocess.check_output(
                ["./headless.sh", "cli", "status", "--json"],
                cwd=ROOT, timeout=5, stdin=subprocess.DEVNULL,
            )
            status = json.loads(raw)
            keys = ("running", "ready", "version", "mode", "system_proxy", "tun")
            result = {key: status[key] for key in keys}
            result["profile"] = {"name": (status.get("profile") or {}).get("name")}
            node = status.get("node") or {}
            result["node"] = {key: node.get(key) for key in ("group", "name")}
        except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError, AttributeError):
            return self.send_error(503, "Host unavailable")
        body = json.dumps(result).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    if not (WEB / "index.html").is_file():
        raise SystemExit("Extract the web-status artifact into web/ first")
    with http.server.ThreadingHTTPServer(ADDRESS, Handler) as httpd:
        httpd.serve_forever()
