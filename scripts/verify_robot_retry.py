"""Run the installed OTA package receiver against a short loopback outage."""
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import random
from tempfile import TemporaryDirectory
from threading import Thread
import time
from unittest.mock import patch

from raisin_ota import client


def scenario(status):
    body = b"disposable robot package"
    times = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            now = time.monotonic()
            times.append(now)
            busy = now - times[0] < 7
            self.send_response(status if busy else 200)
            self.send_header("Content-Length", "0" if busy else str(len(body)))
            if busy:
                self.send_header("Retry-After", "4")
            else:
                self.send_header("X-Content-Hash", sha256(body).hexdigest())
            self.end_headers()
            if not busy:
                self.wfile.write(body)

        def log_message(self, *args):
            pass

    with HTTPServer(("127.0.0.1", 0), Handler) as server, TemporaryDirectory() as tmp:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            random.seed(42)
            url = f"http://127.0.0.1:{server.server_port}/api"
            path = Path(tmp) / "package"
            with patch.object(client, "get_ota_endpoint", return_value=url), \
                    patch.dict(os.environ, {"RAISIN_DEV_ALLOW_LOOPBACK_HTTP": "1"}):
                ok, _ = client._stream_robot_package_download(
                    "pkg", "test", "archive", "1", "platform", path, {},
                )
            if not times or (ok and path.read_bytes() != body) or (not ok and path.exists()):
                raise RuntimeError("unexpected download outcome")
            return dict(status=status, success=ok, attempts=len(times),
                        request_seconds=[round(t-times[0], 3) for t in times])
        finally:
            server.shutdown()
            thread.join()


if __name__ == "__main__":
    print(json.dumps([scenario(status) for status in (503, 429)]))
