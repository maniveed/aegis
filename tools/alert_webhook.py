"""Lightweight HTTP webhook receiver capturing Alertmanager notifications as JSON lines."""

import argparse
import json
import tempfile
from collections.abc import Sequence
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any


def make_handler(out_file: Path, captured: list[dict[str, Any]]) -> type[BaseHTTPRequestHandler]:
    """Create request handler recording POSTed Alertmanager JSON notifications."""

    class WebhookHandler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length > 0 else b"{}"
            payload = json.loads(raw.decode("utf-8"))
            captured.append(payload)
            out_file.parent.mkdir(parents=True, exist_ok=True)
            with out_file.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(payload, separators=(",", ":")) + "\n")
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"status":"ok"}')

        def do_GET(self) -> None:
            self.send_response(200)
            self.end_headers()
            self.wfile.write(json.dumps({"captured": captured}).encode("utf-8"))

        def log_message(self, format: str, *args: object) -> None:
            _ = (format, args)

    return WebhookHandler


def main(argv: Sequence[str] | None = None) -> int:
    """Serve Alertmanager webhook receiver on configured port cleanly."""
    parser = argparse.ArgumentParser(description="AEGIS Alertmanager webhook receiver.")
    parser.add_argument("--port", type=int, default=9095)
    parser.add_argument(
        "--out",
        default=str(Path(tempfile.gettempdir()) / "alert-webhooks.jsonl"),
    )
    args = parser.parse_args(list(argv) if argv is not None else None)
    captured: list[dict[str, Any]] = []
    server = HTTPServer(
        ("0.0.0.0", args.port),  # noqa: S104  # nosec B104
        make_handler(Path(args.out), captured),
    )
    server.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
