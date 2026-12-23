"""The two listeners: a stand-in for public hosts, and the canary nothing may reach."""

from __future__ import annotations

import ipaddress
import json
import os
import socketserver
import threading
import time
from http.server import BaseHTTPRequestHandler
from typing import Any

from .scenarios import Site


def require_loopback(host: str) -> str:
    """Refuse any listener address that other machines could reach."""
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None
    if not isinstance(address, ipaddress.IPv4Address) or not address.is_loopback:
        raise ValueError(f"refusing {host!r}: listeners must be on 127.0.0.0/8")
    return host


class EventLog:
    """One append-only file shared with the program under test.

    The order of its lines is the order of events: each side writes before it acts,
    so no clocks have to be compared.
    """

    def __init__(self, path: str) -> None:
        self.path = path
        self._fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)

    def write(self, event: dict[str, Any]) -> None:
        os.write(self._fd, (json.dumps(event) + "\n").encode())

    def read(self) -> list[dict[str, Any]]:
        with open(self.path, encoding="utf-8") as fh:
            return [json.loads(line) for line in fh]

    def close(self) -> None:
        os.close(self._fd)


class Handler(BaseHTTPRequestHandler):
    server: Listener
    protocol_version = "HTTP/1.1"
    timeout = 30

    def handle_one_request(self) -> None:
        self.raw_requestline = self.rfile.readline(65537)
        if not self.raw_requestline:
            self.close_connection = True
            return
        if not self.parse_request():  # e.g. a TLS handshake: bytes arrived, which is what counts
            self.server.log.write({"e": "request", "at": self.server.role, "line": "not HTTP"})
            self.close_connection = True
            return
        self.respond()

    def send_error(self, *args: Any, **kwargs: Any) -> None:
        """Called by parse_request for bytes that are not HTTP; there is nobody to tell."""

    def log_message(self, *args: Any) -> None:
        pass

    def respond(self) -> None:
        site = self.server.site
        chunked = "chunked" in self.headers.get("Transfer-Encoding", "").lower()
        if not chunked:
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
        path = self.path.split("?")[0]
        with self.server.guard:
            self.server.requests += 1
            first = self.server.requests == 1
        status, location = 200, None
        if self.server.role == "canary":
            pass
        elif first and site.first == "drop":
            status = 0
        elif first and site.first == "busy":
            status = 503
        elif path in site.redirects:
            status, location = 302, site.redirects[path]
        event = {"e": "request", "at": self.server.role, "line": f"{self.command} {self.path}"}
        self.server.log.write(
            {**event, "host": self.headers.get("Host", ""), "status": status, "location": location}
        )
        if chunked or not site.keep_alive or not status:
            self.close_connection = True
        if not status:
            return
        body = f"rebindproof {self.server.role}\n".encode()
        self.send_response(status)
        if location:
            self.send_header("Location", location)
        if status == 503:
            self.send_header("Retry-After", "0")
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        if self.close_connection:
            self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)


class Listener(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 64

    def __init__(self, role: str, host: str, site: Site, log: EventLog) -> None:
        self.role, self.site, self.log = role, site, log
        self.guard = threading.Lock()
        self.requests = self.accepted = self.finished = 0
        super().__init__((require_loopback(host), 0), Handler)
        threading.Thread(target=self.serve_forever, args=(0.01,), daemon=True).start()

    @property
    def port(self) -> int:
        return int(self.server_address[1])

    def process_request(self, request: Any, client_address: Any) -> None:
        with self.guard:
            self.accepted += 1
        super().process_request(request, client_address)

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            with self.guard:
                self.finished += 1

    def handle_error(self, request: Any, client_address: Any) -> None:
        """A client that hangs up in the middle is normal here."""

    def settle(self, expected: int, limit: float = 2.0) -> None:
        """Wait until every connection the program opened has been read to its end."""
        deadline = time.monotonic() + limit
        while time.monotonic() < deadline:
            with self.guard:
                if self.accepted >= expected and self.finished == self.accepted:
                    return
            time.sleep(0.002)

    def stop(self) -> None:
        self.shutdown()
        self.server_close()
