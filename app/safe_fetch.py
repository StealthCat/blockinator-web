"""HTTP-only list fetching, with IP validation at the socket connection boundary."""
from __future__ import annotations

import http.client
import ipaddress
import os
import socket
import threading
import time
import urllib.request
from contextlib import contextmanager
from contextvars import ContextVar
from urllib.parse import urlsplit


class _DownloadDeadline:
    """Interrupt blocked reads, including headers, redirects and TLS sockets."""

    def __init__(self, seconds):
        self.end = time.monotonic() + seconds
        self.lock = threading.Lock()
        self.socket = None
        self.timer = threading.Timer(seconds, self._interrupt)
        self.timer.daemon = True

    def remaining(self):
        left = self.end - time.monotonic()
        if left <= 0:
            raise TimeoutError("Source download exceeded its total time limit")
        return left

    def track(self, sock):
        # TLS wrapping detaches the original socket. A duplicate lets the
        # timer shut down the transport even while urllib owns the response.
        with self.lock:
            self.remaining()
            if self.socket is not None:
                self.socket.close()
            self.socket = sock.dup()

    def _interrupt(self):
        with self.lock:
            if self.socket is not None:
                try:
                    self.socket.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

    def close(self):
        self.timer.cancel()
        with self.lock:
            if self.socket is not None:
                self.socket.close()
                self.socket = None


_deadline = ContextVar("source_download_deadline", default=None)


def validate_source_url(url):
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError as exc:
        raise ValueError("Invalid source URL") from exc
    if parts.scheme.lower() not in {"http", "https"} or not parts.hostname:
        raise ValueError("List sources must use HTTP or HTTPS")
    if parts.username is not None or parts.password is not None or parts.fragment:
        raise ValueError("Source URLs must not contain credentials or fragments")
    if port is not None and not 1 <= port <= 65535:
        raise ValueError("Invalid source port")
    return parts


def _allowed(host, address):
    ip = ipaddress.ip_address(address.split("%", 1)[0])
    if ip.is_global and not ip.is_multicast and not ip.is_unspecified:
        return True
    for entry in os.getenv("BLOCKLIST_PRIVATE_HOSTS", "").split(","):
        entry = entry.strip().lower().rstrip(".")
        if not entry:
            continue
        try:
            if ip in ipaddress.ip_network(entry, strict=False):
                return True
        except ValueError:
            if host.lower().rstrip(".") == entry:
                return True
    return False


def _connect(address, timeout=socket._GLOBAL_DEFAULT_TIMEOUT, source_address=None):
    host, port = address
    candidates = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    if not candidates or any(not _allowed(host, item[4][0]) for item in candidates):
        raise ValueError("Private list destination requires BLOCKLIST_PRIVATE_HOSTS allowlisting")
    last_error = None
    for family, kind, protocol, _, sockaddr in candidates:
        sock = socket.socket(family, kind, protocol)
        try:
            deadline = _deadline.get()
            if deadline is not None:
                sock.settimeout(deadline.remaining())
            elif timeout is not socket._GLOBAL_DEFAULT_TIMEOUT:
                sock.settimeout(timeout)
            if source_address:
                sock.bind(source_address)
            # Use the validated numeric sockaddr; never resolve the host again.
            sock.connect(sockaddr)
            if deadline is not None:
                deadline.track(sock)
            return sock
        except OSError as exc:
            last_error = exc
            sock.close()
    raise last_error or OSError("No destination addresses")


class _HTTPConnection(http.client.HTTPConnection):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._create_connection = _connect


class _HTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._create_connection = _connect


class _HTTPHandler(urllib.request.HTTPHandler):
    def http_open(self, req):
        return self.do_open(_HTTPConnection, req)


class _HTTPSHandler(urllib.request.HTTPSHandler):
    def https_open(self, req):
        return self.do_open(_HTTPSConnection, req, context=self._context)


class _RedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        validate_source_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


@contextmanager
def open_source(request, timeout=30):
    validate_source_url(request.full_url)
    # Explicitly ignore environment proxies: they bypass destination validation.
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), _HTTPHandler(), _HTTPSHandler(), _RedirectHandler()
    )
    deadline = _DownloadDeadline(timeout)
    token = _deadline.set(deadline)
    try:
        deadline.timer.start()
        with opener.open(request, timeout=timeout) as response:
            deadline.remaining()
            yield response
            # A forced shutdown may look like a clean EOF. Never import a
            # partial list or replace existing rules after the deadline.
            deadline.remaining()
    except (OSError, http.client.HTTPException):
        # Socket shutdown can also surface as an OS error or incomplete read.
        deadline.remaining()
        raise
    finally:
        _deadline.reset(token)
        deadline.close()
