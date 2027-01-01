import json
import socket
import threading
import time
import urllib.request
from pathlib import Path
from types import SimpleNamespace

import pytest

from app import safe_fetch
from app.refresher import BlocklistRefresher, RefreshResult
from test_security_fixes import web


def test_login_and_authenticated_console_cannot_be_framed(web):
    _, client, _ = web
    for url in ("/settings", "/login"):
        result = client.get(url)
        assert result.status_code == 200
        assert result.headers["content-security-policy"] == "frame-ancestors 'none'"
        assert result.headers["x-frame-options"] == "DENY"
        client.cookies.clear()


def test_proxy_and_management_use_private_loopback():
    root = Path(__file__).resolve().parents[1]
    bootstrap = json.loads((root / "caddy/caddy.bootstrap.json").read_text())
    assert bootstrap["admin"]["listen"] == "127.0.0.1:2019"
    route = bootstrap["apps"]["http"]["servers"]["bootstrap"]["routes"][0]
    assert route["handle"][0]["handler"] == "static_response"
    assert route["handle"][0]["status_code"] == 503
    assert "reverse_proxy" not in json.dumps(bootstrap)
    compose = (root / "docker-compose.yml").read_text(encoding="utf-8")
    assert 'network_mode: "service:caddy"' in compose
    assert 'FORWARDED_ALLOW_IPS: "127.0.0.1"' in compose
    assert "FORWARDED_ALLOW_IPS:-127.0.0.1" in (root / "Dockerfile").read_text()


def test_download_timer_interrupts_blocked_read_and_rejects_partial_data(monkeypatch):
    # A socket pair keeps the test local and independent of DNS or a live server.
    reader, writer = socket.socketpair()
    with reader, writer:
        reader.settimeout(3)
        stop = threading.Event()

        def send_parts():
            while not stop.wait(0.02):
                try:
                    writer.sendall(b"partial")
                except OSError:
                    return

        def start_response(request, timeout):
            safe_fetch._deadline.get().track(reader)
            return reader.makefile("rb")

        monkeypatch.setattr(urllib.request, "build_opener", lambda *args: SimpleNamespace(open=start_response))
        sender = threading.Thread(target=send_parts, daemon=True)
        sender.start()
        started = time.monotonic()
        try:
            with pytest.raises(TimeoutError, match="total time limit"):
                with safe_fetch.open_source(urllib.request.Request("https://example.org/"), timeout=0.2) as response:
                    response.read(1024)
            assert time.monotonic() - started < 2
        finally:
            stop.set()
            sender.join(1)
        assert safe_fetch._deadline.get() is None


def test_completed_list_is_activated_while_another_is_pending(monkeypatch):
    activated = threading.Event()
    refresher = BlocklistRefresher(None, SimpleNamespace(reload_lists=activated.set))
    refresher.max_workers = 2
    monkeypatch.setattr(refresher, "due_list_ids", lambda: [1, 2])

    def refresh(list_id, reload_engine):
        if list_id == 1:
            assert activated.wait(4)
            return RefreshResult(list_id, refreshed=True)
        return RefreshResult(list_id, refreshed=True, changed=True)

    monkeypatch.setattr(refresher, "_refresh_list", refresh)
    results = refresher.refresh_due_once()
    assert [r.list_id for r in results] == [1, 2]
    assert all(r.refreshed for r in results)
