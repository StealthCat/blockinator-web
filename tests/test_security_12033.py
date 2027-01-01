"""Regression tests for GitHub code scanning alerts 24–31."""
import asyncio
import os
import stat
import time
from contextlib import asynccontextmanager
from types import SimpleNamespace
from unittest.mock import Mock, patch

import dns.name
import dns.rrset
import pytest
from fastapi import HTTPException

from app.admin import admin_action
from app.auth import verify_password
from app.db import Database
from app.inspector import inspect_policy
from app.policy import PolicyEngine
from app.rdns import ReverseDnsResolver, ReverseDnsResult
from test_security_fixes import web


def test_unknown_username_still_verifies_password(web):
    main, _, _ = web
    with patch("app.auth.verify_password", wraps=verify_password) as check:
        assert main.auth.authenticate("absent", "incorrect") is None
        assert main.auth.authenticate("admin", "incorrect") is None
        assert check.call_count == 2
        assert all(call.args[1].startswith("scrypt$") for call in check.call_args_list)


def test_api_budget_shared_by_both_routes_preserves_warm_keys(web):
    main, client, _ = web
    auth = main.auth
    warm = {"X-API-Key": "review-policy-key-long-enough"}
    assert client.get("/api/v1/ping", headers=warm).status_code == 200
    payload = {"client": {"ip": "192.0.2.1"}, "dns": {"questions": [{"name": "test.example", "type": "A"}]}}
    with patch.object(auth, "_api_key_digest", return_value="invalid") as derive, patch("app.auth.time") as clock:
        clock.monotonic.return_value = time.monotonic()
        auth._api_budget = 1
        auth._api_refill = clock.monotonic.return_value
        assert client.get("/api/v1/ping", headers={"X-API-Key": "invalid"}).status_code == 401
        result = client.post("/api/v1/decision", headers={"X-API-Key": "other"}, json=payload)
        assert result.status_code == 429 and result.headers["retry-after"] == "1"
        assert client.get("/api/v1/ping", headers=warm).status_code == 200
        derive.assert_called_once()
        clock.monotonic.return_value += 1
        assert client.get("/api/v1/ping", headers={"X-API-Key": "other"}).status_code == 401
        assert derive.call_count == 2


def test_api_verification_slots_are_nonblocking_and_released_on_error(web):
    main, client, _ = web
    auth = main.auth
    with auth._api_slots, auth._api_slots:
        assert client.get("/api/v1/ping", headers={"X-API-Key": "unknown"}).status_code == 429
    with patch.object(auth, "_api_key_digest", side_effect=ValueError):
        with pytest.raises(ValueError):
            auth.verify_api_key("unknown")
    with auth._api_slots:
        assert auth.verify_api_key("unknown") is None


def test_session_revocation_during_form_read_stops_action():
    session = SimpleNamespace(csrf_token="csrf")
    current = [session]

    def require_session(request):
        if not current:
            raise HTTPException(403)
        return current[0]

    @asynccontextmanager
    async def form(**kwargs):
        current.clear()
        yield {"csrf_token": session.csrf_token}

    request = SimpleNamespace(url=SimpleNamespace(path="/admin/settings"), form=form, state=SimpleNamespace())

    @admin_action(require_session)
    def change(request):
        pytest.fail("revoked session reached the action")

    with pytest.raises(HTTPException) as exc:
        asyncio.run(change(request=request))
    assert exc.value.status_code == 403


@pytest.mark.skipif(os.name != "posix", reason="POSIX file modes")
def test_sqlite_private_on_creation_and_upgrade(tmp_path, monkeypatch):
    directory = tmp_path / "data"
    monkeypatch.setenv("DATA_DIR", str(directory))
    monkeypatch.setenv("DATABASE_BACKEND", "sqlite")
    db = Database()
    path = directory / "policy.db"
    assert stat.S_IMODE(directory.stat().st_mode) == 0o700
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    path.chmod(0o644)
    Database()
    with db.connect() as con:
        con.execute("SELECT * FROM settings").fetchone()
        for suffix in ("", "-wal", "-shm"):
            assert stat.S_IMODE((directory / ("policy.db" + suffix)).stat().st_mode) == 0o600


@pytest.mark.parametrize("address,kind,other", [
    ("192.0.2.4", "A", "192.0.2.5"), ("2001:db8::4", "AAAA", "2001:db8::5"),
])
@pytest.mark.parametrize("match", [False, True])
def test_ptr_confirmation_and_shorter_expiry(address, kind, other, match):
    resolver = ReverseDnsResolver()
    target = "host.home.arpa."
    ptr = dns.rrset.from_text("reverse.example.", 60, "IN", "PTR", target)
    forward = dns.rrset.from_text(target, 5, "IN", kind, other, *([address] if match else []))

    class Answer(list):
        def __init__(self, rrset):
            super().__init__(rrset)
            self.rrset = rrset
            self.expiration = time.time() + rrset.ttl

    answers = [Answer(ptr), Answer(forward)]
    resolve = Mock(side_effect=answers)
    resolver._thread_local.resolver = SimpleNamespace(resolve=resolve)
    try:
        result = resolver.lookup(address)
        assert resolve.call_args.args == (dns.name.from_text(target), kind)
        if match:
            assert result.hostname == "host.home.arpa"
            assert result.expires_at == answers[1].expiration
        else:
            assert result.status == "retry" and result.hostname is None
    finally:
        resolver.close()


def test_expiry_failure_and_legacy_names_cannot_grant_exemptions(tmp_path):
    db = Database(str(tmp_path / "policy.db"))
    address = "192.0.2.7"
    with db.connect() as con:
        lid = con.execute("INSERT INTO blocklists(name) VALUES('global')").lastrowid
        con.execute("INSERT INTO block_entries(blocklist_id,domain) VALUES(?,'blocked.test')", (lid,))
        con.execute("INSERT INTO scopes(name,kind,target,whitelisted) VALUES('trusted','hostname','*.home.arpa',1)")
        con.execute("INSERT INTO client_identities(client_ip,client_name) VALUES(?,'pc.home.arpa')", (address,))
    engine = PolicyEngine(db)
    manager = engine.ptr_resolver
    manager.close()
    try:
        assert engine.decide(address, "blocked.test").block
        manager.observe(address)
        manager._flush_observed()
        now = int(time.time())
        for ttl in (60, 120):
            manager._persist_result(address, ReverseDnsResult("resolved", "pc.home.arpa", expires_at=now + ttl))
            assert engine.snapshot.client_identities[address].expires_at == now + ttl
            assert engine.decide(address, "blocked.test").reason == "scope_whitelisted"
        engine.reload()
        with patch("app.policy.monotonic_time.time", return_value=now + 120):
            assert engine.decide(address, "blocked.test").block
            assert engine.known_client_name(address) is None
        manager._persist_result(address, ReverseDnsResult("retry", error="timeout"))
        assert engine.decide(address, "blocked.test").block
        engine.reload()
        assert engine.known_client_name(address) is None
        with db.connect() as con:
            assert con.execute("SELECT 1 FROM client_identities").fetchone() is None
    finally:
        engine.close()


def test_unverified_ipv6_enforces_possible_blocks_without_blocking_other_queries(tmp_path):
    db = Database(str(tmp_path / "policy.db"))
    address = "2001:db8::1"
    with db.connect() as con:
        lid = con.execute("INSERT INTO blocklists(name,use_globally) VALUES('kids',0)").lastrowid
        con.execute("INSERT INTO block_entries(blocklist_id,domain) VALUES(?,'games.test')", (lid,))
        sid = con.execute("INSERT INTO scopes(name,kind,target) VALUES('kids','hostname','*.kids.test')").lastrowid
        con.execute("INSERT INTO scope_blocklists(scope_id,blocklist_id) VALUES(?,?)", (sid, lid))
        con.execute("INSERT INTO scopes(name,kind,target,state) VALUES('lan','network','2001:db8::/64','paused')")
    engine = PolicyEngine(db)
    engine.ptr_resolver.close()
    try:
        request = {"client": {"ip": address}, "dns": {"questions": [{"name": "new.games.test", "type": "A"}]}}
        result, _ = engine.decide_with_log_row(request)
        assert result.block and result.reason == "hostname_unverified"
        assert not engine.decide(address, "other.test").block
        assert inspect_policy(engine, address, "games.test", "A")["lists"][0]["name"] == "kids"
        with db.connect() as con:
            con.execute("INSERT INTO scopes(name,kind,target) VALUES('endpoint','client',?)", (address,))
        engine.reload_scopes()
        assert not engine.decide(address, "games.test").block
        assert engine.decide("2001:db8::2", "games.test").block
        engine.ptr_resolver.observe("2001:db8::2")
        engine.ptr_resolver._flush_observed()
        engine.ptr_resolver._persist_result(
            "2001:db8::2", ReverseDnsResult("resolved", "other.home.arpa", expires_at=time.time() + 300)
        )
        assert engine.decide("2001:db8::2", "games.test").reason == "network_paused"
    finally:
        engine.close()
