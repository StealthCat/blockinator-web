"""Concurrency and transport regressions for the final security follow-up."""
from concurrent.futures import ThreadPoolExecutor
from io import BytesIO
from threading import Event

import pytest

from app import blocklists
from test_security_fixes import web


@pytest.mark.parametrize("fetch", [
    blocklists.fetch_parse_url_conditional, blocklists.fetch_url_conditional,
])
def test_incomplete_download_is_never_accepted(monkeypatch, fetch):
    data = b"first.example\n"
    length = len(data) + 50

    def source(request, timeout):
        response = BytesIO(data)
        response.headers = {"Content-Length": str(length)}
        return response

    monkeypatch.setattr(blocklists, "open_source", source)
    with pytest.raises(ValueError, match="Content-Length mismatch"):
        fetch("https://lists.example/test")
    length = len(data)
    assert fetch("https://lists.example/test").content_hash


def test_old_login_cannot_outlive_credential_change(web, monkeypatch):
    main, _, existing = web
    auth = main.auth
    entered, release, changing = Event(), Event(), Event()
    create = auth.create_session

    def delayed_session(*args):
        entered.set()
        assert release.wait(5)
        return create(*args)

    def change():
        changing.set()
        return auth.update_admin_credentials(existing.user_id, "review-test-password", "admin", "new-password-123")

    monkeypatch.setattr(auth, "create_session", delayed_session)
    with ThreadPoolExecutor(max_workers=2) as pool:
        login = pool.submit(auth.login_session, "admin", "review-test-password")
        assert entered.wait(5)
        update = pool.submit(change)
        assert changing.wait(5)
        try:
            assert auth._admin_lock.locked() and not update.done()
        finally:
            release.set()
        assert update.result() == "admin"
        assert auth.get_session(login.result().token) is None
        assert auth.login_session("admin", "review-test-password") is None


def test_reload_cannot_overwrite_a_more_recent_revocation(web, monkeypatch):
    main, _, _ = web
    auth = main.auth
    key_id, raw = auth.create_api_key("secondary")
    entered, release, revoking = Event(), Event(), Event()
    reload_keys = auth._reload_api_keys

    def pause_first_reload():
        if not entered.is_set():
            entered.set()
            assert release.wait(5)
        reload_keys()

    def revoke():
        revoking.set()
        auth.set_api_key_enabled(key_id, False)

    monkeypatch.setattr(auth, "_reload_api_keys", pause_first_reload)
    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(auth.reload_api_keys)
        assert entered.wait(5)
        second = pool.submit(revoke)
        assert revoking.wait(5)
        try:
            assert auth._reload_lock.locked() and not second.done()
        finally:
            release.set()
        first.result()
        second.result()
    assert auth.verify_api_key(raw) is None
