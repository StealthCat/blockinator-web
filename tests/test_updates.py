"""Release update checks and the console notice."""
import io
import json
import threading
import urllib.error
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from app import updates
from app.db import Database
from app.updates import ReleaseFetch, UpdateChecker, parse_version
from test_dev_review import web as console  # noqa: F401 - the signed-in console fixture


class FakeFetcher:
    """Return queued results (or raise queued exceptions) and record the validators sent."""

    def __init__(self, *results):
        self.results = list(results)
        self.etags = []

    def __call__(self, etag=None):
        self.etags.append(etag)
        result = self.results.pop(0) if len(self.results) > 1 else self.results[0]
        if isinstance(result, BaseException):
            raise result
        return result


class Clock:
    def __init__(self):
        self.now = datetime(2026, 12, 29, 12, 0, tzinfo=timezone.utc)

    def __call__(self):
        return self.now

    def advance(self, **delta):
        self.now += timedelta(**delta)


@pytest.fixture
def db(tmp_path):
    return Database(str(tmp_path / "updates.db"))


@pytest.fixture
def clock():
    return Clock()


def checker_for(db, fetcher, clock=None, current="1.20.28"):
    return UpdateChecker(db, current, fetcher, clock=clock)


# ---- version parsing ----

@pytest.mark.parametrize("value,expected", [
    ("v1.20.28", (1, 20, 28)),
    ("1.20.28", (1, 20, 28)),
    (" v2.0.0 ", (2, 0, 0)),
])
def test_stable_release_tags_are_parsed(value, expected):
    assert parse_version(value) == expected


@pytest.mark.parametrize("value", [
    "", None, "latest", "v1.20", "v1.20.28.1", "v1.20.28-rc1", "v1.20.x",
    'v1.2.3"><script>alert(1)</script>', "v1.2.3\nv9.9.9", "1234567.0.0",
])
def test_other_tags_are_not_versions(value):
    assert parse_version(value) is None


def test_versions_compare_numerically(db):
    # 1.20.100 is newer than 1.20.28 even though it sorts lower as text.
    checker = checker_for(db, FakeFetcher(ReleaseFetch(tag="v1.20.100")))
    assert checker.check_now().update_available


# ---- checking ----

def test_newer_release_is_reported_and_survives_a_restart(db, clock):
    checker = checker_for(db, FakeFetcher(ReleaseFetch(tag="v1.21.0", etag='"abc"')), clock)
    assert not checker.status().update_available

    status = checker.check_now()

    assert status.update_available and status.notify
    assert status.latest_version == "1.21.0"
    assert status.release_url == "https://github.com/StealthCat/blockinator-web/releases/tag/v1.21.0"
    assert status.last_error == ""
    assert status.checked_at == clock.now.isoformat(timespec="seconds")
    restarted = checker_for(db, FakeFetcher(OSError("offline")), clock)
    assert restarted.status() == status


@pytest.mark.parametrize("tag", ["v1.20.28", "v1.20.27", "v0.9.0"])
def test_same_or_older_release_is_not_an_update(db, tag):
    # Source on main can be ahead of the latest published release.
    status = checker_for(db, FakeFetcher(ReleaseFetch(tag=tag))).check_now()
    assert not status.update_available and not status.notify
    assert status.last_error == ""


def test_upgrading_clears_the_notice(db):
    checker_for(db, FakeFetcher(ReleaseFetch(tag="v1.21.0"))).check_now()
    upgraded = checker_for(db, FakeFetcher(ReleaseFetch(tag="v1.21.0")), current="1.21.0")
    assert not upgraded.status().update_available


@pytest.mark.parametrize("failure,summary", [
    (OSError("connection refused"), "GitHub could not be reached"),
    (TimeoutError("timed out"), "GitHub could not be reached"),
    (urllib.error.HTTPError("https://api.github.com", 503, "unavailable", None, None), "GitHub returned HTTP 503"),
    (ValueError("bad json"), "GitHub returned an unexpected release response"),
    (RuntimeError("secret internal detail"), "The update check failed; details are in the server log"),
])
def test_failed_check_keeps_the_last_known_release(db, clock, failure, summary):
    fetcher = FakeFetcher(ReleaseFetch(tag="v1.21.0", etag='"abc"'), failure)
    checker = checker_for(db, fetcher, clock)
    checker.check_now()
    clock.advance(hours=24)

    status = checker.check_now()

    assert status.last_error == summary
    assert "secret" not in status.last_error
    assert status.latest_version == "1.21.0" and status.update_available
    assert status.checked_at == clock.now.isoformat(timespec="seconds")


@pytest.mark.parametrize("tag", ["nightly", "", 'v1.2.3"><script>', "v2.0.0-beta1"])
def test_unexpected_release_tag_is_an_error_not_a_version(db, tag):
    status = checker_for(db, FakeFetcher(ReleaseFetch(tag=tag))).check_now()
    assert status.latest_version == ""
    assert not status.update_available
    assert status.last_error == "GitHub returned an unexpected release response"


def test_conditional_requests_reuse_the_validator(db, clock):
    fetcher = FakeFetcher(
        ReleaseFetch(tag="v1.21.0", etag='"abc"'),
        ReleaseFetch(tag=None, etag='"abc"', not_modified=True),
        OSError("offline"),
        ReleaseFetch(tag="v1.22.0", etag='"def"'),
    )
    checker = checker_for(db, fetcher, clock)
    checker.check_now()
    unchanged = checker.check_now()
    assert unchanged.latest_version == "1.21.0" and unchanged.last_error == ""
    checker.check_now()
    assert checker.check_now().latest_version == "1.22.0"
    # First request has no validator, the next two send it, and a failure drops it.
    assert fetcher.etags == [None, '"abc"', '"abc"', None]


def test_check_schedule(db, clock):
    fetcher = FakeFetcher(ReleaseFetch(tag="v1.20.28"), OSError("offline"))
    checker = checker_for(db, fetcher, clock)
    assert checker.due()
    checker.check_now()
    assert not checker.due()
    clock.advance(hours=23, minutes=59)
    assert not checker.due()
    clock.advance(minutes=1)
    assert checker.due()
    checker.check_now()  # fails
    clock.advance(minutes=59)
    assert not checker.due()
    clock.advance(minutes=1)
    assert checker.due()  # failures retry after an hour
    clock.advance(days=-30)
    assert checker.due()  # a clock set backwards must not postpone checks


# ---- preferences ----

def test_dismissal_hides_the_notice_until_a_newer_release(db, clock):
    fetcher = FakeFetcher(ReleaseFetch(tag="v1.21.0"), ReleaseFetch(tag="v1.22.0"))
    checker = checker_for(db, fetcher, clock)
    checker.check_now()

    assert not checker.dismiss("1.99.0")  # not the release on offer
    assert checker.status().notify
    assert checker.dismiss("1.21.0")
    assert checker.status().update_available and not checker.status().notify
    assert not checker_for(db, fetcher, clock).status().notify  # persisted

    checker.check_now()
    assert checker.status().latest_version == "1.22.0"
    assert checker.status().notify


def test_turning_checks_off_stops_requests_and_forgets_the_result(db, clock):
    fetcher = FakeFetcher(ReleaseFetch(tag="v1.21.0", etag='"abc"'))
    checker = checker_for(db, fetcher, clock)
    checker.check_now()

    status = checker.set_enabled(False)

    assert not status.enabled and not status.update_available and not status.notify
    assert status.latest_version == "" and status.checked_at == ""
    assert not checker.due()
    assert checker.check_now() == status
    assert len(fetcher.etags) == 1
    assert status.as_dict() == {
        "enabled": False, "current_version": "1.20.28", "latest_version": None,
        "update_available": False, "checked_at": None, "error": None,
    }
    assert not checker_for(db, fetcher, clock).status().enabled  # persisted

    assert checker.set_enabled(True).enabled
    assert checker.due()  # look for a release straight away
    assert checker.check_now().update_available
    assert fetcher.etags == [None, None]


def test_result_is_discarded_when_checks_are_turned_off_mid_request(db, clock):
    checker = checker_for(db, None, clock)

    def fetcher(etag=None):
        checker.set_enabled(False)
        return ReleaseFetch(tag="v1.21.0")

    checker.fetcher = fetcher
    status = checker.check_now()
    assert not status.enabled and status.latest_version == "" and status.checked_at == ""


def test_background_worker_checks_when_due_and_stops(db, clock):
    checked = threading.Event()

    def fetcher(etag=None):
        checked.set()
        return ReleaseFetch(tag="v1.21.0")

    checker = UpdateChecker(db, "1.20.28", fetcher, clock=clock, startup_delay_seconds=0, poll_seconds=1)
    checker.start()
    try:
        assert checked.wait(5)
        assert checker.running()
    finally:
        checker.stop()
    assert not checker.running()
    assert checker.status().update_available


def test_worker_survives_a_crashing_check(db, clock):
    calls = []
    second = threading.Event()

    class Flaky(UpdateChecker):
        def due(self):
            calls.append(1)
            if len(calls) == 1:
                raise RuntimeError("database unavailable")
            second.set()
            return False

    checker = Flaky(db, "1.20.28", FakeFetcher(ReleaseFetch(tag="v1.21.0")), clock=clock,
                    startup_delay_seconds=0, poll_seconds=1)
    checker.start()
    try:
        assert second.wait(5)
    finally:
        checker.stop()


# ---- GitHub request ----

class FakeResponse(io.BytesIO):
    def __init__(self, body, headers=None):
        super().__init__(body)
        self.headers = headers or {}

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


def test_release_request_sends_no_installation_data(monkeypatch):
    seen = {}

    def fake_open(request, timeout=30):
        seen["request"], seen["timeout"] = request, timeout
        body = json.dumps({"tag_name": "v1.21.0", "html_url": "https://evil.example/x"}).encode()
        return FakeResponse(body, {"ETag": '"abc"'})

    monkeypatch.setattr(updates, "open_source", fake_open)

    result = updates.fetch_latest_release()

    assert result == ReleaseFetch(tag="v1.21.0", etag='"abc"')
    request = seen["request"]
    assert request.full_url == "https://api.github.com/repos/StealthCat/blockinator-web/releases/latest"
    assert request.get_method() == "GET" and request.data is None
    assert seen["timeout"] == updates.FETCH_TIMEOUT_SECONDS
    headers = {key.lower(): value for key, value in request.header_items()}
    assert set(headers) == {"accept", "user-agent", "x-github-api-version"}
    assert headers["user-agent"] == "Blockinator-Update-Check"  # no version or host details


def test_release_request_is_conditional_and_handles_not_modified(monkeypatch):
    def fake_open(request, timeout=30):
        assert request.get_header("If-none-match") == '"abc"'
        raise urllib.error.HTTPError(request.full_url, 304, "Not Modified", {}, None)

    monkeypatch.setattr(updates, "open_source", fake_open)
    assert updates.fetch_latest_release('"abc"') == ReleaseFetch(tag=None, etag='"abc"', not_modified=True)


@pytest.mark.parametrize("body", [
    b"x" * (updates.MAX_RESPONSE_BYTES + 1),
    b"[]",
    b"not json",
    b"\xff\xfe",
])
def test_unusable_release_responses_are_rejected(monkeypatch, body):
    monkeypatch.setattr(updates, "open_source", lambda request, timeout=30: FakeResponse(body))
    with pytest.raises(ValueError):
        updates.fetch_latest_release()


def test_other_http_errors_propagate(monkeypatch):
    def fake_open(request, timeout=30):
        raise urllib.error.HTTPError(request.full_url, 403, "rate limited", {}, None)

    monkeypatch.setattr(updates, "open_source", fake_open)
    with pytest.raises(urllib.error.HTTPError):
        updates.fetch_latest_release()


# ---- console ----

@pytest.fixture
def web(console, monkeypatch):
    main, client, session = console
    checker = UpdateChecker(main.db, main.APP_VERSION, FakeFetcher(ReleaseFetch(tag="v99.1.0")))
    monkeypatch.setattr(main, "update_checker", checker)
    return main, client, session, checker


NOTICE = 'class="flash update"'
SIDEBAR = 'data-update-state="available"'
CONSOLE_PAGES = ["/", "/statistics", "/lists", "/whitelists", "/scopes", "/queries",
                 "/policy-test", "/security", "/settings"]


def test_no_notice_before_a_newer_release_is_known(web):
    main, client, session, checker = web
    html = client.get("/").text
    assert NOTICE not in html and SIDEBAR not in html
    assert 'data-update-state="pending"' in html
    assert "Not checked yet" in html
    assert "Not checked yet" in client.get("/settings").text


@pytest.mark.parametrize("version", [None, "1.0.0"])
def test_sidebar_reports_current_or_newer_source(web, version):
    main, client, session, checker = web
    checker.fetcher = FakeFetcher(ReleaseFetch(tag="v" + (version or main.APP_VERSION)))
    checker.check_now()
    sidebar = client.get("/queries").text.split("</aside>")[0]
    assert 'data-update-state="current"' in sidebar
    assert "Service online" in sidebar and f"Blockinator v{main.APP_VERSION}" in sidebar
    assert "Up to date" in sidebar and 'href="/settings#runtime"' in sidebar
    assert SIDEBAR not in sidebar


def test_failed_check_does_not_confirm_an_old_current_result(web):
    main, client, session, checker = web
    checker.fetcher = FakeFetcher(ReleaseFetch(tag="v" + main.APP_VERSION), OSError("offline"))
    checker.check_now()
    checker.check_now()
    html = client.get("/settings").text
    sidebar, content = html.split("</aside>")
    assert 'data-update-state="failed"' in sidebar and "Check failed" in sidebar
    assert "Up to date" not in html and "Check failed" in content


def test_failed_recheck_preserves_known_update_in_sidebar(web):
    main, client, session, checker = web
    checker.check_now()
    checker.dismiss("99.1.0")
    checker.fetcher = FakeFetcher(OSError("offline"))
    checker.check_now()
    sidebar = client.get("/").text.split("</aside>")[0]
    assert SIDEBAR in sidebar and "Update available" in sidebar
    assert f"v{main.APP_VERSION}" in sidebar and "v99.1.0" in sidebar


@pytest.mark.parametrize("path", CONSOLE_PAGES)
def test_notice_appears_on_every_console_page(web, path):
    main, client, session, checker = web
    checker.check_now()
    html = client.get(path).text
    assert NOTICE in html and SIDEBAR in html
    assert "Blockinator v99.1.0 has been released" in html
    assert f"This instance is running v{main.APP_VERSION}." in html
    assert 'href="https://github.com/StealthCat/blockinator-web/releases/tag/v99.1.0"' in html
    assert 'rel="noopener noreferrer"' in html


def test_sign_in_page_never_shows_the_notice(web):
    main, client, session, checker = web
    checker.check_now()
    html = TestClient(main.app).get("/login").text
    assert NOTICE not in html and "99.1.0" not in html


def test_dismiss_hides_the_notice_and_returns_to_the_same_section(web):
    main, client, session, checker = web
    checker.check_now()

    response = client.post("/admin/updates/dismiss", data={
        "csrf_token": session.csrf_token, "version": "99.1.0", "page": "queries"})

    assert response.status_code == 303 and response.headers["location"] == "/queries"
    html = client.get("/queries").text
    assert NOTICE not in html
    assert SIDEBAR in html  # the quiet indicator stays until the upgrade
    assert "Update available" in client.get("/settings").text


@pytest.mark.parametrize("page", ["", "nowhere", "//evil.example", "https://evil.example/", "/\\evil.example"])
def test_dismiss_only_redirects_to_known_sections(web, page):
    main, client, session, checker = web
    checker.check_now()
    response = client.post("/admin/updates/dismiss", data={
        "csrf_token": session.csrf_token, "version": "99.1.0", "page": page})
    assert response.status_code == 303 and response.headers["location"] == "/"


@pytest.mark.parametrize("path", ["/admin/updates/dismiss", "/admin/updates/check", "/admin/settings/updates"])
def test_update_actions_require_a_session_and_csrf_token(web, path):
    main, client, session, checker = web
    checker.check_now()
    assert client.post(path, data={"csrf_token": "wrong", "version": "99.1.0"}).status_code == 403
    anonymous = TestClient(main.app, follow_redirects=False).post(path, data={"version": "99.1.0"})
    assert anonymous.status_code == 303 and anonymous.headers["location"] == "/login"
    assert checker.status().notify and checker.status().enabled


def test_dismissing_a_stale_version_keeps_the_newer_notice(web):
    main, client, session, checker = web
    checker.check_now()
    client.post("/admin/updates/dismiss", data={
        "csrf_token": session.csrf_token, "version": "98.0.0", "page": "dashboard"})
    assert NOTICE in client.get("/").text


def test_check_now_reports_the_outcome(web):
    main, client, session, checker = web
    token = {"csrf_token": session.csrf_token}

    available = client.post("/admin/updates/check", data=token)
    assert available.status_code == 303
    assert available.headers["location"] == "/settings?notice=Blockinator%20v99.1.0%20is%20available#runtime"

    checker.fetcher = FakeFetcher(ReleaseFetch(tag=f"v{main.APP_VERSION}"))
    current = client.post("/admin/updates/check", data=token)
    assert f"notice=Blockinator%20v{main.APP_VERSION}%20is%20up%20to%20date" in current.headers["location"]
    assert "Up to date" in client.get("/settings").text

    checker.fetcher = FakeFetcher(OSError("no route to host 10.1.2.3"))
    failed = client.post("/admin/updates/check", data=token)
    assert failed.headers["location"] == (
        "/settings?error=Update%20check%20failed%3A%20GitHub%20could%20not%20be%20reached#runtime")
    html = client.get("/settings").text
    assert "GitHub could not be reached" in html and "10.1.2.3" not in html


def test_turning_checks_off_in_settings(web):
    main, client, session, checker = web
    checker.check_now()
    assert 'action="/admin/updates/check"' in client.get("/settings").text

    off = client.post("/admin/settings/updates", data={"csrf_token": session.csrf_token})
    assert off.headers["location"] == "/settings?notice=Automatic%20update%20checks%20turned%20off#runtime"
    html = client.get("/settings").text
    assert NOTICE not in html and SIDEBAR not in html and "99.1.0" not in html
    assert 'data-update-state="disabled"' in html
    assert "Checks turned off" in html.split("</aside>")[0]
    assert 'action="/admin/updates/check"' not in html
    assert 'name="update_check_enabled" value="1" >' in html

    refused = client.post("/admin/updates/check", data={"csrf_token": session.csrf_token})
    assert "error=Turn%20on%20automatic%20update%20checks" in refused.headers["location"]
    assert len(checker.fetcher.etags) == 1

    on = client.post("/admin/settings/updates", data={
        "csrf_token": session.csrf_token, "update_check_enabled": "1"})
    assert "turned%20on" in on.headers["location"]
    again = client.post("/admin/settings/updates", data={
        "csrf_token": session.csrf_token, "update_check_enabled": "1"})
    assert "remain%20on" in again.headers["location"]
    assert 'name="update_check_enabled" value="1" checked>' in client.get("/settings").text


def test_runtime_api_reports_update_status(web):
    main, client, session, checker = web
    assert client.get("/api/v1/runtime").json()["updates"] == {
        "enabled": True, "current_version": main.APP_VERSION, "latest_version": None,
        "update_available": False, "checked_at": None, "error": None,
    }
    checker.check_now()
    payload = client.get("/api/v1/runtime").json()["updates"]
    assert payload["latest_version"] == "99.1.0" and payload["update_available"] is True
    assert payload["checked_at"] and payload["error"] is None


def test_application_starts_and_stops_the_update_checker():
    source = open("app/main.py", encoding="utf-8").read()
    assert "update_checker = UpdateChecker(db, APP_VERSION)" in source
    assert "update_checker.start()" in source
    assert "update_checker.stop()" in source
