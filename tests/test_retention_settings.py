"""Query log retention: an age limit, a row limit, or both."""
from datetime import datetime, timedelta, timezone

import pytest

from app.policy import QueryLogger, _prune_query_logs
from test_dev_review import web  # noqa: F401 - the signed-in console fixture


def save(client, session, **fields):
    data = {
        "csrf_token": session.csrf_token,
        "block_response": "nxdomain",
        "unmatched_scope_action": "allow",
        "global_blocklist_scope_mode": "all_clients",
        "max_query_logs": "25000",
        "max_query_log_age_days": "0",
        "default_timezone": "UTC",
    }
    data.update(fields)
    return client.post("/admin/settings", data=data)


def stored(main):
    values = main.db.get_settings({"max_query_logs": "", "max_query_log_age_days": ""})
    return values["max_query_logs"], values["max_query_log_age_days"]


def add_rows(main, count, age_days):
    ts = (datetime.now(timezone.utc) - timedelta(days=age_days)).isoformat()
    with main.db.connect() as con:
        con.executemany(
            "INSERT INTO query_log(ts,client_ip,qname,blocked) VALUES(?,?,?,0)",
            [(ts, "192.0.2.1", f"host{n}.example.org") for n in range(count)],
        )


def row_count(main):
    with main.db.connect() as con:
        return con.execute("SELECT COUNT(*) AS c FROM query_log").fetchone()["c"]


def test_age_only_retention_ignores_row_count(web):
    main, client, session = web
    add_rows(main, 1, age_days=400)
    add_rows(main, 1100, age_days=1)

    response = save(client, session, max_query_log_age_days="365", max_query_logs="0")

    assert response.status_code == 303 and "error=" not in response.headers["location"]
    assert stored(main) == ("0", "365")
    assert (main.engine.logger.max_rows, main.engine.logger.max_age_days) == (0, 365)
    assert row_count(main) == 1100  # only the row older than a year went

    html = client.get("/settings").text
    assert '<span>365 days</span>' in html
    assert 'name="max_query_logs" value="0"' in html
    assert '<div><span>Log row limit</span><b>Disabled</b></div>' in html
    assert '<div><span>Log age limit</span><b>365 days</b></div>' in html

    # The same history with the smallest row limit is cut to that limit.
    save(client, session, max_query_log_age_days="365", max_query_logs="1000")
    assert row_count(main) == 1000
    assert '<span>365 days or 1,000 rows</span>' in client.get("/settings").text


def test_row_only_retention_ignores_age(web):
    main, client, session = web
    add_rows(main, 5, age_days=4000)

    response = save(client, session, max_query_log_age_days="0", max_query_logs="2000")

    assert "error=" not in response.headers["location"]
    assert stored(main) == ("2000", "0")
    assert row_count(main) == 5
    html = client.get("/settings").text
    assert '<span>2,000 rows</span>' in html
    assert '<div><span>Log age limit</span><b>Disabled</b></div>' in html
    assert '<div><span>Log row limit</span><b>2,000</b></div>' in html


def test_turning_both_limits_off_is_refused(web):
    main, client, session = web
    save(client, session, max_query_log_age_days="30", max_query_logs="5000", block_response="refused")

    response = save(client, session, max_query_log_age_days="0", max_query_logs="0", block_response="nodata")

    assert response.status_code == 303
    assert response.headers["location"].startswith("/settings?error=Set%20a%20maximum%20age")
    assert response.headers["location"].endswith("#general")
    # Nothing from the refused form was saved.
    assert stored(main) == ("5000", "30")
    assert main.db.get_setting("block_response") == "refused"
    assert (main.engine.logger.max_rows, main.engine.logger.max_age_days) == (5000, 30)


@pytest.mark.parametrize("entered,saved", [
    ("1", "1000"), ("999", "1000"), ("-5", "1000"), ("1000", "1000"),
    ("5000000", "5000000"), ("99999999", "5000000"), ("lots", "25000"), ("", "25000"),
])
def test_row_limit_stays_in_the_supported_range(web, entered, saved):
    main, client, session = web
    save(client, session, max_query_logs=entered)
    assert stored(main) == (saved, "0")


def test_age_only_retention_survives_a_restart(web):
    main, client, session = web
    save(client, session, max_query_log_age_days="365", max_query_logs="0")
    logger = QueryLogger(main.db)
    try:
        assert (logger.max_rows, logger.max_age_days) == (0, 365)
    finally:
        logger.close()


def test_pruning_without_a_row_limit_only_removes_expired_rows(tmp_path):
    from app.db import Database

    db = Database(str(tmp_path / "retention.db"))
    now = datetime(2026, 12, 30, 12, 0, tzinfo=timezone.utc)
    with db.connect() as con:
        con.executemany(
            "INSERT INTO query_log(ts,client_ip,qname,blocked) VALUES(?,?,?,0)",
            [((now - timedelta(days=days)).isoformat(), "192.0.2.1", f"d{days}.example.org")
             for days in (366, 365, 364, 200, 0)]
            + [(now.isoformat(), "192.0.2.1", f"bulk{n}.example.org") for n in range(1500)],
        )
        assert _prune_query_logs(con, max_rows=0, max_age_days=365, now_utc=now) == (1, 0)
        names = {row["qname"] for row in con.execute("SELECT qname FROM query_log")}
    assert "d366.example.org" not in names
    assert {"d365.example.org", "d364.example.org", "d200.example.org", "d0.example.org"} <= names
    assert len(names) == 1504
