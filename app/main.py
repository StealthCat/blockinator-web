from __future__ import annotations

import html
import ipaddress
import json
import logging
import os
import re
import secrets
import urllib.error
from datetime import datetime, time as dt_time, timezone
from time import perf_counter_ns
from pathlib import Path
from urllib.parse import quote, urlencode, urlsplit
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError, available_timezones

from fastapi import FastAPI, File, Form, Header, HTTPException, Query, Request, UploadFile
from fastapi.responses import HTMLResponse, RedirectResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, field_validator

from .schedules import extra_schedule_windows, MAX_SCHEDULE_WINDOWS
from .ui import icon, query_details_html
from .auth import AuthManager, SESSION_COOKIE, SESSION_TTL_SECONDS
from .blocklists import MAX_BYTES, fetch_url, normalize_domain, parse_blocklist
from .safe_fetch import validate_source_url
from .admin import blocking_action, admin_action, run_admin, BodyLimitMiddleware, login_limiter, console_read, MAX_FORM_FIELDS
from .db import Database
from .policy import PolicyEngine, normalize_hostname_pattern
from .rdns import ReverseDnsResolver
from .refresher import BlocklistRefresher
from .statistics import StatisticsCache
from .rollups import retained_totals
from .query_cache import query_counts, query_choices, literal_pattern
from .timeutil import format_timestamp_for_timezone, query_range_bound, parse_utc_timestamp
from .inspector import inspect_policy, target_status
from .tls import DEFAULT_ACME_DIRECTORY, TlsManager, TlsSettings, validate_http_redirect_change
from .updates import UpdateChecker, UpdateStatus

BASE_DIR = Path(__file__).resolve().parent
log = logging.getLogger("blockinator")

APP_VERSION = "1.20.31"

DNS_RECORD_TYPE_OPTIONS = (
    ("A", "IPv4 host addresses"),
    ("AAAA", "IPv6 host addresses"),
    ("ANY", "All available record types"),
    ("CAA", "Certificate authority authorization"),
    ("CERT", "Certificates stored in DNS"),
    ("CNAME", "Canonical-name aliases"),
    ("DNAME", "Subtree aliases"),
    ("DNSKEY", "DNSSEC zone signing keys"),
    ("DS", "DNSSEC delegation signer records"),
    ("HINFO", "Host information"),
    ("HTTPS", "HTTPS service bindings"),
    ("IXFR", "Incremental zone transfers"),
    ("LOC", "Geographic location records"),
    ("MX", "Mail exchangers"),
    ("NAPTR", "Naming authority pointer records"),
    ("NS", "Authoritative name servers"),
    ("NSEC", "DNSSEC authenticated denial records"),
    ("NSEC3", "Hashed DNSSEC denial records"),
    ("PTR", "Reverse-DNS pointers"),
    ("RRSIG", "DNSSEC signatures"),
    ("SOA", "Start of authority"),
    ("SRV", "Service location records"),
    ("SSHFP", "SSH host key fingerprints"),
    ("SVCB", "Service bindings"),
    ("TLSA", "TLS certificate associations"),
    ("TXT", "Text records"),
    ("URI", "Uniform resource identifier records"),
    ("AXFR", "Full zone transfers"),
)


class PolicyResponseTimingMiddleware:
    """Measure policy API latency through the final ASGI response send."""

    def __init__(self, app, engine: PolicyEngine) -> None:
        self.app = app
        self.engine = engine

    async def __call__(self, scope, receive, send) -> None:
        if (
            scope.get("type") != "http"
            or scope.get("path") != "/api/v1/decision"
        ):
            await self.app(scope, receive, send)
            return

        started_ns = perf_counter_ns()
        state = scope.setdefault("state", {})
        logged = False

        async def send_with_timing(message) -> None:
            nonlocal logged
            await send(message)
            if (
                not logged
                and message.get("type") == "http.response.body"
                and not message.get("more_body", False)
            ):
                log_row = state.pop("policy_log_row", None)
                if log_row is not None:
                    log_row["response_time_ms"] = (
                        perf_counter_ns() - started_ns
                    ) / 1_000_000.0
                    self.engine.logger.submit(log_row)
                    logged = True

        await self.app(scope, receive, send_with_timing)


app = FastAPI(title="Blockinator", version=APP_VERSION)
app.mount("/static", StaticFiles(directory=BASE_DIR / "static"), name="static")


@app.exception_handler(OverflowError)
async def _integer_overflow_handler(request: Request, exc: OverflowError):
    # Path/query integers are unbounded in Python but SQLite INTEGER is
    # 64-bit; IDs and cursors beyond that range cannot exist, so answer 400
    # instead of an internal server error.
    if "SQLite INTEGER" in str(exc) or "out of range" in str(exc):
        return JSONResponse({"detail": "Numeric value out of range"}, status_code=400)
    return JSONResponse({"detail": "Internal Server Error"}, status_code=500)

db = Database()
statistics_cache = StatisticsCache(db)
_runtime_settings = db.get_settings(
    {
        "default_timezone": os.getenv("TZ", "UTC").strip() or "UTC",
        "ui_theme": "system",
    }
)
_runtime_default_timezone = (
    _runtime_settings["default_timezone"].strip() or "UTC"
)
_runtime_ui_theme = _runtime_settings["ui_theme"].strip().lower() or "system"

auth = AuthManager(db)
rdns = ReverseDnsResolver()
engine = PolicyEngine(db, rdns=rdns)
app.add_middleware(PolicyResponseTimingMiddleware, engine=engine)
app.add_middleware(BodyLimitMiddleware, upload_limit=MAX_BYTES)
refresher = BlocklistRefresher(db, engine)
tls_manager = TlsManager(db)
update_checker = UpdateChecker(db, APP_VERSION)


@app.on_event("startup")
def start_background_workers() -> None:
    refresher.start()
    tls_manager.start()
    update_checker.start()


@app.on_event("shutdown")
def stop_background_workers() -> None:
    update_checker.stop()
    tls_manager.stop()
    refresher.stop()
    engine.close()
    auth.close()
    rdns.close()


class Question(BaseModel):
    name: str = Field(min_length=1, max_length=254)
    type: str = Field(default="A", pattern=r"^[A-Za-z0-9]{1,16}$")
    class_: str = Field(default="IN", alias="class", pattern=r"^[A-Za-z0-9]{1,16}$")

    @field_validator("name")
    @classmethod
    def valid_name(cls, value):
        if value == ".":
            return value
        try:
            labels = [label.encode("idna").decode("ascii") for label in value.rstrip(".").split(".")]
        except UnicodeError as exc:
            raise ValueError("invalid DNS name") from exc
        if any(not label or len(label) > 63 or any(ord(c) < 33 or ord(c) > 126 for c in label) for label in labels):
            raise ValueError("invalid DNS label")
        if len(".".join(labels)) > 253:
            raise ValueError("DNS name is too long")
        return ".".join(labels).lower() + ("." if value.endswith(".") else "")

    model_config = {"populate_by_name": True}

class DnsInfo(BaseModel):
    questions: list[Question] = Field(min_length=1, max_length=16)
    identifier: int | None = None
    is_response: bool | None = None
    opcode: str | None = None
    recursion_desired: bool | None = None
    rcode: str | None = None
    has_edns: bool | None = None
    wire_base64: str | None = Field(default=None, max_length=87380)

class ClientInfo(BaseModel):
    ip: str = Field(max_length=45)
    port: int | None = Field(default=None, ge=0, le=65535)

    @field_validator("ip")
    @classmethod
    def valid_ip(cls, value):
        ip = ipaddress.ip_address(value)
        # Dual-stack DNS servers report IPv4 clients as ::ffff:a.b.c.d; use the
        # IPv4 form so client, network, and PTR identity scopes still match.
        return str(getattr(ip, "ipv4_mapped", None) or ip)


class DecisionRequest(BaseModel):
    server_id: str | None = Field(default=None, max_length=255)
    protocol: str | None = Field(default=None, max_length=32)
    client: ClientInfo
    dns: DnsInfo

def esc(value) -> str:
    return html.escape("" if value is None else str(value), quote=True)

def client_identity_html(address: str, names: dict[str, str | None]) -> str:
    """Render a client hostname together with its IP address."""
    raw = str(address or "").strip()
    try:
        canonical = str(ipaddress.ip_address(raw))
    except ValueError:
        return f'<span class="client-identity"><b class="client-name">{esc(raw)}</b></span>'

    hostname = names.get(canonical)
    if hostname:
        return (
            f'<span class="client-identity" title="{esc(hostname)} · {esc(canonical)}">'
            f'<b class="client-name">{esc(hostname)}</b>'
            f'<span class="client-address mono">{esc(canonical)}</span>'
            f'</span>'
        )
    return (
        f'<span class="client-identity" title="No reverse DNS record found">'
        f'<b class="client-name mono">{esc(canonical)}</b>'
        f'<span class="client-address client-no-ptr">No PTR record</span>'
        f'</span>'
    )


def querying_server_html(server_id: str | None) -> str:
    """Render the DNS server that submitted a logged query."""
    label = str(server_id or "").strip()
    if not label:
        return (
            '<span class="query-server unknown" title="The querying server did not provide a server_id">'
            '<span class="query-server-icon">◌</span>'
            '<span><b>Unknown server</b><small>No server ID</small></span>'
            '</span>'
        )
    return (
        f'<span class="query-server" title="Querying DNS server: {esc(label)}">'
        f'<span class="query-server-icon">◆</span>'
        f'<span><b>{esc(label)}</b><small>DNS server</small></span>'
        f'</span>'
    )


def decision_kind(row) -> str:
    if bool(row["blocked"]):
        return "blocked"
    list_type = str(row["matched_list_type"] or "").strip().lower()
    reason = str(row["reason"] or "").strip().lower()
    if list_type == "whitelist" or reason in {"whitelist_match", "endpoint_whitelisted", "scope_whitelisted"}:
        return "whitelisted"
    return "allowed"


def decision_pill_html(row) -> str:
    kind = decision_kind(row)
    if kind == "blocked":
        css_class, icon, label, title = (
            "red blocked",
            "×",
            "Blocked",
            "Blocked by policy",
        )
    elif kind == "whitelisted":
        matched_list = str(row["matched_list"] or "").strip()
        css_class, icon, label = "whitelist whitelisted", "✦", "Whitelisted"
        title = (
            f"Allowed by whitelist: {matched_list}"
            if matched_list
            else "Allowed by whitelist"
        )
    else:
        css_class, icon, label, title = (
            "green allowed",
            "✓",
            "Allowed",
            "Allowed by policy",
        )
    return (
        f'<span class="pill decision-pill {css_class}" title="{esc(title)}">'
        f'<span class="decision-icon" aria-hidden="true">{icon}</span>'
        f'<span>{label}</span></span>'
    )


def decision_match_text(row) -> str:
    matched_list = str(row["matched_list"] or "").strip()
    if matched_list:
        if decision_kind(row) == "whitelisted":
            return f"Whitelist: {matched_list}"
        return matched_list
    return str(row["reason"] or "") if row["blocked"] else ""


def response_time_text(value) -> str:
    if value is None:
        return "—"
    milliseconds = float(value)
    if milliseconds < 1:
        return f"{milliseconds:.3f} ms"
    if milliseconds < 100:
        return f"{milliseconds:.2f} ms"
    return f"{milliseconds:.1f} ms"


DAY_LABELS = [
    (0, "Mon"),
    (1, "Tue"),
    (2, "Wed"),
    (3, "Thu"),
    (4, "Fri"),
    (5, "Sat"),
    (6, "Sun"),
]


def parse_schedule_form(form, label: str = "block list") -> tuple[bool, str, str, str, str, str]:
    enabled = str(form.get("schedule_enabled", "")) == "1"
    days: list[int] = []
    for raw in form.getlist("schedule_day"):
        try:
            day = int(raw)
        except (TypeError, ValueError):
            continue
        if 0 <= day <= 6 and day not in days:
            days.append(day)

    start = str(form.get("schedule_start", "00:00")).strip() or "00:00"
    end = str(form.get("schedule_end", "00:00")).strip() or "00:00"
    tz_name = str(form.get("schedule_timezone", "UTC")).strip() or "UTC"

    try:
        if not re.fullmatch(r"[0-2][0-9]:[0-5][0-9]", start) or not re.fullmatch(r"[0-2][0-9]:[0-5][0-9]", end):
            raise ValueError("Use HH:MM local times without seconds or offsets")
        dt_time.fromisoformat(start)
        dt_time.fromisoformat(end)
    except ValueError as exc:
        raise ValueError("Schedule start and end must use HH:MM local times without seconds or offsets") from exc

    try:
        ZoneInfo(tz_name)
    except (ZoneInfoNotFoundError, ValueError) as exc:
        raise ValueError(
            "Schedule timezone must be a valid IANA timezone such as America/New_York"
        ) from exc

    if enabled and not days:
        raise ValueError(f"Select at least one day for the scheduled {label}")

    if not days:
        days = list(range(7))

    window_ids = form.getlist("schedule_window")
    if len(window_ids) >= MAX_SCHEDULE_WINDOWS or len(set(window_ids)) != len(window_ids):
        raise ValueError(f"Use at most {MAX_SCHEDULE_WINDOWS} unique schedule windows")
    windows = []
    for window_id in window_ids:
        if not re.fullmatch(r"[1-9][0-9]{0,5}", str(window_id)):
            raise ValueError("Invalid schedule window identifier")
        try:
            extra_days = [int(day) for day in form.getlist(f"schedule_day_{window_id}")]
        except (TypeError, ValueError) as exc:
            raise ValueError("Invalid schedule day") from exc
        windows.append({"days": extra_days,
                        "start": str(form.get(f"schedule_start_{window_id}", "")),
                        "end": str(form.get(f"schedule_end_{window_id}", ""))})
    windows_text = json.dumps(extra_schedule_windows(json.dumps(windows)))
    return enabled, ",".join(str(day) for day in sorted(days)), start, end, tz_name, windows_text


def schedule_days_set(value: str | None) -> set[int]:
    days: set[int] = set()
    for raw in str(value or "").split(","):
        try:
            day = int(raw)
        except ValueError:
            continue
        if 0 <= day <= 6:
            days.add(day)
    return days


def schedule_summary(row) -> str:
    if not row["schedule_enabled"]:
        return "Always active"
    try:
        windows = extra_schedule_windows(row["schedule_windows"] if "schedule_windows" in row.keys() else None)
    except ValueError:
        return "Invalid schedule windows"
    if windows:
        first = {key: row[key] for key in ("schedule_enabled", "schedule_days", "schedule_start", "schedule_end", "schedule_timezone")}
        summaries = [schedule_summary(first)]
        for window in windows:
            summaries.append(schedule_summary({**first, "schedule_days": ",".join(map(str, window['days'])),
                "schedule_start": window['start'], "schedule_end": window['end']}))
        return " OR ".join(summaries)
    selected = schedule_days_set(row["schedule_days"])
    if selected == set(range(7)):
        day_text = "Every day"
    elif selected == {0, 1, 2, 3, 4}:
        day_text = "Mon–Fri"
    elif selected == {5, 6}:
        day_text = "Sat–Sun"
    else:
        labels = dict(DAY_LABELS)
        day_text = ", ".join(labels[d] for d in sorted(selected)) or "No days"
    return (
        f'{day_text} · {row["schedule_start"]}–{row["schedule_end"]} · '
        f'{row["schedule_timezone"]}'
    )


def schedule_window_html(index, days, start, end):
    suffix = f"_{index}" if index else ""
    marker = f'<input type="hidden" name="schedule_window" value="{index}">' if index else ""
    day_buttons = "".join(
        f'<label class="schedule-day"><input type="checkbox" name="schedule_day{suffix}" value="{day}"'
        f'{" checked" if day in days else ""}><span>{label}</span></label>' for day, label in DAY_LABELS)
    remove = '<button type="button" class="small-button danger" data-remove-schedule-window>Remove window</button>' if index else ''
    return f'''<div class="schedule-window" data-schedule-window="{index}">{marker}
      <div class="schedule-window-head"><b>Window <span data-window-number>{index + 1}</span></b>{remove}</div>
      <div class="schedule-days"><span class="schedule-label">Days the schedule starts</span>
        <div class="schedule-presets" role="group" aria-label="Select schedule days">
          <button type="button" class="small-button" data-schedule-days="0,1,2,3,4,5,6">Every day</button>
          <button type="button" class="small-button" data-schedule-days="0,1,2,3,4">Weekdays</button>
          <button type="button" class="small-button" data-schedule-days="5,6">Weekends</button>
        </div><div class="schedule-day-grid">{day_buttons}</div>
      </div>
      <label>Start time<input type="time" name="schedule_start{suffix}" value="{esc(start)}"></label>
      <label>End time<input type="time" name="schedule_end{suffix}" value="{esc(end)}"></label>
    </div>'''


def schedule_fields_html(row=None, default_timezone: str = "UTC", *, policy_target: bool = False) -> str:
    enabled = bool(row["schedule_enabled"]) if row is not None else False
    days = schedule_days_set(row["schedule_days"]) if row is not None else set(range(7))
    start = str(row["schedule_start"] or "00:00") if row is not None else "00:00"
    end = str(row["schedule_end"] or "00:00") if row is not None else "00:00"
    tz_name = str(row["schedule_timezone"] or default_timezone) if row is not None else default_timezone
    if row is None:
        try:
            ZoneInfo(tz_name)
        except (ZoneInfoNotFoundError, ValueError):
            tz_name = "UTC"
    error = ""
    try:
        extras = extra_schedule_windows(row["schedule_windows"] if row is not None and "schedule_windows" in row.keys() else None)
    except ValueError:
        extras = []
        error = '<p class="list-warning">Stored schedule windows are invalid. Review and save the schedule to repair it.</p>'
    windows = schedule_window_html(0, days, start, end) + "".join(
        schedule_window_html(index, set(window['days']), window['start'], window['end'])
        for index, window in enumerate(extras, 1))
    return f'''<div class="schedule-editor full{" target-schedule-editor" if policy_target else ""}" data-schedule-editor>
      <label class="check schedule-toggle"><input type="checkbox" name="schedule_enabled" value="1" data-schedule-toggle{" checked" if enabled else ""}>
        {"Use a target schedule" if policy_target else "Enforce only during a schedule"}</label>
      <p class="schedule-status" data-schedule-status aria-live="polite"></p>{error}
      <div class="schedule-controls{" schedule-disabled" if not enabled else ""}" data-schedule-controls>
        <label class="schedule-timezone">Timezone<input name="schedule_timezone" value="{esc(tz_name)}" placeholder="America/New_York"></label>
        <div class="schedule-windows" data-schedule-windows>{windows}</div>
        <button type="button" class="small-button" data-add-schedule-window>Add time window</button>
        <p class="schedule-help full">Active when any window matches. Selected days are the days the window begins. Overnight ranges such as 22:00–06:00 continue into the following morning. Equal start/end times mean the full selected day. Use 00:00 as the end time for midnight.</p>
      </div>
    </div>'''


def _update_runtime_settings_cache(
    *,
    default_timezone: str | None = None,
    ui_theme: str | None = None,
) -> None:
    global _runtime_default_timezone, _runtime_ui_theme
    if default_timezone is not None:
        _runtime_default_timezone = default_timezone
    if ui_theme is not None:
        _runtime_ui_theme = ui_theme


def system_default_timezone() -> str:
    configured = _runtime_default_timezone
    try:
        ZoneInfo(configured)
    except (ZoneInfoNotFoundError, ValueError):
        return "UTC"
    return configured


def log_client_names(rows) -> dict[str, str | None]:
    """Render stored or already-learned PTR identities without blocking on DNS."""
    names: dict[str, str | None] = {}
    for row in rows:
        address = str(row["client_ip"] or "").strip()
        stored_name = None
        try:
            stored_name = row["client_name"]
        except (IndexError, KeyError):
            stored_name = None
        names[address] = (
            str(stored_name)
            if stored_name
            else engine.known_client_name(address)
        )
    return names


def public_failure(action: str, exc: BaseException) -> str:
    """Describe a failed console action without exposing internal details.

    Validation errors carry messages written for administrators. Anything
    else (database, network, Caddy, programming errors) is logged with its
    traceback server-side and summarized generically in the console.
    """
    if isinstance(exc, ValueError):
        return f"{action}: {exc}"
    if isinstance(exc, urllib.error.HTTPError):
        return f"{action}: the source returned HTTP {int(exc.code)}"
    log.error("%s failed", action, exc_info=(type(exc), exc, exc.__traceback__))
    if isinstance(exc, OSError):
        return f"{action}: a network or file error occurred; details are in the server log"
    return f"{action}; details are in the server log"


def local_redirect_path(path: str) -> str:
    """Return ``path`` when it is an application-local path, otherwise ``/``.

    Rejects absolute URLs, scheme-relative and browser-normalized network
    paths (``//host``, ``/\\host``, or tabs/newlines that browsers strip).
    """
    if not isinstance(path, str) or not path.startswith("/") or path.startswith("//"):
        return "/"
    if "\\" in path or any(ord(char) < 0x20 or ord(char) == 0x7F for char in path):
        return "/"
    target = urlsplit(path)
    if target.scheme or target.netloc:
        return "/"
    # Rebuild the destination with an application-controlled root. Validation
    # above rejects browser-normalized network paths; request data supplies
    # only the suffix, never the redirect's URL prefix.
    return "/" + path.lstrip("/")


def redirect(path: str, notice: str | None = None, error: str | None = None):
    path = local_redirect_path(path)
    parts = []
    if notice:
        parts.append("notice=" + quote(notice))
    if error:
        parts.append("error=" + quote(error))

    base, marker, fragment = path.partition("#")
    if parts:
        base += ("&" if "?" in base else "?") + "&".join(parts)
    if marker:
        base += "#" + fragment
    return RedirectResponse(base, status_code=303)

def session_for(request: Request):
    return auth.get_session(request.cookies.get(SESSION_COOKIE))

def require_session(request: Request):
    session = session_for(request)
    if not session:
        raise HTTPException(status_code=303, headers={"Location": "/login"})
    return session

def require_post_session(request: Request):
    return request.state.admin_session, request.state.admin_form


def desired_enabled(form, current: bool) -> bool:
    """Return the state a toggle button asked for.

    Toggle forms send the target state rendered on the button so a stale tab or
    a repeated submit sets that state instead of flipping it back. Requests
    without the field keep the legacy invert behaviour.
    """
    value = str(form.get("enabled", "") if form is not None else "").strip()
    if value in {"0", "1"}:
        return value == "1"
    return not current


def set_session_cookie(response, request, session):
    response.set_cookie(
        SESSION_COOKIE, session.token, max_age=SESSION_TTL_SECONDS, httponly=True,
        secure=(request.url.scheme == "https" or os.getenv("ADMIN_COOKIE_SECURE", "0").lower() in {"1", "true", "yes", "on"}),
        samesite="strict", path="/",
    )


def read_upload(upload, max_bytes=MAX_BYTES):
    data = upload.file.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError(f"Upload exceeds the {max_bytes} byte limit")
    return data


def application_theme() -> str:
    theme = _runtime_ui_theme
    return theme if theme in {"system", "dark", "light"} else "system"


# Where "Dismiss" on the release notice returns to, keyed by console section.
# A fixed table keeps request data out of the redirect destination.
UPDATE_NOTICE_RETURN_PATHS = {
    "dashboard": "/",
    "statistics": "/statistics",
    "lists": "/lists",
    "whitelists": "/whitelists",
    "scopes": "/scopes",
    "queries": "/queries",
    "policy-test": "/policy-test",
    "security": "/security",
    "settings": "/settings",
}


def update_presentation(status: UpdateStatus) -> tuple[str, str]:
    """Use the same cached result in the sidebar and Runtime settings."""
    if not status.enabled:
        return "disabled", "Checks turned off"
    if status.update_available:
        return "available", "Update available"
    if status.last_error:
        return "failed", "Check failed"
    if status.latest_version:
        return "current", "Up to date"
    return "pending", "Not checked yet"


def sidebar_status_html(status: UpdateStatus) -> str:
    state, label = update_presentation(status)
    version = f"Blockinator v{esc(APP_VERSION)}"
    if status.update_available:
        version = (
            f'<span><span class="sr-only">Installed </span>v{esc(APP_VERSION)}</span>'
            f'{icon("arrow")}<span class="new-version"><span class="sr-only">Available </span>'
            f'v{esc(status.latest_version)}</span>'
        )
    return f"""
      <a class="service-card" data-update-state="{state}" href="/settings#runtime">
        <span class="service-heading"><span class="service-dot"></span>Service online{icon("pulse")}</span>
        <span class="service-version">{version}</span>
        <span class="sidebar-update">{icon("update-" + state)}{label}{icon("chevron-right")}</span>
        <span class="sr-only">Open Runtime settings</span>
      </a>"""


def update_notice_html(session, active: str, status: UpdateStatus) -> str:
    """Render the release notice until it is dismissed for that version."""
    if session is None or not status.notify:
        return ""
    latest = esc(status.latest_version)
    return (
        f'<div class="flash update" role="status"><span class="flash-icon">{icon("update")}</span>'
        f'<div><b>Update available</b><span>Blockinator v{latest} has been released. '
        f'This instance is running v{esc(APP_VERSION)}.</span></div>'
        f'<div class="flash-actions"><a class="text-link" href="{esc(status.release_url)}" '
        f'target="_blank" rel="noopener noreferrer">Release notes</a>'
        f'<form method="post" action="/admin/updates/dismiss">'
        f'<input type="hidden" name="csrf_token" value="{esc(session.csrf_token)}">'
        f'<input type="hidden" name="version" value="{latest}">'
        f'<input type="hidden" name="page" value="{esc(active)}">'
        f'<button class="small-button" type="submit">Dismiss</button></form></div></div>'
    )


def page(request: Request, title: str, active: str, body: str, session=None) -> HTMLResponse:
    notice = request.query_params.get("notice")
    error = request.query_params.get("error")
    if session is None:
        session = session_for(request)

    page_descriptions = {
        "dashboard": "Monitor DNS enforcement, request activity, and policy health at a glance.",
        "statistics": "Watch live DNS request volume, blocks, and policy response latency over time.",
        "lists": "Import, organize, and control the domain intelligence that powers your blocking policy.",
        "whitelists": "Create explicit allow rules with the same sources, schedules, assignments, and refresh controls as block lists.",
        "scopes": "Define filtering by network, exact endpoint, or reverse-DNS hostname and control each target independently.",
        "queries": "Inspect DNS decisions, troubleshoot policy matches, and follow activity across your clients.",
        "policy-test": "Preview a decision and see how targets, schedules and lists interact.",
        "security": "Manage administrator access and the API credentials used by connected DNS resolvers.",
        "settings": "Tune Blockinator's response behavior, retention, and core service preferences.",
    }
    page_actions = {
        "dashboard": ('/queries', 'View activity', 'arrow'),
        "statistics": (None, None, None),
        "lists": ('#add-list', 'Import a list', 'plus'),
        "whitelists": ('#add-list', 'Add whitelist', 'plus'),
        "scopes": ('/scopes#add-scope', 'Add target', 'plus'),
        "queries": ('/queries', 'Reset filters', 'refresh'),
        "policy-test": (None, None, None),
        "security": ('#create-key', 'Create API key', 'plus'),
        "settings": (None, None, None),
    }

    nav = [
        ("/", "dashboard", "Dashboard", "⌂"),
        ("/statistics", "statistics", "Statistics", "∿"),
        ("/lists", "lists", "Block Lists", "☷"),
        ("/whitelists", "whitelists", "Whitelists", "✓"),
        ("/scopes", "scopes", "Policy Targets", "◎"),
        ("/queries", "queries", "Query Log", "≡"),
        ("/policy-test", "policy-test", "Policy Tester", "◇"),
    ]
    admin_nav = [
        ("/security", "security", "Access & Security", "◈"),
        ("/settings", "settings", "System Settings", "⚙"),
    ]

    def render_nav(items):
        links = []
        for href, key, label, _glyph in items:
            current = ' aria-current="page"' if key == active else ""
            css = "nav-link active" if key == active else "nav-link"
            links.append(
                f'<a class="{css}" href="{href}"{current}><span class="nav-icon">'
                f'{icon(key)}</span><span>{label}</span></a>'
            )
        return "".join(links)

    flash = ""
    if notice:
        flash += f'<div class="flash ok"><span class="flash-icon">✓</span><div><b>Success</b><span>{esc(notice)}</span></div></div>'
    if error:
        flash += f'<div class="flash bad"><span class="flash-icon">!</span><div><b>Something needs attention</b><span>{esc(error)}</span></div></div>'

    if engine.last_reload_error:
        flash += '<div class="flash bad" role="alert">Policy changes are saved but activation is pending. Automatic retry is running. <a href="/settings#runtime">View runtime status</a></div>'
    update_status = update_checker.status()
    flash += update_notice_html(session, active, update_status)
    global_on = engine.snapshot.global_blocking
    ui_theme = application_theme()
    theme_color = "#f4f7fb" if ui_theme == "light" else "#071018"
    status_label = "Protection active" if global_on else "Protection paused"
    status_detail = "DNS policy is being enforced" if global_on else "Requests are currently allowed"
    action_href, action_label, action_icon = page_actions.get(active, (None, None, None))
    header_action = (
        f'<a class="primary-button header-primary" href="{action_href}"><span>{icon(action_icon)}</span>{esc(action_label)}</a>'
        if action_href and action_label else ""
    )
    user_initial = esc(session.username[:1].upper()) if session else "A"
    username = esc(session.username) if session else "Administrator"
    logout = ""
    if session:
        logout = f"""
        <form method="post" action="/logout" class="logout-form">
          <input type="hidden" name="csrf_token" value="{esc(session.csrf_token)}">
          <button class="icon-button" type="submit" title="Sign out" aria-label="Sign out">{icon("logout")}</button>
        </form>"""

    return HTMLResponse(f"""<!doctype html>
<html lang="en" data-theme="{ui_theme}" data-theme-preference="{ui_theme}">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="theme-color" content="{theme_color}">
<title>{esc(title)} · Blockinator</title>
<link rel="icon" href="/static/blockinator-mark.svg">
<script src="/static/theme.js?v={APP_VERSION}"></script><link rel="stylesheet" href="/static/style.css"><link rel="stylesheet" href="/static/interface.css">
</head>
<body>
<a class="skip-link" href="#main-content">Skip to content</a>
<div class="app-shell">
  <aside class="sidebar" id="app-navigation">
    <a class="brand" href="/"><span class="brand-mark"><img src="/static/blockinator-mark.svg" alt=""></span><div><b>Blockinator</b><small>DNS Policy Control</small></div></a>
    <div class="nav-section-label">Policy</div>
    <nav>{render_nav(nav)}</nav>
    <div class="nav-section-label nav-section-spacer">Administration</div>
    <nav>{render_nav(admin_nav)}</nav>
    <div class="sidebar-foot">{sidebar_status_html(update_status)}</div>
  </aside>
  <main class="main" id="main-content" tabindex="-1">
    <header class="workspace-header">
      <button class="navigation-toggle ghost-button" type="button" aria-controls="app-navigation" aria-expanded="false" data-navigation-toggle>{icon("menu")}<span>Menu</span></button>
      <div class="header-copy">
        <div class="breadcrumb"><span>Blockinator</span><i>›</i><b>{esc(title)}</b></div>
        <h1>{esc(title)}</h1>
        <p>{esc(page_descriptions.get(active, ""))}</p>
      </div>
      <div class="header-tools">
        <a class="protection-chip {"active" if global_on else "paused"}" href="/">
          <span class="protection-icon">{icon("shield")}</span>
          <span><small>{esc(status_label)}</small><b>{esc(status_detail)}</b></span>
        </a>
        {header_action}
        <div class="user-chip"><span class="avatar">{user_initial}</span><span><b>{username}</b><small>Administrator</small></span></div>
        {logout}
      </div>
    </header>
    <div class="content-wrap">
      {flash}
      {body}
    </div>
  </main>
</div>
<script src="/static/app.js"></script>
</body>
</html>""")

def api_key_ok(raw: str | None):
    info = auth.verify_api_key(raw)
    if not info:
        raise HTTPException(status_code=401, detail="invalid API key")
    return info

def import_list(
    list_id: int,
    text: str,
    fmt: str,
    reload_policy: bool = True,
):
    with db.connect() as con:
        row = con.execute(
            "SELECT list_type FROM blocklists WHERE id=?",
            (list_id,),
        ).fetchone()
    list_type = str(row["list_type"] or "block") if row else "block"
    if list_type not in {"block", "whitelist"}:
        list_type = "block"
    parsed = parse_blocklist(text, fmt, list_type)
    with db.connect() as con:
        con.execute("BEGIN IMMEDIATE")
        db.replace_list_domains(con, list_id, parsed.domains)
        con.execute(
            """
            UPDATE blocklists
            SET entry_count=?,
                last_updated=CURRENT_TIMESTAMP,
                last_refresh_attempt=CURRENT_TIMESTAMP,
                last_error=NULL,source_hash=NULL,source_etag=NULL,source_last_modified=NULL
            WHERE id=?
            """,
            (len(parsed.domains), list_id),
        )
        con.execute("COMMIT")
    if reload_policy:
        engine.reload_lists()
    return len(parsed.domains), parsed.ignored

@app.get("/healthz")
def healthz():
    return {"status": "ok", "version": APP_VERSION}

@app.get("/readyz")
def readyz():
    ready = engine.generation > 0 and engine.last_reload_error is None
    return JSONResponse({"status": "ready" if ready else "degraded"}, status_code=200 if ready else 503)

@app.get("/api/v1/runtime")
@console_read
def runtime_status(request: Request):
    require_session(request)
    return JSONResponse({"policy_generation": engine.generation,
                         "policy_reload_error": (
                             "Policy reload failed; see the server log" if engine.last_reload_error else None
                         ),
                         "logger": engine.logger.status(),
                         "refresher": refresher.status(),
                         "ptr": engine.ptr_status(),
                         "updates": update_checker.status().as_dict()}, headers={"Cache-Control": "no-store"})

@app.get("/api/v1/ping")
def ping(x_api_key: str | None = Header(default=None)):
    api_key_ok(x_api_key)
    return {"status": "ok", "service": "blockinator", "version": APP_VERSION}

@app.post("/api/v1/decision")
def decision(
    payload: DecisionRequest,
    request: Request,
    x_api_key: str | None = Header(default=None),
):
    api_key_ok(x_api_key)
    policy_scheme = request.url.scheme.lower()
    d, log_row = engine.decide_with_log_row(
        payload.model_dump(by_alias=True),
        policy_scheme=policy_scheme if policy_scheme in {"http", "https"} else None,
    )
    request.state.policy_log_row = log_row
    return {
        "block": d.block,
        "reason": d.reason,
        "matched_scope": d.matched_scope,
        "matched_list": d.matched_list,
        "matched_list_type": d.matched_list_type,
        "matched_domain": d.matched_domain,
        "response_mode": d.response_mode,
    }

@app.get("/login", response_class=HTMLResponse)
@console_read
def login_page(request: Request):
    if session_for(request):
        return RedirectResponse("/", status_code=303)
    error = request.query_params.get("error", "")
    ui_theme = application_theme()
    theme_color = "#f4f7fb" if ui_theme == "light" else "#071018"
    return HTMLResponse(f"""<!doctype html><html data-theme="{ui_theme}" data-theme-preference="{ui_theme}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="theme-color" content="{theme_color}"><title>Sign in · Blockinator</title><link rel="icon" href="/static/blockinator-mark.svg"><script src="/static/theme.js?v={APP_VERSION}"></script><link rel="stylesheet" href="/static/style.css"><link rel="stylesheet" href="/static/interface.css"></head>
<body class="login-body"><section class="login-visual"><div class="login-shade"></div><div class="login-copy"><img src="/static/blockinator-mark.svg" alt=""><p>DNS POLICY CONTROL</p><h1>Bad traffic<br>stops here.</h1><span>Block · Filter · Protect</span></div></section>
<section class="login-panel"><form method="post" action="/login" class="login-card"><div class="mini-brand"><img src="/static/blockinator-mark.svg" alt=""><b>Blockinator</b></div><h2>Welcome back</h2><p>Sign in to manage DNS policy, endpoints, block lists and access keys.</p>
{"<div class='flash bad'>" + esc(error) + "</div>" if error else ""}
<label>Username<input name="username" autocomplete="username" required autofocus></label>
<label>Password<input type="password" name="password" autocomplete="current-password" required></label>
<button class="primary-button wide" type="submit">Sign in</button><small>Blockinator v{APP_VERSION}</small></form></section></body></html>""")

@app.post("/login")
@blocking_action
def login(request: Request, username: str = Form(...), password: str = Form(...)):
    login_limiter.check(request.client.host if request.client else "unknown")
    result = auth.authenticate(username[:255], password[:4096])
    if not result:
        return redirect("/login", error="Invalid username or password")
    user_id, canonical = result
    s = auth.create_session(user_id, canonical)
    response = RedirectResponse("/", status_code=303)
    set_session_cookie(response, request, s)
    return response

@app.post("/logout")
@admin_action(require_session)
def logout(request: Request):
    s, _ = require_post_session(request)
    auth.delete_session(request.cookies.get(SESSION_COOKIE))
    response = RedirectResponse("/login", status_code=303)
    response.delete_cookie(SESSION_COOKIE, path="/")
    return response

@app.get("/", response_class=HTMLResponse)
@console_read
def dashboard(request: Request):
    s = require_session(request)
    snapshot = engine.snapshot
    with db.connect() as con:
        query_totals = retained_totals(con)
        query_totals["blocked"] = query_totals["blocks"]
        recent = con.execute(
            """
            SELECT
              id,ts,server_id,client_ip,client_name,qname,qtype,protocol,client_port,blocked,reason,
              matched_scope,matched_list,matched_list_type,policy_scheme,
              response_time_ms
            FROM query_log
            ORDER BY id DESC
            LIMIT 8
            """
        ).fetchall()
    totals = {
        "queries": int(query_totals["queries"] or 0),
        "blocked": int(query_totals["blocked"] or 0),
        "entries": snapshot.unique_domain_count,
        "block_entries": snapshot.block_domain_count,
        "whitelist_entries": snapshot.whitelist_domain_count,
        "networks": snapshot.network_scope_count,
        "clients": snapshot.client_scope_count,
        "hostnames": snapshot.hostname_scope_count,
    }
    global_on = snapshot.global_blocking
    recent_client_names = log_client_names(recent)
    display_timezone = system_default_timezone()
    rows = "".join(
        f'<tr><td class="query-domain"><b>{esc(r["qname"])}</b><small>{esc(r["qtype"])}</small></td>'
        f'<td>{client_identity_html(r["client_ip"], recent_client_names)}</td>'
        f'<td>{decision_pill_html(r)}<small class="query-match">{esc(decision_match_text(r))}</small></td>'
        f'<td class="query-response">{esc(response_time_text(r["response_time_ms"]))}</td>'
        f'<td>{esc(format_timestamp_for_timezone(r["ts"], display_timezone))}'
        f'{query_details_html(r, format_timestamp_for_timezone(r["ts"], display_timezone))}</td></tr>'
        for r in recent
    ) or '<tr><td colspan="5" class="empty">No DNS decisions recorded yet.</td></tr>'
    body = f'''
    {dashboard_alerts_html()}
    <section class="hero-card"><img src="/static/blockinator-network.svg" alt="" width="1200" height="560" fetchpriority="high"><div class="hero-overlay"><p>BLOCK · FILTER · PROTECT</p><h2>Your network. Your policy.</h2><span>Centralized DNS policy control with client-aware filtering.</span></div></section>
    <div class="stat-grid">
      <article class="stat"><span>Queries</span><strong>{totals["queries"]:,}</strong><small>Recorded decisions</small></article>
      <article class="stat"><span>Blocked</span><strong>{totals["blocked"]:,}</strong><small>Rejected requests</small></article>
      <article class="stat"><span>Policy domains</span><strong>{totals["entries"]:,}</strong><small>{totals["block_entries"]:,} block · {totals["whitelist_entries"]:,} whitelist</small></article>
      <article class="stat"><span>Policy targets</span><strong>{totals["clients"] + totals["networks"] + totals["hostnames"]:,}</strong><small>{totals["networks"]} networks · {totals["clients"]} endpoints · {totals["hostnames"]} hostnames</small></article>
    </div>
    <section class="panel status-panel"><div><span class="big-dot {"green" if global_on else "amber"}"></span><div><h3>Global blocking is {"active" if global_on else "paused"}</h3><p>{"Policy decisions are enforced." if global_on else "All requests are currently allowed."}</p></div></div>
      <form method="post" action="/admin/global-toggle"><input type="hidden" name="csrf_token" value="{esc(s.csrf_token)}"><input type="hidden" name="enabled" value="{"0" if global_on else "1"}"><button class="{"danger-button" if global_on else "primary-button"}">{"Pause blocking" if global_on else "Resume blocking"}</button></form>
    </section>
    <section class="panel"><div class="panel-head"><div><h3>Recent DNS activity</h3><p>Latest policy decisions from connected resolvers · times shown in {esc(display_timezone)}.</p></div><a class="text-link" href="/queries">View all →</a></div>
      <div class="table-wrap"><table class="query-table"><thead><tr><th>Domain / type</th><th>Client</th><th>Decision / reason</th><th>Response time</th><th>Time / details</th></tr></thead><tbody>{rows}</tbody></table></div>
    </section>'''
    return page(request, "Dashboard", "dashboard", body, s)

@app.get("/statistics", response_class=HTMLResponse)
@console_read
def statistics_page(request: Request):
    s = require_session(request)
    display_timezone = system_default_timezone()
    snapshot = statistics_cache.snapshot(
        minutes=60,
        timezone_name=display_timezone,
    )
    totals = snapshot["totals"]
    average_response = response_time_text(
        totals["average_response_time_ms"]
    )
    body = f"""
    <section class="statistics-page" data-statistics-dashboard data-window="60">
      <div class="statistics-live-strip">
        <div class="statistics-live-state">
          <span class="statistics-live-dot"></span>
          <span><b>Live statistics</b><small>Refreshes every 5 seconds</small></span>
        </div>
        <div class="statistics-updated" data-statistics-updated>Connecting to live data…</div>
      </div>

      <div class="stat-grid statistics-summary-grid">
        <article class="stat statistics-summary-card">
          <span>Total queries</span>
          <strong data-statistics-total="queries">{int(totals["queries"]):,}</strong>
          <small>Queries retained in the log</small>
        </article>
        <article class="stat statistics-summary-card">
          <span>Total blocks</span>
          <strong data-statistics-total="blocks">{int(totals["blocks"]):,}</strong>
          <small>Blocked queries retained in the log</small>
        </article>
        <article class="stat statistics-summary-card">
          <span>Average response time</span>
          <strong data-statistics-total="response">{esc(average_response)}</strong>
          <small>Measured policy API responses</small>
        </article>
      </div>

      <section class="panel statistics-chart-panel">
        <div class="panel-head statistics-chart-head">
          <div>
            <div class="panel-kicker">Live traffic</div>
            <h3>DNS query activity</h3>
            <p>Queries, blocked requests, and average policy response time per interval · times shown in {esc(display_timezone)}.</p>
          </div>
          <div class="statistics-window-picker" role="group" aria-label="Statistics time range">
            <button type="button" data-statistics-window="15">15m</button>
            <button type="button" class="active" data-statistics-window="60">1h</button>
            <button type="button" data-statistics-window="360">6h</button>
            <button type="button" data-statistics-window="1440">24h</button>
          </div>
        </div>

        <div class="statistics-chart-meta">
          <div class="statistics-legend">
            <span><i class="statistics-legend-swatch queries"></i>Queries</span>
            <span><i class="statistics-legend-swatch blocks"></i>Blocks</span>
            <span><i class="statistics-legend-swatch response"></i>Average response time</span>
          </div>
          <span data-statistics-bucket>1 minute intervals</span>
        </div>

        <div class="statistics-chart-shell">
          <svg
            class="statistics-chart"
            data-statistics-chart
            viewBox="0 0 1000 340"
            preserveAspectRatio="none"
            role="img"
            aria-label="Live DNS queries, blocks, and average response time statistics"
          ></svg>
          <div class="statistics-chart-empty" data-statistics-empty hidden>
            No query activity in this time range.
          </div>
        </div>
      </section>
    </section>
    """
    return page(request, "Statistics", "statistics", body, s)


@app.get("/api/v1/statistics")
@console_read
def statistics_api(
    request: Request,
    minutes: int = 60,
):
    require_session(request)
    return statistics_cache.snapshot(
        minutes=minutes,
        timezone_name=system_default_timezone(),
    )


@app.post("/admin/global-toggle")
@admin_action(require_session)
def global_toggle(request: Request):
    _, form = require_post_session(request)
    current = db.get_setting("global_blocking", "1") == "1"
    enabled = desired_enabled(form, current)
    db.set_setting("global_blocking", "1" if enabled else "0")
    engine.reload_settings()
    return redirect("/", notice="Global blocking resumed" if enabled else "Global blocking paused")

@app.get("/lists", response_class=HTMLResponse)
@console_read
def lists_page(request: Request):
    return _managed_lists_page(request, "block")


@app.get("/whitelists", response_class=HTMLResponse)
@console_read
def whitelists_page(request: Request):
    return _managed_lists_page(request, "whitelist")


def _managed_lists_page(request: Request, list_type: str):
    s = require_session(request)
    is_whitelist = list_type == "whitelist"
    base_path = "/whitelists" if is_whitelist else "/lists"
    active_key = "whitelists" if is_whitelist else "lists"
    singular_label = "whitelist" if is_whitelist else "block list"
    plural_label = "whitelists" if is_whitelist else "block lists"
    display_timezone = system_default_timezone()
    with db.connect() as con:
        rows = con.execute(
            "SELECT * FROM blocklists WHERE list_type=? ORDER BY name COLLATE NOCASE",
            (list_type,),
        ).fetchall()
        scopes = con.execute("SELECT * FROM scopes ORDER BY kind,name COLLATE NOCASE").fetchall()
        membership_rows = con.execute(
            "SELECT blocklist_id,scope_id FROM scope_blocklists"
        ).fetchall()
        network_target_rows = con.execute(
            "SELECT scope_id,family,target FROM scope_network_targets"
        ).fetchall()

    memberships: dict[int, set[int]] = {}
    for membership in membership_rows:
        memberships.setdefault(int(membership["blocklist_id"]), set()).add(int(membership["scope_id"]))

    network_targets: dict[int, dict[int, str]] = {}
    for row in network_target_rows:
        network_targets.setdefault(int(row["scope_id"]), {})[int(row["family"])] = str(row["target"])

    client_names = {
        str(scope["target"]): engine.known_client_name(str(scope["target"]))
        for scope in scopes
        if scope["kind"] == "client"
    }
    networks = [scope for scope in scopes if scope["kind"] == "network"]
    clients = [scope for scope in scopes if scope["kind"] == "client"]
    hostnames = [scope for scope in scopes if scope["kind"] == "hostname"]

    def scope_option(scope, selected: set[int], disabled: bool = False) -> str:
        checked = " checked" if int(scope["id"]) in selected else ""
        disabled_attr = " disabled" if disabled else ""
        disabled_class = " global-disabled" if disabled else ""
        if scope["kind"] == "client":
            target_html = client_identity_html(scope["target"], client_names)
            kind_label = "Endpoint"
        elif scope["kind"] == "hostname":
            target_html = f'<span class="scope-target mono">{esc(scope["target"])}</span>'
            kind_label = "Hostname"
        else:
            ipv4, ipv6 = _scope_network_values(scope, network_targets)
            target_html = _network_target_html(ipv4, ipv6)
            kind_label = "Network"
        return (
            f'<label class="scope-option{disabled_class}">'
            f'<input type="checkbox" name="scope_id" value="{int(scope["id"])}"{checked}{disabled_attr}>'
            f'<span class="scope-option-copy"><span class="scope-option-title">'
            f'<b>{esc(scope["name"])}</b><small>{kind_label}</small></span>{target_html}</span>'
            f'</label>'
        )

    def scope_editor(selected: set[int], global_disabled: bool = False) -> str:
        if not scopes:
            return (
                '<div class="scope-empty">No policy targets exist yet. '
                '<a href="/scopes#add-scope">Create one first →</a></div>'
            )
        network_html = "".join(
            scope_option(scope, selected, global_disabled) for scope in networks
        )
        client_html = "".join(
            scope_option(scope, selected, global_disabled) for scope in clients
        )
        hostname_html = "".join(
            scope_option(scope, selected, global_disabled) for scope in hostnames
        )
        disabled_class = " is-global-disabled" if global_disabled else ""
        return (
            f'<div class="scope-assignment-grid{disabled_class}" data-scope-assignments>'
            '<section class="scope-group"><div class="scope-group-head"><b>Networks</b>'
            f'<span>{len(networks)}</span></div>'
            f'{network_html or "<p class=\"scope-empty-inline\">No network scopes.</p>"}</section>'
            '<section class="scope-group"><div class="scope-group-head"><b>Endpoints</b>'
            f'<span>{len(clients)}</span></div>'
            f'{client_html or "<p class=\"scope-empty-inline\">No endpoint scopes.</p>"}</section>'
            '<section class="scope-group"><div class="scope-group-head"><b>Hostnames</b>'
            f'<span>{len(hostnames)}</span></div>'
            f'{hostname_html or "<p class=\"scope-empty-inline\">No hostname scopes.</p>"}</section>'
            '</div>'
        )

    cards = ""
    for r in rows:
        selected = memberships.get(int(r["id"]), set())
        assignment_text = (
            f'Global + {len(selected)} scoped assignment{"s" if len(selected) != 1 else ""}'
            if r["use_globally"] and selected
            else "Global"
            if r["use_globally"]
            else f'{len(selected)} scoped assignment{"s" if len(selected) != 1 else ""}'
            if selected
            else "No assignments"
        )
        error_html = (
            f'<div class="list-warning">Last refresh error: {esc(r["last_error"])}</div>'
            if r["last_error"] else ""
        )
        source_label = r["source_url"] or (
            "Uploaded list" if r["source_type"] == "upload" else "Manual list"
        )
        if r["source_type"] == "url":
            refresh_summary = f'Auto-refresh every {int(r["refresh_minutes"]):,} minute{"s" if int(r["refresh_minutes"]) != 1 else ""}'
            refresh_detail = (
                f'Last attempt {format_timestamp_for_timezone(r["last_refresh_attempt"], display_timezone)}'
                if r["last_refresh_attempt"]
                else "Waiting for first scheduled refresh"
            )
        else:
            refresh_summary = "No automatic refresh"
            refresh_detail = "Only URL-backed lists refresh automatically"
        list_schedule_summary = schedule_summary(r)
        manual_manage_link = (
            f'<a class="small-button domain-manage-link" href="{base_path}/{int(r["id"])}/domains">'
            'Manage domains</a>'
            if r["source_type"] == "manual"
            else ""
        )

        cards += f'''<article class="list-card editable-list-card" id="list-{int(r["id"])}">
          <div class="list-card-summary">
            <div class="list-card-top">
              <div class="list-title-block"><h3>{esc(r["name"])}</h3><p>{esc(source_label)}</p></div>
              <span class="pill {"green" if r["enabled"] else "gray"}">{"Enabled" if r["enabled"] else "Disabled"}</span>
            </div>
            <div class="list-meta">
              <span><b>{int(r["entry_count"]):,}</b> entries</span>
              <span>{esc(r["format"])}</span>
              <span>{esc(assignment_text)}</span>
              <span class="schedule-meta {"scheduled" if r["schedule_enabled"] else ""}">{esc(list_schedule_summary)}</span>
              <span class="refresh-meta {"scheduled" if r["source_type"] == "url" else ""}" title="{esc(refresh_detail)}">{esc(refresh_summary)}</span>
              <span>Updated {esc(format_timestamp_for_timezone(r["last_updated"], display_timezone) or "Never")}</span>
            </div>
            {error_html}
            <div class="actions list-card-actions">
              <form method="post" action="/admin/lists/{int(r["id"])}/toggle">
                <input type="hidden" name="csrf_token" value="{esc(s.csrf_token)}">
                <input type="hidden" name="enabled" value="{"0" if r["enabled"] else "1"}">
                <button class="small-button">{"Disable" if r["enabled"] else "Enable"}</button>
              </form>
              <a class="small-button edit-link" href="{base_path}/{int(r["id"])}/edit">Edit</a>
              {manual_manage_link}
              <form method="post" action="/admin/lists/{int(r["id"])}/delete" onsubmit="return confirm('Delete this {singular_label} and its scope assignments?')">
                <input type="hidden" name="csrf_token" value="{esc(s.csrf_token)}">
                <button class="small-button danger">Delete</button>
              </form>
            </div>
          </div>
        </article>'''

    if not cards:
        cards = f'<div class="empty-card">No {plural_label} yet. Import one to start building policy.</div>'

    new_schedule_fields = schedule_fields_html(default_timezone=system_default_timezone())
    body = f'''<div class="split-grid blocklist-layout">
      <section class="panel">
        <div class="panel-head"><div><div class="panel-kicker">Policy sources</div><h3>Managed {plural_label}</h3><p>Open a {singular_label} to edit its settings, contents, schedule, and policy-target assignments on a dedicated page.</p></div><span class="result-count">{len(rows)} lists</span></div>
        <div class="blocklist-list">{cards}</div>
      </section>
      <section class="panel action-panel" id="add-list">
        <div class="panel-kicker">New source</div><h3>Add {singular_label}</h3>
        <p class="panel-help">Import from a URL, upload a file, or paste rules directly. URL sources refresh automatically on their own per-list interval.</p>
        <p class="panel-help">Paste or upload up to {MAX_BYTES // (1024 * 1024):,} MiB. Forms support up to {MAX_FORM_FIELDS:,} fields, including selected assignments.</p>
        <form method="post" action="/admin/lists" enctype="multipart/form-data" class="form-grid">
          <input type="hidden" name="csrf_token" value="{esc(s.csrf_token)}">
          <input type="hidden" name="list_type" value="{list_type}">
          <label>Name<input name="name" required></label>
          <label>Format<select name="format"><option>auto</option><option>hosts</option><option>adblock</option><option>domains</option></select></label>
          <label class="full">Source URL (optional)<input name="source_url" placeholder="https://example.com/list.txt"></label>
          <label>Automatic refresh interval (minutes)<input type="number" name="refresh_minutes" min="1" max="10080" value="1440"></label>
          <label class="check"><input type="checkbox" name="global_list" value="1" data-global-toggle checked> Apply globally</label>
          <div class="form-section full schedule-section">
            <div class="form-section-head"><div><b>Enforcement schedule</b><p>Optional. Configure recurring days and times for this list.</p></div></div>
            {new_schedule_fields}
          </div>
          <label class="full">Upload file (optional)<input type="file" name="file"></label>
          <label class="full">Paste domains / hosts / adblock rules<textarea name="text" rows="7"></textarea></label>
          <div class="form-section full">
            <div class="form-section-head"><div><b>Initial scope assignments</b><p>Optional when the list is global; useful for scoped-only lists.</p></div></div>
            {scope_editor(set(), True)}
          </div>
          <button class="primary-button full" type="submit">{"Import whitelist" if is_whitelist else "Import block list"}</button>
        </form>
      </section>
    </div>'''
    return page(
        request,
        "Whitelists" if is_whitelist else "Block Lists",
        active_key,
        body,
        s,
    )



def _list_base_path(row) -> str:
    return "/whitelists" if str(row["list_type"] or "block") == "whitelist" else "/lists"


def _list_label(row) -> str:
    return "whitelist" if str(row["list_type"] or "block") == "whitelist" else "block list"


@app.get("/lists/{list_id}/edit", response_class=HTMLResponse)
@app.get("/whitelists/{list_id}/edit", response_class=HTMLResponse)
@console_read
def managed_list_edit_page(list_id: int, request: Request):
    s = require_session(request)

    with db.connect() as con:
        blocklist = con.execute(
            "SELECT * FROM blocklists WHERE id=?",
            (list_id,),
        ).fetchone()
        if not blocklist:
            return redirect("/lists", error="List not found")

        # Render links from the stored row id, never the raw request value.
        list_id = int(blocklist["id"])
        base_path = _list_base_path(blocklist)
        requested_path = request.url.path
        if requested_path.startswith("/whitelists/") and base_path != "/whitelists":
            return redirect(f"{base_path}/{list_id}/edit")
        if requested_path.startswith("/lists/") and base_path != "/lists":
            return redirect(f"{base_path}/{list_id}/edit")

        scopes = con.execute(
            "SELECT * FROM scopes ORDER BY kind,name COLLATE NOCASE"
        ).fetchall()
        membership_rows = con.execute(
            "SELECT scope_id FROM scope_blocklists WHERE blocklist_id=?",
            (list_id,),
        ).fetchall()
        network_target_rows = con.execute(
            "SELECT scope_id,family,target FROM scope_network_targets"
        ).fetchall()
        preview_rows = con.execute(
            """
            SELECT domain
            FROM block_entries
            WHERE blocklist_id=?
            ORDER BY domain
            LIMIT 10
            """,
            (list_id,),
        ).fetchall()

    list_label = _list_label(blocklist)
    page_title = "Whitelist" if list_label == "whitelist" else "Block List"
    active_key = "whitelists" if list_label == "whitelist" else "lists"
    selected = {int(row["scope_id"]) for row in membership_rows}

    network_targets: dict[int, dict[int, str]] = {}
    for row in network_target_rows:
        network_targets.setdefault(int(row["scope_id"]), {})[
            int(row["family"])
        ] = str(row["target"])

    client_names = {
        str(scope["target"]): engine.known_client_name(str(scope["target"]))
        for scope in scopes
        if scope["kind"] == "client"
    }
    networks = [scope for scope in scopes if scope["kind"] == "network"]
    clients = [scope for scope in scopes if scope["kind"] == "client"]
    hostnames = [scope for scope in scopes if scope["kind"] == "hostname"]

    def scope_option(scope, disabled: bool = False) -> str:
        checked = " checked" if int(scope["id"]) in selected else ""
        disabled_attr = " disabled" if disabled else ""
        disabled_class = " global-disabled" if disabled else ""
        if scope["kind"] == "client":
            target_html = client_identity_html(scope["target"], client_names)
            kind_label = "Endpoint"
        elif scope["kind"] == "hostname":
            target_html = (
                f'<span class="scope-target mono">{esc(scope["target"])}</span>'
            )
            kind_label = "Hostname"
        else:
            ipv4, ipv6 = _scope_network_values(scope, network_targets)
            target_html = _network_target_html(ipv4, ipv6)
            kind_label = "Network"
        return (
            f'<label class="scope-option{disabled_class}">'
            f'<input type="checkbox" name="scope_id" value="{int(scope["id"])}"'
            f'{checked}{disabled_attr}>'
            f'<span class="scope-option-copy"><span class="scope-option-title">'
            f'<b>{esc(scope["name"])}</b><small>{kind_label}</small></span>'
            f'{target_html}</span></label>'
        )

    def scope_group(label: str, items, disabled: bool) -> str:
        options = "".join(scope_option(scope, disabled) for scope in items)
        return (
            '<section class="scope-group">'
            f'<div class="scope-group-head"><b>{esc(label)}</b>'
            f'<span>{len(items)}</span></div>'
            f'{options or "<p class=\"scope-empty-inline\">No matching policy targets.</p>"}'
            '</section>'
        )

    global_list = bool(blocklist["use_globally"])
    disabled_class = " is-global-disabled" if global_list else ""
    if scopes:
        scope_editor_html = (
            f'<div class="scope-assignment-grid{disabled_class}" data-scope-assignments>'
            f'{scope_group("Networks", networks, global_list)}'
            f'{scope_group("Endpoints", clients, global_list)}'
            f'{scope_group("Hostnames", hostnames, global_list)}'
            '</div>'
        )
    else:
        scope_editor_html = (
            '<div class="scope-empty">No policy targets exist yet. '
            '<a href="/scopes#add-scope">Create one first →</a></div>'
        )

    format_options = "".join(
        f'<option value="{fmt}"'
        f'{" selected" if blocklist["format"] == fmt else ""}>{fmt}</option>'
        for fmt in ("auto", "hosts", "adblock", "domains")
    )
    list_schedule_fields = schedule_fields_html(blocklist)
    source_label = blocklist["source_url"] or (
        "Uploaded list"
        if blocklist["source_type"] == "upload"
        else "Manual list"
    )
    assignment_text = (
        "Global"
        if global_list
        else f'{len(selected)} scoped assignment{"s" if len(selected) != 1 else ""}'
        if selected
        else "No assignments"
    )
    manual_manage_link = (
        f'<a class="small-button" href="{base_path}/{list_id}/domains">'
        'Manage domains</a>'
        if blocklist["source_type"] == "manual"
        else ""
    )

    refresh_minutes = int(blocklist["refresh_minutes"])
    if refresh_minutes % 1440 == 0:
        refresh_label = (
            f'{refresh_minutes // 1440} day'
            f'{"s" if refresh_minutes // 1440 != 1 else ""}'
        )
    elif refresh_minutes % 60 == 0:
        refresh_label = (
            f'{refresh_minutes // 60} hour'
            f'{"s" if refresh_minutes // 60 != 1 else ""}'
        )
    else:
        refresh_label = (
            f'{refresh_minutes} minute'
            f'{"s" if refresh_minutes != 1 else ""}'
        )

    source_type_label = {
        "url": "Remote URL",
        "upload": "Uploaded file",
        "manual": "Manual list",
    }.get(str(blocklist["source_type"]), str(blocklist["source_type"]).title())

    preview_lines = [str(row["domain"]) for row in preview_rows]
    preview_text = "\n".join(preview_lines) if preview_lines else "No entries to preview."
    last_updated = format_timestamp_for_timezone(blocklist["last_updated"], system_default_timezone()) or "Never"
    list_state_label = "Enabled" if blocklist["enabled"] else "Disabled"
    scope_state_label = "Global" if global_list else "Scoped"
    schedule_state_label = "Scheduled" if blocklist["schedule_enabled"] else "Always active"
    list_kind_icon = "✓" if list_label == "whitelist" else "⊘"

    body = f"""<div class="managed-list-edit-page">
      <div class="list-edit-breadcrumb">
        <a href="{base_path}">{"Whitelists" if list_label == "whitelist" else "Block Lists"}</a>
        <span>›</span>
        <b>Edit</b>
      </div>

      <section class="list-edit-hero">
        <div class="list-edit-hero-main">
          <span class="list-edit-type-icon {"whitelist" if list_label == "whitelist" else "blocklist"}">{list_kind_icon}</span>
          <div>
            <div class="panel-kicker">Edit {esc(list_label)}</div>
            <h2>{esc(blocklist["name"])}</h2>
            <p>Configure the source, policy targeting, schedule, and update behavior for this {esc(list_label)}.</p>
          </div>
        </div>
        <div class="list-edit-hero-actions">
          <a class="small-button" href="{base_path}#list-{list_id}">← Back to Lists</a>
          <form method="post" action="/admin/lists/{list_id}/delete"
                onsubmit="return confirm('Delete this {list_label}? This cannot be undone.')">
            <input type="hidden" name="csrf_token" value="{esc(s.csrf_token)}">
            <button class="danger-button" type="submit">Delete List</button>
          </form>
        </div>
      </section>

      <nav class="list-edit-section-nav" aria-label="{esc(page_title)} editor sections">
        <a class="active" href="#general">General</a>
        <a href="#policy-targeting">Policy &amp; Targeting</a>
        <a href="#schedule">Schedule</a>
        <a href="#import-update">Import &amp; Update</a>
        <a href="#preview">Preview</a>
      </nav>

      <section class="list-edit-status-grid" aria-label="List summary">
        <article>
          <span class="list-edit-status-icon">▤</span>
          <div><b>{int(blocklist["entry_count"]):,}</b><small>Entries</small><em>Updated {esc(last_updated)}</em></div>
        </article>
        <article>
          <span class="list-edit-status-icon state">✓</span>
          <div><b>{esc(list_state_label)}</b><small>Status</small><em>{"List is active and enforced" if blocklist["enabled"] else "List is currently disabled"}</em></div>
        </article>
        <article>
          <span class="list-edit-status-icon scope">◎</span>
          <div><b>{esc(scope_state_label)}</b><small>Scope</small><em>{esc(assignment_text)}</em></div>
        </article>
        <article>
          <span class="list-edit-status-icon refresh">↻</span>
          <div><b>{esc(refresh_label)}</b><small>Refresh interval</small><em>{esc(source_type_label)}</em></div>
        </article>
      </section>

      <form method="post" action="/admin/lists/{list_id}/edit"
            enctype="multipart/form-data" class="list-edit-workspace" id="list-edit-form">
        <input type="hidden" name="csrf_token" value="{esc(s.csrf_token)}">
        <!-- First submit button is the implicit (Enter key) default: keep it Save, not Refresh. -->
        <button class="sr-only" type="submit" name="action" value="save" tabindex="-1" aria-hidden="true">Save Changes</button>

        <section class="list-edit-card" id="general">
          <div class="list-edit-card-head">
            <span>▤</span>
            <div><h3>List Details</h3><p>Basic information about this {esc(list_label)}.</p></div>
          </div>
          <div class="list-edit-fields">
            <label class="full">Name
              <input name="name" value="{esc(blocklist["name"])}" required>
            </label>
            <label>List Format
              <select name="format">{format_options}</select>
            </label>
            <label>Source Type
              <input value="{esc(source_type_label)}" disabled>
            </label>
          </div>
        </section>

        <section class="list-edit-card" id="source-configuration">
          <div class="list-edit-card-head">
            <span>↗</span>
            <div><h3>Source Configuration</h3><p>Configure where and how this list is obtained.</p></div>
          </div>
          <div class="list-edit-fields">
            <label class="full">Source URL
              <input name="source_url" value="{esc(blocklist["source_url"] or "")}"
                     placeholder="https://example.com/list.txt">
              <small>Leave blank for manual or uploaded lists.</small>
            </label>
            <label>Refresh Interval
              <input type="number" name="refresh_minutes" min="1" max="10080"
                     value="{refresh_minutes}">
              <small>Minutes between automatic URL refreshes.</small>
            </label>
            <label class="list-edit-toggle-field">
              <span>List State</span>
              <span class="list-edit-toggle-row">
                <input type="checkbox" name="enabled" value="1"{" checked" if blocklist["enabled"] else ""}>
                <span><b>Enabled</b><small>Download updates and enforce this list.</small></span>
              </span>
            </label>
            <button class="small-button list-edit-refresh-button" type="submit" name="action" value="refresh">
              Save &amp; refresh URL
            </button>
          </div>
        </section>

        <section class="list-edit-card" id="policy-targeting">
          <div class="list-edit-card-head">
            <span>◎</span>
            <div><h3>Policy &amp; Targeting</h3><p>Control where this list is applied.</p></div>
          </div>
          <div class="list-edit-policy-mode">
            <label class="list-edit-choice">
              <input type="checkbox" name="global_list" value="1" data-global-toggle{" checked" if global_list else ""}>
              <span><b>Apply globally</b><small>Apply to every network, endpoint, and hostname.</small></span>
            </label>
            <div class="list-edit-targeting-summary">
              <span class="list-edit-status-icon scope">◎</span>
              <div><b>{esc(assignment_text)}</b><small>{"Global policy" if global_list else "Selected policy targets"}</small></div>
            </div>
          </div>
          <div class="list-edit-scope-wrap">
            <div class="list-edit-subhead">
              <div><b>Selected policy targets</b><p>Used when global application is disabled.</p></div>
              <span>{len(selected)} selected</span>
            </div>
            {scope_editor_html}
          </div>
        </section>

        <section class="list-edit-card" id="schedule">
          <div class="list-edit-card-head">
            <span>◷</span>
            <div><h3>Schedule</h3><p>Limit when this list is enforced.</p></div>
          </div>
          <div class="list-edit-schedule-summary">
            <span class="list-edit-status-icon schedule">◷</span>
            <div><b>{esc(schedule_state_label)}</b><small>{esc(schedule_summary(blocklist))}</small></div>
          </div>
          <div class="list-edit-schedule-controls">
            {list_schedule_fields}
          </div>
        </section>

        <section class="list-edit-card" id="import-update">
          <div class="list-edit-card-head">
            <span>⇧</span>
            <div><h3>Import &amp; Update</h3><p>Manually replace this list's contents.</p></div>
          </div>
          <div class="list-edit-import-grid">
            <label class="list-edit-file-drop">
              <span class="list-edit-file-icon">⇧</span>
              <b>Choose a replacement file</b>
              <small>Plain text, hosts, domain, or supported Adblock formats.</small>
              <input type="file" name="replacement_file">
            </label>
            <label class="list-edit-paste">Paste replacement rules
              <textarea name="replacement_text" rows="9"
                        placeholder="One domain per line, hosts format, or supported Adblock domain rules"></textarea>
            </label>
          </div>
        </section>

        <section class="list-edit-card" id="preview">
          <div class="list-edit-card-head">
            <span>◉</span>
            <div><h3>List Preview</h3><p>Preview the first entries currently stored for this list.</p></div>
          </div>
          <pre class="list-edit-preview"><code>{esc(preview_text)}</code></pre>
          <div class="list-edit-preview-foot">
            <span>Showing {len(preview_lines)} of {int(blocklist["entry_count"]):,} entr{"y" if int(blocklist["entry_count"]) == 1 else "ies"}</span>
            {manual_manage_link}
          </div>
        </section>

        <p class="panel-help">Replacement content limit: {MAX_BYTES // (1024 * 1024):,} MiB. Assignment and other form fields: {MAX_FORM_FIELDS:,} maximum.</p>
        <div class="list-edit-savebar">
          <div>
            <b>Ready to apply changes?</b>
            <small>Settings and targeting changes take effect after the policy engine reloads.</small>
          </div>
          <div class="actions">
            <a class="small-button" href="{base_path}#list-{list_id}">Cancel</a>
            <button class="primary-button" type="submit" name="action" value="save">Save Changes</button>
          </div>
        </div>
      </form>
    </div>"""
    return page(
        request,
        f"Edit {page_title} · {blocklist['name']}",
        active_key,
        body,
        s,
    )


def _get_manual_blocklist(list_id: int):
    with db.connect() as con:
        row = con.execute("SELECT * FROM blocklists WHERE id=?", (list_id,)).fetchone()
    if not row:
        return None, "List not found"
    if row["source_type"] != "manual":
        return row, "Only manual lists can be edited one domain at a time"
    return row, None


def _refresh_manual_list_count(con, list_id: int) -> int:
    count = int(
        con.execute(
            "SELECT COUNT(*) AS c FROM block_entries WHERE blocklist_id=?",
            (list_id,),
        ).fetchone()["c"]
    )
    con.execute(
        """
        UPDATE blocklists
        SET entry_count=?, last_updated=CURRENT_TIMESTAMP, last_error=NULL
        WHERE id=?
        """,
        (count, list_id),
    )
    return count


@app.get("/lists/{list_id}/domains", response_class=HTMLResponse)
@app.get("/whitelists/{list_id}/domains", response_class=HTMLResponse)
@console_read
def manual_list_domains_page(
    list_id: int,
    request: Request,
    q: str = "",
    page_num: int = 1,
):
    s = require_session(request)
    blocklist, error = _get_manual_blocklist(list_id)
    if error:
        return redirect("/lists", error=error)

    assert blocklist is not None
    # Render links from the stored row id, never the raw request value.
    list_id = int(blocklist["id"])
    base_path = _list_base_path(blocklist)
    list_label = _list_label(blocklist)
    page_title = "Whitelist" if list_label == "whitelist" else "Block List"
    q = q.strip()
    page_size = 100
    page_num = max(1, page_num)
    where_sql = "blocklist_id=?"
    args: list[object] = [list_id]
    if q:
        where_sql += " AND domain LIKE ? ESCAPE '!'"
        args.append(literal_pattern(q.lower(), "contains"))

    with db.connect() as con:
        total = int(
            con.execute(
                f"SELECT COUNT(*) AS c FROM block_entries WHERE {where_sql}",
                args,
            ).fetchone()["c"]
        )
        max_page = max(1, (total + page_size - 1) // page_size)
        page_num = min(page_num, max_page)
        offset = (page_num - 1) * page_size
        entries = con.execute(
            f"""
            SELECT domain
            FROM block_entries
            WHERE {where_sql}
            ORDER BY domain COLLATE NOCASE
            LIMIT ? OFFSET ?
            """,
            [*args, page_size, offset],
        ).fetchall()

    domain_rows = []
    for entry in entries:
        domain = str(entry["domain"])
        domain_rows.append(
            f'''<tr>
              <td><span class="manual-domain-name mono">{esc(domain)}</span></td>
              <td class="manual-domain-action">
                <form method="post" action="/admin/lists/{list_id}/domains/remove"
                      onsubmit="return confirm('Remove {esc(domain)} from this {list_label}?')">
                  <input type="hidden" name="csrf_token" value="{esc(s.csrf_token)}">
                  <input type="hidden" name="domain" value="{esc(domain)}">
                  <input type="hidden" name="return_q" value="{esc(q)}">
                  <input type="hidden" name="return_page" value="{esc(page_num)}">
                  <button class="small-button danger" type="submit">Remove</button>
                </form>
              </td>
            </tr>'''
        )
    rows_html = "".join(domain_rows) or (
        '<tr><td colspan="2" class="empty">'
        + ("No domains match this search." if q else "This manual list has no domains yet.")
        + "</td></tr>"
    )

    # URL-encode for the query string, then HTML-escape for the attribute.
    query_suffix = esc("&q=" + quote(q)) if q else ""
    prev_link = (
        f'<a class="small-button" href="{base_path}/{list_id}/domains?page_num={esc(page_num - 1)}{query_suffix}">← Previous</a>'
        if page_num > 1 else '<span class="small-button disabled">← Previous</span>'
    )
    next_link = (
        f'<a class="small-button" href="{base_path}/{list_id}/domains?page_num={esc(page_num + 1)}{query_suffix}">Next →</a>'
        if page_num < max_page else '<span class="small-button disabled">Next →</span>'
    )

    assignment_label = "Global" if blocklist["use_globally"] else "Scoped only"
    clear_search_link = (
        f'<a class="small-button" href="{base_path}/{list_id}/domains">Clear</a>'
        if q
        else ""
    )
    body = f'''<div class="manual-domain-page">
      <section class="manual-domain-heading">
        <a class="back-link" href="{base_path}/{list_id}/edit">← Back to edit {"Whitelist" if list_label == "whitelist" else "Block List"}</a>
        <div class="manual-domain-title-row">
          <div>
            <div class="panel-kicker">Manual {esc(list_label)}</div>
            <h2>{esc(blocklist["name"])}</h2>
            <p>Add or remove individual domains without replacing the entire list.</p>
          </div>
          <div class="manual-list-stats">
            <span><b>{int(blocklist["entry_count"]):,}</b><small>Total domains</small></span>
            <span><b>{esc(assignment_label)}</b><small>Policy mode</small></span>
            <span><b>{"Enabled" if blocklist["enabled"] else "Disabled"}</b><small>List state</small></span>
            <span><b>{esc("Scheduled" if blocklist["schedule_enabled"] else "Always")}</b><small>{esc(schedule_summary(blocklist))}</small></span>
          </div>
        </div>
      </section>

      <div class="manual-domain-layout">
        <section class="panel action-panel manual-domain-add">
          <div class="panel-kicker">Add entry</div>
          <h3>Add a domain</h3>
          <p class="panel-help">Enter one hostname. Subdomains are covered automatically by Blockinator's suffix matching.</p>
          <form method="post" action="/admin/lists/{list_id}/domains/add" class="manual-domain-add-form">
            <input type="hidden" name="csrf_token" value="{esc(s.csrf_token)}">
            <label>Domain
              <input name="domain" placeholder="example.com" autocomplete="off" required autofocus>
            </label>
            <button class="primary-button" type="submit">Add domain</button>
          </form>
          <div class="manual-domain-tip">
            <b>Accepted</b>
            <span>Normal hostnames and IDNs are normalized to lowercase ASCII. Wildcard prefixes such as <code>*.example.com</code> are stored as <code>example.com</code>.</span>
          </div>
        </section>

        <section class="panel manual-domain-list-panel">
          <div class="panel-head">
            <div>
              <div class="panel-kicker">List entries</div>
              <h3>Domains</h3>
              <p>{total:,} matching domain{"s" if total != 1 else ""} · page {esc(page_num)} of {max_page}</p>
            </div>
            <span class="result-count">{total:,} results</span>
          </div>

          <form class="manual-domain-search" method="get">
            <input name="q" value="{esc(q)}" placeholder="Search domains…">
            <button class="small-button" type="submit">Search</button>
            {clear_search_link}
          </form>

          <div class="table-wrap manual-domain-table-wrap">
            <table class="manual-domain-table">
              <thead><tr><th>Domain</th><th></th></tr></thead>
              <tbody>{rows_html}</tbody>
            </table>
          </div>

          <div class="manual-domain-pagination">
            {prev_link}
            <span>Page {esc(page_num)} of {max_page}</span>
            {next_link}
          </div>
        </section>
      </div>
    </div>'''
    return page(
        request,
        f"Manual {page_title} · {blocklist['name']}",
        "whitelists" if list_label == "whitelist" else "lists",
        body,
        s,
    )


@app.post("/admin/lists/{list_id}/domains/add")
@admin_action(require_session)
def add_manual_list_domain(list_id: int, request: Request):
    _, form = require_post_session(request)
    blocklist, error = _get_manual_blocklist(list_id)
    if error:
        return redirect("/lists", error=error)

    assert blocklist is not None
    base_path = _list_base_path(blocklist)
    raw_domain = str(form.get("domain", ""))
    domain = normalize_domain(raw_domain)
    if not domain:
        return redirect(
            f"{base_path}/{list_id}/domains",
            error="Enter a valid domain such as example.com",
        )

    with db.connect() as con:
        added = db.add_list_domain(con, list_id, domain)
        count = _refresh_manual_list_count(con, list_id)

    engine.reload_lists()
    if not added:
        return redirect(
            f"{base_path}/{list_id}/domains?q={quote(domain)}",
            notice=f"{domain} is already in this list",
        )
    return redirect(
        f"{base_path}/{list_id}/domains",
        notice=f"Added {domain}; manual list now contains {count:,} domains",
    )


@app.post("/admin/lists/{list_id}/domains/remove")
@admin_action(require_session)
def remove_manual_list_domain(list_id: int, request: Request):
    _, form = require_post_session(request)
    blocklist, error = _get_manual_blocklist(list_id)
    if error:
        return redirect("/lists", error=error)

    assert blocklist is not None
    base_path = _list_base_path(blocklist)
    domain = normalize_domain(str(form.get("domain", "")))
    return_q = str(form.get("return_q", "")).strip()
    try:
        return_page = max(1, int(form.get("return_page", "1")))
    except (TypeError, ValueError):
        return_page = 1

    return_path = f"{base_path}/{list_id}/domains?page_num={return_page}"
    if return_q:
        return_path += "&q=" + quote(return_q)

    if not domain:
        return redirect(return_path, error="Invalid domain")

    with db.connect() as con:
        removed = db.remove_list_domain(con, list_id, domain)
        count = _refresh_manual_list_count(con, list_id)

    engine.reload_lists()
    if not removed:
        return redirect(
            return_path,
            error=f"{domain} was not found in this list",
        )
    return redirect(
        return_path,
        notice=f"Removed {domain}; manual list now contains {count:,} domains",
    )

def _scope_ids_from_form(form) -> list[int]:
    scope_ids: list[int] = []
    for raw in form.getlist("scope_id"):
        try:
            scope_ids.append(int(raw))
        except (TypeError, ValueError):
            continue
    return list(dict.fromkeys(scope_ids))


def _save_list_scope_assignments(con, list_id: int, scope_ids: list[int]) -> int:
    con.execute("DELETE FROM scope_blocklists WHERE blocklist_id=?", (list_id,))
    if not scope_ids:
        return 0
    placeholders = ",".join("?" for _ in scope_ids)
    valid_rows = con.execute(
        f"SELECT id FROM scopes WHERE id IN ({placeholders})",
        scope_ids,
    ).fetchall()
    valid_ids = [int(row["id"]) for row in valid_rows]
    con.executemany(
        "INSERT OR IGNORE INTO scope_blocklists(scope_id,blocklist_id) VALUES(?,?)",
        [(scope_id, list_id) for scope_id in valid_ids],
    )
    return len(valid_ids)


@app.post("/admin/lists")
@admin_action(require_session)
def add_list(request: Request):
    _, form = require_post_session(request)
    list_type = str(form.get("list_type", "block")).strip().lower()
    if list_type not in {"block", "whitelist"}:
        list_type = "block"
    base_path = "/whitelists" if list_type == "whitelist" else "/lists"
    list_label = "whitelist" if list_type == "whitelist" else "block list"

    name = str(form.get("name", "")).strip()
    format_name = str(form.get("format", "auto")).strip().lower()
    source_url = str(form.get("source_url", "")).strip()
    if source_url:
        try:
            validate_source_url(source_url)
        except ValueError as exc:
            return redirect(base_path, error=str(exc))
    text = str(form.get("text", ""))
    global_list = str(form.get("global_list", "")) == "1"
    try:
        schedule_enabled, schedule_days, schedule_start, schedule_end, schedule_timezone, schedule_windows = parse_schedule_form(
            form, list_label
        )
    except ValueError as e:
        return redirect(base_path, error=str(e))
    scope_ids = _scope_ids_from_form(form)
    if global_list:
        scope_ids = []

    if not name:
        return redirect(base_path, error="List name is required")
    if format_name not in {"auto", "hosts", "adblock", "domains"}:
        return redirect(base_path, error="Unsupported list format")
    try:
        refresh_minutes = max(1, min(int(form.get("refresh_minutes", "1440")), 10080))
    except (TypeError, ValueError):
        refresh_minutes = 1440

    source_type = "manual"
    content = text
    file_obj = form.get("file")
    if getattr(file_obj, "filename", None):
        try:
            content = read_upload(file_obj).decode("utf-8", errors="replace")
        except ValueError as exc:
            return redirect(base_path, error=str(exc))
        source_type = "upload"
        # Uploaded content is authoritative; a leftover URL would make the
        # list ambiguous and could later be refreshed over the upload.
        source_url = ""
    elif source_url:
        try:
            content = fetch_url(source_url)
        except Exception as e:
            return redirect(base_path, error=public_failure("Could not fetch list URL", e))
        source_type = "url"

    if not content.strip():
        return redirect(base_path, error="Provide a URL, upload, or pasted list content")

    if len(content.encode("utf-8")) > MAX_BYTES:
        return redirect(base_path, error="List content exceeds MAX_BLOCKLIST_BYTES")
    parsed = parse_blocklist(content, format_name, list_type)
    if not parsed.domains:
        return redirect(base_path, error="List content contains no usable domains")
    with db.connect() as con:
        try:
            con.execute("BEGIN IMMEDIATE")
            cur = con.execute(
                """
                INSERT INTO blocklists(
                    name,source_type,source_url,format,list_type,use_globally,refresh_minutes,
                    schedule_enabled,schedule_days,schedule_start,schedule_end,schedule_timezone
                ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    name, source_type, source_url or None, format_name, list_type,
                    1 if global_list else 0, refresh_minutes,
                    1 if schedule_enabled else 0, schedule_days,
                    schedule_start, schedule_end, schedule_timezone,
                ),
            )
            list_id = int(cur.lastrowid)
            db.replace_list_domains(con, list_id, parsed.domains)
            con.execute("UPDATE blocklists SET entry_count=?,last_updated=CURRENT_TIMESTAMP WHERE id=?", (len(parsed.domains), list_id))
            con.execute("UPDATE blocklists SET schedule_windows=? WHERE id=?", (schedule_windows, list_id))
            assigned = _save_list_scope_assignments(con, list_id, scope_ids)
            con.execute("COMMIT")
        except Exception as e:
            if con.in_transaction:
                con.execute("ROLLBACK")
            return redirect(base_path, error=public_failure("Import failed", e))
    count, ignored = len(parsed.domains), parsed.ignored

    engine.reload()
    return redirect(
        f"{base_path}#list-{list_id}",
        notice=f"Imported {count:,} entries, ignored {ignored:,}, assigned to {assigned} scope{'s' if assigned != 1 else ''}",
    )


@app.post("/admin/lists/{list_id}/edit")
@admin_action(require_session)
def edit_list(list_id: int, request: Request):
    _, form = require_post_session(request)

    with db.connect() as con:
        existing = con.execute("SELECT * FROM blocklists WHERE id=?", (list_id,)).fetchone()
    if not existing:
        return redirect("/lists", error="List not found")
    base_path = _list_base_path(existing)
    list_label = _list_label(existing)

    name = str(form.get("name", "")).strip()
    format_name = str(form.get("format", "auto")).strip().lower()
    source_url = str(form.get("source_url", "")).strip()
    if source_url:
        try:
            validate_source_url(source_url)
        except ValueError as exc:
            return redirect(f"{base_path}/{list_id}/edit", error=str(exc))
    enabled = str(form.get("enabled", "")) == "1"
    global_list = str(form.get("global_list", "")) == "1"
    try:
        schedule_enabled, schedule_days, schedule_start, schedule_end, schedule_timezone, schedule_windows = parse_schedule_form(
            form, list_label
        )
    except ValueError as e:
        return redirect(f"{base_path}/{list_id}/edit", error=str(e))
    action = str(form.get("action", "save")).strip().lower()
    replacement_text = str(form.get("replacement_text", ""))
    replacement_file = form.get("replacement_file")
    scope_ids = _scope_ids_from_form(form)
    if global_list:
        scope_ids = []

    if not name:
        return redirect(f"{base_path}/{list_id}/edit", error="List name is required")
    if format_name not in {"auto", "hosts", "adblock", "domains"}:
        return redirect(f"{base_path}/{list_id}/edit", error="Unsupported list format")
    try:
        refresh_minutes = max(1, min(int(form.get("refresh_minutes", "1440")), 10080))
    except (TypeError, ValueError):
        refresh_minutes = 1440

    replacement_content: str | None = None
    source_type = str(existing["source_type"])

    try:
        if action == "refresh":
            if not source_url:
                return redirect(
                    f"{base_path}/{list_id}/edit",
                    error="A source URL is required to refresh this list",
                )
            replacement_content = fetch_url(source_url)
            source_type = "url"
        elif getattr(replacement_file, "filename", None):
            replacement_content = read_upload(replacement_file).decode("utf-8", errors="replace")
            source_type = "upload"
            source_url = ""
        elif replacement_text.strip():
            replacement_content = replacement_text
            source_type = "manual"
            # Replacing contents by hand detaches the list from its URL;
            # otherwise the next save would switch it back to a URL list and
            # the refresher would overwrite the pasted entries.
            source_url = ""
        elif source_url:
            source_type = "url"
        elif source_type == "url":
            source_type = "manual"
    except Exception as e:
        return redirect(f"{base_path}/{list_id}/edit", error=public_failure("Could not refresh list", e))

    parsed = None
    if replacement_content is not None:
        if not replacement_content.strip():
            return redirect(f"{base_path}/{list_id}/edit", error="Replacement list content is empty")
        if len(replacement_content.encode("utf-8")) > MAX_BYTES:
            return redirect(f"{base_path}/{list_id}/edit", error="List content exceeds MAX_BLOCKLIST_BYTES")
        parsed = parse_blocklist(replacement_content, format_name, str(existing["list_type"]))
        if not parsed.domains:
            return redirect(f"{base_path}/{list_id}/edit", error="Replacement contains no usable domains")
    invalidate_source = (parsed is not None or source_url != (existing["source_url"] or "")
                         or format_name != existing["format"] or source_type != existing["source_type"])

    with db.connect() as con:
        try:
            con.execute("BEGIN")
            con.execute(
                """
                UPDATE blocklists
                SET name=?, source_type=?, source_url=?, format=?, enabled=?,
                    use_globally=?, refresh_minutes=?, schedule_enabled=?,
                    schedule_days=?, schedule_start=?, schedule_end=?, schedule_timezone=?
                WHERE id=?
                """,
                (
                    name,
                    source_type,
                    source_url or None,
                    format_name,
                    1 if enabled else 0,
                    1 if global_list else 0,
                    refresh_minutes,
                    1 if schedule_enabled else 0,
                    schedule_days,
                    schedule_start,
                    schedule_end,
                    schedule_timezone,
                    list_id,
                ),
            )
            con.execute("UPDATE blocklists SET schedule_windows=? WHERE id=?", (schedule_windows, list_id))
            assigned = _save_list_scope_assignments(con, list_id, scope_ids)
            if invalidate_source:
                con.execute("UPDATE blocklists SET source_hash=NULL,source_etag=NULL,source_last_modified=NULL,last_refresh_attempt=NULL WHERE id=?", (list_id,))
            if parsed is not None:
                db.replace_list_domains(con, list_id, parsed.domains)
                con.execute("UPDATE blocklists SET entry_count=?,last_updated=CURRENT_TIMESTAMP,last_error=NULL WHERE id=?", (len(parsed.domains), list_id))
            con.execute("COMMIT")
        except Exception as e:
            con.execute("ROLLBACK")
            return redirect(f"{base_path}/{list_id}/edit", error=public_failure("Could not save list", e))

    replaced_notice = (f"; replaced contents with {len(parsed.domains):,} entries ({parsed.ignored:,} ignored)" if parsed is not None else "")

    engine.reload()
    return redirect(
        f"{base_path}/{list_id}/edit",
        notice=f"Saved {name}; {assigned} scoped assignment{'s' if assigned != 1 else ''}{replaced_notice}",
    )


@app.post("/admin/lists/{list_id}/toggle")
@admin_action(require_session)
def toggle_list(list_id: int, request: Request):
    _, form = require_post_session(request)
    with db.connect() as con:
        row = con.execute("SELECT * FROM blocklists WHERE id=?", (list_id,)).fetchone()
        if not row:
            return redirect("/lists", error="List not found")
        base_path = _list_base_path(row)
        enabled = desired_enabled(form, bool(row["enabled"]))
        con.execute(
            "UPDATE blocklists SET enabled=? WHERE id=?",
            (1 if enabled else 0, list_id),
        )
    engine.reload_lists()
    return redirect(f"{base_path}#list-{list_id}", notice="List state updated")


@app.post("/admin/lists/{list_id}/delete")
@admin_action(require_session)
def delete_list(list_id: int, request: Request):
    require_post_session(request)
    with db.connect() as con:
        row = con.execute("SELECT * FROM blocklists WHERE id=?", (list_id,)).fetchone()
        if not row:
            return redirect("/lists", error="List not found")
        base_path = _list_base_path(row)
        label = _list_label(row)
        db.delete_blocklist(con, list_id)
    engine.reload_lists()
    return redirect(base_path, notice=f"{label.title()} deleted")


def _scope_network_values(scope, network_targets: dict[int, dict[int, str]]) -> tuple[str, str]:
    values = network_targets.get(int(scope["id"]), {})
    ipv4 = str(values.get(4, "") or "")
    ipv6 = str(values.get(6, "") or "")
    if scope["kind"] == "network" and not ipv4 and not ipv6:
        try:
            network = ipaddress.ip_network(str(scope["target"]), strict=False)
            if network.version == 4:
                ipv4 = str(network)
            else:
                ipv6 = str(network)
        except ValueError:
            pass
    return ipv4, ipv6


def _network_target_html(ipv4: str, ipv6: str) -> str:
    parts: list[str] = []
    if ipv4:
        parts.append(
            f'<span class="network-family-target"><b>IPv4</b><span class="mono">{esc(ipv4)}</span></span>'
        )
    if ipv6:
        parts.append(
            f'<span class="network-family-target"><b>IPv6</b><span class="mono">{esc(ipv6)}</span></span>'
        )
    return '<span class="network-target-stack">' + "".join(parts) + "</span>"


def _normalize_network_targets(ipv4_raw: str, ipv6_raw: str) -> tuple[str, str]:
    ipv4 = ipv4_raw.strip()
    ipv6 = ipv6_raw.strip()
    if not ipv4 and not ipv6:
        raise ValueError("Enter an IPv4 CIDR, an IPv6 CIDR, or both")

    normalized_v4 = ""
    normalized_v6 = ""
    if ipv4:
        network4 = ipaddress.ip_network(ipv4, strict=False)
        if network4.version != 4:
            raise ValueError("IPv4 CIDR must be an IPv4 network")
        normalized_v4 = str(network4)
    if ipv6:
        network6 = ipaddress.ip_network(ipv6, strict=False)
        if network6.version != 6:
            raise ValueError("IPv6 CIDR must be an IPv6 network")
        normalized_v6 = str(network6)
    return normalized_v4, normalized_v6


def _save_scope_network_targets(
    con,
    scope_id: int,
    kind: str,
    ipv4: str,
    ipv6: str,
) -> None:
    con.execute("DELETE FROM scope_network_targets WHERE scope_id=?", (scope_id,))
    if kind != "network":
        return
    rows = []
    if ipv4:
        rows.append((scope_id, 4, ipv4))
    if ipv6:
        rows.append((scope_id, 6, ipv6))
    con.executemany(
        """
        INSERT INTO scope_network_targets(scope_id,family,target)
        VALUES(?,?,?)
        """,
        rows,
    )

@app.get("/scopes", response_class=HTMLResponse)
@console_read
def scopes_page(request: Request, q: str = "", kind: str = "",
                page_number: int = Query(1, alias="page", ge=1), edit_id: int | None = None):
    s = require_session(request)
    with db.connect() as con:
        clauses, params = [], []
        if edit_id is not None:
            clauses.append("id=?")
            params.append(edit_id)
        if q:
            clauses.append("(name LIKE ? ESCAPE '!' OR target LIKE ? ESCAPE '!' OR id IN "
                           "(SELECT scope_id FROM scope_network_targets WHERE target LIKE ? ESCAPE '!'))")
            params.extend([literal_pattern(q, "contains")] * 3)
        if kind in {"network", "client", "hostname"}:
            clauses.append("kind=?")
            params.append(kind)
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        total = con.execute("SELECT COUNT(*) AS c FROM scopes" + where, params).fetchone()["c"]
        pages = max(1, (total + 24) // 25)
        page_number = min(page_number, pages)
        scopes = con.execute("SELECT * FROM scopes" + where + " ORDER BY kind,name COLLATE NOCASE LIMIT 25 OFFSET ?",
                             [*params, (page_number - 1) * 25]).fetchall()
        if edit_id is not None and not scopes:
            raise HTTPException(404, "Policy target not found")
        blocklists = con.execute("SELECT * FROM blocklists ORDER BY name COLLATE NOCASE").fetchall()
        membership_rows = con.execute(
            "SELECT scope_id,blocklist_id FROM scope_blocklists WHERE scope_id IN (" +
            ",".join("?" for _ in scopes) + ")", [r["id"] for r in scopes]
        ).fetchall() if scopes else []
        network_target_rows = con.execute(
            "SELECT scope_id,family,target FROM scope_network_targets WHERE scope_id IN (" +
            ",".join("?" for _ in scopes) + ")", [r["id"] for r in scopes]
        ).fetchall() if scopes else []

    memberships: dict[int, set[int]] = {}
    for membership in membership_rows:
        memberships.setdefault(int(membership["scope_id"]), set()).add(int(membership["blocklist_id"]))

    network_targets: dict[int, dict[int, str]] = {}
    for row in network_target_rows:
        network_targets.setdefault(int(row["scope_id"]), {})[int(row["family"])] = str(row["target"])

    scope_client_names = {
        str(scope["target"]): engine.known_client_name(str(scope["target"]))
        for scope in scopes
        if scope["kind"] == "client"
    }

    def blocklist_option(blocklist, selected: set[int]) -> str:
        is_global = bool(blocklist["use_globally"])
        is_whitelist = str(blocklist["list_type"] or "block") == "whitelist"
        checked = " checked" if int(blocklist["id"]) in selected else ""
        disabled_attr = " disabled" if is_global else ""
        disabled_class = " global-disabled" if is_global else ""
        status_class = "green" if blocklist["enabled"] else "gray"
        global_badge = '<span class="scope-list-global">Global</span>' if is_global else ""
        type_badge = (
            '<span class="scope-list-global">Whitelist</span>'
            if is_whitelist
            else '<span class="scope-list-scheduled">Block</span>'
        )
        schedule_badge = (
            '<span class="scope-list-scheduled">Scheduled</span>'
            if blocklist["schedule_enabled"]
            else ""
        )
        detail = (
            "Applied globally · individual assignment not needed"
            if is_global
            else f'{int(blocklist["entry_count"]):,} entries · {esc(blocklist["format"])}'
        )
        schedule_detail = (
            f'<small class="scope-list-schedule">{esc(schedule_summary(blocklist))}</small>'
            if blocklist["schedule_enabled"]
            else ""
        )
        return (
            f'<label class="scope-list-option{disabled_class}">'
            f'<input type="checkbox" name="blocklist_id" value="{int(blocklist["id"])}"{checked}{disabled_attr}>'
            f'<span class="scope-list-copy"><span class="scope-list-title">'
            f'<b>{esc(blocklist["name"])}</b>'
            f'<span class="pill {status_class}">{"Enabled" if blocklist["enabled"] else "Disabled"}</span>'
            f'{type_badge}{global_badge}{schedule_badge}</span>'
            f'<small>{detail}</small>{schedule_detail}'
            f'</span></label>'
        )

    def blocklist_editor(selected: set[int]) -> str:
        block_only = [
            item for item in blocklists
            if str(item["list_type"] or "block") == "block"
        ]
        whitelist_only = [
            item for item in blocklists
            if str(item["list_type"] or "block") == "whitelist"
        ]
        if not blocklists:
            return (
                '<div class="scope-empty">No block lists or whitelists exist yet. '
                '<a href="/lists#add-list">Import a block list →</a> · '
                '<a href="/whitelists#add-list">Add a whitelist →</a></div>'
            )

        sections: list[str] = []
        if block_only:
            sections.append(
                '<section class="scope-group"><div class="scope-group-head"><b>Block Lists</b>'
                f'<span>{len(block_only)}</span></div>'
                + "".join(blocklist_option(item, selected) for item in block_only)
                + '</section>'
            )
        if whitelist_only:
            sections.append(
                '<section class="scope-group"><div class="scope-group-head"><b>Whitelists</b>'
                f'<span>{len(whitelist_only)}</span></div>'
                + "".join(blocklist_option(item, selected) for item in whitelist_only)
                + '</section>'
            )
        return '<div class="scope-list-grid">' + "".join(sections) + '</div>'


    cards = ""
    for scope in scopes:
        selected = memberships.get(int(scope["id"]), set())
        scope_ipv4, scope_ipv6 = _scope_network_values(scope, network_targets)
        if scope["kind"] == "client":
            target_html = client_identity_html(scope["target"], scope_client_names)
        elif scope["kind"] == "network":
            target_html = _network_target_html(scope_ipv4, scope_ipv6)
        else:
            target_html = f'<span class="mono">{esc(scope["target"])}</span>'
        single_target_value = "" if scope["kind"] == "network" else str(scope["target"])
        scope_kind_label = {
            "network": "Network",
            "client": "Endpoint",
            "hostname": "Hostname",
        }.get(scope["kind"], "Target")
        scope_kind_class = {
            "network": "network",
            "client": "client",
            "hostname": "hostname",
        }.get(scope["kind"], "network")
        scope_kind_icon = {
            "network": "◎",
            "client": "◆",
            "hostname": "◈",
        }.get(scope["kind"], "◎")
        assigned_names = [
            str(blocklist["name"])
            for blocklist in blocklists
            if int(blocklist["id"]) in selected
        ]
        assigned_summary = (
            ", ".join(assigned_names[:3])
            + (f" +{len(assigned_names) - 3} more" if len(assigned_names) > 3 else "")
            if assigned_names else "No explicit list assignments"
        )
        if scope["whitelisted"]:
            assigned_summary = "All domains allowed while this target schedule is active; list assignments are bypassed."
        kind_network_selected = " selected" if scope["kind"] == "network" else ""
        kind_client_selected = " selected" if scope["kind"] == "client" else ""
        kind_hostname_selected = " selected" if scope["kind"] == "hostname" else ""
        state_active_selected = " selected" if scope["state"] == "active" else ""
        state_paused_selected = " selected" if scope["state"] == "paused" else ""
        effective_label, transition = target_status(scope, engine.snapshot.global_blocking)
        transition_text = ("Next schedule change: " + format_timestamp_for_timezone(transition.isoformat(), system_default_timezone())) if transition else "No upcoming schedule change"
        scope_schedule_summary = schedule_summary(scope)
        scope_schedule_fields = schedule_fields_html(scope, policy_target=True)
        scope_schedule_badge = (
            '<span class="scope-list-scheduled">Scheduled</span>'
            if scope["schedule_enabled"]
            else ""
        )
        scope_target_note = {
            "network": ("Dual-stack CIDR network", "Enter an IPv4 CIDR, an IPv6 CIDR, or both. Both families share the same policy."),
            "client": ("Exact client address", "Matches one exact IPv4/IPv6 client address."),
            "hostname": (
                "Reverse-DNS hostname",
                "Matches a learned PTR name exactly or by wildcard suffix such as *.kids.home.arpa.",
            ),
        }.get(scope["kind"], ("Policy target", "Changing the type changes target validation."))

        target_label = "Whitelist target" if scope["whitelisted"] else "Blocklist target"
        blocking_badge = "" if scope["whitelisted"] else (
            f'<span class="pill {"green" if scope["state"] == "active" else "amber"}">'
            f'{"Blocking enabled" if scope["state"] == "active" else "Blocking paused"}</span>'
        )
        toggle_html = f'''<form method="post" action="/admin/scopes/{int(scope["id"])}/toggle">
                <input type="hidden" name="csrf_token" value="{esc(s.csrf_token)}">
                <input type="hidden" name="enabled" value="{"0" if scope["state"] == "active" else "1"}">
                <button class="small-button target-toggle" type="submit"><span aria-hidden="true">{"Ⅱ" if scope["state"] == "active" else "▷"}</span>{"Pause" if scope["state"] == "active" else "Resume"}</button>
              </form>'''
        editor_html = f'''          <details open class="scope-editor" id="edit-scope-{int(scope["id"])}">
            <summary><span><b>Edit {target_label.lower()}</b><small>Identity, target behavior and schedule</small></span><span class="editor-chevron">⌄</span></summary>
            <div class="scope-edit-body">
              <form method="post" action="/admin/scopes/{int(scope["id"])}/edit" class="form-grid scope-edit-form">
                <input type="hidden" name="csrf_token" value="{esc(s.csrf_token)}">
                <label>Name<input name="name" value="{esc(scope["name"])}" required></label>
                <label>Type<select name="kind" data-scope-kind-select><option value="network"{kind_network_selected}>Network</option><option value="client"{kind_client_selected}>Endpoint</option><option value="hostname"{kind_hostname_selected}>Reverse-DNS Hostname</option></select></label>
                <div class="network-target-fields full" data-scope-network-fields>
                  <label>IPv4 CIDR<input name="target_v4" value="{esc(scope_ipv4)}" placeholder="192.168.20.0/24"></label>
                  <label>IPv6 CIDR<input name="target_v6" value="{esc(scope_ipv6)}" placeholder="2001:db8:20::/64"></label>
                </div>
                <label class="full" data-scope-single-target>Endpoint IP / PTR hostname<input name="target" value="{esc(single_target_value)}" placeholder="192.168.20.44 or *.kids.home.arpa"></label>
                <label data-scope-blocking-state{" hidden" if scope["whitelisted"] else ""}>Blocking state<select name="state"><option value="active"{state_active_selected}>Active</option><option value="paused"{state_paused_selected}>Paused</option></select></label>
                <label class="full whitelist-target-panel" data-scope-whitelist>
                  <span class="whitelist-target-heading"><input type="checkbox" name="whitelisted" value="1"{" checked" if scope["whitelisted"] else ""}> <span><b>Whitelist target</b><small>Allow all domains for matching clients</small></span></span>
                  <span class="whitelist-target-description">Bypass all filtering targets and lists for this endpoint, network, or reverse-DNS hostname.</span>
                  <span class="whitelist-target-notes"><span>Respects schedule</span><span>Queries stay logged</span></span>
                  <small class="whitelist-target-help">To use a blocklist target, turn this off and set the blocking state to Active.</small>
                </label>
                <div class="scope-edit-note"><b>{esc(scope_target_note[0])}</b><span>{esc(scope_target_note[1])}</span></div>

                <div class="form-section full schedule-section">
                  <div class="form-section-head"><div><b data-scope-schedule-title>{"Whitelist" if scope["whitelisted"] else "Blocklist"} target schedule</b><p data-scope-schedule-help>{"Choose when this target allows all domains. Outside the schedule, other matching targets and the default policy apply." if scope["whitelisted"] else "Choose when this target applies its blocklists and assigned whitelists."}</p></div></div>
                  {scope_schedule_fields}
                </div>

                <div class="form-section full" data-scope-list-assignments{" hidden" if scope["whitelisted"] else ""}>
                  <div class="form-section-head">
                    <div><b>List assignments</b><p>Select block lists and whitelists that should explicitly apply to this scope. Lists marked Global already apply according to the configured global-list reach.</p></div>
                    <span>{len(selected)} selected</span>
                  </div>
                  {blocklist_editor(selected)}
                </div>

                <div class="editor-actions full">
                  <button class="primary-button" type="submit">Save changes</button>
                  <a class="small-button" href="/scopes">Back to targets</a>
                </div>
              </form>
            </div>
          </details>''' if edit_id is not None else ''
        cards += f'''<article class="scope-card editable-scope-card" id="scope-{int(scope["id"])}">
          <div class="scope-card-summary">
            <div class="scope-summary-main">
              <div class="scope-icon {scope_kind_class}">{scope_kind_icon}</div>
              <div class="scope-summary-copy">
                <div class="scope-summary-title">
                  <h3>{esc(scope["name"])}</h3>
                  <span class="pill">{esc(scope_kind_label)}</span>
                  <span class="pill {"green" if scope["whitelisted"] else "target-blocklist-badge"}">{target_label}</span>
                  {blocking_badge}
                  {scope_schedule_badge}
                </div>
                <div class="scope-summary-target">{target_html}</div>
                <p class="scope-effective"><b>{esc(effective_label)}</b><small>{esc(transition_text)}</small></p>
                <p class="scope-assignment-summary">{esc(assigned_summary)}</p>
                <p class="scope-schedule-summary {"scheduled" if scope["schedule_enabled"] else ""}">{esc(scope_schedule_summary)}</p>
              </div>
            </div>
            <div class="actions scope-card-actions">
              {toggle_html}
              <a class="small-button edit-link" href="/scopes/{int(scope["id"])}/edit"><span aria-hidden="true">✎</span>Edit</a>
              <form method="post" action="/admin/scopes/{int(scope["id"])}/delete" onsubmit="return confirm('Delete this {target_label.lower()} and its list assignments?')">
                <input type="hidden" name="csrf_token" value="{esc(s.csrf_token)}">
                <button class="small-button danger" type="submit"><span aria-hidden="true">×</span>Delete</button>
              </form>
            </div>
          </div>
          {editor_html}
        </article>'''

    if not cards:
        cards = '<div class="empty-card">No managed policy targets yet. Add a network, endpoint, or reverse-DNS hostname to start scoping policy.</div>'

    if edit_id is not None:
        return page(request, "Edit " + target_label.lower(), "scopes", '<a class="text-link" href="/scopes">← All policy targets</a>' + cards, s)
    type_options = "".join(f'<option value="{value}"{" selected" if kind == value else ""}>{label}</option>'
                           for value, label in (("", "All types"), ("network", "Networks"), ("client", "Endpoints"), ("hostname", "Hostnames")))
    pagination = f'<span>Page {esc(f"{page_number:,}")} of {pages:,}</span>'
    for number, label in ((page_number - 1, "Previous"), (page_number + 1, "Next")):
        if 1 <= number <= pages:
            url = "/scopes?" + urlencode({"q": q, "kind": kind, "page": number})
            pagination += f'<a class="small-button" href="{esc(url)}">{label}</a>'
    new_list_editor = blocklist_editor(set())
    new_scope_schedule_fields = schedule_fields_html(default_timezone=system_default_timezone(), policy_target=True)
    body = f'''<div class="split-grid scopes-layout">
      <section class="panel">
        <div class="panel-head">
          <div><div class="panel-kicker">Policy targets</div><h3>Networks, endpoints & hostnames</h3><p>Find a target, inspect its effective state, and open its editor to change policy.</p></div>
          <span class="result-count">{total:,} matching targets</span>
        </div>
        <form method="get" class="filter-bar scope-filter-bar"><label>Search targets<input name="q" value="{esc(q)}" placeholder="Name, address or hostname"></label>
          <label>Type<select name="kind">{type_options}</select></label><div class="scope-filter-actions"><button type="submit" class="primary-button">Search</button><a href="/scopes" class="text-link">Reset</a></div></form>
        <div class="scope-card-list">{cards}</div><nav class="query-pagination" aria-label="Policy target pages">{pagination}</nav>
      </section>

      <section class="panel action-panel" id="add-scope">
        <div class="panel-kicker">New policy target</div><h3>Add network, endpoint, or hostname</h3>
        <p class="panel-help">A Network can contain IPv4, IPv6, or both CIDRs under one shared policy. Endpoints use one exact IP; hostname targets use exact or wildcard PTR names.</p>
        <form method="post" action="/admin/scopes" class="form-grid">
          <input type="hidden" name="csrf_token" value="{esc(s.csrf_token)}">
          <label>Name<input name="name" required></label>
          <label>Type<select name="kind" data-scope-kind-select><option value="network">Network</option><option value="client">Endpoint</option><option value="hostname">Reverse-DNS Hostname</option></select></label>
          <div class="network-target-fields full" data-scope-network-fields>
            <label>IPv4 CIDR<input name="target_v4" placeholder="192.168.20.0/24"></label>
            <label>IPv6 CIDR<input name="target_v6" placeholder="2001:db8:20::/64"></label>
          </div>
          <label class="full" data-scope-single-target>Endpoint IP / PTR hostname<input name="target" placeholder="192.168.20.44 or *.kids.home.arpa"></label>
          <label data-scope-blocking-state>Blocking state<select name="state"><option value="active">Active</option><option value="paused">Paused</option></select></label>
          <label class="full whitelist-target-panel" data-scope-whitelist>
                  <span class="whitelist-target-heading"><input type="checkbox" name="whitelisted" value="1"> <span><b>Whitelist target</b><small>Allow all domains for matching clients</small></span></span>
                  <span class="whitelist-target-description">Bypass all filtering targets and lists for this endpoint, network, or reverse-DNS hostname.</span>
                  <span class="whitelist-target-notes"><span>Respects schedule</span><span>Queries stay logged</span></span>
                  <small class="whitelist-target-help">To use a blocklist target, turn this off and set the blocking state to Active.</small>
                </label>
          <div class="form-section full schedule-section">
            <div class="form-section-head"><div><b data-scope-schedule-title>Blocklist target schedule</b><p data-scope-schedule-help>Choose when this target applies its blocklists and assigned whitelists.</p></div></div>
            {new_scope_schedule_fields}
          </div>
          <div class="form-section full" data-scope-list-assignments>
            <div class="form-section-head"><div><b>Initial list assignments</b><p>Optional. Assign scoped block lists and whitelists; Global lists apply automatically.</p></div></div>
            {new_list_editor}
          </div>
          <button class="primary-button full" type="submit" data-scope-add-button>Add blocklist target</button>
        </form>
      </section>
    </div>'''
    return page(request, "Policy Targets", "scopes", body, s)


@app.get("/scopes/{scope_id}/edit", response_class=HTMLResponse)
@console_read
def scope_edit_page(scope_id: int, request: Request):
    return scopes_page.__wrapped__(request, q="", kind="", page_number=1, edit_id=scope_id)


def _blocklist_ids_from_form(form) -> list[int]:
    blocklist_ids: list[int] = []
    for raw in form.getlist("blocklist_id"):
        try:
            blocklist_ids.append(int(raw))
        except (TypeError, ValueError):
            continue
    return list(dict.fromkeys(blocklist_ids))


def _save_scope_blocklist_assignments(con, scope_id: int, blocklist_ids: list[int]) -> int:
    con.execute("DELETE FROM scope_blocklists WHERE scope_id=?", (scope_id,))
    if not blocklist_ids:
        return 0
    placeholders = ",".join("?" for _ in blocklist_ids)
    valid_rows = con.execute(
        f"SELECT id FROM blocklists WHERE id IN ({placeholders}) AND use_globally=0",
        blocklist_ids,
    ).fetchall()
    valid_ids = [int(row["id"]) for row in valid_rows]
    con.executemany(
        "INSERT OR IGNORE INTO scope_blocklists(scope_id,blocklist_id) VALUES(?,?)",
        [(scope_id, blocklist_id) for blocklist_id in valid_ids],
    )
    return len(valid_ids)


def _normalize_scope_target(kind: str, target: str) -> str:
    target = target.strip()
    if kind == "client":
        return str(ipaddress.ip_address(target))
    if kind == "hostname":
        normalized = normalize_hostname_pattern(target)
        if normalized is None:
            raise ValueError(
                "Enter a valid PTR hostname or wildcard suffix such as *.kids.home.arpa"
            )
        return normalized
    raise ValueError("Scope type must be Network, Endpoint, or Reverse-DNS Hostname")


@app.post("/admin/scopes")
@admin_action(require_session)
def add_scope(request: Request):
    _, form = require_post_session(request)
    name = str(form.get("name", "")).strip()
    kind = str(form.get("kind", "")).strip().lower()
    target_raw = str(form.get("target", ""))
    target_v4_raw = str(form.get("target_v4", ""))
    target_v6_raw = str(form.get("target_v6", ""))
    state = str(form.get("state", "active")).strip().lower()
    whitelisted = 1 if form.get("whitelisted") == "1" else 0
    try:
        schedule_enabled, schedule_days, schedule_start, schedule_end, schedule_timezone, schedule_windows = parse_schedule_form(
            form, "policy target"
        )
    except ValueError as e:
        return redirect("/scopes", error=str(e))
    blocklist_ids = _blocklist_ids_from_form(form)

    if not name:
        return redirect("/scopes", error="Scope name is required")
    if kind not in {"network", "client", "hostname"}:
        return redirect("/scopes", error="Scope type must be Network, Endpoint, or Reverse-DNS Hostname")
    if state not in {"active", "paused"}:
        return redirect("/scopes", error="Scope state must be active or paused")
    try:
        if kind == "network":
            target_v4, target_v6 = _normalize_network_targets(target_v4_raw, target_v6_raw)
            target = target_v4 or target_v6
        else:
            target_v4 = ""
            target_v6 = ""
            target = _normalize_scope_target(kind, target_raw)
    except ValueError as e:
        label = {
            "client": "endpoint IP address",
            "network": "network CIDRs",
            "hostname": "PTR hostname pattern",
        }.get(kind, "policy target")
        return redirect("/scopes", error=f"Invalid {label}: {e}")

    try:
        with db.connect() as con:
            con.execute("BEGIN")
            cur = con.execute(
                """
                INSERT INTO scopes(
                    name,kind,target,state,whitelisted,schedule_enabled,schedule_days,
                    schedule_start,schedule_end,schedule_timezone
                ) VALUES(?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    name, kind, target, state, whitelisted,
                    1 if schedule_enabled else 0, schedule_days,
                    schedule_start, schedule_end, schedule_timezone,
                ),
            )
            scope_id = int(cur.lastrowid)
            con.execute("UPDATE scopes SET schedule_windows=? WHERE id=?", (schedule_windows, scope_id))
            _save_scope_network_targets(con, scope_id, kind, target_v4, target_v6)
            assigned = _save_scope_blocklist_assignments(con, scope_id, blocklist_ids)
            con.execute("COMMIT")
    except Exception as e:
        return redirect("/scopes", error=str(e))

    engine.reload_scopes()
    return redirect(
        f"/scopes#scope-{scope_id}",
        notice=f"Added {name} with {assigned} list assignment{'s' if assigned != 1 else ''}",
    )


@app.post("/admin/scopes/{scope_id}/edit")
@admin_action(require_session)
def edit_scope(scope_id: int, request: Request):
    _, form = require_post_session(request)
    name = str(form.get("name", "")).strip()
    kind = str(form.get("kind", "")).strip().lower()
    target_raw = str(form.get("target", ""))
    target_v4_raw = str(form.get("target_v4", ""))
    target_v6_raw = str(form.get("target_v6", ""))
    state = str(form.get("state", "active")).strip().lower()
    whitelisted = 1 if form.get("whitelisted") == "1" else 0
    try:
        schedule_enabled, schedule_days, schedule_start, schedule_end, schedule_timezone, schedule_windows = parse_schedule_form(
            form, "policy target"
        )
    except ValueError as e:
        return redirect(f"/scopes/{scope_id}/edit", error=str(e))
    blocklist_ids = _blocklist_ids_from_form(form)

    if not name:
        return redirect(f"/scopes/{scope_id}/edit", error="Scope name is required")
    if kind not in {"network", "client", "hostname"}:
        return redirect(f"/scopes/{scope_id}/edit", error="Scope type must be Network, Endpoint, or Reverse-DNS Hostname")
    if state not in {"active", "paused"}:
        return redirect(f"/scopes/{scope_id}/edit", error="Scope state must be active or paused")
    try:
        if kind == "network":
            target_v4, target_v6 = _normalize_network_targets(target_v4_raw, target_v6_raw)
            target = target_v4 or target_v6
        else:
            target_v4 = ""
            target_v6 = ""
            target = _normalize_scope_target(kind, target_raw)
    except ValueError as e:
        label = {
            "client": "endpoint IP address",
            "network": "network CIDRs",
            "hostname": "PTR hostname pattern",
        }.get(kind, "policy target")
        return redirect(f"/scopes/{scope_id}/edit", error=f"Invalid {label}: {e}")

    with db.connect() as con:
        existing = con.execute("SELECT id FROM scopes WHERE id=?", (scope_id,)).fetchone()
        if not existing:
            return redirect("/scopes", error="Policy target not found")
        try:
            con.execute("BEGIN")
            con.execute(
                """
                UPDATE scopes
                SET name=?,kind=?,target=?,state=?,whitelisted=?,schedule_enabled=?,schedule_days=?,
                    schedule_start=?,schedule_end=?,schedule_timezone=?
                WHERE id=?
                """,
                (
                    name, kind, target, state, whitelisted,
                    1 if schedule_enabled else 0, schedule_days,
                    schedule_start, schedule_end, schedule_timezone,
                    scope_id,
                ),
            )
            con.execute("UPDATE scopes SET schedule_windows=? WHERE id=?", (schedule_windows, scope_id))
            _save_scope_network_targets(con, scope_id, kind, target_v4, target_v6)
            assigned = _save_scope_blocklist_assignments(con, scope_id, blocklist_ids)
            con.execute("COMMIT")
        except Exception as e:
            con.execute("ROLLBACK")
            return redirect(f"/scopes/{scope_id}/edit", error=public_failure("Could not save scope", e))

    engine.reload_scopes()
    return redirect(
        f"/scopes#scope-{scope_id}",
        notice=f"Saved {name}; {assigned} list assignment{'s' if assigned != 1 else ''}",
    )


@app.post("/admin/scopes/{scope_id}/toggle")
@admin_action(require_session)
def toggle_scope(scope_id: int, request: Request):
    _, form = require_post_session(request)
    with db.connect() as con:
        row = con.execute("SELECT state FROM scopes WHERE id=?", (scope_id,)).fetchone()
        if not row:
            return redirect("/scopes", error="Policy target not found")
        enabled = desired_enabled(form, row["state"] == "active")
        con.execute("UPDATE scopes SET state=? WHERE id=?", ("active" if enabled else "paused", scope_id))
    engine.reload_scopes()
    return redirect(f"/scopes#scope-{scope_id}", notice="Policy target state updated")


@app.post("/admin/scopes/{scope_id}/delete")
@admin_action(require_session)
def delete_scope(scope_id: int, request: Request):
    require_post_session(request)
    with db.connect() as con:
        con.execute("DELETE FROM scopes WHERE id=?", (scope_id,))
    engine.reload_scopes()
    return redirect("/scopes", notice="Policy target deleted")

@app.get("/queries/rows", response_class=HTMLResponse)
@app.get("/queries", response_class=HTMLResponse)
@console_read
def queries_page(
    request: Request,
    q: str = "",
    client: str = "",
    server: str = "",
    target: str = "",
    blocklist: str = "",
    decision: str = "",
    limit: int = 100,
    refresh: int = 0,
    page_number: int = Query(1, alias="page", ge=1, le=10000000),
    snapshot: int | None = Query(None, ge=0, le=9223372036854775807),
    start: str = "",
    end: str = "",
    match: str = "contains",
    before: int | None = Query(None, ge=1),
    after: int | None = Query(None, ge=1),
):
    s = require_session(request)
    if before is not None and after is not None:
        raise HTTPException(400, "Choose either a before or after cursor")
    if match not in {"contains", "prefix", "exact"}:
        match = "contains"
    clauses, args = [], []
    if q:
        clauses.append("qname = ?" if match == "exact" else "qname LIKE ? ESCAPE '!'")
        args.append(q if match == "exact" else literal_pattern(q, match))
    if client:
        operator = "= ?" if match == "exact" else "LIKE ? ESCAPE '!'"
        clauses.append(f"(client_ip {operator} OR client_name {operator} OR "
                       f"client_ip IN (SELECT client_ip FROM client_identities WHERE client_name {operator}))")
        client_pattern = client if match == "exact" else literal_pattern(client, match)
        args.extend([client_pattern, client_pattern, client_pattern])
    if server:
        clauses.append("server_id = ?")
        args.append(server)
    if target:
        clauses.append("matched_scope = ?")
        args.append(target)
    if blocklist:
        clauses.append("matched_list = ?" if match == "exact" else "matched_list LIKE ? ESCAPE '!'")
        args.append(blocklist if match == "exact" else literal_pattern(blocklist, match))
    if decision == "blocked":
        clauses.append("blocked=1")
    elif decision == "whitelisted":
        clauses.append(
            "blocked=0 AND (matched_list_type='whitelist' OR reason IN ('whitelist_match','endpoint_whitelisted','scope_whitelisted'))"
        )
    elif decision == "allowed":
        clauses.append(
            "blocked=0 AND COALESCE(matched_list_type,'')<>'whitelist' "
            "AND COALESCE(reason,'') NOT IN ('whitelist_match','endpoint_whitelisted','scope_whitelisted')"
        )

    display_timezone = system_default_timezone()
    try:
        start_utc = query_range_bound(start, display_timezone)
        end_utc = query_range_bound(end, display_timezone, end=True)
        if start_utc and end_utc and start_utc >= end_utc:
            raise ValueError("Start must be before or equal to end")
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if start_utc:
        clauses.append("ts >= ?")
        args.append(start_utc)
    if end_utc:
        clauses.append("ts < ?")
        args.append(end_utc)

    limit = max(25, min(limit, 500))
    refresh = refresh if refresh in {0, 5, 10, 15, 30, 60} else 0
    pinned = snapshot is not None or page_number > 1 or before is not None or after is not None
    with db.connect() as con:
        if snapshot is None:
            snapshot = con.execute("SELECT COALESCE(MAX(id),0) AS latest FROM query_log").fetchone()["latest"]
        clauses.append("id <= ?")
        args.append(snapshot)
        where = " WHERE " + " AND ".join(clauses)
        count_key = (db.backend, db.path, tuple(clauses), tuple(args if pinned else args[:-1]), pinned)
        if not pinned and len(clauses) == 1:
            total = retained_totals(con)["queries"]
        else:
            total = query_counts.get(count_key, lambda: con.execute(
                "SELECT COUNT(*) AS total FROM query_log" + where, args).fetchone()["total"])
        pages = max(1, (total + limit - 1) // limit)
        page_number = min(page_number, pages)
        offset = (page_number - 1) * limit
        if before is not None:
            rows = con.execute("SELECT * FROM query_log" + where + " AND id < ? ORDER BY id DESC LIMIT ?",
                               [*args, before, limit]).fetchall()
        elif after is not None:
            rows = list(reversed(con.execute("SELECT * FROM query_log" + where + " AND id > ? ORDER BY id ASC LIMIT ?",
                                            [*args, after, limit]).fetchall()))
        else:
            # Offset is only used for explicit page bookmarks / Last, not
            # Next/Previous navigation, which remains constant-cost by ID.
            rows = con.execute("SELECT * FROM query_log" + where + " ORDER BY id DESC LIMIT ? OFFSET ?",
                               [*args, limit, offset]).fetchall()
        rows_only = request.url.path == "/queries/rows"
        if not rows_only:
            server_rows = query_choices.get((db.backend, db.path, "server_id"), lambda: con.execute(
                "SELECT DISTINCT server_id FROM query_log WHERE server_id IS NOT NULL AND TRIM(server_id)<>'' ORDER BY server_id COLLATE NOCASE"
            ).fetchall())
            target_rows = query_choices.get((db.backend, db.path, "matched_scope"), lambda: con.execute(
                "SELECT DISTINCT matched_scope FROM query_log WHERE matched_scope IS NOT NULL AND TRIM(matched_scope)<>'' ORDER BY matched_scope COLLATE NOCASE"
            ).fetchall())
            blocklist_rows = query_choices.get((db.backend, db.path, "matched_list"), lambda: con.execute(
                "SELECT DISTINCT matched_list FROM query_log WHERE matched_list IS NOT NULL AND TRIM(matched_list)<>'' ORDER BY matched_list COLLATE NOCASE"
            ).fetchall())

    query_client_names = log_client_names(rows)
    display_timezone = system_default_timezone()
    trs = "".join(
        f'<tr data-query-row="{int(r["id"])}"><td class="query-domain"><b>{esc(r["qname"])}</b>'
        f'<small>{esc(r["qtype"])}</small></td>'
        f'<td>{client_identity_html(r["client_ip"], query_client_names)}</td>'
        f'<td>{decision_pill_html(r)}<small class="query-match">{esc(decision_match_text(r))}</small></td>'
        f'<td class="query-response">{esc(response_time_text(r["response_time_ms"]))}</td>'
        f'<td>{esc(format_timestamp_for_timezone(r["ts"], display_timezone))}'
        f'{query_details_html(r, format_timestamp_for_timezone(r["ts"], display_timezone))}</td></tr>'
        for r in rows
    ) or '<tr><td colspan="5" class="empty">No matching queries. Try a different domain or clear your filters.</td></tr>'

    first = offset + 1 if rows else 0
    last = offset + len(rows) if rows else 0
    summary = f"Showing {first:,}–{last:,} of {total:,} matching requests · times shown in {display_timezone}."
    parameters = dict(q=q, client=client, server=server, target=target, blocklist=blocklist,
                      decision=decision, limit=limit, refresh=refresh, start=start, end=end, match=match)
    def page_link(number, label, **cursor):
        url = "/queries?" + urlencode({**parameters, "page": number, "snapshot": snapshot, **cursor})
        return f'<a class="small-button" href="{esc(url)}">{label}</a>'
    controls = []
    if page_number > 1:
        controls.extend([page_link(1, "First"), page_link(page_number - 1, "Previous", **({"after": rows[0]["id"]} if rows else {}))])
    controls.append(f'<span aria-current="page">Page {esc(f"{page_number:,}")} of {pages:,}</span>')
    if page_number < pages:
        controls.extend([page_link(page_number + 1, "Next", **({"before": rows[-1]["id"]} if rows else {})), page_link(pages, "Last")])
    latest_url = "/queries?" + urlencode(parameters)
    controls.append(f'<a class="text-link" href="{esc(latest_url)}">Latest results</a>')
    pagination = '<nav class="query-pagination" aria-label="Query log pages">' + "".join(controls) + '</nav>'
    if rows_only:
        return HTMLResponse(f'<table class="query-table"><tbody>{trs}</tbody></table><span class="result-count">{total:,} results</span><div class="query-head"><p>{esc(summary)}</p></div>{pagination}', headers={"Cache-Control": "no-store"})

    server_options = '<option value="">All servers</option>' + "".join(
        f'<option value="{esc(row["server_id"])}"'
        f'{" selected" if server == row["server_id"] else ""}>'
        f'{esc(row["server_id"])}</option>'
        for row in server_rows
    )
    target_options = '<option value="">All policy targets</option>' + "".join(
        f'<option value="{esc(row["matched_scope"])}"'
        f'{" selected" if target == row["matched_scope"] else ""}>'
        f'{esc(row["matched_scope"])}</option>'
        for row in target_rows
    )
    blocklist_options = "".join(
        f'<option value="{esc(row["matched_list"])}"></option>'
        for row in blocklist_rows
    )
    refresh_options = "".join(
        f'<option value="{seconds}"{" selected" if refresh == seconds else ""}>{label}</option>'
        for seconds, label in (
            (0, "Auto refresh off"),
            (5, "Refresh every 5s"),
            (10, "Refresh every 10s"),
            (15, "Refresh every 15s"),
            (30, "Refresh every 30s"),
            (60, "Refresh every 60s"),
        )
    )

    match_options = "".join(f'<option value="{value}"{" selected" if match == value else ""}>{label}</option>'
                            for value, label in (("contains", "Contains"), ("prefix", "Starts with"), ("exact", "Exact match")))
    body = f'''<section class="panel" data-query-log-refresh="{esc(refresh)}" data-query-snapshot="{1 if pinned else 0}">
      <div class="panel-head query-head">
        <div><div class="panel-kicker">DNS activity</div><h3>Decision history</h3>
        <p>{esc(summary)}</p></div>
        <div class="query-toolbar"><label class="density-control">Density<select data-table-density><option value="comfortable">Comfortable</option><option value="compact">Compact</option></select></label><span class="result-count">{total:,} results</span></div>
      </div>
      <form class="filter-bar query-filter-bar" method="get">
        <label>Text matching<select name="match">{match_options}</select></label>
        <label>Domain<input name="q" value="{esc(q)}" placeholder="Domain contains…"></label>
        <label>Client IP or hostname<input name="client" value="{esc(client)}" placeholder="Client IP or hostname…"></label>
        <label>DNS server<select name="server">{server_options}</select></label>
        <label>Policy target<select name="target">{target_options}</select></label>
        <label>List name<input name="blocklist" value="{esc(blocklist)}" list="query-blocklists" placeholder="List name contains…"></label>
        <datalist id="query-blocklists">{blocklist_options}</datalist>
        <label>Decision<select name="decision">
          <option value="">All decisions</option>
          <option value="blocked" {"selected" if decision=="blocked" else ""}>Blocked</option>
          <option value="whitelisted" {"selected" if decision=="whitelisted" else ""}>Whitelisted</option>
          <option value="allowed" {"selected" if decision=="allowed" else ""}>Allowed</option>
        </select></label>
        <label>From ({esc(display_timezone)})<input type="datetime-local" step="1" name="start" value="{esc(start)}"></label>
        <label>Through ({esc(display_timezone)})<input type="datetime-local" step="1" name="end" value="{esc(end)}"></label>
        <label>Results per page<input type="number" name="limit" min="25" max="500" step="1" value="{esc(limit)}"></label>
        <label>Auto refresh<select name="refresh" title="Query log auto refresh interval">{refresh_options}</select></label>
        <button class="primary-button">Filter</button>
      </form>
      <p class="panel-help">Filtered counts refresh at most every five seconds. Retention may remove older rows while browsing.</p>
      <p class="query-refresh-status" data-query-refresh-status role="status" aria-live="polite"></p>
      <div class="table-wrap"><table class="query-table">
        <thead><tr><th>Domain / type</th><th>Client</th><th>Decision / match</th><th>Response time</th><th>Time / details</th></tr></thead>
        <tbody>{trs}</tbody>
      </table></div>
      {pagination}
    </section>'''
    return page(request, "Query Log", "queries", body, s)


def dashboard_alerts_html():
    alerts = []
    logger = engine.logger.status()
    if not logger["running"]:
        alerts.append("The query logger has stopped.")
    if logger["dropped_rows"]:
        alerts.append(f'{logger["dropped_rows"]:,} log rows have been dropped since startup.')
    if logger["uncertain_rows"]:
        alerts.append(f'{logger["uncertain_rows"]:,} log writes have an uncertain commit result.')
    if logger["last_error"]:
        alerts.append("Query logging is reporting a database error.")
    if logger["queue_depth"] >= 5000:
        alerts.append(f'Query logging is falling behind: {logger["queue_depth"]:,} rows queued.')
    if not refresher.status()["running"]:
        alerts.append("The list refresh worker is not running.")
    if not engine.ptr_resolver.running:
        alerts.append("The PTR resolver worker is not running.")
    stale_keys = sum(1 for key in auth.list_api_keys() if key["needs_rotation"])
    if stale_keys:
        alerts.append(f'{stale_keys:,} API key{"s" if stale_keys != 1 else ""} from before 1.20.17 no longer authenticate{"s" if stale_keys == 1 else ""}; rotate {"them" if stale_keys != 1 else "it"} on the Access & Security page.')
    now = datetime.now(timezone.utc)
    with db.connect() as con:
        rows = con.execute("SELECT name,last_refresh_attempt,last_error,refresh_minutes FROM blocklists WHERE source_type='url' AND enabled=1").fetchall()
    for row in rows:
        attempted = parse_utc_timestamp(str(row["last_refresh_attempt"] or ""))
        if row["last_error"]:
            alerts.append(f'List “{row["name"]}” failed to refresh; its previous contents remain in use.')
        elif attempted is None or (now - attempted).total_seconds() > max(120, int(row["refresh_minutes"]) * 120):
            alerts.append(f'List “{row["name"]}” is awaiting refresh or is overdue.')
    if not alerts:
        return '<div class="health-summary"><span class="big-dot green"></span>Background services are healthy</div>'
    items = "".join(f'<li>{esc(item)}</li>' for item in alerts[:12])
    return f'<section class="panel operational-alerts" role="status"><h3>Needs attention</h3><ul>{items}</ul><a class="text-link" href="/settings#runtime">Runtime diagnostics</a> · <a class="text-link" href="/lists">Review lists</a></section>'


@app.get("/policy-test", response_class=HTMLResponse)
@console_read
def policy_test_page(request: Request, client: str = "", domain: str = "", record_type: str = "A", at: str = ""):
    session = require_session(request)
    result_html = ""
    zone = system_default_timezone()
    if client or domain:
        failure = "Client IP must be a valid IPv4 or IPv6 address"
        try:
            address = str(ipaddress.ip_address(client.strip()))
            failure = "Enter a valid domain name and DNS record type"
            question = Question(name=domain.strip(), type=record_type)
            failure = "Preview time must be a valid local date and time"
            when = datetime.fromisoformat(query_range_bound(at, zone)) if at else datetime.now(timezone.utc)
            failure = "The policy preview could not be generated"
            result = inspect_policy(engine, address, question.name, question.type, when)
            decision = result["decision"]
            outcome = "Ignored" if result["ignored"] else "Blocked" if decision["block"] else "Allowed"
            scope_rows = "".join(f'<tr><td><a href="/scopes/{row["id"]}/edit">{esc(row["name"])}</a><small>{esc(row["target"])}</small></td>'
                f'<td>{"Whitelist" if row["whitelisted"] else esc(row["state"])}</td>'
                f'<td>{"Active" if row["schedule_active"] else "Inactive"} · {esc(row["timezone"])}<small>{esc(row["schedule_summary"])}</small></td></tr>'
                for row in result["scopes"]) or '<tr><td colspan="3">No matching target. The unmatched-client default is ' + esc(result["unmatched_scope_action"]) + '.</td></tr>'
            list_rows = "".join(f'<tr><td><a href="/{"whitelists" if row["type"] == "whitelist" else "lists"}/{row["id"]}/edit">{esc(row["name"])}</a></td>'
                f'<td>{esc(row["type"])}</td><td>{"Active" if row["enabled"] and row["schedule_active"] else "Inactive"} · {esc(row["timezone"])}</td><td>{esc(row["matched_domain"] or "No domain match")}</td></tr>'
                for row in result["lists"]) or '<tr><td colspan="4">No applicable lists.</td></tr>'
            result_html = f'''<section class="panel policy-test-result"><div class="panel-kicker">Decision preview</div><h3>{outcome}</h3>
              <p><b>{esc(decision["reason"])}</b> · {esc(format_timestamp_for_timezone(result["time"], zone))}</p>
              <dl class="policy-explanation"><div><dt>Winning target</dt><dd>{esc(decision.get("matched_scope") or "None")}</dd></div>
              <div><dt>Winning list / domain</dt><dd>{esc(decision.get("matched_list") or "None")} · {esc(decision.get("matched_domain") or "—")}</dd></div>
              <div><dt>Learned PTR hostname</dt><dd>{esc(result["hostname"] or "Not currently known; hostname targets cannot match yet")}</dd></div></dl>
              <p class="panel-help">An active whitelist target overrides filtering targets. Otherwise the highest-priority matching target (endpoint, then hostname, then network) supplies scoped lists and pause behavior. Global lists still apply; whitelist domains win. Global pause and ignored types bypass filtering.</p>
              <h4>Matching targets and schedules</h4><div class="table-wrap"><table><thead><tr><th>Target</th><th>Mode</th><th>Schedule</th></tr></thead><tbody>{scope_rows}</tbody></table></div>
              <h4>Applicable lists before bypass rules</h4><div class="table-wrap"><table><thead><tr><th>List</th><th>Type</th><th>Schedule</th><th>Domain match</th></tr></thead><tbody>{list_rows}</tbody></table></div></section>'''
        except (ValueError, TypeError):
            # Exception text can carry internal detail; keep it in the server log.
            log.info("Policy preview rejected: %s", failure, exc_info=True)
            result_html = f'<div class="flash bad" role="alert">{esc(failure)}</div>'
    body = f'''<section class="panel"><h3>Test a policy decision</h3><p>Uses the active policy and currently learned PTR name. This preview does not send DNS requests, create log rows, or change settings.</p>
      <form method="get" class="form-grid"><label>Client IP<input name="client" value="{esc(client)}" required placeholder="192.168.1.42"></label>
      <label>Domain<input name="domain" value="{esc(domain)}" required placeholder="example.com"></label>
      <label>Record type<input name="record_type" value="{esc(record_type)}" required maxlength="16"></label>
      <label>Optional time ({esc(zone)})<input type="datetime-local" name="at" value="{esc(at)}" step="1"></label>
      <p class="panel-help full">Leave time blank for now. On an autumn clock change, an ambiguous time uses its first occurrence.</p>
      <button class="primary-button">Test decision</button></form></section>{result_html}'''
    return page(request, "Policy Tester", "policy-test", body, session)


@app.get("/queries/{query_id}/target")
@console_read
def query_target_link(query_id: int, request: Request):
    require_session(request)
    with db.connect() as con:
        row = con.execute("SELECT s.id FROM scopes s JOIN query_log q ON q.matched_scope=s.name WHERE q.id=?", (query_id,)).fetchone()
    return redirect(f'/scopes/{row["id"]}/edit') if row else redirect('/scopes', error="The logged target was renamed, removed, or its log row expired")


@app.get("/queries/{query_id}/list")
@console_read
def query_list_link(query_id: int, request: Request):
    require_session(request)
    with db.connect() as con:
        row = con.execute("SELECT b.id,b.list_type FROM blocklists b JOIN query_log q ON q.matched_list=b.name WHERE q.id=?", (query_id,)).fetchone()
    return redirect(f'{_list_base_path(row)}/{row["id"]}/edit') if row else redirect('/lists', error="The logged list was renamed, removed, or its log row expired")


@app.get("/queries/{query_id}/actions", response_class=HTMLResponse)
@console_read
def query_actions_page(query_id: int, request: Request):
    session = require_session(request)
    with db.connect() as con:
        row = con.execute("SELECT qname,client_ip,qtype FROM query_log WHERE id=?", (query_id,)).fetchone()
        lists = con.execute("SELECT id,name,list_type FROM blocklists WHERE source_type='manual' ORDER BY list_type,name COLLATE NOCASE").fetchall()
    if not row:
        return redirect('/queries', error="This log record has expired")
    options = "".join(f'<option value="{item["id"]}">{"Whitelist" if item["list_type"] == "whitelist" else "Block list"} · {esc(item["name"])}</option>' for item in lists)
    tester = '/policy-test?' + urlencode({'client': row['client_ip'], 'domain': row['qname'], 'record_type': row['qtype'] or 'A'})
    body = f'''<section class="panel"><h3>{esc(row["qname"])}</h3><p>Add this domain to an existing manual list. The domain and its subdomains will follow that list's targeting and schedule.</p>
      <a class="text-link" href="{esc(tester)}">Preview current policy →</a>
      <form method="post" action="/admin/query-domain" class="form-grid"><input type="hidden" name="csrf_token" value="{esc(session.csrf_token)}">
      <label>Domain<input name="domain" value="{esc(row["qname"])}" required></label><label>Destination list<select name="list_id" required>{options}</select></label>
      <button class="primary-button" {"disabled" if not lists else ""}>Add domain</button></form>
      <p class="panel-help">URL-backed and uploaded lists are excluded because replacement imports would overwrite this edit. <a href="/lists#add-list">Create a manual block list</a> or <a href="/whitelists#add-list">whitelist</a>.</p>
      <a class="text-link" href="/queries">← Query Log</a></section>'''
    return page(request, "Domain actions", "queries", body, session)


@app.post("/admin/query-domain")
@admin_action(require_session)
def query_add_domain(request: Request):
    _, form = require_post_session(request)
    domain = normalize_domain(str(form.get("domain", "")))
    try:
        list_id = int(form.get("list_id", ""))
    except (TypeError, ValueError):
        return redirect('/queries', error="Select a manual list")
    if not domain:
        return redirect('/queries', error="Enter a valid domain with at least two labels")
    with db.connect() as con:
        con.execute("BEGIN IMMEDIATE")
        row = con.execute("SELECT * FROM blocklists WHERE id=?", (list_id,)).fetchone()
        if not row or row["source_type"] != "manual":
            con.execute("ROLLBACK")
            return redirect('/queries', error="Select an existing manual list")
        db.add_list_domain(con, list_id, domain)
        _refresh_manual_list_count(con, list_id)
        con.execute("COMMIT")
    engine.reload_lists()
    return redirect(f'{_list_base_path(row)}/{list_id}/edit', notice=f'Added {domain}')

@app.get("/security", response_class=HTMLResponse)
@console_read
def security_page(request: Request):
    s = require_session(request)
    keys = auth.list_api_keys()
    cards = ""
    for k in keys:
        cards += f'''<article class="key-card"><div><h3>{esc(k["name"])}</h3><p class="mono">{esc(k["key_prefix"])}</p><small>Last used: {esc(format_timestamp_for_timezone(k["last_used_at"], system_default_timezone()) or "Never")}</small></div><span class="pill {"red" if k["needs_rotation"] else "green" if k["enabled"] else "gray"}">{"Rotation required" if k["needs_rotation"] else "Enabled" if k["enabled"] else "Disabled"}</span>
        <div class="actions"><form method="post" action="/admin/api-keys/{k["id"]}/toggle"><input type="hidden" name="csrf_token" value="{esc(s.csrf_token)}"><input type="hidden" name="enabled" value="{"0" if k["enabled"] else "1"}"><button class="small-button">{"Disable" if k["enabled"] else "Enable"}</button></form><form method="post" action="/admin/api-keys/{k["id"]}/delete"><input type="hidden" name="csrf_token" value="{esc(s.csrf_token)}"><button class="small-button danger">Delete</button></form></div></article>'''
    reveal = getattr(request.state, "new_api_key", None)
    reveal_box = f'<div class="secret-box"><b>Copy this API key now</b><code>{esc(reveal)}</code><p>It will not be shown again.</p></div>' if reveal else ""
    body = f'''{reveal_box}<div class="split-grid"><section class="panel action-panel"><div class="panel-kicker">Console access</div><h3>Administrator credentials</h3><p class="panel-help">Update the account used to sign in to this Blockinator console.</p><form method="post" action="/admin/credentials" class="form-grid"><input type="hidden" name="csrf_token" value="{esc(s.csrf_token)}"><label>Username<input name="username" value="{esc(s.username)}" required></label><label>Current password<input type="password" name="current_password" required></label><label>New password<input type="password" name="new_password"></label><label>Confirm new password<input type="password" name="confirm_password"></label><button class="primary-button">Update credentials</button></form></section>
    <section class="panel action-panel" id="create-key"><div class="panel-kicker">Resolver access</div><h3>Create API key</h3><p class="panel-help">Give each DNS server its own named credential so keys can be rotated or revoked independently.</p><form method="post" action="/admin/api-keys" class="form-grid"><input type="hidden" name="csrf_token" value="{esc(s.csrf_token)}"><label class="full">Key name<input name="name" placeholder="Primary Technitium" required></label><button class="primary-button">Generate key</button></form></section></div>
    <section class="panel"><div class="panel-head"><div><h3>API keys</h3><p>Multiple resolvers can authenticate independently. Secrets are stored only as hashes.</p></div></div><div class="card-grid">{cards or '<div class="empty-card">No API keys.</div>'}</div></section>'''
    response = page(request, "Access & Security", "security", body, s)
    response.headers["Cache-Control"] = "no-store"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response

@app.post("/admin/credentials")
@admin_action(require_session)
def update_credentials(request: Request):
    s, form = require_post_session(request)
    username = str(form.get("username","")).strip()
    current = str(form.get("current_password",""))
    new = str(form.get("new_password",""))
    confirm = str(form.get("confirm_password",""))
    if new != confirm:
        return redirect("/security", error="New passwords do not match")
    try:
        canonical = auth.update_admin_credentials(s.user_id, current, username, new or None)
    except ValueError as e:
        return redirect("/security", error=str(e))
    ns = auth.create_session(s.user_id, canonical)
    response = redirect("/security", notice="Administrator credentials updated")
    set_session_cookie(response, request, ns)
    return response

@app.post("/admin/api-keys")
@admin_action(require_session)
def create_key(request: Request):
    _, form = require_post_session(request)
    try:
        _id, raw = auth.create_api_key(str(form.get("name","")).strip())
        request.state.new_api_key = raw
        return security_page.__wrapped__(request)
    except ValueError as e:
        return redirect("/security", error=str(e))

@app.post("/admin/api-keys/{key_id}/toggle")
@admin_action(require_session)
def toggle_key(key_id: int, request: Request):
    _, form = require_post_session(request)
    with db.connect() as con:
        row = con.execute("SELECT enabled FROM api_keys WHERE id=?", (key_id,)).fetchone()
    if not row:
        return redirect("/security", error="API key not found")
    try:
        auth.set_api_key_enabled(key_id, desired_enabled(form, bool(row["enabled"])))
    except ValueError as e:
        return redirect("/security", error=str(e))
    return redirect("/security", notice="API key state updated")

@app.post("/admin/api-keys/{key_id}/delete")
@admin_action(require_session)
def delete_key(key_id: int, request: Request):
    require_post_session(request)
    try:
        auth.delete_api_key(key_id)
    except ValueError as e:
        return redirect("/security", error=str(e))
    return redirect("/security", notice="API key deleted")

@app.get("/settings", response_class=HTMLResponse)
@console_read
def settings_page(request: Request):
    s = require_session(request)
    snapshot = engine.snapshot
    mode = snapshot.response_mode
    unmatched_scope_action = snapshot.unmatched_scope_action
    global_blocklist_scope_mode = snapshot.global_blocklist_scope_mode
    ignored_record_types = snapshot.ignored_record_types
    ignored_record_types_label = ", ".join(
        record_type
        for record_type, _description in DNS_RECORD_TYPE_OPTIONS
        if record_type in ignored_record_types
    ) or "None"
    record_type_options_html = "".join(
        f"""<label class="record-type-option">
          <input type="checkbox" name="ignored_record_types" value="{esc(record_type)}" {"checked" if record_type in ignored_record_types else ""}>
          <span><b>{esc(record_type)}</b><small>{esc(description)}</small></span>
        </label>"""
        for record_type, description in DNS_RECORD_TYPE_OPTIONS
    )
    retention = str(engine.logger.max_rows)
    retention_days = str(engine.logger.max_age_days)
    log_request_json = engine.logger.capture_request_json
    default_timezone = system_default_timezone()
    timezone_options_html = "".join(
        f'<option value="{esc(name)}"></option>'
        for name in sorted(available_timezones() | {default_timezone})
    )
    ui_theme = application_theme()
    ptr_status = engine.ptr_status()
    tls_status = tls_manager.status()
    tls_settings = tls_status.settings
    https_port = os.getenv("HTTPS_PORT", "8443")
    request_is_https = request.url.scheme == "https"
    http_behavior_label = (
        "Redirect to HTTPS" if tls_settings.http_redirect else "Direct HTTP allowed"
    )
    tls_mode_label = {
        "http": "HTTP only",
        "upload": "Uploaded certificate",
        "acme": "ACME",
    }.get(tls_settings.mode, "HTTP only")
    cert_info = tls_status.uploaded_certificate
    cert_expiry = (
        cert_info.not_after.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        if cert_info is not None
        else "—"
    )
    cert_sans = ", ".join(cert_info.dns_names) if cert_info and cert_info.dns_names else "—"
    tls_error_html = (
        f'<div class="list-warning"><b>Last TLS error:</b> {esc(tls_status.last_error)}</div>'
        if tls_status.last_error
        else ""
    )
    age_summary = (
        "Disabled"
        if str(retention_days) == "0"
        else f'{esc(retention_days)} day{"s" if str(retention_days) != "1" else ""}'
    )
    row_summary = "Disabled" if retention == "0" else f"{int(retention):,}"
    retention_summary = " or ".join(
        part
        for part in (
            "" if str(retention_days) == "0" else age_summary,
            "" if retention == "0" else f"{row_summary} rows",
        )
        if part
    )
    tls_http_hidden = "" if tls_settings.mode == "http" else " hidden"
    tls_upload_hidden = "" if tls_settings.mode == "upload" else " hidden"
    tls_acme_hidden = "" if tls_settings.mode == "acme" else " hidden"
    tls_http_disabled = "" if tls_settings.mode == "http" else " disabled"
    tls_upload_disabled = "" if tls_settings.mode == "upload" else " disabled"
    tls_acme_disabled = "" if tls_settings.mode == "acme" else " disabled"
    update_status = update_checker.status()
    _, update_state_label = update_presentation(update_status)
    update_latest_label = (
        f"v{update_status.latest_version}"
        if update_status.enabled and update_status.latest_version
        else "Unknown"
    )
    update_checked_label = (
        format_timestamp_for_timezone(update_status.checked_at, default_timezone)
        if update_status.enabled and update_status.checked_at
        else "Never"
    )
    update_release_html = (
        f'<p class="panel-help update-release-link">Blockinator v{esc(update_status.latest_version)} is available. '
        f'<a class="text-link" href="{esc(update_status.release_url)}" target="_blank" rel="noopener noreferrer">'
        f'Read the release notes and upgrade steps</a></p>'
        if update_status.update_available
        else ""
    )
    update_check_now_html = (
        f'''<form method="post" action="/admin/updates/check" class="editor-actions">
            <input type="hidden" name="csrf_token" value="{esc(s.csrf_token)}">
            <button type="submit" class="small-button">Check now</button>
          </form>'''
        if update_status.enabled
        else ""
    )

    body = f'''<div class="settings-page" data-settings-tabs>
      <nav class="settings-tabs" role="tablist" aria-label="System Settings sections">
        <button type="button" class="settings-tab-button" role="tab" data-settings-tab="general" id="settings-tab-general" aria-controls="settings-general">
          <span class="settings-tab-icon">{icon("settings")}</span>
          <span><b>DNS & logs</b><small>Responses, retention, timezone</small></span>
        </button>
        <button type="button" class="settings-tab-button" role="tab" data-settings-tab="record-types" id="settings-tab-record-types" aria-controls="settings-record-types">
          <span class="settings-tab-icon">{icon("lists")}</span>
          <span><b>Ignored records</b><small>Bypass selected DNS types</small></span>
        </button>
        <button type="button" class="settings-tab-button" role="tab" data-settings-tab="tls" id="settings-tab-tls" aria-controls="settings-tls">
          <span class="settings-tab-icon">{icon("shield")}</span>
          <span><b>HTTPS & TLS</b><small>Certificates and ACME</small></span>
        </button>
        <button type="button" class="settings-tab-button" role="tab" data-settings-tab="appearance" id="settings-tab-appearance" aria-controls="settings-appearance">
          <span class="settings-tab-icon">{icon("appearance")}</span>
          <span><b>Appearance</b><small>Light or dark interface</small></span>
        </button>
        <button type="button" class="settings-tab-button" role="tab" data-settings-tab="runtime" id="settings-tab-runtime" aria-controls="settings-runtime">
          <span class="settings-tab-icon">{icon("server")}</span>
          <span><b>Runtime</b><small>Service and storage status</small></span>
        </button>
      </nav>

      <section id="settings-general" class="settings-tab-panel" role="tabpanel" aria-labelledby="settings-tab-general" data-settings-panel="general">
        <section class="panel action-panel">
          <div class="panel-kicker">DNS behavior</div>
          <h3>Blocked response & logging</h3>
          <p class="panel-help">Configure blocked DNS responses, unmatched-target behavior, query-history retention, and the system timezone.</p>
          <form method="post" action="/admin/settings" class="form-grid">
            <input type="hidden" name="csrf_token" value="{esc(s.csrf_token)}">

            <div class="form-section full">
              <div class="form-section-head">
                <div><b>Global list reach</b><p>Control whether lists marked Global also apply to clients that do not match an active policy target.</p></div>
                <span>{"All clients" if global_blocklist_scope_mode == "all_clients" else "Matched targets only"}</span>
              </div>
              <label class="full">Apply global lists to
                <select name="global_blocklist_scope_mode">
                  <option value="all_clients" {"selected" if global_blocklist_scope_mode=="all_clients" else ""}>All clients, including clients with no matching policy target</option>
                  <option value="matched_scopes" {"selected" if global_blocklist_scope_mode=="matched_scopes" else ""}>Matched policy targets only</option>
                </select>
                <small>Matched policy targets only means globally assigned lists are skipped when no active endpoint, hostname, or network target matches.</small>
              </label>
            </div>

            <div class="form-section full">
              <div class="form-section-head">
                <div><b>No matching policy target</b><p>Choose what happens after applicable whitelists and block lists are evaluated when no active endpoint, hostname, or network target matches the client.</p></div>
                <span>{"Allow" if unmatched_scope_action == "allow" else "Deny"}</span>
              </div>
              <label class="full">Default action
                <select name="unmatched_scope_action">
                  <option value="allow" {"selected" if unmatched_scope_action=="allow" else ""}>Allow</option>
                  <option value="deny" {"selected" if unmatched_scope_action=="deny" else ""}>Deny</option>
                </select>
                <small>If global lists are limited to matched targets, an unmatched client skips those lists first and then uses this Allow/Deny fallback.</small>
              </label>
            </div>

            <label class="full">Response mode
              <select name="block_response">
                <option value="nxdomain" {"selected" if mode=="nxdomain" else ""}>NXDOMAIN</option>
                <option value="refused" {"selected" if mode=="refused" else ""}>REFUSED</option>
                <option value="nodata" {"selected" if mode=="nodata" else ""}>NODATA</option>
                <option value="zero" {"selected" if mode=="zero" else ""}>0.0.0.0 / ::</option>
              </select>
            </label>

            <div class="form-section full log-retention-section">
              <div class="form-section-head">
                <div><b>Query log retention</b><p>Set a maximum age, a maximum row count, or both. Blockinator removes a row when it exceeds any limit that is set; enter 0 to turn a limit off.</p></div>
                <span>{retention_summary}</span>
              </div>
              <div class="retention-grid">
                <label>Maximum age (days)
                  <input type="number" min="0" max="3650" name="max_query_log_age_days" value="{esc(retention_days)}">
                  <small>0 turns the age limit off.</small>
                </label>
                <label>Maximum rows
                  <input type="number" min="0" max="5000000" name="max_query_logs" value="{esc(retention)}">
                  <small>0 turns the row limit off, so only the age limit applies. Otherwise 1,000 to 5,000,000; the oldest rows are removed first.</small>
                </label>
              </div>
              <label class="full checkbox-row">
                <input type="checkbox" name="log_request_json" value="1" {"checked" if log_request_json else ""}>
                <span><b>Store full policy request JSON</b><small>Disabled by default to reduce serialization work, database writes, and log size. Enable only when raw request payloads are needed for troubleshooting.</small></span>
              </label>
            </div>

            <div class="form-section full">
              <div class="form-section-head">
                <div><b>Default timezone</b><p>Used to display log timestamps and as the default for new schedules. Existing schedules keep their saved timezone.</p></div>
                <span>{esc(default_timezone)}</span>
              </div>
              <label class="full">IANA timezone
                <input name="default_timezone" value="{esc(default_timezone)}" list="timezone-options" placeholder="America/New_York" required>
                <small>Type to search all available IANA time zones, including UTC.</small>
              </label>
              <datalist id="timezone-options">
                {timezone_options_html}
              </datalist>
            </div>

            <button class="primary-button full">Save DNS & log settings</button>
          </form>
        </section>
      </section>

      <section id="settings-record-types" class="settings-tab-panel" role="tabpanel" aria-labelledby="settings-tab-record-types" data-settings-panel="record-types" hidden>
        <section class="panel action-panel record-type-settings-panel">
          <div class="panel-kicker">Policy bypass</div>
          <h3>Ignored DNS record types</h3>
          <p class="panel-help">Selected record types bypass policy evaluation immediately. Blockinator returns an allow decision without PTR observation, block/whitelist processing, response-time logging, or a Query Log entry.</p>
          <form method="post" action="/admin/settings/ignored-record-types" class="record-type-settings-form">
            <input type="hidden" name="csrf_token" value="{esc(s.csrf_token)}">
            <div class="form-section">
              <div class="form-section-head">
                <div><b>Record types to ignore</b><p>Check every DNS question type that Blockinator should leave entirely to the upstream DNS server.</p></div>
                <span>{esc(ignored_record_types_label)}</span>
              </div>
              <div class="record-type-grid">
                {record_type_options_html}
              </div>
            </div>
            <div class="record-type-note">
              <b>Short-circuit behavior</b>
              <span>Selected record types are skipped. Other questions are still evaluated; only requests containing entirely ignored types bypass the Query Log.</span>
            </div>
            <button class="primary-button" type="submit">Save ignored record types</button>
          </form>
        </section>
      </section>

      <section id="settings-tls" class="settings-tab-panel" role="tabpanel" aria-labelledby="settings-tab-tls" data-settings-panel="tls" hidden>
        <section class="panel action-panel tls-settings-panel">
          <div class="panel-kicker">Transport security</div>
          <h3>HTTPS & certificates</h3>
          <p class="panel-help">Choose how Blockinator should handle HTTPS. Only settings for the selected setup type are shown.</p>
          {tls_error_html}
          <form method="post" action="/admin/settings/tls" enctype="multipart/form-data" class="form-grid" data-tls-settings-form>
            <input type="hidden" name="csrf_token" value="{esc(s.csrf_token)}">

            <div class="tls-mode-selector full">
              <label>HTTPS setup type
                <select name="tls_mode" data-tls-mode-select>
                  <option value="http" {"selected" if tls_settings.mode=="http" else ""}>HTTP only</option>
                  <option value="upload" {"selected" if tls_settings.mode=="upload" else ""}>Use my certificate</option>
                  <option value="acme" {"selected" if tls_settings.mode=="acme" else ""}>Automatic certificate with ACME</option>
                </select>
              </label>
              <div class="tls-mode-description" data-tls-mode-description>
                Choose a setup type to see only the options needed for that configuration.
              </div>
            </div>

            <fieldset class="tls-mode-fields full" data-tls-mode-fields="http"{tls_http_hidden}{tls_http_disabled}>
              <div class="tls-mode-empty">
                <span class="tls-mode-empty-icon">○</span>
                <div>
                  <b>HTTP only</b>
                  <p>Blockinator will stay on the HTTP listener and Caddy will not configure an HTTPS site. No certificate settings are required.</p>
                </div>
              </div>
            </fieldset>

            <fieldset class="tls-mode-fields full" data-tls-mode-fields="upload"{tls_upload_hidden}{tls_upload_disabled}>
              <div class="form-section full">
                <div class="form-section-head">
                  <div><b>HTTPS identity</b><p>Choose the DNS name clients will use and provide the certificate that covers it.</p></div>
                  <span>Port {esc(https_port)}</span>
                </div>
                <label class="full">HTTPS hostname
                  <input name="tls_hostname" value="{esc(tls_settings.hostname)}" placeholder="blockinator.example.com">
                  <small>Use a fully qualified DNS hostname covered by the uploaded certificate.</small>
                </label>
              </div>

              <div class="form-section full">
                <div class="form-section-head">
                  <div><b>Certificate files</b><p>Upload a PEM certificate/full-chain and matching unencrypted PEM private key. Leave a file blank to keep the currently stored copy.</p></div>
                  <span>{"Certificate + key stored" if tls_status.uploaded_cert_present and tls_status.uploaded_key_present else "Incomplete"}</span>
                </div>
                <label>Certificate / full chain
                  <input type="file" name="tls_certificate" accept=".pem,.crt,.cer,application/x-pem-file">
                  <small>{"Stored certificate available." if tls_status.uploaded_cert_present else "No certificate stored."}</small>
                </label>
                <label>Private key
                  <input type="file" name="tls_private_key" accept=".pem,.key,application/x-pem-file">
                  <small>{"Stored private key available." if tls_status.uploaded_key_present else "No private key stored."}</small>
                </label>
                <div class="tls-cert-summary full">
                  <span><b>Subject</b><small>{esc(cert_info.subject if cert_info else "—")}</small></span>
                  <span><b>Issuer</b><small>{esc(cert_info.issuer if cert_info else "—")}</small></span>
                  <span><b>Expires</b><small>{esc(cert_expiry)}</small></span>
                  <span><b>DNS SANs</b><small>{esc(cert_sans)}</small></span>
                </div>
              </div>

              <div class="form-section full">
                <div class="form-section-head">
                  <div><b>HTTP access</b><p>Optionally turn the HTTP listener into a redirect to the configured HTTPS hostname.</p></div>
                  <span>{esc(http_behavior_label)}</span>
                </div>
                <label class="check full">
                  <input type="checkbox" name="tls_http_redirect" value="1"
                         {"checked" if tls_settings.http_redirect else ""}
                         {"" if request_is_https else "disabled"}>
                  Redirect direct HTTP requests to HTTPS
                </label>
                <p class="schedule-help full">{
                  "This control is unlocked because this page is being accessed over HTTPS."
                  if request_is_https
                  else "Open System Settings over HTTPS before changing redirect-only HTTP. This protects against accidentally locking out the control panel."
                }</p>
              </div>
            </fieldset>

            <fieldset class="tls-mode-fields full" data-tls-mode-fields="acme"{tls_acme_hidden}{tls_acme_disabled}>
              <div class="form-section full">
                <div class="form-section-head">
                  <div><b>HTTPS identity</b><p>Choose the DNS name for the certificate Caddy will obtain automatically.</p></div>
                  <span>Port {esc(https_port)}</span>
                </div>
                <label class="full">HTTPS hostname
                  <input name="tls_hostname" value="{esc(tls_settings.hostname)}" placeholder="blockinator.example.com">
                  <small>Use the hostname that resolves to this Blockinator instance.</small>
                </label>
              </div>

              <div class="form-section full">
                <div class="form-section-head">
                  <div><b>ACME server</b><p>Use Let's Encrypt by default or point Blockinator at a compatible public or private ACME directory.</p></div>
                  <span>{"Custom directory" if tls_settings.acme_directory != DEFAULT_ACME_DIRECTORY else "Let's Encrypt"}</span>
                </div>
                <label>Account email
                  <input type="email" name="tls_acme_email" value="{esc(tls_settings.acme_email)}" placeholder="admin@example.com">
                </label>
                <label>ACME directory URL
                  <input name="tls_acme_directory" value="{esc(tls_settings.acme_directory)}" placeholder="{esc(DEFAULT_ACME_DIRECTORY)}">
                </label>
                <label>Custom CA root PEM
                  <input type="file" name="tls_acme_ca_root" accept=".pem,.crt,.cer,application/x-pem-file">
                  <small>{"Custom root stored." if tls_status.acme_ca_root_present else "Uses the container trust store."}</small>
                </label>
                <label class="check"><input type="checkbox" name="remove_acme_ca_root" value="1"> Remove stored custom CA root</label>
              </div>

              <div class="form-section full">
                <div class="form-section-head">
                  <div><b>External Account Binding</b><p>Only configure EAB if your ACME provider requires it.</p></div>
                  <span>{"Configured" if tls_settings.acme_eab_key_id and tls_status.acme_eab_hmac_present else "Optional"}</span>
                </div>
                <label>EAB key ID
                  <input name="tls_acme_eab_key_id" value="{esc(tls_settings.acme_eab_key_id)}" autocomplete="off">
                </label>
                <label>EAB HMAC key
                  <input type="password" name="tls_acme_eab_hmac" value="" autocomplete="new-password" placeholder="Leave blank to keep stored secret">
                  <small>{"HMAC secret stored." if tls_status.acme_eab_hmac_present else "No HMAC secret stored."}</small>
                </label>
                <label class="check full"><input type="checkbox" name="remove_acme_eab_hmac" value="1"> Remove stored EAB HMAC secret</label>
              </div>

              <div class="form-section full">
                <div class="form-section-head">
                  <div><b>HTTP access</b><p>Optionally turn the HTTP listener into a redirect after ACME HTTPS is working.</p></div>
                  <span>{esc(http_behavior_label)}</span>
                </div>
                <label class="check full">
                  <input type="checkbox" name="tls_http_redirect" value="1"
                         {"checked" if tls_settings.http_redirect else ""}
                         {"" if request_is_https else "disabled"}>
                  Redirect direct HTTP requests to HTTPS
                </label>
                <p class="schedule-help full">{
                  "This control is unlocked because this page is being accessed over HTTPS."
                  if request_is_https
                  else "Open System Settings over HTTPS before changing redirect-only HTTP. This protects against accidentally locking out the control panel."
                }</p>
                <p class="schedule-help full">Public ACME HTTP-01/TLS-ALPN-01 validation normally requires public ports 80 and/or 443 to reach Caddy. Use POLICY_PORT=80 and HTTPS_PORT=443 when standard challenge ports are required. DNS-01 provider plugins are not included in this branch.</p>
              </div>
            </fieldset>

            <button class="primary-button full" type="submit">Apply HTTPS settings</button>
          </form>
        </section>
      </section>

      <section id="settings-appearance" class="settings-tab-panel" role="tabpanel" aria-labelledby="settings-tab-appearance" data-settings-panel="appearance" hidden>
        <section class="panel action-panel appearance-settings-panel">
          <div class="panel-kicker">Interface</div>
          <h3>Appearance</h3>
          <p class="panel-help">Choose the color scheme used throughout Blockinator, including the sign-in screen.</p>
          <form method="post" action="/admin/settings/appearance" class="appearance-theme-form">
            <input type="hidden" name="csrf_token" value="{esc(s.csrf_token)}">
            <div class="appearance-choice-grid">
              <label class="appearance-choice {"selected" if ui_theme == "system" else ""}">
                <input type="radio" name="ui_theme" value="system" {"checked" if ui_theme == "system" else ""}>
                <span class="appearance-preview appearance-preview-system" aria-hidden="true"></span>
                <span class="appearance-choice-copy"><b>Use system theme</b><small>Default. Automatically follows this device's light or dark preference.</small></span>
              </label>
              <label class="appearance-choice {"selected" if ui_theme == "dark" else ""}">
                <input type="radio" name="ui_theme" value="dark" {"checked" if ui_theme == "dark" else ""}>
                <span class="appearance-preview appearance-preview-dark" aria-hidden="true">
                  <i class="appearance-preview-sidebar"></i>
                  <i class="appearance-preview-header"></i>
                  <i class="appearance-preview-card first"></i>
                  <i class="appearance-preview-card second"></i>
                </span>
                <span class="appearance-choice-copy">
                  <b>Dark</b>
                  <small>Blockinator's original dark control-plane interface.</small>
                </span>
              </label>
              <label class="appearance-choice {"selected" if ui_theme == "light" else ""}">
                <input type="radio" name="ui_theme" value="light" {"checked" if ui_theme == "light" else ""}>
                <span class="appearance-preview appearance-preview-light" aria-hidden="true">
                  <i class="appearance-preview-sidebar"></i>
                  <i class="appearance-preview-header"></i>
                  <i class="appearance-preview-card first"></i>
                  <i class="appearance-preview-card second"></i>
                </span>
                <span class="appearance-choice-copy">
                  <b>Light</b>
                  <small>A bright workspace with the same Blockinator layout and controls.</small>
                </span>
              </label>
            </div>
            <div class="appearance-current">
              <span>Current theme</span>
              <b>{esc(ui_theme.title())}</b>
            </div>
            <button class="primary-button" type="submit">Save appearance</button>
          </form>
        </section>
      </section>

      <section id="settings-runtime" class="settings-tab-panel" role="tabpanel" aria-labelledby="settings-tab-runtime" data-settings-panel="runtime" hidden>
        <section class="panel">
          <div class="panel-kicker">Service details</div><h3>Runtime</h3>
          <p class="panel-help">Current application, proxy, and storage information for this Blockinator instance.</p>
          <div class="info-grid">
            <div><span>Version</span><b>{APP_VERSION}</b></div>
            <div><span>Database</span><b class="mono">{esc(db.backend_summary())}</b></div>
            <div><span>Decision API</span><b class="mono">/api/v1/decision</b></div>
            <div><span>Service</span><b>Blockinator</b></div>
            <div><span>Policy generation</span><b>{engine.generation}</b></div>
            <div><span>Policy reload</span><b>{esc(engine.last_reload_error or "Healthy")}</b></div>
            <div><span>Query logger</span><b>{"Running" if engine.logger.thread.is_alive() else "Stopped"}</b></div>
            <div><span>Log queue</span><b>{engine.logger.queue_depth:,}</b></div>
            <div><span>Dropped log rows</span><b>{engine.logger.dropped_rows:,}</b></div>
            <div><span>Uncertain log writes</span><b>{engine.logger.uncertain_rows:,}</b></div>
            <div><span>Logger error</span><b>{esc(engine.logger.last_error or "None")}</b></div>
            <div><span>List refresher</span><b>{"Running" if refresher.status()["running"] else "Stopped"}</b></div>
            <div><span>Refresh error</span><b>{esc(refresher.last_error or "None")}</b></div>
            <div><span>Log age limit</span><b>{age_summary}</b></div>
            <div><span>Log row limit</span><b>{row_summary}</b></div>
            <div><span>Default timezone</span><b class="mono">{esc(default_timezone)}</b></div>
            <div><span>Interface theme</span><b>{esc(ui_theme.title())}</b></div>
            <div><span>Unmatched target action</span><b>{esc(unmatched_scope_action.title())}</b></div>
            <div><span>Global list reach</span><b>{"All clients" if global_blocklist_scope_mode == "all_clients" else "Matched targets only"}</b></div>
            <div><span>Ignored record types</span><b>{esc(ignored_record_types_label)}</b></div>
            <div><span>TLS mode</span><b>{esc(tls_mode_label)}</b></div>
            <div><span>Caddy</span><b>{"Reachable" if tls_status.caddy_reachable else "Unavailable"}</b></div>
            <div><span>HTTPS port</span><b class="mono">{esc(https_port)}</b></div>
            <div><span>HTTP behavior</span><b>{esc(http_behavior_label)}</b></div>
            <div><span>Last TLS apply</span><b class="mono">{esc(tls_status.last_applied or "Never")}</b></div>
          </div>
        </section>

        <section class="panel update-settings-panel">
          <div class="panel-kicker">Releases</div><h3>Software updates</h3>
          <p class="panel-help">Blockinator can ask GitHub once a day whether a newer release has been published and show a notice in the console. The request sends no information about this installation, and nothing is downloaded or installed.</p>
          <div class="info-grid">
            <div><span>Installed version</span><b>v{APP_VERSION}</b></div>
            <div><span>Latest release</span><b>{esc(update_latest_label)}</b></div>
            <div><span>Status</span><b>{esc(update_state_label)}</b></div>
            <div><span>Last checked</span><b class="mono">{esc(update_checked_label)}</b></div>
            <div><span>Check error</span><b>{esc((update_status.last_error if update_status.enabled else "") or "None")}</b></div>
          </div>
          {update_release_html}
          <form method="post" action="/admin/settings/updates" class="form-grid update-settings-form">
            <input type="hidden" name="csrf_token" value="{esc(s.csrf_token)}">
            <label class="full checkbox-row">
              <input type="checkbox" name="update_check_enabled" value="1" {"checked" if update_status.enabled else ""}>
              <span><b>Check for new releases automatically</b><small>Turn this off to stop all requests to GitHub and hide the update notice.</small></span>
            </label>
            <button class="primary-button full" type="submit">Save update settings</button>
          </form>
          {update_check_now_html}
        </section>

        <section class="panel">
          <div class="panel-kicker">Reverse DNS</div><h3>PTR resolver</h3>
          <p class="panel-help">PTR work runs in parallel with policy decisions. Every observed client is persisted, retried after transient failures, and periodically refreshed without delaying DNS decisions.</p>
          <div class="info-grid">
            <div><span>Status</span><b>{"Running" if ptr_status["running"] else "Stopped"}</b></div>
            <div><span>Tracked clients</span><b>{int(ptr_status["total"]):,}</b></div>
            <div><span>Resolved</span><b>{int(ptr_status["resolved"]):,}</b></div>
            <div><span>No PTR</span><b>{int(ptr_status["no_ptr"]):,}</b></div>
            <div><span>Pending</span><b>{int(ptr_status["pending"]):,}</b></div>
            <div><span>Retrying</span><b>{int(ptr_status["retry"]):,}</b></div>
            <div><span>Queued observations</span><b>{int(ptr_status["queued"]):,}</b></div>
            <div><span>In flight</span><b>{int(ptr_status["inflight"]):,}</b></div>
            <div><span>Workers</span><b>{int(ptr_status["workers"]):,}</b></div>
            <div><span>Resolver</span><b class="mono">{esc(ptr_status["resolver"])}</b></div>
          </div>
          <form method="post" action="/admin/settings/ptr-cache/flush" class="editor-actions">
            <input type="hidden" name="csrf_token" value="{esc(s.csrf_token)}">
            <button type="submit" class="small-button">Flush PTR cache</button>
          </form>
          <p class="panel-help">Clear learned hostnames and cached misses, then retry tracked clients in the background. Query history is preserved. Hostname targets cannot match until fresh PTR answers arrive.</p>
          {f'<div class="list-warning"><b>PTR resolver error:</b> {esc(ptr_status["last_error"])}</div>' if ptr_status["last_error"] else ""}
        </section>
      </section>
    </div>'''
    return page(request, "System Settings", "settings", body, s)

@app.post("/admin/settings/ptr-cache/flush")
@admin_action(require_session)
def flush_ptr_cache(request: Request):
    require_post_session(request)
    count = engine.flush_ptr_cache()
    return redirect("/settings#runtime", notice=f"PTR cache flushed; {count:,} tracked clients queued for fresh lookups")


@app.post("/admin/settings/updates")
@admin_action(require_session)
def save_update_settings(request: Request):
    _, form = require_post_session(request)
    enabled = str(form.get("update_check_enabled", "")).strip() == "1"
    was_enabled = update_checker.status().enabled
    update_checker.set_enabled(enabled)
    if not enabled:
        notice = "Automatic update checks turned off"
    elif was_enabled:
        notice = "Automatic update checks remain on"
    else:
        notice = "Automatic update checks turned on; looking for a new release in the background"
    return redirect("/settings#runtime", notice=notice)


@app.post("/admin/updates/check")
@admin_action(require_session)
def check_for_updates(request: Request):
    require_post_session(request)
    if not update_checker.status().enabled:
        return redirect(
            "/settings#runtime",
            error="Turn on automatic update checks before checking for a new release",
        )
    status = update_checker.check_now()
    if status.last_error:
        return redirect("/settings#runtime", error=f"Update check failed: {status.last_error}")
    if status.update_available:
        return redirect(
            "/settings#runtime",
            notice=f"Blockinator v{status.latest_version} is available",
        )
    return redirect("/settings#runtime", notice=f"Blockinator v{APP_VERSION} is up to date")


@app.post("/admin/updates/dismiss")
@admin_action(require_session)
def dismiss_update_notice(request: Request):
    _, form = require_post_session(request)
    update_checker.dismiss(str(form.get("version", "")).strip())
    return redirect(UPDATE_NOTICE_RETURN_PATHS.get(str(form.get("page", "")), "/"))


@app.post("/admin/settings/appearance")
@admin_action(require_session)
def save_appearance_settings(request: Request):
    _, form = require_post_session(request)
    ui_theme = str(form.get("ui_theme", "system")).strip().lower()
    if ui_theme not in {"system", "dark", "light"}:
        return redirect(
            "/settings#appearance",
            error="Appearance must be set to Use system theme, Dark, or Light",
        )
    db.set_setting("ui_theme", ui_theme)
    _update_runtime_settings_cache(ui_theme=ui_theme)
    return redirect(
        "/settings#appearance",
        notice=f"Appearance changed to {ui_theme.title()}",
    )


@app.post("/admin/settings/ignored-record-types")
@admin_action(require_session)
def save_ignored_record_types(request: Request):
    _, form = require_post_session(request)
    allowed = {record_type for record_type, _description in DNS_RECORD_TYPE_OPTIONS}
    selected = {
        str(value).strip().upper()
        for value in form.getlist("ignored_record_types")
        if str(value).strip().upper() in allowed
    }
    persisted = ",".join(
        record_type
        for record_type, _description in DNS_RECORD_TYPE_OPTIONS
        if record_type in selected
    )
    db.set_setting("ignored_record_types", persisted)
    engine.reload_settings()

    count = len(selected)
    notice = (
        "Ignored record types cleared"
        if count == 0
        else f"Saved {count} ignored DNS record type{'s' if count != 1 else ''}"
    )
    return redirect("/settings#record-types", notice=notice)


@app.post("/admin/settings")
@admin_action(require_session)
def save_settings(request: Request):
    _, form = require_post_session(request)
    mode = str(form.get("block_response","nxdomain"))
    if mode not in {"nxdomain","refused","nodata","zero"}:
        mode = "nxdomain"
    unmatched_scope_action = str(form.get("unmatched_scope_action", "allow")).strip().lower()
    if unmatched_scope_action not in {"allow", "deny"}:
        unmatched_scope_action = "allow"
    global_blocklist_scope_mode = str(
        form.get("global_blocklist_scope_mode", "all_clients")
    ).strip().lower()
    if global_blocklist_scope_mode not in {"all_clients", "matched_scopes"}:
        global_blocklist_scope_mode = "all_clients"
    try:
        retention = int(form.get("max_query_logs","25000"))
    except (TypeError, ValueError):
        retention = 25000
    # 0 turns the row limit off; any other value stays in the supported range.
    if retention != 0:
        retention = max(1000, min(retention, 5_000_000))
    try:
        retention_days = max(0, min(int(form.get("max_query_log_age_days","0")), 3650))
    except (TypeError, ValueError):
        retention_days = 0

    default_timezone = str(form.get("default_timezone", "")).strip() or "UTC"
    try:
        ZoneInfo(default_timezone)
    except (ZoneInfoNotFoundError, ValueError):
        return redirect(
            "/settings#general",
            error="Default timezone must be a valid IANA timezone such as America/New_York",
        )

    if retention == 0 and retention_days == 0:
        # With both limits off the query log would grow until the disk is full.
        return redirect(
            "/settings#general",
            error="Set a maximum age, a maximum row count, or both; query history needs at least one limit",
        )

    log_request_json = str(form.get("log_request_json", "")).strip() == "1"
    db.set_settings(
        {
            "block_response": mode,
            "unmatched_scope_action": unmatched_scope_action,
            "global_blocklist_scope_mode": global_blocklist_scope_mode,
            "max_query_logs": str(retention),
            "max_query_log_age_days": str(retention_days),
            "log_request_json": "1" if log_request_json else "0",
            "default_timezone": default_timezone,
        }
    )
    _update_runtime_settings_cache(default_timezone=default_timezone)
    engine.logger.configure_retention(
        retention,
        retention_days,
        capture_request_json=log_request_json,
    )
    engine.reload_settings()

    try:
        age_deleted, row_deleted = engine.logger.prune_now()
        removed = age_deleted + row_deleted
        notice = (
            f"Settings saved; pruned {removed:,} query log row{'s' if removed != 1 else ''}"
            if removed
            else "Settings saved; no query log rows needed pruning"
        )
    except Exception:
        notice = "Settings saved; automatic retention will apply on the next logged query"

    return redirect("/settings#general", notice=notice)


def _optional_upload_bytes(form, field_name: str, max_bytes: int = 1024 * 1024) -> bytes | None:
    upload = form.get(field_name)
    if not getattr(upload, "filename", None):
        return None
    data = read_upload(upload, max_bytes)
    if len(data) > max_bytes:
        raise ValueError(f"{field_name} exceeds the 1 MiB upload limit")
    if not data.strip():
        raise ValueError(f"{field_name} is empty")
    return data


@app.post("/admin/settings/tls")
@admin_action(require_session)
def save_tls_settings(request: Request):
    _, form = require_post_session(request)
    current_tls_settings = tls_manager.load_settings()
    requested_http_redirect = str(form.get("tls_http_redirect", "")) == "1"
    try:
        validate_http_redirect_change(
            current_tls_settings.http_redirect,
            requested_http_redirect,
            request.url.scheme == "https",
        )
    except ValueError as exc:
        return redirect("/settings#tls", error=str(exc))

    settings = TlsSettings(
        mode=str(form.get("tls_mode", "http")).strip().lower(),
        hostname=str(form.get("tls_hostname", "")).strip(),
        acme_email=str(form.get("tls_acme_email", "")).strip(),
        acme_directory=str(
            form.get("tls_acme_directory", DEFAULT_ACME_DIRECTORY)
        ).strip(),
        acme_eab_key_id=str(form.get("tls_acme_eab_key_id", "")).strip(),
        http_redirect=requested_http_redirect,
    )
    try:
        certificate_pem = _optional_upload_bytes(form, "tls_certificate")
        private_key_pem = _optional_upload_bytes(form, "tls_private_key")
        ca_root_pem = _optional_upload_bytes(form, "tls_acme_ca_root")
        eab_hmac_raw = str(form.get("tls_acme_eab_hmac", ""))
        eab_hmac = eab_hmac_raw if eab_hmac_raw.strip() else None
        tls_manager.configure(settings,
            certificate_pem=certificate_pem,
            private_key_pem=private_key_pem,
            ca_root_pem=ca_root_pem,
            eab_hmac=eab_hmac,
            remove_ca_root=str(form.get("remove_acme_ca_root", "")) == "1",
            remove_eab_hmac=str(form.get("remove_acme_eab_hmac", "")) == "1",
        )
    except Exception as exc:
        return redirect("/settings#tls", error=public_failure("TLS settings were not applied", exc))

    mode_label = {
        "http": "HTTP-only mode",
        "upload": "uploaded-certificate HTTPS",
        "acme": "ACME-managed HTTPS",
    }.get(settings.mode, "TLS configuration")
    redirect_label = (
        "HTTP now redirects to HTTPS"
        if settings.mode != "http" and settings.http_redirect
        else "direct HTTP remains enabled"
    )
    return redirect(
        "/settings#tls",
        notice=f"Applied {mode_label}; {redirect_label}; Caddy reloaded without restarting Blockinator",
    )
