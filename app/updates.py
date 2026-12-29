"""Periodic check for a newer published Blockinator release.

The checker asks GitHub for the latest published stable release, compares it
with the running source version, and keeps the answer in the settings table so
the console can show a notice. It only reports: nothing is downloaded or
installed, and the request carries no installation data.
"""
from __future__ import annotations

import json
import logging
import re
import threading
import urllib.error
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Callable

from .db import Database
from .safe_fetch import open_source
from .timeutil import parse_utc_timestamp

log = logging.getLogger("blockinator.updates")

RELEASES_URL = "https://github.com/StealthCat/blockinator-web/releases"
LATEST_RELEASE_API = (
    "https://api.github.com/repos/StealthCat/blockinator-web/releases/latest"
)
MAX_RESPONSE_BYTES = 1024 * 1024
FETCH_TIMEOUT_SECONDS = 10
CHECK_INTERVAL = timedelta(hours=24)
RETRY_INTERVAL = timedelta(hours=1)

ENABLED_SETTING = "update_check_enabled"
LATEST_SETTING = "update_check_latest_version"
CHECKED_SETTING = "update_check_checked_at"
ERROR_SETTING = "update_check_error"
ETAG_SETTING = "update_check_etag"
DISMISSED_SETTING = "update_check_dismissed_version"

_SETTING_DEFAULTS = {
    ENABLED_SETTING: "1",
    LATEST_SETTING: "",
    CHECKED_SETTING: "",
    ERROR_SETTING: "",
    ETAG_SETTING: "",
    DISMISSED_SETTING: "",
}

# Stable releases are tagged vX.Y.Z. Anything else is not a version to offer.
_VERSION_RE = re.compile(r"v?(\d{1,6})\.(\d{1,6})\.(\d{1,6})")


def parse_version(value: str | None) -> tuple[int, int, int] | None:
    match = _VERSION_RE.fullmatch(str(value or "").strip())
    if match is None:
        return None
    return int(match.group(1)), int(match.group(2)), int(match.group(3))


@dataclass(frozen=True, slots=True)
class ReleaseFetch:
    tag: str | None
    etag: str | None = None
    not_modified: bool = False


def fetch_latest_release(etag: str | None = None) -> ReleaseFetch:
    """Read the latest published stable release from the GitHub API."""
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "Blockinator-Update-Check",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if etag:
        # A 304 answer does not count against GitHub's anonymous rate limit.
        headers["If-None-Match"] = etag
    request = urllib.request.Request(LATEST_RELEASE_API, headers=headers, method="GET")
    try:
        with open_source(request, timeout=FETCH_TIMEOUT_SECONDS) as response:
            data = response.read(MAX_RESPONSE_BYTES + 1)
            if len(data) > MAX_RESPONSE_BYTES:
                raise ValueError("release response is too large")
            payload = json.loads(data.decode("utf-8"))
            if not isinstance(payload, dict):
                raise ValueError("release response is not a JSON object")
            return ReleaseFetch(
                tag=str(payload.get("tag_name") or ""),
                etag=response.headers.get("ETag"),
            )
    except urllib.error.HTTPError as exc:
        if exc.code == 304:
            return ReleaseFetch(tag=None, etag=etag, not_modified=True)
        raise


def _failure_summary(exc: BaseException) -> str:
    """Summarize a failed check for the console; details go to the server log."""
    if isinstance(exc, urllib.error.HTTPError):
        return f"GitHub returned HTTP {int(exc.code)}"
    if isinstance(exc, (ValueError, UnicodeError)):
        return "GitHub returned an unexpected release response"
    if isinstance(exc, OSError):
        return "GitHub could not be reached"
    return "The update check failed; details are in the server log"


@dataclass(frozen=True, slots=True)
class UpdateStatus:
    enabled: bool
    current_version: str
    latest_version: str = ""
    checked_at: str = ""
    last_error: str = ""
    dismissed_version: str = ""

    @property
    def update_available(self) -> bool:
        latest = parse_version(self.latest_version)
        current = parse_version(self.current_version)
        return (
            self.enabled
            and latest is not None
            and current is not None
            and latest > current
        )

    @property
    def notify(self) -> bool:
        """True while a newer release is waiting to be acknowledged."""
        return self.update_available and self.dismissed_version != self.latest_version

    @property
    def release_url(self) -> str:
        # Built from the validated version, never from remote-supplied text.
        if parse_version(self.latest_version) is None:
            return RELEASES_URL
        return f"{RELEASES_URL}/tag/v{self.latest_version}"

    def as_dict(self) -> dict:
        return {
            "enabled": self.enabled,
            "current_version": self.current_version,
            "latest_version": (self.latest_version or None) if self.enabled else None,
            "update_available": self.update_available,
            "checked_at": (self.checked_at or None) if self.enabled else None,
            "error": (self.last_error or None) if self.enabled else None,
        }


class UpdateChecker:
    """Check for a newer release in the background without touching DNS serving."""

    def __init__(
        self,
        db: Database,
        current_version: str,
        fetcher: Callable[[str | None], ReleaseFetch] = fetch_latest_release,
        *,
        clock: Callable[[], datetime] | None = None,
        startup_delay_seconds: float = 60.0,
        poll_seconds: float = 300.0,
    ) -> None:
        self.db = db
        self.current_version = current_version
        self.fetcher = fetcher
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self.startup_delay_seconds = max(0.0, float(startup_delay_seconds))
        self.poll_seconds = max(1.0, float(poll_seconds))
        self._check_lock = threading.Lock()
        self._state_lock = threading.Lock()
        self._stop = threading.Event()
        self._wake = threading.Event()
        self._thread: threading.Thread | None = None
        self._status = self._load()

    # ---- state ----

    def _load(self) -> UpdateStatus:
        values = self.db.get_settings(_SETTING_DEFAULTS)
        latest = parse_version(values[LATEST_SETTING])
        return UpdateStatus(
            enabled=values[ENABLED_SETTING].strip() != "0",
            current_version=self.current_version,
            latest_version=".".join(map(str, latest)) if latest else "",
            checked_at=values[CHECKED_SETTING].strip(),
            last_error=values[ERROR_SETTING].strip(),
            dismissed_version=values[DISMISSED_SETTING].strip(),
        )

    def status(self) -> UpdateStatus:
        """Return the cached status; page rendering never waits on the database."""
        return self._status

    def running(self) -> bool:
        return bool(self._thread and self._thread.is_alive())

    def set_enabled(self, enabled: bool) -> UpdateStatus:
        with self._state_lock:
            values = {ENABLED_SETTING: "1" if enabled else "0"}
            if not enabled:
                # Forget what was learned so nothing stale is shown, and so
                # turning checks back on looks for a release straight away.
                values.update(
                    {
                        LATEST_SETTING: "",
                        CHECKED_SETTING: "",
                        ERROR_SETTING: "",
                        ETAG_SETTING: "",
                    }
                )
            self.db.set_settings(values)
            self._status = self._load()
            status = self._status
        if enabled:
            self._wake.set()
        return status

    def dismiss(self, version: str) -> bool:
        """Hide the notice for ``version``; a later release shows it again."""
        with self._state_lock:
            status = self._load()
            if not status.update_available or version != status.latest_version:
                self._status = status
                return False
            self.db.set_setting(DISMISSED_SETTING, status.latest_version)
            self._status = self._load()
            return True

    def due(self) -> bool:
        status = self._status
        if not status.enabled:
            return False
        checked = parse_utc_timestamp(status.checked_at)
        if checked is None:
            return True
        now = self._clock()
        if checked > now:
            # The clock moved backwards; do not wait out a timestamp in the future.
            return True
        interval = RETRY_INTERVAL if status.last_error else CHECK_INTERVAL
        return now - checked >= interval

    # ---- checking ----

    def check_now(self) -> UpdateStatus:
        """Ask GitHub for the latest release and record the outcome."""
        with self._check_lock:
            values = self.db.get_settings(_SETTING_DEFAULTS)
            if values[ENABLED_SETTING].strip() == "0":
                with self._state_lock:
                    self._status = self._load()
                    return self._status
            known = parse_version(values[LATEST_SETTING])
            etag = values[ETAG_SETTING].strip() if known else ""
            checked_at = self._clock().isoformat(timespec="seconds")
            try:
                result = self.fetcher(etag or None)
                if result.not_modified:
                    if known is None:
                        raise ValueError("release was reported unchanged before it was known")
                    update = {CHECKED_SETTING: checked_at, ERROR_SETTING: ""}
                else:
                    latest = parse_version(result.tag)
                    if latest is None:
                        raise ValueError("latest release tag is not a vX.Y.Z version")
                    update = {
                        LATEST_SETTING: ".".join(map(str, latest)),
                        ETAG_SETTING: str(result.etag or "")[:256],
                        CHECKED_SETTING: checked_at,
                        ERROR_SETTING: "",
                    }
            except Exception as exc:
                log.warning("Update check failed: %s: %s", type(exc).__name__, exc)
                update = {
                    CHECKED_SETTING: checked_at,
                    ERROR_SETTING: _failure_summary(exc),
                    # Drop the validator so the next attempt reads the full answer.
                    ETAG_SETTING: "",
                }
            with self._state_lock:
                if self._load().enabled:
                    # Checks were not turned off while the request was in flight.
                    self.db.set_settings(update)
                self._status = self._load()
                return self._status

    # ---- worker ----

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop.clear()
        self._wake.clear()
        self._thread = threading.Thread(
            target=self._run,
            name="blockinator-update-checker",
            daemon=True,
        )
        self._thread.start()

    def stop(self, timeout: float = 5.0) -> None:
        self._stop.set()
        self._wake.set()
        thread = self._thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=timeout)
        self._thread = None

    def _run(self) -> None:
        # Leave startup alone; a release notice is never urgent.
        self._wake.wait(self.startup_delay_seconds)
        while not self._stop.is_set():
            self._wake.clear()
            if self._stop.is_set():
                # stop() raised the flag before this clear; do not sleep on it.
                break
            try:
                if self.due():
                    self.check_now()
            except Exception as exc:
                # A failed update check must never affect DNS serving.
                log.warning("Update checker error: %s: %s", type(exc).__name__, exc)
            self._wake.wait(self.poll_seconds)
