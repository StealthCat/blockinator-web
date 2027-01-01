from __future__ import annotations

from .schedules import extra_schedule_windows, parse_schedule_time

import ipaddress
import json
import logging
import queue
import threading
import time as monotonic_time
from dataclasses import dataclass, replace
from datetime import datetime, time, timedelta, timezone
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from .db import Database
from .ptr_resolver import PtrResolutionManager, VerifiedIdentity
from .rollups import insert_query_logs, delete_query_logs
from .rdns import ReverseDnsResolver

log = logging.getLogger("blockinator.policy")


def client_address(value: str):
    ip = ipaddress.ip_address(value)
    return getattr(ip, "ipv4_mapped", None) or ip


def normalize_hostname(value: str | None) -> str | None:
    raw = str(value or "").strip().rstrip(".").lower()
    if not raw or any(ch.isspace() for ch in raw):
        return None
    labels = raw.split(".")
    if any(not label for label in labels):
        return None
    normalized: list[str] = []
    try:
        for label in labels:
            ascii_label = label.encode("idna").decode("ascii").lower()
            if not ascii_label or len(ascii_label) > 63:
                return None
            normalized.append(ascii_label)
    except UnicodeError:
        return None
    hostname = ".".join(normalized)
    return hostname if len(hostname) <= 253 else None


def normalize_hostname_pattern(value: str | None) -> str | None:
    raw = str(value or "").strip()
    wildcard = raw.startswith("*.")
    if "*" in raw[2 if wildcard else 0:]:
        return None
    hostname = normalize_hostname(raw[2:] if wildcard else raw)
    if hostname is None:
        return None
    return f"*.{hostname}" if wildcard else hostname


def parse_ignored_record_types(value: Any) -> frozenset[str]:
    """Normalize the persisted comma-separated DNS record-type ignore list."""
    return frozenset(
        item.strip().upper()
        for item in str(value or "").split(",")
        if item.strip()
    )


@dataclass(frozen=True, slots=True)
class CompiledSchedule:
    enabled: bool
    days: frozenset[int]
    start: time
    end: time
    timezone: ZoneInfo | None
    valid: bool = True
    windows: tuple[CompiledSchedule, ...] = ()

    def is_active(self, now_utc: datetime | None = None) -> bool:
        if not self.enabled:
            return True
        if not self.valid or self.timezone is None or not self.days:
            return False

        if any(window.is_active(now_utc) for window in self.windows):
            return True

        current_utc = now_utc or datetime.now(timezone.utc)
        if current_utc.tzinfo is None:
            current_utc = current_utc.replace(tzinfo=timezone.utc)
        current = current_utc.astimezone(self.timezone)
        current_time = current.time().replace(tzinfo=None)
        weekday = current.weekday()

        if self.start == self.end:
            return weekday in self.days
        if self.start < self.end:
            return weekday in self.days and self.start <= current_time < self.end
        if weekday in self.days and current_time >= self.start:
            return True
        previous_weekday = (weekday - 1) % 7
        return previous_weekday in self.days and current_time < self.end


def _parse_schedule_days(value: Any) -> frozenset[int]:
    days: set[int] = set()
    for raw in str(value or "").split(","):
        try:
            day = int(raw)
        except (TypeError, ValueError):
            continue
        if 0 <= day <= 6:
            days.add(day)
    return frozenset(days)


def _compile_schedule(
    enabled: bool,
    days: frozenset[int],
    start_text: str,
    end_text: str,
    timezone_name: str,
    windows_text: str | None = None,
) -> CompiledSchedule:
    try:
        start = parse_schedule_time(start_text)
        end = parse_schedule_time(end_text)
        tz = ZoneInfo(timezone_name)
        windows = tuple(_compile_schedule(True, frozenset(item['days']), item['start'], item['end'], timezone_name)
                        for item in extra_schedule_windows(windows_text))
        return CompiledSchedule(bool(enabled), days, start, end, tz, all(window.valid for window in windows), windows)
    except (ValueError, ZoneInfoNotFoundError, TypeError):
        return CompiledSchedule(
            bool(enabled),
            days,
            time(0, 0),
            time(0, 0),
            None,
            False,
        )


def _schedule_window_is_active(
    enabled: bool,
    days: frozenset[int],
    start_text: str,
    end_text: str,
    timezone_name: str,
    now_utc: datetime | None = None,
) -> bool:
    """Compatibility helper used by tests and callers outside the policy cache."""
    return _compile_schedule(
        enabled,
        days,
        start_text,
        end_text,
        timezone_name,
    ).is_active(now_utc)


def _prune_query_logs(
    con,
    max_rows: int,
    max_age_days: int,
    now_utc: datetime | None = None,
) -> tuple[int, int]:
    """Prune query logs by age and row count using index-friendly predicates."""
    age_deleted = 0
    row_deleted = 0

    if max_age_days > 0:
        cutoff = (now_utc or datetime.now(timezone.utc)) - timedelta(days=max_age_days)
        ids = [row["id"] for row in con.execute(
            "SELECT id FROM query_log WHERE ts < ? ORDER BY ts LIMIT 1000", (cutoff.isoformat(),)
        )]
        if ids:
            age_deleted = delete_query_logs(con, ids)

    if max_rows > 0:
        row = con.execute(
            "SELECT COALESCE(MAX(id),0) AS max_id FROM query_log"
        ).fetchone()
        cutoff_id = int(row["max_id"] or 0) - max_rows if row else 0
        if cutoff_id > 0:
            ids = [row["id"] for row in con.execute(
                "SELECT id FROM query_log WHERE id <= ? ORDER BY id LIMIT 1000", (cutoff_id,)
            )]
            if ids:
                row_deleted = delete_query_logs(con, ids)

    return age_deleted, row_deleted


@dataclass(frozen=True, slots=True)
class Scope:
    id: int
    name: str
    kind: str
    target: str
    state: str
    networks: tuple[ipaddress._BaseNetwork, ...]
    blocklist_ids: frozenset[int]
    blocklist_mask: int
    schedule: CompiledSchedule
    whitelisted: bool = False

    def schedule_is_active(self, now_utc: datetime | None = None) -> bool:
        return self.schedule.is_active(now_utc)


@dataclass(frozen=True, slots=True)
class BlockListCache:
    id: int
    name: str
    list_type: str
    enabled: bool
    use_globally: bool
    schedule: CompiledSchedule

    def schedule_is_active(self, now_utc: datetime | None = None) -> bool:
        return self.schedule.is_active(now_utc)


@dataclass(frozen=True, slots=True)
class PolicySnapshot:
    blocklists: dict[int, BlockListCache]
    list_order: tuple[BlockListCache, ...]
    bit_for_list_id: dict[int, int]
    domain_masks: dict[str, int]
    global_list_mask: int
    whitelist_mask: int
    block_mask: int
    client_scopes: dict[str, tuple[Scope, ...]]
    exact_hostname_scopes: dict[str, tuple[Scope, ...]]
    wildcard_hostname_scopes: dict[str, tuple[Scope, ...]]
    wildcard_suffixes: tuple[str, ...]
    network_scopes_v4: dict[int, dict[int, tuple[Scope, ...]]]
    network_scopes_v6: dict[int, dict[int, tuple[Scope, ...]]]
    network_prefixes_v4: tuple[int, ...]
    network_prefixes_v6: tuple[int, ...]
    client_identities: dict[str, VerifiedIdentity]
    global_blocking: bool
    response_mode: str
    unmatched_scope_action: str
    global_blocklist_scope_mode: str
    ignored_record_types: frozenset[str]
    unique_domain_count: int = 0
    block_domain_count: int = 0
    whitelist_domain_count: int = 0
    client_scope_count: int = 0
    hostname_scope_count: int = 0
    network_scope_count: int = 0

    def verified_name(self, address: str) -> str | None:
        identity = self.client_identities.get(address)
        # Do not use a simulated schedule time to evaluate DNS freshness.
        if identity and identity.expires_at > monotonic_time.time():
            return identity.hostname
        return None


@dataclass(slots=True)
class Decision:
    block: bool
    reason: str
    matched_scope: str | None = None
    matched_list: str | None = None
    matched_domain: str | None = None
    response_mode: str = "nxdomain"
    matched_list_type: str | None = None


class QueryLogger:
    """Single-writer asynchronous query logger kept off the decision path."""

    def __init__(self, db: Database) -> None:
        self.db = db

        settings = self.db.get_settings(
            {
                "max_query_logs": "25000",
                "max_query_log_age_days": "0",
                "log_request_json": "0",
            }
        )
        self.max_rows = int(settings["max_query_logs"])
        self.max_age_days = int(settings["max_query_log_age_days"])
        self.capture_request_json = settings["log_request_json"] == "1"
        self._last_prune = monotonic_time.monotonic()
        self._rows_since_prune = 0
        self.q: queue.Queue[dict[str, Any]] = queue.Queue(maxsize=10000)
        self.stop_event = threading.Event()
        self._shutdown_deadline = float("inf")
        self._pending = []
        self._batch_attempts = 0
        self.dropped_rows = 0
        self.write_failures = 0
        self.uncertain_rows = 0
        self.last_error = None
        self._metrics_lock = threading.Lock()

        self.thread = threading.Thread(
            target=self._run,
            name="query-log-writer",
            daemon=True,
        )
        self.thread.start()

    @property
    def queue_depth(self) -> int:
        return self.q.qsize()

    def configure_retention(
        self,
        max_rows: int,
        max_age_days: int,
        capture_request_json: bool | None = None,
    ) -> None:
        self.max_rows = max(0, int(max_rows))
        self.max_age_days = max(0, int(max_age_days))
        if capture_request_json is not None:
            self.capture_request_json = bool(capture_request_json)

    def submit(self, row: dict[str, Any]) -> None:
        with self._metrics_lock:
            if self.stop_event.is_set():
                self.dropped_rows += 1
                return
            try:
                self.q.put_nowait(row)
            except queue.Full:
                self.dropped_rows += 1

    def status(self):
        with self._metrics_lock:
            return {"running": self.thread.is_alive(), "queue_depth": self.queue_depth,
                    "pending_rows": len(self._pending), "dropped_rows": self.dropped_rows,
                    "write_failures": self.write_failures, "uncertain_rows": self.uncertain_rows,
                    "last_error": self.last_error}

    def _keep_running(self):
        return (not self.stop_event.is_set() or
                ((not self.q.empty() or self._pending) and monotonic_time.monotonic() < self._shutdown_deadline))

    def close(self) -> None:
        self._shutdown_deadline = monotonic_time.monotonic() + 5.0
        self.stop_event.set()
        self.thread.join(timeout=5.0)

    def prune_now(self, now_utc: datetime | None = None) -> tuple[int, int]:
        with self.db.connect() as con:
            con.execute("BEGIN IMMEDIATE")
            try:
                result = _prune_query_logs(
                    con,
                    self.max_rows,
                    self.max_age_days,
                    now_utc,
                )
                con.execute("COMMIT")
            except Exception:
                if con.in_transaction:
                    con.execute("ROLLBACK")
                raise
        self._last_prune = monotonic_time.monotonic() - (60.0 if max(result) >= 1000 else 0.0)
        self._rows_since_prune = 0
        return result

    def _should_prune(self, inserted_rows: int) -> bool:
        self._rows_since_prune += inserted_rows
        now = monotonic_time.monotonic()
        return (
            self._rows_since_prune >= 5000
            or now - self._last_prune >= 60.0
        )

    def _run(self) -> None:
        # Keep the logger's database connection on its dedicated writer thread.
        # This avoids a SQLite connection setup (and, for MySQL, a network
        # handshake) for every query batch.
        while self._keep_running():
            try:
                with self.db.connect() as con:
                    self._run_connected(con)
            except Exception as exc:
                log.warning("Query log write failed", exc_info=True)
                with self._metrics_lock:
                    self.write_failures += 1
                    self.last_error = type(exc).__name__
                # Bound retry rate, including during shutdown draining.
                threading.Event().wait(0.1)
        with self._metrics_lock:
            self.dropped_rows += len(self._pending) + self.q.qsize()
            self._pending = []
            while not self.q.empty():
                self.q.get_nowait()

    def _run_connected(self, con) -> None:
        while self._keep_running():
            batch = self._pending
            if not batch:
                self._batch_attempts = 0
                try:
                    batch.append(self.q.get(timeout=0.25))
                except queue.Empty:
                    pass
            while len(batch) < 250:
                try:
                    batch.append(self.q.get_nowait())
                except queue.Empty:
                    break

            if not batch:
                if self._should_prune(0):
                    self._prune_connected(con)
                continue

            self._pending = batch
            inserted_rows = len(batch)
            commit_started = False
            try:
                con.execute("BEGIN")
                insert_query_logs(con, [
                    {**r, "blocked": 1 if r["blocked"] else 0,
                     "request_json": (
                         json.dumps(r.get("request_obj"), separators=(",", ":"), ensure_ascii=False)
                         if self.capture_request_json and r.get("request_obj") is not None else None
                     )}
                    for r in batch
                ])

                if self._should_prune(inserted_rows):
                    deleted = _prune_query_logs(
                        con,
                        self.max_rows,
                        self.max_age_days,
                    )
                    self._last_prune = monotonic_time.monotonic() - (60.0 if max(deleted) >= 1000 else 0.0)
                    self._rows_since_prune = 0

                commit_started = True
                con.execute("COMMIT")
                self._pending = []
                self._batch_attempts = 0
                self.last_error = None
            except Exception:
                rollback_confirmed = False
                try:
                    if con.in_transaction:
                        con.execute("ROLLBACK")
                    rollback_confirmed = True
                except Exception:
                    pass
                self._batch_attempts += 1
                # Retry only a confirmed pre-commit rollback. An ambiguous commit
                # is never replayed, which prevents duplicate log rows.
                if commit_started or not rollback_confirmed or self._batch_attempts >= 3:
                    with self._metrics_lock:
                        if commit_started:
                            self.uncertain_rows += len(batch)
                        else:
                            self.dropped_rows += len(batch)
                    self._pending = []
                raise

    def _prune_connected(self, con):
        con.execute("BEGIN IMMEDIATE")
        try:
            deleted = _prune_query_logs(con, self.max_rows, self.max_age_days)
            con.execute("COMMIT")
        except Exception:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise
        self._last_prune = monotonic_time.monotonic() - (60.0 if max(deleted) >= 1000 else 0.0)
        self._rows_since_prune = 0


def serialized_reload(method):
    from functools import wraps

    @wraps(method)
    def rebuild(self, *args, **kwargs):
        with self._reload_lock:
            try:
                result = method(self, *args, **kwargs)
            except Exception as exc:
                log.error("Policy %s failed", method.__name__, exc_info=True)
                self._reload_errors[method.__name__] = type(exc).__name__
                self.last_reload_error = ", ".join(f"{name}: {error}" for name, error in self._reload_errors.items())
                self._recovery_wakeup.set()
                raise
            self.generation += 1
            if method.__name__ == "reload":
                self._reload_errors.clear()
            else:
                self._reload_errors.pop(method.__name__, None)
            self.last_reload_error = ", ".join(f"{name}: {error}" for name, error in self._reload_errors.items()) or None
            return result
    return rebuild


class PolicyEngine:
    def __init__(
        self,
        db: Database,
        rdns: ReverseDnsResolver | None = None,
    ) -> None:
        self.db = db
        self._write_lock = threading.RLock()
        self._reload_lock = threading.RLock()
        self.generation = 0
        self.last_reload_error = None
        self._reload_errors = {}
        self._recovery_wakeup = threading.Event()
        # Identity changes applied while a full reload is rebuilding. The
        # reload reads client_identities early; replaying this journal at swap
        # time keeps additions *and removals* made meanwhile.
        self._identity_journal: dict[str, VerifiedIdentity | None] | None = None
        self._recovery_stop = threading.Event()
        self._owns_rdns = rdns is None
        self.rdns = rdns or ReverseDnsResolver()
        self._active_list_cache: tuple[PolicySnapshot | None, int, int] = (None, -1, 0)
        self._snapshot = PolicySnapshot(
            blocklists={},
            list_order=(),
            bit_for_list_id={},
            domain_masks={},
            global_list_mask=0,
            whitelist_mask=0,
            block_mask=0,
            client_scopes={},
            exact_hostname_scopes={},
            wildcard_hostname_scopes={},
            wildcard_suffixes=(),
            network_scopes_v4={},
            network_scopes_v6={},
            network_prefixes_v4=(),
            network_prefixes_v6=(),
            client_identities={},
            global_blocking=True,
            response_mode="nxdomain",
            unmatched_scope_action="allow",
            global_blocklist_scope_mode="all_clients",
            ignored_record_types=frozenset(),
        )
        self.logger = QueryLogger(db)
        self.ptr_resolver = PtrResolutionManager(
            db,
            self.rdns,
            self._remember_client_identities,
        )
        self.reload()
        self.ptr_resolver.start()
        self._recovery_thread = threading.Thread(target=self._recover_policy, name="policy-recovery", daemon=True)
        self._recovery_thread.start()

    def _recover_policy(self):
        while not self._recovery_stop.is_set():
            self._recovery_wakeup.wait(2.0)
            self._recovery_wakeup.clear()
            if self._recovery_stop.is_set():
                break
            if self.last_reload_error:
                # A complete rebuild reconciles every committed change, even
                # when the next source download is unchanged or returns 304.
                try:
                    self.reload()
                except Exception:
                    self._recovery_stop.wait(2.0)

    def close(self) -> None:
        self._recovery_stop.set()
        self._recovery_wakeup.set()
        self._recovery_thread.join(timeout=5.0)
        self.ptr_resolver.close()
        self.logger.close()
        if self._owns_rdns:
            self.rdns.close()

    @property
    def snapshot(self) -> PolicySnapshot:
        return self._snapshot

    def _remember_client_identities(
        self,
        identities: dict[str, VerifiedIdentity | None],
    ) -> None:
        if not identities:
            return
        with self._write_lock:
            current = self._snapshot
            merged = dict(current.client_identities)
            for address, hostname in identities.items():
                if hostname:
                    merged[address] = hostname
                else:
                    merged.pop(address, None)
                if self._identity_journal is not None:
                    self._identity_journal[address] = hostname or None
            self._snapshot = replace(current, client_identities=merged)

    def flush_ptr_cache(self) -> int:
        # Serialize with full reloads so a snapshot built before the flush cannot
        # bring back identities read from the database before invalidation.
        with self._reload_lock:
            return self.ptr_resolver.flush_cache()

    def ptr_status(self) -> dict[str, object]:
        return self.ptr_resolver.status_snapshot()

    @staticmethod
    def _scope_tuple_map_add(
        mapping: dict[Any, list[Scope]],
        key: Any,
        scope: Scope,
    ) -> None:
        mapping.setdefault(key, []).append(scope)

    @serialized_reload
    def reload(self) -> None:
        with self._write_lock:
            self._identity_journal = {}
        try:
            self._reload_full()
        finally:
            with self._write_lock:
                self._identity_journal = None

    def _reload_full(self) -> None:
        with self.db.connect() as con:
            con.execute("BEGIN")
            settings = {
                str(r["key"]): str(r["value"])
                for r in con.execute("SELECT `key` AS `key`,value FROM settings")
            }
            list_rows = con.execute("SELECT * FROM blocklists ORDER BY id").fetchall()

            list_order: list[BlockListCache] = []
            bit_for_list_id: dict[int, int] = {}
            global_list_mask = 0
            whitelist_mask = 0
            block_mask = 0

            for row in list_rows:
                list_id = int(row["id"])
                list_type = str(row["list_type"] or "block")
                if list_type not in {"block", "whitelist"}:
                    list_type = "block"
                cache = BlockListCache(
                    id=list_id,
                    name=str(row["name"]),
                    list_type=list_type,
                    enabled=bool(row["enabled"]),
                    use_globally=bool(row["use_globally"]),
                    schedule=_compile_schedule(
                        bool(row["schedule_enabled"]),
                        _parse_schedule_days(row["schedule_days"]),
                        str(row["schedule_start"] or "00:00"),
                        str(row["schedule_end"] or "00:00"),
                        str(row["schedule_timezone"] or "UTC"),
                        row["schedule_windows"],
                    ),
                )
                bit = 1 << len(list_order)
                list_order.append(cache)
                bit_for_list_id[list_id] = bit
                if cache.enabled:
                    if cache.use_globally:
                        global_list_mask |= bit
                    if cache.list_type == "whitelist":
                        whitelist_mask |= bit
                    else:
                        block_mask |= bit

            blocklists = {item.id: item for item in list_order}

            domain_masks: dict[str, int] = {}
            for row in con.execute(
                """
                SELECT memberships.blocklist_id, domains.domain
                FROM blocklist_domain_memberships AS memberships
                JOIN domains ON domains.id=memberships.domain_id
                JOIN blocklists ON blocklists.id=memberships.blocklist_id
                WHERE blocklists.enabled=1
                """
            ):
                bit = bit_for_list_id.get(int(row["blocklist_id"]), 0)
                if bit:
                    domain = str(row["domain"])
                    domain_masks[domain] = domain_masks.get(domain, 0) | bit

            unique_domain_count = len(domain_masks)
            block_domain_count = sum(
                1 for mask in domain_masks.values() if mask & block_mask
            )
            whitelist_domain_count = sum(
                1 for mask in domain_masks.values() if mask & whitelist_mask
            )

            memberships: dict[int, set[int]] = {}
            for row in con.execute(
                "SELECT scope_id,blocklist_id FROM scope_blocklists"
            ):
                memberships.setdefault(int(row["scope_id"]), set()).add(
                    int(row["blocklist_id"])
                )

            network_targets: dict[int, list[str]] = {}
            for row in con.execute(
                "SELECT scope_id,family,target FROM scope_network_targets ORDER BY family"
            ):
                network_targets.setdefault(int(row["scope_id"]), []).append(
                    str(row["target"])
                )

            client_build: dict[str, list[Scope]] = {}
            exact_hostname_build: dict[str, list[Scope]] = {}
            wildcard_hostname_build: dict[str, list[Scope]] = {}
            client_scope_count = 0
            hostname_scope_count = 0
            network_scope_count = 0
            network_build_v4: dict[int, dict[int, list[Scope]]] = {}
            network_build_v6: dict[int, dict[int, list[Scope]]] = {}

            for row in con.execute("SELECT * FROM scopes ORDER BY id"):
                scope_id = int(row["id"])
                target = str(row["target"])
                networks: tuple[ipaddress._BaseNetwork, ...] = ()
                try:
                    if row["kind"] == "client":
                        ip = client_address(target)
                        target = str(ip)
                        networks = (
                            ipaddress.ip_network(
                                f"{ip}/{ip.max_prefixlen}",
                                strict=False,
                            ),
                        )
                    elif row["kind"] == "network":
                        raw_targets = network_targets.get(scope_id) or [target]
                        parsed: list[ipaddress._BaseNetwork] = []
                        for raw_target in raw_targets:
                            try:
                                parsed.append(
                                    ipaddress.ip_network(raw_target, strict=False)
                                )
                            except ValueError:
                                continue
                        if not parsed:
                            continue
                        networks = tuple(parsed)
                        target = " · ".join(str(network) for network in networks)
                    elif row["kind"] == "hostname":
                        normalized = normalize_hostname_pattern(target)
                        if normalized is None:
                            continue
                        target = normalized
                    else:
                        continue
                except ValueError:
                    continue

                assigned_ids = frozenset(memberships.get(scope_id, set()))
                assigned_mask = 0
                for list_id in assigned_ids:
                    assigned_mask |= bit_for_list_id.get(list_id, 0)

                scope = Scope(
                    id=scope_id,
                    name=str(row["name"]),
                    kind=str(row["kind"]),
                    target=target,
                    state=str(row["state"]),
                    whitelisted=bool(row["whitelisted"]),
                    networks=networks,
                    blocklist_ids=assigned_ids,
                    blocklist_mask=assigned_mask,
                    schedule=_compile_schedule(
                        bool(row["schedule_enabled"]),
                        _parse_schedule_days(row["schedule_days"]),
                        str(row["schedule_start"] or "00:00"),
                        str(row["schedule_end"] or "00:00"),
                        str(row["schedule_timezone"] or "UTC"),
                        row["schedule_windows"],
                    ),
                )

                if scope.kind == "client":
                    client_scope_count += 1
                    self._scope_tuple_map_add(client_build, scope.target, scope)
                elif scope.kind == "hostname":
                    hostname_scope_count += 1
                    if scope.target.startswith("*."):
                        self._scope_tuple_map_add(
                            wildcard_hostname_build,
                            scope.target[2:],
                            scope,
                        )
                    else:
                        self._scope_tuple_map_add(
                            exact_hostname_build,
                            scope.target,
                            scope,
                        )
                else:
                    network_scope_count += 1
                    for network in scope.networks:
                        family_map = (
                            network_build_v4
                            if network.version == 4
                            else network_build_v6
                        )
                        prefix_map = family_map.setdefault(network.prefixlen, {})
                        key = int(network.network_address)
                        prefix_map.setdefault(key, []).append(scope)

            def freeze_scope_map(
                source: dict[Any, list[Scope]],
            ) -> dict[Any, tuple[Scope, ...]]:
                return {
                    key: tuple(sorted(scopes, key=lambda scope: scope.id))
                    for key, scopes in source.items()
                }

            def freeze_network_map(
                source: dict[int, dict[int, list[Scope]]],
            ) -> dict[int, dict[int, tuple[Scope, ...]]]:
                return {
                    prefix: {
                        address: tuple(sorted(scopes, key=lambda scope: scope.id))
                        for address, scopes in addresses.items()
                    }
                    for prefix, addresses in source.items()
                }

            identities = {
                str(row["client_ip"]): VerifiedIdentity(str(row["client_name"]), int(row["verified_until"]))
                for row in con.execute(
                    "SELECT client_ip,client_name,verified_until FROM client_identities WHERE verified_until>?",
                    (int(monotonic_time.time()),),
                )
            }

        new_snapshot = PolicySnapshot(
            blocklists=blocklists,
            list_order=tuple(list_order),
            bit_for_list_id=bit_for_list_id,
            domain_masks=domain_masks,
            global_list_mask=global_list_mask,
            whitelist_mask=whitelist_mask,
            block_mask=block_mask,
            client_scopes=freeze_scope_map(client_build),
            exact_hostname_scopes=freeze_scope_map(exact_hostname_build),
            wildcard_hostname_scopes=freeze_scope_map(wildcard_hostname_build),
            wildcard_suffixes=tuple(
                sorted(
                    wildcard_hostname_build,
                    key=lambda value: (-len(value), value),
                )
            ),
            network_scopes_v4=freeze_network_map(network_build_v4),
            network_scopes_v6=freeze_network_map(network_build_v6),
            network_prefixes_v4=tuple(sorted(network_build_v4, reverse=True)),
            network_prefixes_v6=tuple(sorted(network_build_v6, reverse=True)),
            client_identities=identities,
            global_blocking=settings.get("global_blocking", "1") == "1",
            response_mode=settings.get("block_response", "nxdomain"),
            unmatched_scope_action=(
                settings.get("unmatched_scope_action", "allow")
                if settings.get("unmatched_scope_action", "allow") in {"allow", "deny"}
                else "allow"
            ),
            global_blocklist_scope_mode=(
                settings.get("global_blocklist_scope_mode", "all_clients")
                if settings.get("global_blocklist_scope_mode", "all_clients")
                in {"all_clients", "matched_scopes"}
                else "all_clients"
            ),
            ignored_record_types=parse_ignored_record_types(
                settings.get("ignored_record_types", "")
            ),
            unique_domain_count=unique_domain_count,
            block_domain_count=block_domain_count,
            whitelist_domain_count=whitelist_domain_count,
            client_scope_count=client_scope_count,
            hostname_scope_count=hostname_scope_count,
            network_scope_count=network_scope_count,
        )

        # The expensive rebuild occurs without blocking DNS decisions. The short
        # critical section only merges identities learned while we were rebuilding
        # and swaps the immutable snapshot reference.
        with self._write_lock:
            journal = self._identity_journal or {}
            if journal:
                merged = dict(new_snapshot.client_identities)
                for address, hostname in journal.items():
                    if hostname:
                        merged[address] = hostname
                    else:
                        merged.pop(address, None)
                new_snapshot = replace(new_snapshot, client_identities=merged)
            self._snapshot = new_snapshot
            self._active_list_cache = (None, -1, 0)


    @staticmethod
    def _policy_settings_from_rows(rows) -> dict[str, str]:
        return {str(row["key"]): str(row["value"]) for row in rows}

    @serialized_reload
    def reload_settings(self) -> None:
        with self.db.connect() as con:
            settings = self._policy_settings_from_rows(
                con.execute(
                    """
                    SELECT `key` AS `key`,value
                    FROM settings
                    WHERE `key` IN (
                        'global_blocking',
                        'block_response',
                        'unmatched_scope_action',
                        'global_blocklist_scope_mode',
                        'ignored_record_types'
                    )
                    """
                )
            )

        unmatched = settings.get("unmatched_scope_action", "allow")
        if unmatched not in {"allow", "deny"}:
            unmatched = "allow"
        global_mode = settings.get(
            "global_blocklist_scope_mode",
            "all_clients",
        )
        if global_mode not in {"all_clients", "matched_scopes"}:
            global_mode = "all_clients"

        with self._write_lock:
            current = self._snapshot
            self._snapshot = replace(
                current,
                global_blocking=settings.get("global_blocking", "1") == "1",
                response_mode=settings.get(
                    "block_response",
                    current.response_mode,
                ),
                unmatched_scope_action=unmatched,
                global_blocklist_scope_mode=global_mode,
                ignored_record_types=parse_ignored_record_types(
                    settings.get("ignored_record_types", "")
                ),
            )

    @staticmethod
    def _remask_scope(
        scope: Scope,
        bit_for_list_id: dict[int, int],
    ) -> Scope:
        valid_ids = frozenset(
            list_id
            for list_id in scope.blocklist_ids
            if list_id in bit_for_list_id
        )
        mask = 0
        for list_id in valid_ids:
            mask |= bit_for_list_id[list_id]
        return replace(
            scope,
            blocklist_ids=valid_ids,
            blocklist_mask=mask,
        )

    @serialized_reload
    def reload_lists(self) -> None:
        with self.db.connect() as con:
            con.execute("BEGIN")
            list_rows = con.execute(
                "SELECT * FROM blocklists ORDER BY id"
            ).fetchall()

            list_order: list[BlockListCache] = []
            bit_for_list_id: dict[int, int] = {}
            global_list_mask = 0
            whitelist_mask = 0
            block_mask = 0

            for row in list_rows:
                list_id = int(row["id"])
                list_type = str(row["list_type"] or "block")
                if list_type not in {"block", "whitelist"}:
                    list_type = "block"
                cache = BlockListCache(
                    id=list_id,
                    name=str(row["name"]),
                    list_type=list_type,
                    enabled=bool(row["enabled"]),
                    use_globally=bool(row["use_globally"]),
                    schedule=_compile_schedule(
                        bool(row["schedule_enabled"]),
                        _parse_schedule_days(row["schedule_days"]),
                        str(row["schedule_start"] or "00:00"),
                        str(row["schedule_end"] or "00:00"),
                        str(row["schedule_timezone"] or "UTC"),
                        row["schedule_windows"],
                    ),
                )
                bit = 1 << len(list_order)
                list_order.append(cache)
                bit_for_list_id[list_id] = bit
                if cache.enabled:
                    if cache.use_globally:
                        global_list_mask |= bit
                    if cache.list_type == "whitelist":
                        whitelist_mask |= bit
                    else:
                        block_mask |= bit

            domain_masks: dict[str, int] = {}
            for row in con.execute(
                """
                SELECT memberships.blocklist_id, domains.domain
                FROM blocklist_domain_memberships AS memberships
                JOIN domains ON domains.id=memberships.domain_id
                JOIN blocklists ON blocklists.id=memberships.blocklist_id
                WHERE blocklists.enabled=1
                """
            ):
                bit = bit_for_list_id.get(int(row["blocklist_id"]), 0)
                if bit:
                    domain = str(row["domain"])
                    domain_masks[domain] = domain_masks.get(domain, 0) | bit

        unique_domain_count = len(domain_masks)
        block_domain_count = sum(
            1 for mask in domain_masks.values() if mask & block_mask
        )
        whitelist_domain_count = sum(
            1 for mask in domain_masks.values() if mask & whitelist_mask
        )

        def remap_scope_map(source):
            return {
                key: tuple(
                    self._remask_scope(scope, bit_for_list_id)
                    for scope in scopes
                )
                for key, scopes in source.items()
            }

        def remap_network_map(source):
            return {
                prefix: {
                    address: tuple(
                        self._remask_scope(scope, bit_for_list_id)
                        for scope in scopes
                    )
                    for address, scopes in addresses.items()
                }
                for prefix, addresses in source.items()
            }

        with self._write_lock:
            current = self._snapshot
            self._snapshot = replace(
                current,
                blocklists={item.id: item for item in list_order},
                list_order=tuple(list_order),
                bit_for_list_id=bit_for_list_id,
                domain_masks=domain_masks,
                global_list_mask=global_list_mask,
                whitelist_mask=whitelist_mask,
                block_mask=block_mask,
                client_scopes=remap_scope_map(current.client_scopes),
                exact_hostname_scopes=remap_scope_map(
                    current.exact_hostname_scopes
                ),
                wildcard_hostname_scopes=remap_scope_map(
                    current.wildcard_hostname_scopes
                ),
                network_scopes_v4=remap_network_map(
                    current.network_scopes_v4
                ),
                network_scopes_v6=remap_network_map(
                    current.network_scopes_v6
                ),
                unique_domain_count=unique_domain_count,
                block_domain_count=block_domain_count,
                whitelist_domain_count=whitelist_domain_count,
            )
            self._active_list_cache = (None, -1, 0)

    @serialized_reload
    def reload_scopes(self) -> None:
        for _attempt in range(2):
            base = self._snapshot
            bit_for_list_id = base.bit_for_list_id

            with self.db.connect() as con:
                con.execute("BEGIN")
                memberships: dict[int, set[int]] = {}
                for row in con.execute(
                    "SELECT scope_id,blocklist_id FROM scope_blocklists"
                ):
                    memberships.setdefault(
                        int(row["scope_id"]),
                        set(),
                    ).add(int(row["blocklist_id"]))

                network_targets: dict[int, list[str]] = {}
                for row in con.execute(
                    """
                    SELECT scope_id,family,target
                    FROM scope_network_targets
                    ORDER BY family
                    """
                ):
                    network_targets.setdefault(
                        int(row["scope_id"]),
                        [],
                    ).append(str(row["target"]))

                client_build: dict[str, list[Scope]] = {}
                exact_hostname_build: dict[str, list[Scope]] = {}
                wildcard_hostname_build: dict[str, list[Scope]] = {}
                network_build_v4: dict[int, dict[int, list[Scope]]] = {}
                network_build_v6: dict[int, dict[int, list[Scope]]] = {}
                client_scope_count = 0
                hostname_scope_count = 0
                network_scope_count = 0

                for row in con.execute("SELECT * FROM scopes ORDER BY id"):
                    scope_id = int(row["id"])
                    target = str(row["target"])
                    networks: tuple[ipaddress._BaseNetwork, ...] = ()
                    try:
                        if row["kind"] == "client":
                            ip = client_address(target)
                            target = str(ip)
                            networks = (
                                ipaddress.ip_network(
                                    f"{ip}/{ip.max_prefixlen}",
                                    strict=False,
                                ),
                            )
                        elif row["kind"] == "network":
                            raw_targets = network_targets.get(scope_id) or [target]
                            parsed: list[ipaddress._BaseNetwork] = []
                            for raw_target in raw_targets:
                                try:
                                    parsed.append(
                                        ipaddress.ip_network(
                                            raw_target,
                                            strict=False,
                                        )
                                    )
                                except ValueError:
                                    continue
                            if not parsed:
                                continue
                            networks = tuple(parsed)
                            target = " · ".join(
                                str(network) for network in networks
                            )
                        elif row["kind"] == "hostname":
                            normalized = normalize_hostname_pattern(target)
                            if normalized is None:
                                continue
                            target = normalized
                        else:
                            continue
                    except ValueError:
                        continue

                    assigned_ids = frozenset(
                        memberships.get(scope_id, set())
                    )
                    assigned_mask = 0
                    for list_id in assigned_ids:
                        assigned_mask |= bit_for_list_id.get(list_id, 0)

                    scope = Scope(
                        id=scope_id,
                        name=str(row["name"]),
                        kind=str(row["kind"]),
                        target=target,
                        state=str(row["state"]),
                        whitelisted=bool(row["whitelisted"]),
                        networks=networks,
                        blocklist_ids=assigned_ids,
                        blocklist_mask=assigned_mask,
                        schedule=_compile_schedule(
                            bool(row["schedule_enabled"]),
                            _parse_schedule_days(row["schedule_days"]),
                            str(row["schedule_start"] or "00:00"),
                            str(row["schedule_end"] or "00:00"),
                            str(row["schedule_timezone"] or "UTC"),
                            row["schedule_windows"],
                        ),
                    )

                    if scope.kind == "client":
                        client_scope_count += 1
                        self._scope_tuple_map_add(
                            client_build,
                            scope.target,
                            scope,
                        )
                    elif scope.kind == "hostname":
                        hostname_scope_count += 1
                        if scope.target.startswith("*."):
                            self._scope_tuple_map_add(
                                wildcard_hostname_build,
                                scope.target[2:],
                                scope,
                            )
                        else:
                            self._scope_tuple_map_add(
                                exact_hostname_build,
                                scope.target,
                                scope,
                            )
                    else:
                        network_scope_count += 1
                        for network in scope.networks:
                            family_map = (
                                network_build_v4
                                if network.version == 4
                                else network_build_v6
                            )
                            prefix_map = family_map.setdefault(
                                network.prefixlen,
                                {},
                            )
                            key = int(network.network_address)
                            prefix_map.setdefault(key, []).append(scope)

            def freeze_scope_map(source):
                return {
                    key: tuple(
                        sorted(scopes, key=lambda scope: scope.id)
                    )
                    for key, scopes in source.items()
                }

            def freeze_network_map(source):
                return {
                    prefix: {
                        address: tuple(
                            sorted(scopes, key=lambda scope: scope.id)
                        )
                        for address, scopes in addresses.items()
                    }
                    for prefix, addresses in source.items()
                }

            with self._write_lock:
                if self._snapshot is not base:
                    continue
                self._snapshot = replace(
                    base,
                    client_scopes=freeze_scope_map(client_build),
                    exact_hostname_scopes=freeze_scope_map(
                        exact_hostname_build
                    ),
                    wildcard_hostname_scopes=freeze_scope_map(
                        wildcard_hostname_build
                    ),
                    wildcard_suffixes=tuple(
                        sorted(
                            wildcard_hostname_build,
                            key=lambda value: (-len(value), value),
                        )
                    ),
                    network_scopes_v4=freeze_network_map(
                        network_build_v4
                    ),
                    network_scopes_v6=freeze_network_map(
                        network_build_v6
                    ),
                    network_prefixes_v4=tuple(
                        sorted(network_build_v4, reverse=True)
                    ),
                    network_prefixes_v6=tuple(
                        sorted(network_build_v6, reverse=True)
                    ),
                    client_scope_count=client_scope_count,
                    hostname_scope_count=hostname_scope_count,
                    network_scope_count=network_scope_count,
                )
            return

        # A simultaneous list rebuild changed list-bit assignments twice while
        # scopes were loading. A full rebuild is the safe rare-path fallback.
        self.reload()

    @staticmethod
    def suffixes(domain: str) -> tuple[str, ...]:
        d = domain.lower().rstrip(".")
        parts = d.split(".")
        return tuple(
            ".".join(parts[index:])
            for index in range(max(1, len(parts) - 1))
        )

    @staticmethod
    def _first_scheduled_scope(
        scopes: tuple[Scope, ...] | None,
        now_utc: datetime,
        whitelist_only: bool = False,
    ) -> Scope | None:
        if not scopes:
            return None
        for scope in scopes:
            if (not whitelist_only or scope.whitelisted) and scope.schedule_is_active(now_utc):
                return scope
        return None

    def _matching_scopes(
        self,
        snapshot: PolicySnapshot,
        ip: ipaddress._BaseAddress,
        now_utc: datetime,
        client_name: str | None,
        whitelist_only: bool = False,
    ) -> tuple[Scope | None, Scope | None, Scope | None]:
        canonical_ip = str(ip)
        client = self._first_scheduled_scope(
            snapshot.client_scopes.get(canonical_ip),
            now_utc,
            whitelist_only=whitelist_only,
        )

        hostname: Scope | None = None
        if client_name:
            hostname = self._first_scheduled_scope(
                snapshot.exact_hostname_scopes.get(client_name),
                now_utc,
                whitelist_only=whitelist_only,
            )
            if hostname is None:
                for suffix in snapshot.wildcard_suffixes:
                    if client_name.endswith("." + suffix):
                        hostname = self._first_scheduled_scope(
                            snapshot.wildcard_hostname_scopes.get(suffix),
                            now_utc,
                            whitelist_only=whitelist_only,
                        )
                        if hostname is not None:
                            break

        network: Scope | None = None
        family_map = (
            snapshot.network_scopes_v4
            if ip.version == 4
            else snapshot.network_scopes_v6
        )
        prefixes = (
            snapshot.network_prefixes_v4
            if ip.version == 4
            else snapshot.network_prefixes_v6
        )
        width = 32 if ip.version == 4 else 128
        ip_value = int(ip)
        for prefix in prefixes:
            shift = width - prefix
            network_value = (ip_value >> shift) << shift if shift else ip_value
            candidate = self._first_scheduled_scope(
                family_map[prefix].get(network_value),
                now_utc,
                whitelist_only=whitelist_only,
            )
            if candidate is not None:
                network = candidate
                break

        return client, hostname, network

    @staticmethod
    def _candidate_list_mask(snapshot: PolicySnapshot, scopes: tuple[Scope | None, ...]) -> int:
        # Matching scopes are ordered endpoint, hostname, network. An empty
        # assignment set on the winner is intentional, not a fallback request.
        selected = next((scope for scope in scopes if scope is not None), None)
        mask = selected.blocklist_mask if selected is not None else 0
        if snapshot.global_blocklist_scope_mode == "all_clients" or selected is not None:
            mask |= snapshot.global_list_mask
        return mask

    def _active_list_mask(
        self,
        snapshot: PolicySnapshot,
        now_utc: datetime,
    ) -> int:
        minute = int(now_utc.timestamp() // 60)
        cached_snapshot, cached_minute, cached_mask = self._active_list_cache
        if cached_snapshot is snapshot and cached_minute == minute:
            return cached_mask

        mask = 0
        for index, blocklist in enumerate(snapshot.list_order):
            if blocklist.enabled and blocklist.schedule_is_active(now_utc):
                mask |= 1 << index

        # Races only cause a harmless duplicate calculation; readers never depend
        # on this cache for correctness.
        self._active_list_cache = (snapshot, minute, mask)
        return mask

    @staticmethod
    def _lowest_bit(mask: int) -> int:
        return mask & -mask

    def _matched_list(
        self,
        snapshot: PolicySnapshot,
        suffix_masks: tuple[tuple[str, int], ...],
        combined_mask: int,
        active_mask: int,
        type_mask: int,
    ) -> tuple[BlockListCache, str] | None:
        matches = combined_mask & active_mask & type_mask
        if not matches:
            return None

        bit = self._lowest_bit(matches)
        index = bit.bit_length() - 1
        blocklist = snapshot.list_order[index]
        matched_domain = next(
            suffix
            for suffix, mask in suffix_masks
            if mask & bit
        )
        return blocklist, matched_domain

    def known_client_name(self, client_ip: str) -> str | None:
        return self._snapshot.verified_name(str(client_ip))

    @staticmethod
    def _unverified_host_mask(snapshot: PolicySnapshot, now: datetime, matches: int) -> int:
        """Apply possible hostname restrictions without granting an exemption.

        Check each target's own allow lists independently. An exemption on one
        possible target cannot cancel a block on another.
        """
        if not matches & snapshot.block_mask:
            return 0
        mask = 0
        for mapping in (snapshot.exact_hostname_scopes, snapshot.wildcard_hostname_scopes):
            for scopes in mapping.values():
                for scope in scopes:
                    if scope.whitelisted or scope.state == "paused":
                        continue
                    selected = matches & (scope.blocklist_mask | snapshot.global_list_mask)
                    if selected & snapshot.whitelist_mask or not selected & snapshot.block_mask:
                        continue
                    if scope.schedule_is_active(now):
                        mask |= selected & snapshot.block_mask
        return mask

    def should_ignore_record_type(self, qtype: Any) -> bool:
        normalized = str(qtype or "").strip().upper()
        return bool(normalized) and normalized in self._snapshot.ignored_record_types

    def decide(
        self,
        client_ip: str,
        qname: str,
        now_utc: datetime | None = None,
        *,
        snapshot: PolicySnapshot | None = None,
    ) -> Decision:
        snapshot = snapshot or self._snapshot
        try:
            ip = client_address(client_ip)
        except ValueError:
            return Decision(
                False,
                "invalid_client_ip",
                response_mode=snapshot.response_mode,
            )
        now = now_utc or datetime.now(timezone.utc)
        if now.tzinfo is None:
            now = now.replace(tzinfo=timezone.utc)

        if not snapshot.global_blocking:
            return Decision(
                False,
                "global_paused",
                response_mode=snapshot.response_mode,
            )

        # An active whitelist may be less specific, or newer than another
        # matching target. Search all matching candidates before normal policy.
        client_name = snapshot.verified_name(str(ip))
        whitelist_scopes = self._matching_scopes(snapshot, ip, now, client_name, whitelist_only=True)
        whitelist_scope = next((scope for scope in whitelist_scopes if scope is not None), None)
        if whitelist_scope is not None:
            return Decision(
                False,
                "endpoint_whitelisted" if whitelist_scope.kind == "client" else "scope_whitelisted",
                whitelist_scope.name,
                response_mode=snapshot.response_mode,
            )

        client_scope, hostname_scope, network_scope = self._matching_scopes(
            snapshot,
            ip,
            now,
            client_name,
        )

        scheduled_mask = self._active_list_mask(snapshot, now)
        unverified = snapshot.hostname_scope_count and not client_name and not client_scope
        candidate_mask = self._candidate_list_mask(
            snapshot, (client_scope, hostname_scope, network_scope)
        )
        active_mask = candidate_mask & scheduled_mask
        if active_mask or unverified:
            suffix_masks = tuple(
                (suffix, snapshot.domain_masks.get(suffix, 0))
                for suffix in self.suffixes(qname)
            )
            combined_domain_mask = 0
            for _suffix, mask in suffix_masks:
                combined_domain_mask |= mask

        # An exact endpoint outranks hostname rules. A network does not, even
        # when paused or when its own domain allow list matches this question.
        if unverified:
            possible = self._unverified_host_mask(snapshot, now, combined_domain_mask & scheduled_mask)
            match = self._matched_list(snapshot, suffix_masks, combined_domain_mask, possible, snapshot.block_mask)
            if match:
                blocklist, matched_domain = match
                return Decision(True, "hostname_unverified", matched_list=blocklist.name,
                                matched_domain=matched_domain, response_mode=snapshot.response_mode,
                                matched_list_type="block")

        if client_scope is not None:
            if client_scope.state == "paused":
                return Decision(
                    False,
                    "client_paused",
                    client_scope.name,
                    response_mode=snapshot.response_mode,
                )
            effective_scope = client_scope.name
        elif hostname_scope is not None:
            if hostname_scope.state == "paused":
                return Decision(
                    False,
                    "hostname_paused",
                    hostname_scope.name,
                    response_mode=snapshot.response_mode,
                )
            effective_scope = hostname_scope.name
        elif network_scope is not None:
            if network_scope.state == "paused":
                return Decision(
                    False,
                    "network_paused",
                    network_scope.name,
                    response_mode=snapshot.response_mode,
                )
            effective_scope = network_scope.name
        else:
            effective_scope = None

        if not active_mask:
            if (
                effective_scope is None
                and snapshot.unmatched_scope_action == "deny"
            ):
                return Decision(
                    True,
                    "no_scope_default_deny",
                    response_mode=snapshot.response_mode,
                )
            return Decision(
                False,
                "no_active_lists",
                effective_scope,
                response_mode=snapshot.response_mode,
            )

        whitelist_match = self._matched_list(
            snapshot,
            suffix_masks,
            combined_domain_mask,
            active_mask,
            snapshot.whitelist_mask,
        )
        if whitelist_match is not None:
            blocklist, matched_domain = whitelist_match
            return Decision(
                False,
                "whitelist_match",
                effective_scope,
                blocklist.name,
                matched_domain,
                snapshot.response_mode,
                "whitelist",
            )

        block_match = self._matched_list(
            snapshot,
            suffix_masks,
            combined_domain_mask,
            active_mask,
            snapshot.block_mask,
        )
        if block_match is not None:
            blocklist, matched_domain = block_match
            return Decision(
                True,
                "blocklist_match",
                effective_scope,
                blocklist.name,
                matched_domain,
                snapshot.response_mode,
                "block",
            )

        if (
            effective_scope is None
            and snapshot.unmatched_scope_action == "deny"
        ):
            return Decision(
                True,
                "no_scope_default_deny",
                response_mode=snapshot.response_mode,
            )
        return Decision(
            False,
            "not_listed",
            effective_scope,
            response_mode=snapshot.response_mode,
        )

    def decide_with_log_row(
        self,
        request_obj: dict[str, Any],
        policy_scheme: str | None = None,
    ) -> tuple[Decision, dict[str, Any] | None]:
        """Evaluate a policy request and optionally build its asynchronous log row.

        Ignored questions are skipped individually. Requests with only ignored
        types bypass PTR observation, policy evaluation and query logging.
        """
        client = request_obj.get("client") or {}
        dns = request_obj.get("dns") or {}
        questions = dns.get("questions") or []
        client_ip = str(client.get("ip", ""))

        evaluated = [q for q in questions if not self.should_ignore_record_type(q.get("type"))]
        if questions and not evaluated:
            return (
                Decision(
                    False,
                    "ignored_record_type",
                    response_mode=self._snapshot.response_mode,
                ),
                None,
            )

        questions = evaluated

        # Observation is an in-memory, deduplicated operation only. PTR DNS and
        # database work run on the dedicated resolver manager after the request.
        self.ptr_resolver.observe(client_ip)

        decision: Decision | None = None
        matched_question: dict[str, Any] = questions[0] if questions else {}
        if questions:
            now = datetime.now(timezone.utc)
            for question in questions:
                candidate = self.decide(
                    client_ip,
                    str(question.get("name", "")),
                    now_utc=now,
                )
                if decision is None:
                    decision = candidate
                if candidate.block:
                    decision = candidate
                    matched_question = question
                    break
        else:
            decision = Decision(
                False,
                "no_question",
                response_mode=self._snapshot.response_mode,
            )

        assert decision is not None
        log_row = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "server_id": request_obj.get("server_id"),
            "client_ip": client_ip,
            "client_name": self.known_client_name(client_ip),
            "client_port": client.get("port"),
            "protocol": request_obj.get("protocol"),
            "policy_scheme": policy_scheme,
            "qname": matched_question.get("name"),
            "qtype": matched_question.get("type"),
            "qclass": matched_question.get("class"),
            "blocked": decision.block,
            "reason": decision.reason,
            "matched_scope": decision.matched_scope,
            "matched_list": decision.matched_list,
            "matched_list_type": decision.matched_list_type,
            "response_time_ms": None,
            # Serialize the original payload off the request thread.
            "request_obj": request_obj if self.logger.capture_request_json else None,
        }
        return decision, log_row

    def decide_and_log(
        self,
        request_obj: dict[str, Any],
        policy_scheme: str | None = None,
    ) -> Decision:
        decision, log_row = self.decide_with_log_row(
            request_obj,
            policy_scheme=policy_scheme,
        )
        if log_row is not None:
            self.logger.submit(log_row)
        return decision
