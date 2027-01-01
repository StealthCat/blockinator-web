from __future__ import annotations

import hashlib
import hmac
import os
import queue
import secrets
import threading
import time
from dataclasses import dataclass
from typing import Any

from .db import Database

SESSION_COOKIE = "trpb_session"
SESSION_TTL_SECONDS = int(os.getenv("ADMIN_SESSION_TTL_SECONDS", str(12 * 60 * 60)))


def _b64_token(n: int = 32) -> str:
    return secrets.token_urlsafe(n)


def hash_password(password: str) -> str:
    if len(password) < 8:
        raise ValueError("password must be at least 8 characters")
    salt = secrets.token_bytes(16)
    n, r, p = 2**14, 8, 1
    digest = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=n, r=r, p=p, dklen=32)
    return f"scrypt${n}${r}${p}${salt.hex()}${digest.hex()}"


def verify_password(password: str, encoded: str) -> bool:
    try:
        scheme, n_s, r_s, p_s, salt_hex, digest_hex = encoded.split("$", 5)
        if scheme != "scrypt":
            return False
        digest = hashlib.scrypt(
            password.encode("utf-8"),
            salt=bytes.fromhex(salt_hex),
            n=int(n_s), r=int(r_s), p=int(p_s), dklen=32,
        )
        return hmac.compare_digest(digest.hex(), digest_hex)
    except Exception:
        return False


# API keys are looked up on every DNS decision request, so their digest must
# be deterministic. Use scrypt with a random installation-wide salt (stored in
# settings) instead of a fast hash; verified keys are cached in memory so the
# KDF runs once per key per process, not once per request.
API_KEY_SCRYPT_N, API_KEY_SCRYPT_R, API_KEY_SCRYPT_P = 2**13, 8, 1
API_KEY_SALT_SETTING = "api_key_kdf_salt"
API_KEY_HASH_PREFIX = f"scrypt${API_KEY_SCRYPT_N}${API_KEY_SCRYPT_R}${API_KEY_SCRYPT_P}$"
_API_KEY_CACHE_LIMIT = 256
_API_KEY_BURST = 16
_API_KEY_RATE = 4  # new derivations per second per enabled key hint
_DUMMY_PASSWORD_HASH = hash_password(_b64_token())


class ApiKeyBusy(Exception):
    """A cold API key must retry when the verification budget is exhausted."""


def hash_api_key(raw: str, salt: bytes) -> str:
    digest = hashlib.scrypt(
        raw.encode("utf-8"),
        salt=salt,
        n=API_KEY_SCRYPT_N,
        r=API_KEY_SCRYPT_R,
        p=API_KEY_SCRYPT_P,
        dklen=32,
    )
    return API_KEY_HASH_PREFIX + digest.hex()


def api_key_needs_rotation(stored: str) -> bool:
    """True for keys stored before 1.20.17 (unsalted SHA-256), which no longer
    authenticate and must be rotated to receive a scrypt digest."""
    return not stored.startswith("scrypt$")


def key_prefix(raw: str) -> str:
    if len(raw) <= 12:
        return raw[:4] + "…"
    return raw[:8] + "…" + raw[-4:]


@dataclass(frozen=True, slots=True)
class AdminSession:
    token: str
    token_hash: str
    user_id: int
    username: str
    csrf_token: str
    expires_at: int


class AuthManager:
    def __init__(self, db: Database, bootstrap: bool = True) -> None:
        self.db = db
        self._admin_lock = threading.Lock()
        self._reload_lock = threading.Lock()
        self._api_lock = threading.RLock()
        self._api_slots = threading.BoundedSemaphore(2)
        self._api_budgets: dict[str, tuple[float, float]] = {}
        self._api_inflight: set[str] = set()
        self._api_keys: dict[str, dict[str, Any]] = {}
        self._verified_api_keys: dict[str, str] = {}
        self._rejected_api_keys: dict[str, None] = {}
        self._last_used_write: dict[int, float] = {}
        self._usage_queue: queue.Queue[int] = queue.Queue(maxsize=256)
        self._usage_stop = threading.Event()
        self._usage_thread: threading.Thread | None = None
        self._api_key_salt = self._load_api_key_salt()
        if bootstrap:
            self.bootstrap_from_environment()
        self.reload_api_keys()
        if bootstrap:
            raw = os.getenv("POLICY_API_KEY", "")
            if raw and key_prefix(raw) in self._api_budgets:
                self._cache_enabled_key(raw, self._api_key_digest(raw))
        self.cleanup_sessions()

    def _load_api_key_salt(self) -> bytes:
        """Return the installation's API-key KDF salt, creating it once.

        INSERT OR IGNORE keeps the first salt if several processes race.
        """
        with self.db.connect() as con:
            con.execute(
                "INSERT OR IGNORE INTO settings(`key`,value) VALUES(?,?)",
                (API_KEY_SALT_SETTING, secrets.token_hex(16)),
            )
        return bytes.fromhex(self.db.get_setting(API_KEY_SALT_SETTING))

    def _api_key_digest(self, raw: str) -> str:
        return hash_api_key(raw, self._api_key_salt)

    def close(self) -> None:
        self._usage_stop.set()
        thread = self._usage_thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=2.0)

    def _ensure_usage_worker(self) -> None:
        with self._api_lock:
            if self._usage_thread is not None and self._usage_thread.is_alive():
                return
            if self._usage_stop.is_set():
                return
            self._usage_thread = threading.Thread(
                target=self._usage_worker,
                name="api-key-usage-writer",
                daemon=True,
            )
            self._usage_thread.start()

    def _queue_api_key_usage(self, key_id: int) -> None:
        try:
            self._usage_queue.put_nowait(key_id)
        except queue.Full:
            return
        self._ensure_usage_worker()

    def _usage_worker(self) -> None:
        while not self._usage_stop.is_set():
            try:
                first = self._usage_queue.get(timeout=2.0)
            except queue.Empty:
                return

            key_ids = {first}
            while len(key_ids) < 128:
                try:
                    key_ids.add(self._usage_queue.get_nowait())
                except queue.Empty:
                    break

            try:
                with self.db.connect() as con:
                    con.executemany(
                        "UPDATE api_keys SET last_used_at=CURRENT_TIMESTAMP WHERE id=?",
                        [(key_id,) for key_id in key_ids],
                    )
            except Exception:
                # Usage timestamps are best-effort telemetry and must never
                # delay or fail policy authentication.
                pass

    def bootstrap_from_environment(self) -> None:
        """One-time migration/bootstrap from legacy environment variables.

        Existing database credentials always win. This keeps v1.2 upgrades working,
        while all subsequent credential changes live exclusively in the configured database.
        """
        with self.db.connect() as con:
            user_count = int(con.execute("SELECT COUNT(*) c FROM admin_users").fetchone()["c"])
            key_count = int(con.execute("SELECT COUNT(*) c FROM api_keys").fetchone()["c"])
            password = os.getenv("ADMIN_PASSWORD", "")
            raw = os.getenv("POLICY_API_KEY", "")
            if user_count == 0 and (len(password) < 12 or password in {"change-this-admin-password", "replace-with-a-long-random-password"}):
                raise ValueError("Set a unique ADMIN_PASSWORD of at least 12 characters before first startup")
            if key_count == 0 and (len(raw) < 24 or raw == "change-this-long-random-api-key"):
                raise ValueError("Set a unique POLICY_API_KEY of at least 24 characters before first startup")
            if user_count == 0:
                username = os.getenv("ADMIN_USERNAME", "admin").strip() or "admin"
                con.execute(
                    "INSERT INTO admin_users(username,password_hash) VALUES(?,?)",
                    (username, hash_password(password)),
                )

            if key_count == 0:
                con.execute(
                    "INSERT INTO api_keys(name,key_hash,key_prefix) VALUES(?,?,?)",
                    ("Primary", self._api_key_digest(raw), key_prefix(raw)),
                )

    # ---- administrator authentication ----
    def login_session(self, username: str, password: str) -> AdminSession | None:
        # The single application process shares this lock with credential
        # changes, including their deletion of every previous session.
        with self._admin_lock:
            user = self.authenticate(username, password)
            return self.create_session(*user) if user else None

    def authenticate(self, username: str, password: str) -> tuple[int, str] | None:
        with self.db.connect() as con:
            row = con.execute(
                "SELECT id,username,password_hash FROM admin_users WHERE username=? COLLATE NOCASE",
                (username.strip(),),
            ).fetchone()
        valid = verify_password(password, row["password_hash"] if row else _DUMMY_PASSWORD_HASH)
        if row and valid:
            return int(row["id"]), str(row["username"])
        return None

    def create_session(self, user_id: int, username: str) -> AdminSession:
        raw = _b64_token(36)
        token_hash = hashlib.sha256(raw.encode("utf-8")).hexdigest()
        csrf = _b64_token(24)
        now = int(time.time())
        expires = now + SESSION_TTL_SECONDS
        with self.db.connect() as con:
            con.execute(
                "INSERT INTO admin_sessions(token_hash,user_id,csrf_token,created_at,expires_at,last_seen_at) VALUES(?,?,?,?,?,?)",
                (token_hash, user_id, csrf, now, expires, now),
            )
        return AdminSession(raw, token_hash, user_id, username, csrf, expires)

    def get_session(self, raw_token: str | None) -> AdminSession | None:
        if not raw_token:
            return None
        token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        now = int(time.time())
        with self.db.connect() as con:
            row = con.execute(
                """
                SELECT s.token_hash,s.user_id,s.csrf_token,s.expires_at,s.last_seen_at,u.username
                FROM admin_sessions s JOIN admin_users u ON u.id=s.user_id
                WHERE s.token_hash=?
                """,
                (token_hash,),
            ).fetchone()
            if not row:
                return None
            if int(row["expires_at"]) <= now:
                con.execute("DELETE FROM admin_sessions WHERE token_hash=?", (token_hash,))
                return None
            # Touch at most once per minute to reduce writes.
            last = row["last_seen_at"]
            if now - int(last) >= 60:
                con.execute("UPDATE admin_sessions SET last_seen_at=? WHERE token_hash=?", (now, token_hash))
        return AdminSession(
            raw_token, token_hash, int(row["user_id"]), str(row["username"]),
            str(row["csrf_token"]), int(row["expires_at"]),
        )

    def delete_session(self, raw_token: str | None) -> None:
        if not raw_token:
            return
        token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        with self.db.connect() as con:
            con.execute("DELETE FROM admin_sessions WHERE token_hash=?", (token_hash,))

    def cleanup_sessions(self) -> None:
        with self.db.connect() as con:
            con.execute("DELETE FROM admin_sessions WHERE expires_at <= ?", (int(time.time()),))

    def update_admin_credentials(
        self,
        user_id: int,
        current_password: str,
        new_username: str,
        new_password: str | None,
    ) -> str:
        with self._admin_lock:
            return self._update_credentials(user_id, current_password, new_username, new_password)

    def _update_credentials(self, user_id, current_password, new_username, new_password):
        new_username = new_username.strip()
        if not new_username:
            raise ValueError("username cannot be empty")
        with self.db.connect() as con:
            row = con.execute(
                "SELECT username,password_hash FROM admin_users WHERE id=?", (user_id,)
            ).fetchone()
            if not row or not verify_password(current_password, row["password_hash"]):
                raise ValueError("current password is incorrect")
            password_hash = row["password_hash"]
            if new_password:
                password_hash = hash_password(new_password)
            con.execute("BEGIN IMMEDIATE")
            try:
                con.execute(
                    "UPDATE admin_users SET username=?,password_hash=?,updated_at=CURRENT_TIMESTAMP WHERE id=?",
                    (new_username, password_hash, user_id),
                )
                con.execute("DELETE FROM admin_sessions WHERE user_id=?", (user_id,))
                con.execute("COMMIT")
            except Exception as e:
                con.execute("ROLLBACK")
                raise ValueError(f"could not update administrator: {e}") from e
        return new_username

    # ---- API keys ----
    def reload_api_keys(self) -> None:
        # Serialize the entire read/publish sequence without holding the
        # hot authentication lock during a database round trip.
        with self._reload_lock:
            self._reload_api_keys()

    def _reload_api_keys(self) -> None:
        with self.db.connect() as con:
            rows = con.execute(
                "SELECT id,name,key_hash,key_prefix FROM api_keys WHERE enabled=1"
            ).fetchall()
        current = {
            str(r["key_hash"]): {"id": int(r["id"]), "name": str(r["name"]), "prefix": str(r["key_prefix"])}
            for r in rows
            if not api_key_needs_rotation(str(r["key_hash"]))
        }
        with self._api_lock:
            self._api_keys = current
            now = time.monotonic()
            self._api_budgets = {
                info["prefix"]: self._api_budgets.get(info["prefix"], (_API_KEY_BURST, now))
                for info in current.values()
            }
            # A rejected key may since have been created; re-derive on next use.
            self._rejected_api_keys.clear()

    def _cache_enabled_key(self, raw: str, digest: str) -> None:
        with self._api_lock:
            if digest in self._api_keys:
                self._remember_api_key(self._verified_api_keys, raw, digest)

    def _remember_api_key(self, cache: dict, raw: str, value) -> None:
        with self._api_lock:
            if len(cache) >= _API_KEY_CACHE_LIMIT:
                cache.pop(next(iter(cache)))
            cache[raw] = value

    def verify_api_key(self, raw: str | None) -> dict[str, Any] | None:
        if not raw:
            return None
        with self._api_lock:
            hashed = self._verified_api_keys.get(raw)
            if hashed is None and raw in self._rejected_api_keys:
                return None
            if hashed is None:
                # The existing display hint is only an admission filter. Only
                # the full salted scrypt digest can authenticate a request.
                hint = key_prefix(raw)
                if hint not in self._api_budgets:
                    return None
                budget, refill = self._api_budgets[hint]
                now = time.monotonic()
                budget = min(_API_KEY_BURST, budget + (now - refill) * _API_KEY_RATE)
                # One hint cannot occupy both slots or spend another key's budget.
                if budget < 1 or hint in self._api_inflight or not self._api_slots.acquire(blocking=False):
                    raise ApiKeyBusy
                self._api_inflight.add(hint)
                self._api_budgets[hint] = (budget - 1, now)
        if hashed is None:
            try:
                hashed = self._api_key_digest(raw)
            finally:
                with self._api_lock:
                    self._api_inflight.discard(hint)
                    self._api_slots.release()
        with self._api_lock:
            info = self._api_keys.get(hashed)
        if info is None:
            with self._api_lock:
                self._verified_api_keys.pop(raw, None)
            self._remember_api_key(self._rejected_api_keys, raw, None)
            return None
        self._remember_api_key(self._verified_api_keys, raw, hashed)
        now = time.monotonic()
        key_id = int(info["id"])
        with self._api_lock:
            last = self._last_used_write.get(key_id, 0.0)
            should_write = now - last >= 60
            if should_write:
                self._last_used_write[key_id] = now
        if should_write:
            self._queue_api_key_usage(key_id)
        return dict(info)

    @staticmethod
    def generate_api_key() -> str:
        return "trpb_" + secrets.token_urlsafe(36)

    def create_api_key(self, name: str, raw_key: str | None = None) -> tuple[int, str]:
        name = name.strip()
        if not name:
            raise ValueError("key name cannot be empty")
        raw = (raw_key or "").strip() or self.generate_api_key()
        if len(raw) < 24:
            raise ValueError("API key must be at least 24 characters")
        digest = self._api_key_digest(raw)
        try:
            with self.db.connect() as con:
                cur = con.execute(
                    "INSERT INTO api_keys(name,key_hash,key_prefix) VALUES(?,?,?)",
                    (name, digest, key_prefix(raw)),
                )
                key_id = int(cur.lastrowid)
        except Exception as e:
            raise ValueError(f"could not create API key: {e}") from e
        self.reload_api_keys()
        self._cache_enabled_key(raw, digest)
        return key_id, raw

    def rotate_api_key(self, key_id: int, raw_key: str | None = None) -> str:
        raw = (raw_key or "").strip() or self.generate_api_key()
        if len(raw) < 24:
            raise ValueError("API key must be at least 24 characters")
        digest = self._api_key_digest(raw)
        with self.db.connect() as con:
            cur = con.execute(
                "UPDATE api_keys SET key_hash=?,key_prefix=?,updated_at=CURRENT_TIMESTAMP,last_used_at=NULL WHERE id=?",
                (digest, key_prefix(raw), key_id),
            )
            if cur.rowcount != 1:
                raise ValueError("API key not found")
        self.reload_api_keys()
        self._cache_enabled_key(raw, digest)
        return raw

    def _lock_enabled_api_keys(self, con) -> int:
        """Start a write transaction and return the enabled-key count.

        The count-then-modify guards below must be serialized; otherwise two
        concurrent disable/delete requests can each see two enabled keys and
        together leave none. SQLite's BEGIN IMMEDIATE takes the write lock;
        MySQL needs a locking read on the enabled rows.
        """
        con.execute("BEGIN IMMEDIATE")
        lock_suffix = " FOR UPDATE" if getattr(self.db, "backend", "sqlite") == "mysql" else ""
        return len(con.execute(f"SELECT id FROM api_keys WHERE enabled=1{lock_suffix}").fetchall())

    def set_api_key_enabled(self, key_id: int, enabled: bool) -> None:
        with self.db.connect() as con:
            active = self._lock_enabled_api_keys(con)
            try:
                row = con.execute("SELECT enabled FROM api_keys WHERE id=?", (key_id,)).fetchone()
                if not row:
                    raise ValueError("API key not found")
                if not enabled and active <= 1 and bool(row["enabled"]):
                    raise ValueError("at least one API key must remain enabled")
                con.execute(
                    "UPDATE api_keys SET enabled=?,updated_at=CURRENT_TIMESTAMP WHERE id=?",
                    (1 if enabled else 0, key_id),
                )
                con.execute("COMMIT")
            except Exception:
                con.execute("ROLLBACK")
                raise
        self.reload_api_keys()

    def delete_api_key(self, key_id: int) -> None:
        with self.db.connect() as con:
            active = self._lock_enabled_api_keys(con)
            try:
                row = con.execute("SELECT enabled FROM api_keys WHERE id=?", (key_id,)).fetchone()
                if not row:
                    con.execute("ROLLBACK")
                    return
                if bool(row["enabled"]) and active <= 1:
                    raise ValueError("cannot delete the only enabled API key")
                con.execute("DELETE FROM api_keys WHERE id=?", (key_id,))
                con.execute("COMMIT")
            except Exception:
                con.execute("ROLLBACK")
                raise
        self.reload_api_keys()

    def list_api_keys(self) -> list[dict[str, Any]]:
        with self.db.connect() as con:
            rows = con.execute(
                "SELECT id,name,key_hash,key_prefix,enabled,created_at,updated_at,last_used_at FROM api_keys ORDER BY name COLLATE NOCASE"
            ).fetchall()
        keys = []
        for r in rows:
            item = dict(r)
            item["needs_rotation"] = api_key_needs_rotation(str(item.pop("key_hash")))
            keys.append(item)
        return keys
