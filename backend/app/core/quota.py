"""Lookup tokens: how many lookups each user can run.

Not to be confused with API tokens (core/auth.py), which are credentials: a lookup costs
one lookup token whether it comes from the UI or from the API, out of the same account.

  * The general policy (amount, every how many hours it renews, how long unused tokens are
    kept, tokens earned per shared event) applies to every metered user; an admin can give
    a user an amount / period / carry of their own.
  * Admins are not metered, and readers can't run lookups, so only analysts have tokens.
  * Three pockets, spent in this order (first what expires first): tokens carried over from
    past periods, those of the current period, and the extra ones (given by an admin or
    earned by sharing events), which never expire.
  * Periods start at 00:00 UTC of the day the user got that period length, so a daily
    quota renews at midnight UTC. Nothing runs in the background: every read or write
    first brings the account up to date (_settle).

The UI sends one request per source, so it first calls start_lookup(), which spends the
token and returns an id that lets /analyze query every source for that indicator.

Stored in users.db, so deleting a user deletes their account.
"""
import hashlib
import secrets
import sqlite3
import time
from contextlib import contextmanager
from datetime import datetime, timezone

from fastapi import HTTPException

from app.core import auth
from app.core.auth import api_error

DEFAULT_POLICY = {"amount": 20, "period_hours": 24, "carry_hours": 0, "share_reward": 1}
LIMITS = {
    "amount": (0, 1_000_000),
    "period_hours": (1, 8760),
    "carry_hours": (0, 8760),      # 0 = unused tokens are lost when the period ends
    "share_reward": (0, 1_000_000),
}
_USER_FIELDS = ("amount", "period_hours", "carry_hours")
GRANT_MAX = 1_000_000
LOOKUP_TTL = 15 * 60               # how long a started lookup can keep querying sources

_HOUR = 3600
_DAY = 24 * _HOUR


def init_db() -> None:
    with auth._connect() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS quota_policy (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                amount INTEGER NOT NULL,
                period_hours INTEGER NOT NULL,
                carry_hours INTEGER NOT NULL,
                share_reward INTEGER NOT NULL
            )
        """)
        conn.execute("INSERT OR IGNORE INTO quota_policy VALUES (1, :amount, :period_hours, :carry_hours, :share_reward)",
                     DEFAULT_POLICY)
        # amount / period_hours / carry_hours: the user's own policy, or all NULL = the general one.
        conn.execute("""
            CREATE TABLE IF NOT EXISTS quota_accounts (
                user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
                amount INTEGER,
                period_hours INTEGER,
                carry_hours INTEGER,
                period_start INTEGER NOT NULL,
                used INTEGER NOT NULL DEFAULT 0,
                extra INTEGER NOT NULL DEFAULT 0
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS quota_carried (
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                period_end INTEGER NOT NULL,
                remaining INTEGER NOT NULL,
                PRIMARY KEY (user_id, period_end)
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS started_lookups (
                id_hash TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                indicator TEXT NOT NULL,
                type TEXT NOT NULL,
                expires_at INTEGER NOT NULL
            )
        """)


def is_metered(user: dict) -> bool:
    granted = auth.permissions(user)
    return "analyze" in granted and "admin" not in granted


@contextmanager
def _write():
    """One writer at a time from the first read, so two lookups can't spend the same token."""
    with auth._connect() as conn:
        conn.execute("BEGIN IMMEDIATE")
        yield conn


def _iso(ts: int) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _validate(values: dict, fields) -> dict:
    out = {}
    for field in fields:
        lo, hi = LIMITS[field]
        value = values.get(field)
        if isinstance(value, bool) or not isinstance(value, int) or not lo <= value <= hi:
            raise api_error(422, "InvalidQuota", f"{field} must be a whole number between {lo} and {hi}.")
        out[field] = value
    return out


# ── Accounts ──────────────────────────────────────────────────────────────────

def _policy(conn: sqlite3.Connection) -> dict:
    row = conn.execute("SELECT amount, period_hours, carry_hours, share_reward FROM quota_policy").fetchone()
    return dict(row)


def _period_start(now: int, hours: int) -> int:
    midnight = now - now % _DAY
    return now - (now - midnight) % (hours * _HOUR)


def _settle(conn: sqlite3.Connection, user_id: int, now: int) -> tuple[dict, dict]:
    """Brings the account to `now` (created on first use): renews the period, keeps what is
    carried over and drops what expired. Returns (account, the policy in force for it)."""
    general = _policy(conn)
    row = conn.execute("SELECT * FROM quota_accounts WHERE user_id = ?", (user_id,)).fetchone()
    if row is None:
        conn.execute("INSERT INTO quota_accounts (user_id, period_start) VALUES (?, ?)",
                     (user_id, _period_start(now, general["period_hours"])))
        row = conn.execute("SELECT * FROM quota_accounts WHERE user_id = ?", (user_id,)).fetchone()
    account = dict(row)
    custom = account["amount"] is not None
    policy = {**general, **({f: account[f] for f in _USER_FIELDS} if custom else {}), "custom": custom}

    length, carry = policy["period_hours"] * _HOUR, policy["carry_hours"] * _HOUR
    start = account["period_start"]
    ended = (now - start) // length
    if ended > 0:
        # Only the ended periods whose leftovers are still alive (none without carry).
        for i in range(max(0, (now - carry - start) // length), ended):
            left = policy["amount"] - (account["used"] if i == 0 else 0)
            if left > 0:
                conn.execute("INSERT OR REPLACE INTO quota_carried VALUES (?, ?, ?)",
                             (user_id, start + (i + 1) * length, left))
        account["period_start"], account["used"] = start + ended * length, 0
        conn.execute("UPDATE quota_accounts SET period_start = ?, used = 0 WHERE user_id = ?",
                     (account["period_start"], user_id))
    conn.execute("DELETE FROM quota_carried WHERE user_id = ? AND (remaining <= 0 OR period_end + ? <= ?)",
                 (user_id, carry, now))
    return account, policy


def _balance(conn: sqlite3.Connection, user_id: int, now: int) -> dict:
    account, policy = _settle(conn, user_id, now)
    carried, oldest = conn.execute(
        "SELECT COALESCE(SUM(remaining), 0), MIN(period_end) FROM quota_carried WHERE user_id = ?", (user_id,)).fetchone()
    current = max(0, policy["amount"] - account["used"])
    return {
        "available": carried + current + account["extra"],
        "current": current,
        "carried": carried,
        "extra": account["extra"],
        **{f: policy[f] for f in _USER_FIELDS},
        "custom": policy["custom"],
        "share_reward": policy["share_reward"],
        "renews_at": _iso(account["period_start"] + policy["period_hours"] * _HOUR) if policy["amount"] else None,
        # when the first of the carried tokens expire
        "carried_expire_at": _iso(oldest + policy["carry_hours"] * _HOUR) if carried else None,
    }


def balance(user: dict) -> dict | None:
    """None = not metered (an admin, or a reader)."""
    if not is_metered(user):
        return None
    with _write() as conn:
        return _balance(conn, user["id"], int(time.time()))


def balances(users: list[dict]) -> dict[int, dict]:
    now = int(time.time())
    with _write() as conn:
        return {u["id"]: _balance(conn, u["id"], now) for u in users if is_metered(u)}


def _no_tokens(b: dict, now: int) -> HTTPException:
    message = "You have no lookup tokens left."
    headers = None
    if b["renews_at"]:
        message += f" They renew at {b['renews_at']}."
        renews = datetime.strptime(b["renews_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()
        headers = {"Retry-After": str(max(1, int(renews) - now))}
    return HTTPException(429, {"code": "NoTokensLeft", "message": message, "renews_at": b["renews_at"]}, headers)


def _spend_one(conn: sqlite3.Connection, user_id: int, now: int) -> None:
    b = _balance(conn, user_id, now)
    if b["carried"]:
        conn.execute(
            "UPDATE quota_carried SET remaining = remaining - 1 WHERE user_id = ? AND period_end = "
            "(SELECT MIN(period_end) FROM quota_carried WHERE user_id = ?)", (user_id, user_id))
    elif b["current"]:
        conn.execute("UPDATE quota_accounts SET used = used + 1 WHERE user_id = ?", (user_id,))
    elif b["extra"]:
        conn.execute("UPDATE quota_accounts SET extra = extra - 1 WHERE user_id = ?", (user_id,))
    else:
        raise _no_tokens(b, now)


def spend(user: dict) -> None:
    """One lookup. Raises NoTokensLeft (429) when the user has none."""
    if is_metered(user):
        with _write() as conn:
            _spend_one(conn, user["id"], int(time.time()))


# ── Lookups of the UI: one token, one request per source ──────────────────────

def _id_hash(lookup_id: str) -> str:
    return hashlib.sha256(lookup_id.encode()).hexdigest()


def start_lookup(user: dict, indicator: str, type_: str) -> str:
    """Spends the token and returns the id that /analyze takes for every source of it."""
    now = int(time.time())
    lookup_id = secrets.token_urlsafe(24)
    with _write() as conn:
        if is_metered(user):
            _spend_one(conn, user["id"], now)
        conn.execute("DELETE FROM started_lookups WHERE expires_at <= ?", (now,))
        conn.execute("INSERT INTO started_lookups VALUES (?, ?, ?, ?, ?)",
                     (_id_hash(lookup_id), user["id"], indicator, type_, now + LOOKUP_TTL))
    return lookup_id


def check_lookup(user: dict, lookup_id: str, indicator: str, type_: str) -> None:
    """Raises unless the user started that lookup, for that same indicator, not long ago."""
    with auth._connect() as conn:
        row = conn.execute(
            "SELECT 1 FROM started_lookups WHERE id_hash = ? AND user_id = ? AND indicator = ? AND type = ? "
            "AND expires_at > ?", (_id_hash(lookup_id), user["id"], indicator, type_, int(time.time()))).fetchone()
    if row is None:
        raise api_error(409, "LookupExpired", "This lookup has expired or is for another indicator. Start it again.")


# ── Admin: policies and extra tokens ──────────────────────────────────────────

def get_policy() -> dict:
    with auth._connect() as conn:
        return _policy(conn)


def set_policy(values: dict) -> dict:
    values = _validate(values, LIMITS)
    now = int(time.time())
    with _write() as conn:
        # What was accrued so far follows the old rules, also for who hasn't signed in since.
        period = _policy(conn)["period_hours"]
        users = [r["user_id"] for r in conn.execute("SELECT user_id FROM quota_accounts WHERE amount IS NULL")]
        for user_id in users:
            _settle(conn, user_id, now)
        conn.execute("UPDATE quota_policy SET amount = :amount, period_hours = :period_hours, "
                     "carry_hours = :carry_hours, share_reward = :share_reward", values)
        if values["period_hours"] != period:
            conn.execute("UPDATE quota_accounts SET period_start = ? WHERE amount IS NULL",
                         (_period_start(now, values["period_hours"]),))
        return values


def _metered_user(user_id: int) -> dict:
    user = auth.get_user(user_id)
    if user is None:
        raise api_error(404, "UserNotFound", "User not found.")
    if not is_metered(user):
        raise api_error(409, "NotMetered", "Only analysts have lookup tokens: admins have no limit and readers can't run lookups.")
    return user


def set_user_policy(user_id: int, values: dict | None) -> dict:
    """The user's own amount / period / carry; None = back to the general policy. Tokens
    already spent in the current period still count."""
    _metered_user(user_id)
    values = _validate(values, _USER_FIELDS) if values is not None else None
    now = int(time.time())
    with _write() as conn:
        _, before = _settle(conn, user_id, now)
        after = values or _policy(conn)
        conn.execute("UPDATE quota_accounts SET amount = ?, period_hours = ?, carry_hours = ? WHERE user_id = ?",
                     (*((values or {}).get(f) for f in _USER_FIELDS), user_id))
        if after["period_hours"] != before["period_hours"]:
            conn.execute("UPDATE quota_accounts SET period_start = ? WHERE user_id = ?",
                         (_period_start(now, after["period_hours"]), user_id))
        return _balance(conn, user_id, now)


def _add_extra(user_id: int, amount: int) -> dict:
    now = int(time.time())
    with _write() as conn:
        _settle(conn, user_id, now)
        conn.execute("UPDATE quota_accounts SET extra = extra + ? WHERE user_id = ?", (amount, user_id))
        return _balance(conn, user_id, now)


def grant(user_id: int, amount: int) -> dict:
    """Extra tokens from an admin. They don't expire."""
    if isinstance(amount, bool) or not isinstance(amount, int) or not 1 <= amount <= GRANT_MAX:
        raise api_error(422, "InvalidQuota", f"amount must be a whole number between 1 and {GRANT_MAX}.")
    _metered_user(user_id)
    return _add_extra(user_id, amount)


def reward_share(user: dict) -> int:
    """Tokens for an event just shared; returns how many were added."""
    if not is_metered(user):
        return 0
    reward = get_policy()["share_reward"]
    if reward:
        _add_extra(user["id"], reward)
    return reward
