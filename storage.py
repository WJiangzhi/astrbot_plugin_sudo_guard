from __future__ import annotations

import sqlite3
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from .security import BlacklistRule, DEFAULT_BLACKLIST_RULES, validate_regex_pattern


class SudoStorage:
    """SQLite persistence for audit logs, editable blacklist rules, and forward targets."""

    def __init__(self, db_path: Path):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._init_db()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
        finally:
            conn.close()

    def _init_db(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS meta (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS audit_logs (
                    request_id TEXT PRIMARY KEY,
                    command TEXT NOT NULL,
                    requester_id TEXT NOT NULL,
                    requester_name TEXT NOT NULL,
                    source_type TEXT NOT NULL,
                    origin_umo TEXT NOT NULL,
                    group_id TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL,
                    approver_id TEXT NOT NULL DEFAULT '',
                    approver_name TEXT NOT NULL DEFAULT '',
                    approval_channel TEXT NOT NULL DEFAULT '',
                    reason TEXT NOT NULL DEFAULT '',
                    exit_code INTEGER,
                    stdout TEXT NOT NULL DEFAULT '',
                    stderr TEXT NOT NULL DEFAULT '',
                    duration_ms INTEGER,
                    created_at REAL NOT NULL,
                    expires_at REAL NOT NULL,
                    decided_at REAL,
                    executed_at REAL,
                    forwarded_at REAL,
                    forwarded_by TEXT NOT NULL DEFAULT ''
                );

                CREATE INDEX IF NOT EXISTS idx_audit_created_at
                    ON audit_logs (created_at DESC);
                CREATE INDEX IF NOT EXISTS idx_audit_status
                    ON audit_logs (status);

                CREATE TABLE IF NOT EXISTS blacklist_rules (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    pattern TEXT NOT NULL,
                    is_regex INTEGER NOT NULL DEFAULT 0,
                    description TEXT NOT NULL DEFAULT '',
                    is_builtin INTEGER NOT NULL DEFAULT 0,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    created_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS forward_targets (
                    umo TEXT PRIMARY KEY,
                    admin_id TEXT NOT NULL,
                    admin_name TEXT NOT NULL DEFAULT '',
                    created_at REAL NOT NULL
                );
                """
            )
            row = conn.execute(
                "SELECT value FROM meta WHERE key = 'blacklist_initialized'"
            ).fetchone()
            if row is None:
                self._seed_builtin_blacklist(conn)
                conn.execute(
                    "INSERT OR REPLACE INTO meta (key, value) VALUES ('blacklist_initialized', '1')"
                )
            conn.commit()

    def _seed_builtin_blacklist(self, conn: sqlite3.Connection) -> None:
        now = time.time()
        existing = {
            (r["pattern"], int(r["is_regex"]))
            for r in conn.execute("SELECT pattern, is_regex FROM blacklist_rules").fetchall()
        }
        for pattern, is_regex, desc in DEFAULT_BLACKLIST_RULES:
            key = (pattern, 1 if is_regex else 0)
            if key in existing:
                continue
            conn.execute(
                """
                INSERT INTO blacklist_rules (pattern, is_regex, description, is_builtin, enabled, created_at)
                VALUES (?, ?, ?, 1, 1, ?)
                """,
                (pattern, 1 if is_regex else 0, desc, now),
            )

    # ------------------------------------------------------------------ audit

    def insert_audit(self, record: dict[str, Any]) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO audit_logs (
                    request_id, command, requester_id, requester_name, source_type,
                    origin_umo, group_id, status, approver_id, approver_name,
                    approval_channel, reason, exit_code, stdout, stderr,
                    duration_ms, created_at, expires_at, decided_at, executed_at,
                    forwarded_at, forwarded_by
                ) VALUES (
                    :request_id, :command, :requester_id, :requester_name, :source_type,
                    :origin_umo, :group_id, :status, :approver_id, :approver_name,
                    :approval_channel, :reason, :exit_code, :stdout, :stderr,
                    :duration_ms, :created_at, :expires_at, :decided_at, :executed_at,
                    :forwarded_at, :forwarded_by
                )
                """,
                record,
            )
            conn.commit()

    def update_audit(self, request_id: str, **fields: Any) -> None:
        if not fields:
            return
        allowed = {
            "status",
            "approver_id",
            "approver_name",
            "approval_channel",
            "reason",
            "exit_code",
            "stdout",
            "stderr",
            "duration_ms",
            "decided_at",
            "executed_at",
            "forwarded_at",
            "forwarded_by",
        }
        clean = {k: v for k, v in fields.items() if k in allowed}
        if not clean:
            return
        assignments = ", ".join(f"{k} = :{k}" for k in clean)
        clean["request_id"] = request_id
        with self._lock, self._connect() as conn:
            conn.execute(
                f"UPDATE audit_logs SET {assignments} WHERE request_id = :request_id",
                clean,
            )
            conn.commit()

    def get_audit(self, request_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM audit_logs WHERE request_id = ?", (request_id,)
            ).fetchone()
            return dict(row) if row else None

    def list_audits(
        self,
        *,
        status: str = "",
        source_type: str = "",
        search: str = "",
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[dict[str, Any]], int]:
        where: list[str] = []
        params: list[Any] = []

        if status and status != "all":
            where.append("status = ?")
            params.append(status)
        if source_type and source_type != "all":
            where.append("source_type = ?")
            params.append(source_type)
        if search:
            like = f"%{search.strip()}%"
            where.append(
                "(request_id LIKE ? OR command LIKE ? OR requester_name LIKE ? "
                "OR requester_id LIKE ? OR approver_name LIKE ? OR approver_id LIKE ?)"
            )
            params.extend([like] * 6)

        clause = f"WHERE {' AND '.join(where)}" if where else ""
        limit = max(1, min(int(limit), 200))
        offset = max(0, int(offset))

        with self._lock, self._connect() as conn:
            total = conn.execute(
                f"SELECT COUNT(*) AS cnt FROM audit_logs {clause}", params
            ).fetchone()["cnt"]
            rows = conn.execute(
                f"""
                SELECT request_id, command, requester_id, requester_name, source_type,
                       origin_umo, group_id, status, approver_id, approver_name,
                       approval_channel, reason, exit_code, duration_ms,
                       created_at, expires_at, decided_at, executed_at,
                       forwarded_at, forwarded_by,
                       LENGTH(stdout) AS stdout_len, LENGTH(stderr) AS stderr_len
                FROM audit_logs
                {clause}
                ORDER BY created_at DESC
                LIMIT ? OFFSET ?
                """,
                [*params, limit, offset],
            ).fetchall()
            return [dict(r) for r in rows], int(total)

    def get_stats(self) -> dict[str, int]:
        day_start = time.time() - 86400
        with self._lock, self._connect() as conn:
            counts = {
                r["status"]: int(r["cnt"])
                for r in conn.execute(
                    "SELECT status, COUNT(*) AS cnt FROM audit_logs GROUP BY status"
                ).fetchall()
            }
            recent_24h = conn.execute(
                "SELECT COUNT(*) AS cnt FROM audit_logs WHERE created_at >= ?",
                (day_start,),
            ).fetchone()["cnt"]
            total = sum(counts.values())
            return {
                "total": total,
                "recent_24h": int(recent_24h),
                "pending": counts.get("pending", 0),
                "executed": counts.get("executed", 0),
                "failed": counts.get("failed", 0),
                "denied": counts.get("denied", 0),
                "blocked": counts.get("blocked", 0),
                "expired": counts.get("expired", 0),
            }

    def expire_stale_pending(self, now: float | None = None) -> int:
        ts = now if now is not None else time.time()
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                """
                UPDATE audit_logs
                SET status = 'expired', decided_at = ?, reason = '审批超时自动过期'
                WHERE status = 'pending' AND expires_at <= ?
                """,
                (ts, ts),
            )
            conn.commit()
            return int(cur.rowcount)

    # -------------------------------------------------------------- blacklist

    def list_blacklist(self) -> list[BlacklistRule]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM blacklist_rules ORDER BY is_builtin DESC, id ASC"
            ).fetchall()
            return [
                BlacklistRule(
                    id=int(r["id"]),
                    pattern=str(r["pattern"]),
                    is_regex=bool(r["is_regex"]),
                    description=str(r["description"]),
                    is_builtin=bool(r["is_builtin"]),
                    enabled=bool(r["enabled"]),
                    created_at=float(r["created_at"]),
                )
                for r in rows
            ]

    def add_blacklist_rule(
        self, pattern: str, *, is_regex: bool = False, description: str = ""
    ) -> BlacklistRule:
        validate_regex_pattern(pattern, is_regex)
        now = time.time()
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO blacklist_rules (pattern, is_regex, description, is_builtin, enabled, created_at)
                VALUES (?, ?, ?, 0, 1, ?)
                """,
                (pattern.strip(), 1 if is_regex else 0, description.strip(), now),
            )
            rule_id = int(cur.lastrowid)
            conn.commit()
            return BlacklistRule(
                id=rule_id,
                pattern=pattern.strip(),
                is_regex=is_regex,
                description=description.strip(),
                is_builtin=False,
                enabled=True,
                created_at=now,
            )

    def delete_blacklist_rule(self, rule_id: int) -> bool:
        with self._lock, self._connect() as conn:
            cur = conn.execute("DELETE FROM blacklist_rules WHERE id = ?", (int(rule_id),))
            conn.commit()
            return cur.rowcount > 0

    def toggle_blacklist_rule(self, rule_id: int, enabled: bool) -> bool:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "UPDATE blacklist_rules SET enabled = ? WHERE id = ?",
                (1 if enabled else 0, int(rule_id)),
            )
            conn.commit()
            return cur.rowcount > 0

    def restore_builtin_blacklist(self) -> int:
        with self._lock, self._connect() as conn:
            before = conn.execute("SELECT COUNT(*) AS cnt FROM blacklist_rules").fetchone()["cnt"]
            self._seed_builtin_blacklist(conn)
            conn.commit()
            after = conn.execute("SELECT COUNT(*) AS cnt FROM blacklist_rules").fetchone()["cnt"]
            return int(after - before)

    # -------------------------------------------------------- forward targets

    def bind_forward_target(self, umo: str, admin_id: str, admin_name: str = "") -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO forward_targets (umo, admin_id, admin_name, created_at)
                VALUES (?, ?, ?, ?)
                """,
                (umo, str(admin_id), admin_name, time.time()),
            )
            conn.commit()

    def unbind_forward_target(self, umo: str) -> bool:
        with self._lock, self._connect() as conn:
            cur = conn.execute("DELETE FROM forward_targets WHERE umo = ?", (umo,))
            conn.commit()
            return cur.rowcount > 0

    def list_forward_targets(self) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT umo, admin_id, admin_name, created_at FROM forward_targets ORDER BY created_at DESC"
            ).fetchall()
            return [dict(r) for r in rows]
