from __future__ import annotations

import asyncio
import secrets
import time
from dataclasses import dataclass
from typing import Any

from .executor import ExecutionResult, RunnerFunc, run_sudo_command
from .security import BlacklistRule, match_blacklist, normalize_command
from .storage import SudoStorage


class SudoGuardError(Exception):
    """Domain error with user-facing message."""


def parse_umo(umo: str) -> tuple[str, str, str]:
    """Parse AstrBot UMO (`platform_id:message_type:session_id`) into 3 parts."""
    parts = str(umo or "").strip().split(":", 2)
    if len(parts) == 3:
        return parts[0].strip(), parts[1].strip(), parts[2].strip()
    return "", "", ""


@dataclass
class PendingRequest:
    request_id: str
    command: str
    requester_id: str
    requester_name: str
    source_type: str  # "command" | "llm_tool"
    origin_umo: str
    group_id: str
    created_at: float
    expires_at: float
    reason: str = ""
    forwarded_at: float | None = None
    forwarded_by: str = ""

    def remaining_seconds(self, now: float | None = None) -> int:
        ts = now if now is not None else time.time()
        return max(0, int(round(self.expires_at - ts)))

    def to_dict(self, now: float | None = None) -> dict[str, Any]:
        ts = now if now is not None else time.time()
        return {
            "request_id": self.request_id,
            "command": self.command,
            "requester_id": self.requester_id,
            "requester_name": self.requester_name,
            "source_type": self.source_type,
            "origin_umo": self.origin_umo,
            "group_id": self.group_id,
            "reason": self.reason,
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "remaining_seconds": self.remaining_seconds(ts),
            "forwarded_at": self.forwarded_at,
            "forwarded_by": self.forwarded_by,
        }


@dataclass(frozen=True)
class SubmitOutcome:
    blocked: bool
    request: PendingRequest | None = None
    matched_rule: BlacklistRule | None = None
    request_id: str = ""


@dataclass(frozen=True)
class ApprovalOutcome:
    request: PendingRequest
    result: ExecutionResult
    status: str  # "executed" | "failed"
    approver_id: str
    approver_name: str
    approval_channel: str


class SudoApprovalManager:
    """Manages sudo request lifecycle, single-use approvals, forwarding, and audit logs."""

    def __init__(
        self,
        storage: SudoStorage,
        *,
        config_getter,
        runner: RunnerFunc = run_sudo_command,
    ):
        self.storage = storage
        self._config_getter = config_getter
        self._runner = runner
        self._lock = asyncio.Lock()
        self._pending: dict[str, PendingRequest] = {}
        # Mark any leftover pending records from a previous process run as expired
        self.storage.expire_stale_pending(time.time() + 10**9)

    def _cfg(self, key: str, default: Any = None) -> Any:
        cfg = self._config_getter() or {}
        return cfg.get(key, default)

    def get_sudo_admins(self) -> list[str]:
        raw = self._cfg("sudo_admins", []) or []
        seen: set[str] = set()
        result: list[str] = []
        for item in raw:
            umo = str(item).strip()
            if umo and umo not in seen:
                seen.add(umo)
                result.append(umo)
        return result

    def is_sudo_admin(
        self, user_id: str | int | None, current_umo: str = ""
    ) -> bool:
        """Verify whether the caller matches any configured sudo_admins UMO.

        Supports:
        1. Exact UMO match (e.g. admin chatting in their private session).
        2. Same-platform sender match when the admin speaks in a group chat on
           the same platform instance as their configured non-group UMO
           (`platform_id:FriendMessage:<sender_id>`).
        """
        cur_umo = str(current_umo or "").strip()
        cur_platform, _, _ = parse_umo(cur_umo)
        uid = str(user_id).strip() if user_id is not None else ""

        for admin_umo in self.get_sudo_admins():
            if cur_umo and cur_umo == admin_umo:
                return True
            admin_platform, admin_msg_type, admin_session = parse_umo(admin_umo)
            if (
                admin_platform
                and cur_platform
                and admin_platform == cur_platform
                and admin_msg_type.lower() != "groupmessage"
                and uid
                and admin_session == uid
            ):
                return True
        return False

    def get_all_forward_targets(self) -> list[str]:
        seen: set[str] = set()
        targets: list[str] = []
        # Configured sudo_admins UMOs are default forward targets
        for umo in self.get_sudo_admins():
            if ":" in umo and umo not in seen:
                seen.add(umo)
                targets.append(umo)
        for item in self._cfg("forward_targets", []) or []:
            umo = str(item).strip()
            if umo and umo not in seen:
                seen.add(umo)
                targets.append(umo)
        for row in self.storage.list_forward_targets():
            umo = str(row["umo"]).strip()
            if umo and umo not in seen:
                seen.add(umo)
                targets.append(umo)
        return targets

    def _generate_id(self) -> str:
        for _ in range(16):
            candidate = secrets.token_hex(3).upper()
            if candidate not in self._pending and self.storage.get_audit(candidate) is None:
                return candidate
        return secrets.token_hex(4).upper()

    def sweep_expired(self, now: float | None = None) -> list[PendingRequest]:
        ts = now if now is not None else time.time()
        expired: list[PendingRequest] = []
        for req_id in list(self._pending.keys()):
            req = self._pending[req_id]
            if req.expires_at <= ts:
                expired.append(self._pending.pop(req_id))
                self.storage.update_audit(
                    req_id,
                    status="expired",
                    decided_at=ts,
                    reason="审批超时自动过期",
                )
        self.storage.expire_stale_pending(ts)
        return expired

    async def submit_request(
        self,
        *,
        raw_command: str,
        requester_id: str,
        requester_name: str,
        origin_umo: str,
        group_id: str = "",
        source_type: str = "command",
        reason: str = "",
    ) -> SubmitOutcome:
        command = normalize_command(raw_command)
        now = time.time()
        timeout_sec = max(10, int(self._cfg("approval_timeout_seconds", 60) or 60))

        async with self._lock:
            self.sweep_expired(now)
            request_id = self._generate_id()
            rules = self.storage.list_blacklist()
            matched = match_blacklist(command, rules)

            if matched is not None:
                block_reason = f"命中高危命令黑名单: {matched.description or matched.pattern}"
                self.storage.insert_audit(
                    {
                        "request_id": request_id,
                        "command": command,
                        "requester_id": str(requester_id),
                        "requester_name": requester_name or str(requester_id),
                        "source_type": source_type,
                        "origin_umo": origin_umo,
                        "group_id": str(group_id or ""),
                        "status": "blocked",
                        "approver_id": "system",
                        "approver_name": "Blacklist Guard",
                        "approval_channel": "blacklist",
                        "reason": block_reason,
                        "exit_code": None,
                        "stdout": "",
                        "stderr": "",
                        "duration_ms": None,
                        "created_at": now,
                        "expires_at": now,
                        "decided_at": now,
                        "executed_at": None,
                        "forwarded_at": None,
                        "forwarded_by": "",
                    }
                )
                return SubmitOutcome(
                    blocked=True,
                    request=None,
                    matched_rule=matched,
                    request_id=request_id,
                )

            expires_at = now + timeout_sec
            req = PendingRequest(
                request_id=request_id,
                command=command,
                requester_id=str(requester_id),
                requester_name=requester_name or str(requester_id),
                source_type=source_type,
                origin_umo=origin_umo,
                group_id=str(group_id or ""),
                created_at=now,
                expires_at=expires_at,
                reason=reason.strip(),
            )
            self._pending[request_id] = req
            self.storage.insert_audit(
                {
                    "request_id": request_id,
                    "command": command,
                    "requester_id": req.requester_id,
                    "requester_name": req.requester_name,
                    "source_type": req.source_type,
                    "origin_umo": req.origin_umo,
                    "group_id": req.group_id,
                    "status": "pending",
                    "approver_id": "",
                    "approver_name": "",
                    "approval_channel": "",
                    "reason": req.reason,
                    "exit_code": None,
                    "stdout": "",
                    "stderr": "",
                    "duration_ms": None,
                    "created_at": now,
                    "expires_at": expires_at,
                    "decided_at": None,
                    "executed_at": None,
                    "forwarded_at": None,
                    "forwarded_by": "",
                }
            )
            return SubmitOutcome(blocked=False, request=req, request_id=request_id)

    async def mark_forwarded(
        self,
        *,
        request_id: str,
        actor_id: str,
        actor_name: str,
        current_umo: str,
    ) -> tuple[PendingRequest, list[str]]:
        req_id = request_id.strip().upper().lstrip("#")
        now = time.time()
        async with self._lock:
            self.sweep_expired(now)
            req = self._pending.get(req_id)
            if req is None:
                raise SudoGuardError(f"未找到待审批的请求 #{req_id}（可能已处理或已过期）")
            if req.origin_umo != current_umo and not self.is_sudo_admin(actor_id, current_umo):
                raise SudoGuardError("只能在发起请求的当前对话中转发该审批单")
            targets = [t for t in self.get_all_forward_targets() if t != current_umo]
            if not targets:
                raise SudoGuardError(
                    "尚未找到可用的转发目标 UMO。请确认已在 sudo_admins 中配置管理员私聊 UMO，或发送 /sudo bind_forward 绑定。"
                )
            req.forwarded_at = now
            req.forwarded_by = f"{actor_name} ({actor_id})"
            self.storage.update_audit(
                req_id,
                forwarded_at=now,
                forwarded_by=req.forwarded_by,
            )
            return req, targets

    async def approve_and_execute(
        self,
        *,
        request_id: str,
        approver_id: str,
        approver_name: str,
        approval_channel: str,
    ) -> ApprovalOutcome:
        req_id = request_id.strip().upper().lstrip("#")
        now = time.time()

        async with self._lock:
            self.sweep_expired(now)
            req = self._pending.get(req_id)
            if req is None:
                existing = self.storage.get_audit(req_id)
                if existing:
                    raise SudoGuardError(
                        f"审批单 #{req_id} 当前状态为「{existing['status']}」，无法重复审批（单次有效）"
                    )
                raise SudoGuardError(f"未找到待审批的请求 #{req_id}")

            allow_self = bool(self._cfg("allow_self_approve", True))
            if (
                approval_channel != "web_ui"
                and not allow_self
                and str(approver_id) == str(req.requester_id)
            ):
                raise SudoGuardError("当前安全策略禁止 Sudo 管理员审批自己发起的请求")

            # Re-verify blacklist right before execution in case rules were updated
            matched = match_blacklist(req.command, self.storage.list_blacklist())
            if matched is not None:
                self._pending.pop(req_id, None)
                reason = f"审批前复检命中黑名单: {matched.description or matched.pattern}"
                self.storage.update_audit(
                    req_id,
                    status="blocked",
                    approver_id=str(approver_id),
                    approver_name=approver_name or str(approver_id),
                    approval_channel=approval_channel,
                    decided_at=now,
                    reason=reason,
                )
                raise SudoGuardError(reason)

            # Atomically consume the pending token (single-use guarantee)
            self._pending.pop(req_id)
            self.storage.update_audit(
                req_id,
                status="approved",
                approver_id=str(approver_id),
                approver_name=approver_name or str(approver_id),
                approval_channel=approval_channel,
                decided_at=now,
            )

        exec_timeout = max(1, int(self._cfg("exec_timeout_seconds", 30) or 30))
        working_dir = str(self._cfg("working_directory", "") or "").strip() or None
        result = await self._runner(req.command, exec_timeout, working_dir)

        final_status = "executed" if result.exit_code == 0 and not result.timed_out else "failed"
        self.storage.update_audit(
            req_id,
            status=final_status,
            exit_code=result.exit_code,
            stdout=result.stdout,
            stderr=result.stderr,
            duration_ms=result.duration_ms,
            executed_at=time.time(),
        )
        return ApprovalOutcome(
            request=req,
            result=result,
            status=final_status,
            approver_id=str(approver_id),
            approver_name=approver_name or str(approver_id),
            approval_channel=approval_channel,
        )

    async def deny_request(
        self,
        *,
        request_id: str,
        approver_id: str,
        approver_name: str,
        approval_channel: str,
        reason: str = "",
    ) -> PendingRequest:
        req_id = request_id.strip().upper().lstrip("#")
        now = time.time()

        async with self._lock:
            self.sweep_expired(now)
            req = self._pending.pop(req_id, None)
            if req is None:
                existing = self.storage.get_audit(req_id)
                if existing:
                    raise SudoGuardError(
                        f"审批单 #{req_id} 当前状态为「{existing['status']}」，无法拒绝"
                    )
                raise SudoGuardError(f"未找到待审批的请求 #{req_id}")

            final_reason = reason.strip() or "管理员拒绝执行"
            self.storage.update_audit(
                req_id,
                status="denied",
                approver_id=str(approver_id),
                approver_name=approver_name or str(approver_id),
                approval_channel=approval_channel,
                decided_at=now,
                reason=final_reason,
            )
            req.reason = final_reason
            return req

    def list_pending(self, origin_umo: str | None = None) -> list[dict[str, Any]]:
        now = time.time()
        self.sweep_expired(now)
        items = list(self._pending.values())
        if origin_umo is not None:
            items = [item for item in items if item.origin_umo == origin_umo]
        items.sort(key=lambda r: r.created_at, reverse=True)
        return [item.to_dict(now) for item in items]

    def record_bypass_attempt(
        self,
        *,
        tool_name: str,
        matched_snippet: str,
        requester_id: str,
        requester_name: str,
        origin_umo: str,
        group_id: str = "",
    ) -> str:
        now = time.time()
        request_id = self._generate_id()
        self.storage.insert_audit(
            {
                "request_id": request_id,
                "command": f"[{tool_name}] {matched_snippet}",
                "requester_id": str(requester_id),
                "requester_name": requester_name or str(requester_id),
                "source_type": "llm_tool",
                "origin_umo": origin_umo,
                "group_id": str(group_id or ""),
                "status": "blocked",
                "approver_id": "system",
                "approver_name": "Bypass Guard",
                "approval_channel": "bypass_guard",
                "reason": f"拦截到 AI 试图通过工具 `{tool_name}` 未经审批执行提权命令",
                "exit_code": None,
                "stdout": "",
                "stderr": "",
                "duration_ms": None,
                "created_at": now,
                "expires_at": now,
                "decided_at": now,
                "executed_at": None,
                "forwarded_at": None,
                "forwarded_by": "",
            }
        )
        return request_id
