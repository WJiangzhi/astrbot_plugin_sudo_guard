from __future__ import annotations

import asyncio
import sys
import tempfile
import time
import unittest
from pathlib import Path

# Allow importing package from its parent directory
PKG_PARENT = Path(__file__).resolve().parents[2]
if str(PKG_PARENT) not in sys.path:
    sys.path.insert(0, str(PKG_PARENT))

from astrbot_plugin_sudo_guard.executor import ExecutionResult, truncate_output
from astrbot_plugin_sudo_guard.manager import SudoApprovalManager, SudoGuardError
from astrbot_plugin_sudo_guard.security import (
    detect_unauthorized_sudo_in_args,
    match_blacklist,
    normalize_command,
)
from astrbot_plugin_sudo_guard.storage import SudoStorage


class SudoGuardTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmpdir.name) / "sudo_guard.db"
        self.storage = SudoStorage(self.db_path)
        self.cfg = {
            "sudo_admins": [
                "aiocqhttp:FriendMessage:10001",
                "aiocqhttp:FriendMessage:10002",
            ],
            "web_sudo_admins": ["ops_admin"],
            "forward_targets": [],
            "approval_timeout_seconds": 60,
            "exec_timeout_seconds": 10,
            "max_output_chars": 100,
            "allow_self_approve": True,
            "enable_llm_tool": True,
            "working_directory": "",
        }
        self.executed_commands: list[str] = []

        async def fake_runner(cmd: str, timeout: int, cwd: str | None) -> ExecutionResult:
            self.executed_commands.append(cmd)
            return ExecutionResult(
                exit_code=0,
                stdout=f"ran: {cmd}",
                stderr="",
                duration_ms=12,
                timed_out=False,
            )

        self.manager = SudoApprovalManager(
            self.storage, config_getter=lambda: self.cfg, runner=fake_runner
        )

    def tearDown(self):
        self._tmpdir.cleanup()

    def test_normalize_command_strips_sudo(self):
        self.assertEqual(normalize_command("  sudo   apt update "), "apt update")
        with self.assertRaises(ValueError):
            normalize_command("   ")
        with self.assertRaises(ValueError):
            normalize_command("echo hi\x00")

    async def test_blacklist_blocks_and_editable_builtin_persists(self):
        # Built-in rule should block rm -rf /
        out = await self.manager.submit_request(
            raw_command="rm -rf /",
            requester_id="20001",
            requester_name="Alice",
            origin_umo="qq:group:999",
            group_id="999",
        )
        self.assertTrue(out.blocked)
        self.assertIsNotNone(out.matched_rule)

        # Delete that built-in rule and verify it stays deleted across storage reload
        rule_id = out.matched_rule.id
        self.assertTrue(self.storage.delete_blacklist_rule(rule_id))

        reloaded = SudoStorage(self.db_path)
        self.assertIsNone(match_blacklist("rm -rf /", reloaded.list_blacklist()))

        # Restore built-in rules brings it back
        restored = reloaded.restore_builtin_blacklist()
        self.assertEqual(restored, 1)
        self.assertIsNotNone(match_blacklist("rm -rf /", reloaded.list_blacklist()))

        # Custom keyword rule works
        custom = reloaded.add_blacklist_rule("iptables -F", is_regex=False, description="禁止清空防火墙")
        self.assertIsNotNone(match_blacklist("iptables   -F", reloaded.list_blacklist()))
        self.assertTrue(reloaded.delete_blacklist_rule(custom.id))

    def test_umo_admin_matching_and_cross_platform_isolation(self):
        # Exact private UMO match
        self.assertTrue(
            self.manager.is_sudo_admin("10001", "aiocqhttp:FriendMessage:10001")
        )
        # Same-platform group chat match by platform_id + sender_id
        self.assertTrue(
            self.manager.is_sudo_admin("10001", "aiocqhttp:GroupMessage:888888")
        )
        # Different user in same group is rejected
        self.assertFalse(
            self.manager.is_sudo_admin("20001", "aiocqhttp:GroupMessage:888888")
        )
        # Same numeric sender_id on a different platform is rejected!
        self.assertFalse(
            self.manager.is_sudo_admin("10001", "telegram:FriendMessage:10001")
        )
        self.assertFalse(
            self.manager.is_sudo_admin("10001", "telegram:GroupMessage:888888")
        )

    async def test_single_use_approval_and_audit(self):
        submit = await self.manager.submit_request(
            raw_command="systemctl status nginx",
            requester_id="20001",
            requester_name="Bob",
            origin_umo="aiocqhttp:GroupMessage:888",
            group_id="888",
            source_type="llm_tool",
            reason="检查 nginx 服务状态",
        )
        self.assertFalse(submit.blocked)
        req_id = submit.request_id

        # Without bind_forward, /sudo forward automatically targets sudo_admins UMOs
        fwd_req, targets = await self.manager.mark_forwarded(
            request_id=req_id,
            actor_id="20001",
            actor_name="Bob",
            current_umo="aiocqhttp:GroupMessage:888",
        )
        self.assertEqual(
            targets,
            ["aiocqhttp:FriendMessage:10001", "aiocqhttp:FriendMessage:10002"],
        )
        self.assertIsNotNone(fwd_req.forwarded_at)

        # Concurrent approve attempts: only one may succeed
        results = await asyncio.gather(
            self.manager.approve_and_execute(
                request_id=req_id,
                approver_id="10001",
                approver_name="SudoAdmin1",
                approval_channel="remote_chat",
            ),
            self.manager.approve_and_execute(
                request_id=req_id,
                approver_id="10002",
                approver_name="SudoAdmin2",
                approval_channel="same_chat",
            ),
            return_exceptions=True,
        )
        successes = [r for r in results if not isinstance(r, Exception)]
        errors = [r for r in results if isinstance(r, SudoGuardError)]
        self.assertEqual(len(successes), 1)
        self.assertEqual(len(errors), 1)
        self.assertEqual(self.executed_commands, ["systemctl status nginx"])

        audit = self.storage.get_audit(req_id)
        self.assertEqual(audit["status"], "executed")
        self.assertEqual(audit["exit_code"], 0)
        self.assertEqual(audit["stdout"], "ran: systemctl status nginx")

    async def test_expiration_and_self_approve_policy(self):
        self.cfg["allow_self_approve"] = False
        submit = await self.manager.submit_request(
            raw_command="uptime",
            requester_id="10001",
            requester_name="SudoAdmin1",
            origin_umo="qq:group:777",
        )
        with self.assertRaises(SudoGuardError):
            await self.manager.approve_and_execute(
                request_id=submit.request_id,
                approver_id="10001",
                approver_name="SudoAdmin1",
                approval_channel="same_chat",
            )

        # Force expiration
        self.manager._pending[submit.request_id].expires_at = time.time() - 1
        with self.assertRaises(SudoGuardError):
            await self.manager.approve_and_execute(
                request_id=submit.request_id,
                approver_id="10002",
                approver_name="SudoAdmin2",
                approval_channel="same_chat",
            )
        self.assertEqual(self.storage.get_audit(submit.request_id)["status"], "expired")

    async def test_deny_from_web_ui(self):
        submit = await self.manager.submit_request(
            raw_command="journalctl -n 20",
            requester_id="20002",
            requester_name="Carol",
            origin_umo="aiocqhttp:GroupMessage:666",
        )
        await self.manager.deny_request(
            request_id=submit.request_id,
            approver_id="web:admin",
            approver_name="admin (Web)",
            approval_channel="web_ui",
            reason="日志包含敏感信息",
        )
        audit = self.storage.get_audit(submit.request_id)
        self.assertEqual(audit["status"], "denied")
        self.assertEqual(audit["reason"], "日志包含敏感信息")

    def test_truncate_output(self):
        out = truncate_output("a" * 50, 20)
        self.assertIn("已截断 30 字符", out)

    def test_bypass_guard_detection_and_audit(self):
        # Should detect unauthorized sudo/su/pkexec in other tools
        self.assertIsNotNone(
            detect_unauthorized_sudo_in_args("bash", {"command": "sudo apt update"})
        )
        self.assertIsNotNone(
            detect_unauthorized_sudo_in_args(
                "python_exec", {"code": "subprocess.run(['sudo', 'id'])"}
            )
        )
        self.assertIsNotNone(
            detect_unauthorized_sudo_in_args(
                "mcp_terminal", {"argv": ["/usr/bin/sudo", "systemctl", "restart", "nginx"]}
            )
        )
        self.assertIsNotNone(
            detect_unauthorized_sudo_in_args("shell", {"cmd": "su - root"})
        )

        # Should NOT false-positive on our own tool, web search, or non-sudo commands
        self.assertIsNone(
            detect_unauthorized_sudo_in_args("request_sudo_command", {"command": "sudo apt update"})
        )
        self.assertIsNone(
            detect_unauthorized_sudo_in_args("web_search", {"query": "sudo apt update"})
        )
        self.assertIsNone(
            detect_unauthorized_sudo_in_args("bash", {"command": "ls -la /tmp"})
        )

        # Recording bypass attempt writes a blocked audit log
        req_id = self.manager.record_bypass_attempt(
            tool_name="bash",
            matched_snippet="sudo apt update",
            requester_id="20001",
            requester_name="Bob",
            origin_umo="aiocqhttp:GroupMessage:888",
            group_id="888",
        )
        audit = self.storage.get_audit(req_id)
        self.assertEqual(audit["status"], "blocked")
        self.assertEqual(audit["approval_channel"], "bypass_guard")
        self.assertIn("[bash]", audit["command"])


if __name__ == "__main__":
    unittest.main()
