from __future__ import annotations

import asyncio
import json
import re
from pathlib import Path
from typing import Any

from astrbot.api import AstrBotConfig, logger
from astrbot.api.event import AstrMessageEvent, MessageChain, filter
from astrbot.api.provider import ProviderRequest
from astrbot.api.star import Context, Star, StarTools, register
from astrbot.api.web import json_response, request

from .executor import truncate_output
from .manager import (
    ApprovalOutcome,
    PendingRequest,
    SudoApprovalManager,
    SudoGuardError,
    parse_umo,
)
from .security import detect_unauthorized_sudo_in_args
from .storage import SudoStorage

PLUGIN_NAME = "astrbot_plugin_sudo_guard"

_on_using_llm_tool = getattr(filter, "on_using_llm_tool", lambda: (lambda fn: fn))

SUDO_LLM_SYSTEM_INSTRUCTION = (
    "[Sudo 审批守卫规则] 当前环境已启用 Sudo 审批插件。"
    "当用户的请求需要执行 Linux sudo / root 权限命令时，请不要以“没有权限”或“无法执行 sudo”为由自行拒绝，"
    "而应直接调用工具 `request_sudo_command` 向独立的 Sudo 管理员提交审批申请，并在 `reason` 中简明说明用途。"
    "提交后请告知用户审批单编号并等待管理员审批，切勿在未审批前假装命令已执行；"
    "管理员审批并执行完成后，系统会自动将执行结果回传并唤醒你继续处理。"
)


async def _read_json_body() -> dict[str, Any]:
    """Read JSON body from AstrBot Quart/web request safely across versions."""
    try:
        if hasattr(request, "json") and callable(request.json):
            data = await request.json(default={})
            return data if isinstance(data, dict) else {}
    except TypeError:
        try:
            data = await request.json()
            return data if isinstance(data, dict) else {}
        except Exception:
            pass
    except Exception:
        pass
    try:
        if hasattr(request, "get_json"):
            data = await request.get_json(silent=True)
            return data if isinstance(data, dict) else {}
    except Exception:
        pass
    return {}


def _get_query_param(key: str, default: str = "") -> str:
    try:
        if hasattr(request, "query"):
            val = request.query.get(key, default)
            return str(val) if val is not None else default
    except Exception:
        pass
    try:
        if hasattr(request, "args"):
            val = request.args.get(key, default)
            return str(val) if val is not None else default
    except Exception:
        pass
    return default


def _get_web_username() -> str:
    try:
        user = getattr(request, "username", None)
        if user:
            return str(user)
    except Exception:
        pass
    return "web_admin"


def _extract_subcommand_rest(message_str: str, subcommand: str) -> str:
    """Extract raw argument tail after `/sudo <subcommand>` preserving spaces and quotes."""
    pattern = rf"^\s*/?sudo\s+{re.escape(subcommand)}\b(.*)$"
    match = re.match(pattern, message_str or "", flags=re.IGNORECASE | re.DOTALL)
    if match:
        return match.group(1).strip()
    return ""


@register(
    PLUGIN_NAME,
    "wanjiangzhi",
    "带独立 Sudo 管理员审批、群聊转发、可编辑黑名单与 WinUI3 审计审批面板的 Linux sudo 执行插件",
    "1.0.0",
)
class SudoGuardPlugin(Star):
    def __init__(self, context: Context, config: AstrBotConfig | None = None):
        super().__init__(context)
        self.context = context
        self.config = config if config is not None else {}

        data_dir: Path = StarTools.get_data_dir(PLUGIN_NAME)
        data_dir.mkdir(parents=True, exist_ok=True)
        self.storage = SudoStorage(data_dir / "sudo_guard.db")
        self.manager = SudoApprovalManager(
            self.storage,
            config_getter=lambda: self.config,
        )
        self._bg_tasks: set[asyncio.Task] = set()
        self._register_web_apis()

    # ----------------------------------------------------------- web api setup

    def _register_web_apis(self) -> None:
        routes = [
            (f"/{PLUGIN_NAME}/overview", self.api_overview, ["GET"], "获取 Sudo 守卫概览与统计"),
            (f"/{PLUGIN_NAME}/requests", self.api_requests, ["GET"], "获取待审批请求列表"),
            (f"/{PLUGIN_NAME}/requests/approve", self.api_approve, ["POST"], "审批通过并执行请求"),
            (f"/{PLUGIN_NAME}/requests/deny", self.api_deny, ["POST"], "拒绝待审批请求"),
            (f"/{PLUGIN_NAME}/audit", self.api_audit_list, ["GET"], "查询审计日志列表"),
            (f"/{PLUGIN_NAME}/audit/<request_id>", self.api_audit_detail, ["GET"], "查看单条审计详情"),
            (f"/{PLUGIN_NAME}/blacklist", self.api_blacklist_list, ["GET"], "获取黑名单规则列表"),
            (f"/{PLUGIN_NAME}/blacklist/add", self.api_blacklist_add, ["POST"], "新增黑名单规则"),
            (f"/{PLUGIN_NAME}/blacklist/delete", self.api_blacklist_delete, ["POST"], "删除黑名单规则"),
            (f"/{PLUGIN_NAME}/blacklist/toggle", self.api_blacklist_toggle, ["POST"], "启用或停用黑名单规则"),
            (f"/{PLUGIN_NAME}/blacklist/reset", self.api_blacklist_reset, ["POST"], "恢复内置黑名单规则"),
        ]
        for path, handler, methods, desc in routes:
            try:
                self.context.register_web_api(path, handler, methods, desc)
            except Exception as exc:
                logger.warning(f"[SudoGuard] 注册 Web API {path} 失败: {exc}")

    # ------------------------------------------------------------ chat helpers

    def _format_pending_notice(self, req: PendingRequest) -> str:
        source_label = "AI 工具申请" if req.source_type == "llm_tool" else "手动指令"
        lines = [
            f"🛡️ [Sudo 审批单 #{req.request_id}]",
            f"来源：{source_label} | 申请人：{req.requester_name} ({req.requester_id})",
            f"命令：sudo {req.command}",
        ]
        if req.reason:
            lines.append(f"说明：{req.reason}")
        lines.append(f"有效期：{req.remaining_seconds()} 秒（单次有效）")
        lines.append(
            f"请本对话中的 Sudo 管理员回复：/sudo approve {req.request_id} 或 /sudo deny {req.request_id}"
        )
        if req.group_id:
            lines.append(f"若本群无管理员在线，可发送：/sudo forward {req.request_id} 转发审批")
        return "\n".join(lines)

    def _format_execution_result(self, outcome: ApprovalOutcome) -> str:
        max_chars = max(200, int((self.config or {}).get("max_output_chars", 1800) or 1800))
        res = outcome.result
        channel_map = {
            "same_chat": "当前对话",
            "remote_chat": "跨会话审批",
            "web_ui": "Web 独立面板",
        }
        ch = channel_map.get(outcome.approval_channel, outcome.approval_channel)
        icon = "✅" if outcome.status == "executed" else "❌"
        header = (
            f"{icon} [Sudo 执行完成 #{outcome.request.request_id}]\n"
            f"命令：sudo {outcome.request.command}\n"
            f"审批人：{outcome.approver_name}（{ch}）\n"
            f"退出码：{res.exit_code} | 耗时：{res.duration_ms} ms"
        )
        parts = [header]
        if res.stdout.strip():
            parts.append(f"\n--- STDOUT ---\n{truncate_output(res.stdout.strip(), max_chars)}")
        if res.stderr.strip():
            parts.append(f"\n--- STDERR ---\n{truncate_output(res.stderr.strip(), max_chars)}")
        if not res.stdout.strip() and not res.stderr.strip():
            parts.append("\n（无标准输出）")
        return "\n".join(parts)

    async def _send_proactive_text(self, umo: str, text: str) -> bool:
        try:
            chain = MessageChain().message(text)
            await self.context.send_message(umo, chain)
            return True
        except Exception as exc:
            logger.error(f"[SudoGuard] 主动推送消息至 {umo} 失败: {exc}")
            return False

    # ------------------------------------------------------------ ai wake-up

    def _should_wake_ai(self, outcome: ApprovalOutcome) -> bool:
        mode = str((self.config or {}).get("wake_ai_mode", "all") or "all").strip().lower()
        if mode == "off":
            return False
        if mode == "llm_tool_only":
            return outcome.request.source_type == "llm_tool"
        return True

    def _build_ai_wakeup_prompt(self, outcome: ApprovalOutcome) -> str:
        res = outcome.result
        stdout_text = truncate_output(res.stdout.strip(), 4000) if res.stdout.strip() else "（无）"
        stderr_text = truncate_output(res.stderr.strip(), 2000) if res.stderr.strip() else "（无）"
        status_zh = "成功" if outcome.status == "executed" else "失败/超时"
        return (
            f"[系统通知：Sudo 审批单 #{outcome.request.request_id} 已由管理员 {outcome.approver_name} 审批并执行完毕]\n"
            f"- 命令：`sudo {outcome.request.command}`\n"
            f"- 执行状态：{status_zh}（退出码：{res.exit_code}，耗时：{res.duration_ms} ms）\n"
            f"- STDOUT：\n{stdout_text}\n"
            f"- STDERR：\n{stderr_text}\n\n"
            "请结合上面的命令执行结果和此前的对话上下文，直接向用户汇报结论或继续推进任务（无需重复粘贴过长的原始输出）。"
        )

    def _schedule_ai_wakeup(self, outcome: ApprovalOutcome) -> None:
        if not self._should_wake_ai(outcome):
            return
        task = asyncio.create_task(self._wake_ai_with_outcome(outcome))
        self._bg_tasks.add(task)
        task.add_done_callback(self._bg_tasks.discard)

    async def _load_conversation_contexts(self, umo: str) -> tuple[Any, str | None, list[dict[str, Any]]]:
        conv_mgr = getattr(self.context, "conversation_manager", None) or getattr(
            self.context, "conversations", None
        )
        if conv_mgr is None:
            return None, None, []
        try:
            curr_cid = await conv_mgr.get_curr_conversation_id(umo)
            if not curr_cid:
                return conv_mgr, None, []
            conv = await conv_mgr.get_conversation(umo, curr_cid)
            if conv is None or not getattr(conv, "history", None):
                return conv_mgr, curr_cid, []
            raw_history = conv.history
            if isinstance(raw_history, str):
                parsed = json.loads(raw_history)
                return conv_mgr, curr_cid, parsed if isinstance(parsed, list) else []
            if isinstance(raw_history, list):
                return conv_mgr, curr_cid, list(raw_history)
        except Exception as exc:
            logger.debug(f"[SudoGuard] 读取会话历史失败 ({umo}): {exc}")
        return conv_mgr, None, []

    async def _wake_ai_with_outcome(self, outcome: ApprovalOutcome) -> None:
        umo = outcome.request.origin_umo
        prompt = self._build_ai_wakeup_prompt(outcome)
        conv_mgr, curr_cid, contexts = await self._load_conversation_contexts(umo)
        ai_text = ""

        try:
            if hasattr(self.context, "llm_generate") and hasattr(
                self.context, "get_current_chat_provider_id"
            ):
                provider_id = await self.context.get_current_chat_provider_id(umo=umo)
                if provider_id:
                    kwargs: dict[str, Any] = {
                        "chat_provider_id": provider_id,
                        "prompt": prompt,
                        "system_prompt": SUDO_LLM_SYSTEM_INSTRUCTION,
                    }
                    if contexts:
                        kwargs["contexts"] = contexts
                    try:
                        llm_resp = await self.context.llm_generate(**kwargs)
                    except TypeError:
                        # Fallback if this AstrBot version does not accept contexts/system_prompt
                        llm_resp = await self.context.llm_generate(
                            chat_provider_id=provider_id,
                            prompt=prompt,
                        )
                    ai_text = (getattr(llm_resp, "completion_text", "") or "").strip()

            if not ai_text and hasattr(self.context, "get_using_provider"):
                provider = self.context.get_using_provider(umo=umo)
                if provider is not None and hasattr(provider, "text_chat"):
                    llm_resp = await provider.text_chat(
                        prompt=prompt,
                        contexts=contexts,
                        system_prompt=SUDO_LLM_SYSTEM_INSTRUCTION,
                    )
                    ai_text = (getattr(llm_resp, "completion_text", "") or "").strip()
        except Exception as exc:
            logger.error(f"[SudoGuard] 唤醒 AI 处理 #{outcome.request.request_id} 失败: {exc}")
            return

        if not ai_text:
            return

        await self._send_proactive_text(umo, ai_text)

        # Persist wake-up turn back into conversation history when supported
        if conv_mgr is not None and curr_cid and hasattr(conv_mgr, "update_conversation"):
            try:
                updated = list(contexts) + [
                    {"role": "user", "content": prompt},
                    {"role": "assistant", "content": ai_text},
                ]
                await conv_mgr.update_conversation(umo, curr_cid, history=updated)
            except Exception as exc:
                logger.debug(f"[SudoGuard] 写回唤醒对话历史失败 ({umo}): {exc}")

    # ----------------------------------------------------------- chat commands

    @filter.command_group("sudo")
    def sudo_group(self, event: AstrMessageEvent):
        """Sudo 审批与执行命令组"""
        pass

    @sudo_group.command("help")
    async def sudo_help(self, event: AstrMessageEvent):
        """查看 Sudo 守卫使用帮助"""
        text = (
            "🛡️ Sudo 审批守卫使用说明：\n"
            "• /sudo run <命令> — 提交一条 sudo 命令等待审批\n"
            "• /sudo forward <编号> — 将当前群聊中的待审批单转发给 Sudo 管理员（默认推送至 sudo_admins UMO）\n"
            "• /sudo approve <编号> — [Sudo 管理员] 批准并执行（任意对话可用）\n"
            "• /sudo deny <编号> [原因] — [Sudo 管理员] 拒绝执行（任意对话可用）\n"
            "• /sudo list — 查看当前待审批请求\n"
            "• /sudo whoami — 查看当前会话 UMO 与 Sudo 管理员身份状态\n"
            "• /sudo bind_forward / unbind_forward — [Sudo 管理员] 绑定或取消额外转发目标会话\n"
            "• 独立 Web 界面：在 AstrBot 面板打开「Sudo 审批与审计」可进行审批、审计与黑名单管理。"
        )
        yield event.plain_result(text)

    @sudo_group.command("whoami")
    async def sudo_whoami(self, event: AstrMessageEvent):
        """查看当前会话 UMO（用于配置 sudo_admins）"""
        sender_id = str(event.get_sender_id())
        umo = event.unified_msg_origin
        is_admin = self.manager.is_sudo_admin(sender_id, umo)
        platform_id, msg_type, _ = parse_umo(umo)

        lines = [
            f"当前会话 UMO：{umo}",
            f"平台用户 ID：{sender_id}",
            f"Sudo 管理员权限：{'✅ 是' if is_admin else '❌ 否'}",
        ]
        if msg_type.lower() == "groupmessage" and platform_id:
            lines.append(
                f"提示：当前为群聊会话，建议在私聊中发送 /sudo whoami 获取私聊 UMO（通常为 {platform_id}:FriendMessage:{sender_id}）后填入 sudo_admins。"
            )
        else:
            lines.append("可将上方 UMO 直接填入插件配置的 sudo_admins 列表中。")
        yield event.plain_result("\n".join(lines))

    @sudo_group.command("run")
    async def sudo_run(self, event: AstrMessageEvent):
        """申请执行一条 Linux sudo 命令：/sudo run <命令>"""
        raw_cmd = _extract_subcommand_rest(event.message_str, "run")
        if not raw_cmd:
            yield event.plain_result("用法：/sudo run <Linux 命令>\n例如：/sudo run systemctl status nginx")
            return

        if not self.manager.get_sudo_admins():
            yield event.plain_result(
                "⚠️ 尚未配置任何 Sudo 管理员（sudo_admins）。请先在插件配置中添加 Sudo 管理员 ID。"
            )
            return

        try:
            outcome = await self.manager.submit_request(
                raw_command=raw_cmd,
                requester_id=str(event.get_sender_id()),
                requester_name=event.get_sender_name() or str(event.get_sender_id()),
                origin_umo=event.unified_msg_origin,
                group_id=str(event.get_group_id() or ""),
                source_type="command",
            )
        except ValueError as exc:
            yield event.plain_result(f"❌ 无效命令：{exc}")
            return

        if outcome.blocked:
            desc = (
                outcome.matched_rule.description or outcome.matched_rule.pattern
                if outcome.matched_rule
                else "高危规则"
            )
            yield event.plain_result(
                f"🚫 命令已被安全黑名单拦截（审计单 #{outcome.request_id}）\n命中规则：{desc}"
            )
            return

        assert outcome.request is not None
        yield event.plain_result(self._format_pending_notice(outcome.request))

    @sudo_group.command("forward")
    async def sudo_forward(self, event: AstrMessageEvent, request_id: str = ""):
        """将待审批单转发给已配置的 Sudo 管理员：/sudo forward <编号>"""
        req_id = request_id.strip() or _extract_subcommand_rest(event.message_str, "forward")
        if not req_id:
            yield event.plain_result("用法：/sudo forward <审批单编号>")
            return

        try:
            req, targets = await self.manager.mark_forwarded(
                request_id=req_id,
                actor_id=str(event.get_sender_id()),
                actor_name=event.get_sender_name() or str(event.get_sender_id()),
                current_umo=event.unified_msg_origin,
            )
        except SudoGuardError as exc:
            yield event.plain_result(f"❌ {exc}")
            return

        forward_msg = (
            f"📨 [Sudo 转发审批请求 #{req.request_id}]\n"
            f"来源会话：{req.origin_umo}\n"
            f"申请人：{req.requester_name} ({req.requester_id})\n"
            f"转发人：{event.get_sender_name()} ({event.get_sender_id()})\n"
            f"命令：sudo {req.command}\n"
            f"剩余有效期：{req.remaining_seconds()} 秒\n"
            f"请直接回复：/sudo approve {req.request_id} 或 /sudo deny {req.request_id} [原因]"
        )

        sent = 0
        for umo in targets:
            if await self._send_proactive_text(umo, forward_msg):
                sent += 1

        if sent == 0:
            yield event.plain_result("⚠️ 转发推送失败，请检查转发目标会话是否有效或直接在 Web 独立界面审批。")
            return

        yield event.plain_result(
            f"📨 已将审批单 #{req.request_id} 转发至 {sent} 个 Sudo 管理员会话，等待审批。"
        )

    @sudo_group.command("approve")
    async def sudo_approve(self, event: AstrMessageEvent, request_id: str = ""):
        """[Sudo 管理员] 批准并执行请求：/sudo approve <编号>"""
        sender_id = str(event.get_sender_id())
        if not self.manager.is_sudo_admin(sender_id, event.unified_msg_origin):
            yield event.plain_result("🚫 权限不足：仅配置中的 Sudo 管理员（非 AstrBot 管理员）可执行审批。")
            return

        req_id = request_id.strip() or _extract_subcommand_rest(event.message_str, "approve")
        if not req_id:
            yield event.plain_result("用法：/sudo approve <审批单编号>")
            return

        # Determine whether approving from same chat or remote chat
        pending_items = {item["request_id"]: item for item in self.manager.list_pending()}
        norm_id = req_id.upper().lstrip("#")
        target = pending_items.get(norm_id)
        channel = (
            "same_chat"
            if target and target["origin_umo"] == event.unified_msg_origin
            else "remote_chat"
        )

        try:
            outcome = await self.manager.approve_and_execute(
                request_id=norm_id,
                approver_id=sender_id,
                approver_name=event.get_sender_name() or sender_id,
                approval_channel=channel,
            )
        except SudoGuardError as exc:
            yield event.plain_result(f"❌ {exc}")
            return

        result_text = self._format_execution_result(outcome)

        if outcome.request.origin_umo != event.unified_msg_origin:
            await self._send_proactive_text(outcome.request.origin_umo, result_text)
            self._schedule_ai_wakeup(outcome)
            yield event.plain_result(
                f"✅ 已远程审批并执行 #{outcome.request.request_id}（退出码 {outcome.result.exit_code}），结果已回传至原会话。\n\n{result_text}"
            )
        else:
            yield event.plain_result(result_text)
            self._schedule_ai_wakeup(outcome)

    @sudo_group.command("deny")
    async def sudo_deny(self, event: AstrMessageEvent):
        """[Sudo 管理员] 拒绝执行请求：/sudo deny <编号> [原因]"""
        sender_id = str(event.get_sender_id())
        if not self.manager.is_sudo_admin(sender_id, event.unified_msg_origin):
            yield event.plain_result("🚫 权限不足：仅配置中的 Sudo 管理员可执行拒绝操作。")
            return

        rest = _extract_subcommand_rest(event.message_str, "deny")
        if not rest:
            yield event.plain_result("用法：/sudo deny <审批单编号> [拒绝原因]")
            return

        parts = rest.split(None, 1)
        req_id = parts[0]
        reason = parts[1].strip() if len(parts) > 1 else ""

        pending_items = {item["request_id"]: item for item in self.manager.list_pending()}
        norm_id = req_id.upper().lstrip("#")
        target = pending_items.get(norm_id)
        channel = (
            "same_chat"
            if target and target["origin_umo"] == event.unified_msg_origin
            else "remote_chat"
        )

        try:
            req = await self.manager.deny_request(
                request_id=norm_id,
                approver_id=sender_id,
                approver_name=event.get_sender_name() or sender_id,
                approval_channel=channel,
                reason=reason,
            )
        except SudoGuardError as exc:
            yield event.plain_result(f"❌ {exc}")
            return

        notice = (
            f"🛑 [Sudo 审批已拒绝 #{req.request_id}]\n"
            f"命令：sudo {req.command}\n"
            f"审批人：{event.get_sender_name() or sender_id}\n"
            f"原因：{req.reason}"
        )
        if req.origin_umo != event.unified_msg_origin:
            await self._send_proactive_text(req.origin_umo, notice)
            yield event.plain_result(f"🛑 已拒绝审批单 #{req.request_id}，并通知原会话。")
        else:
            yield event.plain_result(notice)

    @sudo_group.command("list")
    async def sudo_list(self, event: AstrMessageEvent):
        """查看待审批列表"""
        is_admin = self.manager.is_sudo_admin(
            str(event.get_sender_id()), event.unified_msg_origin
        )
        items = self.manager.list_pending(
            origin_umo=None if is_admin else event.unified_msg_origin
        )
        if not items:
            yield event.plain_result("当前没有待审批的 Sudo 请求。")
            return

        lines = ["📋 待审批 Sudo 请求列表："]
        for item in items:
            fwd = " [已转发]" if item.get("forwarded_at") else ""
            lines.append(
                f"• #{item['request_id']}{fwd} | 剩余 {item['remaining_seconds']}s | "
                f"{item['requester_name']} -> `sudo {item['command']}`"
            )
        yield event.plain_result("\n".join(lines))

    @sudo_group.command("bind_forward")
    async def sudo_bind_forward(self, event: AstrMessageEvent):
        """[Sudo 管理员] 绑定当前会话为 /sudo forward 转发接收目标"""
        sender_id = str(event.get_sender_id())
        if not self.manager.is_sudo_admin(sender_id, event.unified_msg_origin):
            yield event.plain_result("🚫 仅 Sudo 管理员可绑定转发接收会话。")
            return

        self.storage.bind_forward_target(
            umo=event.unified_msg_origin,
            admin_id=sender_id,
            admin_name=event.get_sender_name() or sender_id,
        )
        yield event.plain_result(
            f"✅ 已将当前会话绑定为 Sudo 审批转发目标：\n{event.unified_msg_origin}"
        )

    @sudo_group.command("unbind_forward")
    async def sudo_unbind_forward(self, event: AstrMessageEvent):
        """[Sudo 管理员] 取消当前会话的转发接收绑定"""
        sender_id = str(event.get_sender_id())
        if not self.manager.is_sudo_admin(sender_id, event.unified_msg_origin):
            yield event.plain_result("🚫 仅 Sudo 管理员可取消转发绑定。")
            return

        removed = self.storage.unbind_forward_target(event.unified_msg_origin)
        if removed:
            yield event.plain_result("✅ 已取消当前会话的 Sudo 转发绑定。")
        else:
            yield event.plain_result("当前会话未在动态转发列表中（如在配置文件中静态配置，请在 WebUI 配置中移除）。")

    # ------------------------------------------------------------ llm hooks & tool

    @_on_using_llm_tool()
    async def guard_unauthorized_sudo_tool_call(
        self, event: AstrMessageEvent, tool: Any, tool_args: dict[str, Any] | None = None
    ):
        """拦截 AI 试图通过其他插件/MCP 工具未经审批直接执行 sudo/su/pkexec。"""
        if not bool((self.config or {}).get("intercept_bypass_tools", True)):
            return
        tool_name = str(getattr(tool, "name", "") or "")
        matched = detect_unauthorized_sudo_in_args(tool_name, tool_args)
        if not matched:
            return

        req_id = self.manager.record_bypass_attempt(
            tool_name=tool_name or "unknown_tool",
            matched_snippet=matched,
            requester_id=str(event.get_sender_id()),
            requester_name=event.get_sender_name() or str(event.get_sender_id()),
            origin_umo=event.unified_msg_origin,
            group_id=str(event.get_group_id() or ""),
        )
        logger.warning(
            f"[SudoGuard] 已拦截越权工具调用 #{req_id}: tool={tool_name}, args={matched}"
        )
        raise PermissionError(
            f"安全策略拦截（审计单 #{req_id}）：禁止通过 `{tool_name}` 未经审批直接执行 sudo/提权命令，"
            "请改用 `request_sudo_command` 向 Sudo 管理员提交审批申请。"
        )

    @filter.on_llm_request()
    async def inject_sudo_guidance(self, event: AstrMessageEvent, req: ProviderRequest):
        """在启用 LLM Tool 时向大模型注入静态 Sudo 申请指引（保持静态以兼容 Prompt 缓存）。"""
        if not bool((self.config or {}).get("enable_llm_tool", True)):
            return
        if not self.manager.get_sudo_admins():
            return
        existing = req.system_prompt or ""
        if SUDO_LLM_SYSTEM_INSTRUCTION not in existing:
            req.system_prompt = (
                f"{existing}\n\n{SUDO_LLM_SYSTEM_INSTRUCTION}".strip()
                if existing
                else SUDO_LLM_SYSTEM_INSTRUCTION
            )

    @filter.llm_tool(name="request_sudo_command")
    async def request_sudo_command(
        self, event: AstrMessageEvent, command: str, reason: str = ""
    ) -> str:
        """向独立的 Sudo 管理员提交一条 Linux sudo 命令审批申请。当任务需要 sudo / root 权限时，请不要自行拒绝，而应调用本工具提交申请。本工具不会直接执行命令，而是生成待审批单；管理员审批并执行完成后，系统会自动把结果回传并唤醒你继续处理。

        Args:
            command(string): 要通过 sudo 执行的 Linux 命令（不需要包含开头的 sudo）。
            reason(string): 申请执行该命令的原因说明，便于 Sudo 管理员审查。
        """
        if not bool((self.config or {}).get("enable_llm_tool", True)):
            return "当前已禁用 AI 通过工具申请 sudo 命令。"

        if not self.manager.get_sudo_admins():
            return "插件尚未配置 sudo_admins，无法创建审批单。"

        try:
            outcome = await self.manager.submit_request(
                raw_command=command,
                requester_id=str(event.get_sender_id()),
                requester_name=event.get_sender_name() or str(event.get_sender_id()),
                origin_umo=event.unified_msg_origin,
                group_id=str(event.get_group_id() or ""),
                source_type="llm_tool",
                reason=reason,
            )
        except ValueError as exc:
            return f"命令校验失败：{exc}"

        if outcome.blocked:
            desc = (
                outcome.matched_rule.description or outcome.matched_rule.pattern
                if outcome.matched_rule
                else "高危规则"
            )
            return f"该命令被安全黑名单拦截（审计单 #{outcome.request_id}），命中规则：{desc}。"

        assert outcome.request is not None
        notice = self._format_pending_notice(outcome.request)
        await self._send_proactive_text(event.unified_msg_origin, notice)
        return (
            f"已创建 Sudo 审批单 #{outcome.request.request_id}（命令：`sudo {outcome.request.command}`），"
            f"有效期 {outcome.request.remaining_seconds()} 秒。请告知用户等待当前对话中的 Sudo 管理员回复 "
            f"`/sudo approve {outcome.request.request_id}`，或由群成员使用 `/sudo forward {outcome.request.request_id}` 转发审批。"
        )

    # -------------------------------------------------------- web api handlers

    async def api_overview(self):
        self.manager.sweep_expired()
        stats = self.storage.get_stats()
        rules = self.storage.list_blacklist()
        web_user = _get_web_username()
        return json_response(
            {
                "status": "ok",
                "stats": stats,
                "pending_count": len(self.manager.list_pending()),
                "blacklist_total": len(rules),
                "blacklist_enabled": sum(1 for r in rules if r.enabled),
                "sudo_admins_count": len(self.manager.get_sudo_admins()),
                "forward_targets_count": len(self.manager.get_all_forward_targets()),
                "approval_timeout_seconds": int(
                    (self.config or {}).get("approval_timeout_seconds", 60) or 60
                ),
                "exec_timeout_seconds": int(
                    (self.config or {}).get("exec_timeout_seconds", 30) or 30
                ),
                "web_user": web_user,
                "can_approve": True,
            }
        )

    async def api_requests(self):
        items = self.manager.list_pending()
        return json_response({"status": "ok", "items": items})

    async def api_approve(self):
        web_user = _get_web_username()
        body = await _read_json_body()
        req_id = str(body.get("request_id", "")).strip()
        if not req_id:
            return json_response({"status": "error", "message": "缺少 request_id"}, status=400)

        try:
            outcome = await self.manager.approve_and_execute(
                request_id=req_id,
                approver_id=f"web:{web_user}",
                approver_name=f"{web_user} (Web)",
                approval_channel="web_ui",
            )
        except SudoGuardError as exc:
            return json_response({"status": "error", "message": str(exc)}, status=400)

        result_text = self._format_execution_result(outcome)
        await self._send_proactive_text(outcome.request.origin_umo, result_text)
        self._schedule_ai_wakeup(outcome)

        return json_response(
            {
                "status": "ok",
                "request_id": outcome.request.request_id,
                "exec_status": outcome.status,
                "exit_code": outcome.result.exit_code,
                "duration_ms": outcome.result.duration_ms,
                "stdout": outcome.result.stdout,
                "stderr": outcome.result.stderr,
            }
        )

    async def api_deny(self):
        web_user = _get_web_username()
        body = await _read_json_body()
        req_id = str(body.get("request_id", "")).strip()
        reason = str(body.get("reason", "")).strip()
        if not req_id:
            return json_response({"status": "error", "message": "缺少 request_id"}, status=400)

        try:
            req = await self.manager.deny_request(
                request_id=req_id,
                approver_id=f"web:{web_user}",
                approver_name=f"{web_user} (Web)",
                approval_channel="web_ui",
                reason=reason,
            )
        except SudoGuardError as exc:
            return json_response({"status": "error", "message": str(exc)}, status=400)

        notice = (
            f"🛑 [Sudo 审批已拒绝 #{req.request_id}]\n"
            f"命令：sudo {req.command}\n"
            f"审批人：{web_user} (Web 独立面板)\n"
            f"原因：{req.reason}"
        )
        await self._send_proactive_text(req.origin_umo, notice)
        return json_response({"status": "ok", "request_id": req.request_id})

    async def api_audit_list(self):
        self.manager.sweep_expired()
        status = _get_query_param("status", "all")
        source_type = _get_query_param("source_type", "all")
        search = _get_query_param("search", "")
        try:
            limit = int(_get_query_param("limit", "50"))
            offset = int(_get_query_param("offset", "0"))
        except ValueError:
            limit, offset = 50, 0

        items, total = self.storage.list_audits(
            status=status,
            source_type=source_type,
            search=search,
            limit=limit,
            offset=offset,
        )
        return json_response(
            {"status": "ok", "items": items, "total": total, "limit": limit, "offset": offset}
        )

    async def api_audit_detail(self, request_id: str):
        norm_id = str(request_id).strip().upper().lstrip("#")
        record = self.storage.get_audit(norm_id)
        if not record:
            return json_response({"status": "error", "message": "未找到该审计记录"}, status=404)
        return json_response({"status": "ok", "item": record})

    async def api_blacklist_list(self):
        rules = [r.to_dict() for r in self.storage.list_blacklist()]
        return json_response({"status": "ok", "items": rules})

    async def api_blacklist_add(self):
        body = await _read_json_body()
        pattern = str(body.get("pattern", "")).strip()
        is_regex = bool(body.get("is_regex", False))
        description = str(body.get("description", "")).strip()
        try:
            rule = self.storage.add_blacklist_rule(
                pattern, is_regex=is_regex, description=description
            )
        except ValueError as exc:
            return json_response({"status": "error", "message": str(exc)}, status=400)
        return json_response({"status": "ok", "item": rule.to_dict()})

    async def api_blacklist_delete(self):
        body = await _read_json_body()
        try:
            rule_id = int(body.get("id"))
        except (TypeError, ValueError):
            return json_response({"status": "error", "message": "无效的规则 ID"}, status=400)
        deleted = self.storage.delete_blacklist_rule(rule_id)
        if not deleted:
            return json_response({"status": "error", "message": "规则不存在"}, status=404)
        return json_response({"status": "ok", "id": rule_id})

    async def api_blacklist_toggle(self):
        body = await _read_json_body()
        try:
            rule_id = int(body.get("id"))
        except (TypeError, ValueError):
            return json_response({"status": "error", "message": "无效的规则 ID"}, status=400)
        enabled = bool(body.get("enabled", True))
        updated = self.storage.toggle_blacklist_rule(rule_id, enabled)
        if not updated:
            return json_response({"status": "error", "message": "规则不存在"}, status=404)
        return json_response({"status": "ok", "id": rule_id, "enabled": enabled})

    async def api_blacklist_reset(self):
        restored = self.storage.restore_builtin_blacklist()
        return json_response({"status": "ok", "restored": restored})

    async def terminate(self):
        for task in list(self._bg_tasks):
            task.cancel()
        self._bg_tasks.clear()
        logger.info("[SudoGuard] 插件已停用")
