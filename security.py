from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterable


@dataclass(frozen=True)
class BlacklistRule:
    id: int
    pattern: str
    is_regex: bool
    description: str
    is_builtin: bool
    enabled: bool
    created_at: float = 0.0

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "pattern": self.pattern,
            "is_regex": self.is_regex,
            "description": self.description,
            "is_builtin": self.is_builtin,
            "enabled": self.enabled,
            "created_at": self.created_at,
        }


DEFAULT_BLACKLIST_RULES: list[tuple[str, bool, str]] = [
    (
        r"(^|[;&|\s])rm\s+(-[a-zA-Z]*r[a-zA-Z]*f|-[a-zA-Z]*f[a-zA-Z]*r|--recursive\s+--force|--force\s+--recursive)\s+(/(\s|$|\*)|/\*|--no-preserve-root)",
        True,
        "禁止删除根目录 (rm -rf /)",
    ),
    (
        r"(^|[;&|\s])mkfs(\.[a-zA-Z0-9_+-]+)?(\s|$)",
        True,
        "禁止格式化磁盘分区 (mkfs)",
    ),
    (
        r"(^|[;&|\s])dd\s+.*\bof=/dev/(sd|hd|nvme|vd|xvd|mmcblk|loop)",
        True,
        "禁止直接覆盖块设备 (dd of=/dev/...)",
    ),
    (
        r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:",
        True,
        "禁止 Fork 炸弹",
    ),
    (
        r"(^|[;&|\s])(shutdown|reboot|poweroff|halt)(\s|$)",
        True,
        "禁止关机或重启宿主机",
    ),
    (
        r"(^|[;&|\s])(init|telinit)\s+[06](\s|$)",
        True,
        "禁止通过 init 0/6 关机或重启",
    ),
    (
        r"(^|[;&|\s])chmod\s+(-R|--recursive)\s+777\s+/(\s|$)",
        True,
        "禁止递归修改根目录权限为 777",
    ),
    (
        r"(^|[;&|\s])(visudo|/etc/sudoers)\b",
        True,
        "禁止修改 sudoers 配置",
    ),
    (
        r"(^|[;&|\s])(curl|wget)\b[^|]*\|\s*(ba|z|da)?sh\b",
        True,
        "禁止直接通过管道执行远程脚本",
    ),
    (
        r">\s*/dev/(sd|hd|nvme|vd|xvd|mmcblk)",
        True,
        "禁止重定向写入磁盘设备",
    ),
]


def normalize_command(raw_command: str) -> str:
    """Clean a raw command string and strip a redundant leading 'sudo'."""
    if not isinstance(raw_command, str):
        raise ValueError("命令必须是字符串")
    cmd = raw_command.strip()
    if not cmd:
        raise ValueError("命令不能为空")
    if "\x00" in cmd:
        raise ValueError("命令包含非法空字符")
    # Strip leading 'sudo ' if the requester already typed it
    cmd = re.sub(r"^sudo\s+", "", cmd, count=1).strip()
    if not cmd:
        raise ValueError("命令不能为空")
    return cmd


def _collapse_whitespace(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


def match_blacklist(
    command: str, rules: Iterable[BlacklistRule]
) -> BlacklistRule | None:
    """Return the first enabled blacklist rule matching the command, or None."""
    collapsed = _collapse_whitespace(command)
    lowered = collapsed.lower()

    for rule in rules:
        if not rule.enabled:
            continue
        pattern = rule.pattern.strip()
        if not pattern:
            continue
        if rule.is_regex:
            try:
                if re.search(pattern, command, re.IGNORECASE) or re.search(
                    pattern, collapsed, re.IGNORECASE
                ):
                    return rule
            except re.error:
                # Ignore malformed regex so it never crashes the guard
                continue
        else:
            needle = _collapse_whitespace(pattern).lower()
            if needle and needle in lowered:
                return rule
    return None


def validate_regex_pattern(pattern: str, is_regex: bool) -> None:
    if not pattern or not pattern.strip():
        raise ValueError("规则内容不能为空")
    if is_regex:
        try:
            re.compile(pattern)
        except re.error as exc:
            raise ValueError(f"无效的正则表达式: {exc}") from exc


_BYPASS_SKIP_TOOLS = {
    "request_sudo_command",
    "web_search",
    "search_web",
    "tavily_search",
    "bing_search",
    "google_search",
    "duckduckgo_search",
}

_SUDO_BYPASS_PATTERNS = [
    re.compile(r"(^|[;&|`($\s'\"\[,])(/usr/bin/|/bin/)?(sudo|pkexec|doas)\s+\S+", re.IGNORECASE),
    re.compile(r"(^|[;&|`($\s'\"\[,])(/usr/bin/|/bin/)?su\s+(-(\s|$)|root\b|-c\b)", re.IGNORECASE),
    re.compile(r"""['"](/usr/bin/|/bin/)?(sudo|pkexec|doas)['"]\s*,""", re.IGNORECASE),
]

_PRIV_BINARIES = {"sudo", "/usr/bin/sudo", "pkexec", "/usr/bin/pkexec", "doas", "/usr/bin/doas"}


def _iter_arg_strings(obj, depth: int = 0):
    if depth > 8 or obj is None:
        return
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for v in obj.values():
            yield from _iter_arg_strings(v, depth + 1)
    elif isinstance(obj, (list, tuple, set)):
        # Catch argv-style lists such as ["sudo", "apt", "update"]
        for item in obj:
            if isinstance(item, str) and item.strip().lower() in _PRIV_BINARIES:
                yield " ".join(str(x) for x in obj)
                return
        for item in obj:
            yield from _iter_arg_strings(item, depth + 1)


def detect_unauthorized_sudo_in_args(tool_name: str, tool_args) -> str | None:
    """Detect attempts by the LLM to run sudo/su/pkexec via another tool without approval."""
    name = str(tool_name or "").strip().lower()
    if not name or name in _BYPASS_SKIP_TOOLS:
        return None
    if tool_args is None:
        return None

    for text in _iter_arg_strings(tool_args):
        if not text:
            continue
        for pat in _SUDO_BYPASS_PATTERNS:
            if pat.search(text):
                snippet = _collapse_whitespace(text)
                return snippet[:240]
    return None
