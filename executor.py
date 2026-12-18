from __future__ import annotations

import asyncio
import os
import signal
import time
from dataclasses import dataclass
from typing import Awaitable, Callable

MAX_STORED_OUTPUT_CHARS = 16000


@dataclass(frozen=True)
class ExecutionResult:
    exit_code: int
    stdout: str
    stderr: str
    duration_ms: int
    timed_out: bool = False


RunnerFunc = Callable[[str, int, str | None], Awaitable[ExecutionResult]]


def truncate_output(text: str, max_chars: int) -> str:
    if max_chars <= 0 or len(text) <= max_chars:
        return text
    omitted = len(text) - max_chars
    return f"{text[:max_chars]}\n... [已截断 {omitted} 字符，完整输出请查看审计面板]"


def _clip_for_storage(raw: bytes) -> str:
    decoded = raw.decode("utf-8", errors="replace")
    if len(decoded) > MAX_STORED_OUTPUT_CHARS:
        omitted = len(decoded) - MAX_STORED_OUTPUT_CHARS
        return f"{decoded[:MAX_STORED_OUTPUT_CHARS]}\n... [审计存储上限已截断 {omitted} 字符]"
    return decoded


async def run_sudo_command(
    command: str,
    timeout_seconds: int = 30,
    working_directory: str | None = None,
) -> ExecutionResult:
    """Execute a Linux command via passwordless `sudo -n -- /bin/sh -c <command>`."""
    started = time.monotonic()
    raw_cwd = working_directory.strip() if working_directory else ""
    cwd = os.path.expanduser(os.path.expandvars(raw_cwd)) if raw_cwd else None
    if cwd and not os.path.isdir(cwd):
        return ExecutionResult(
            exit_code=-1,
            stdout="",
            stderr=f"工作目录不存在: {cwd}",
            duration_ms=0,
            timed_out=False,
        )

    kwargs: dict = {
        "stdout": asyncio.subprocess.PIPE,
        "stderr": asyncio.subprocess.PIPE,
        "stdin": asyncio.subprocess.DEVNULL,
        "cwd": cwd,
    }
    if os.name == "posix":
        kwargs["start_new_session"] = True

    try:
        proc = await asyncio.create_subprocess_exec(
            "sudo",
            "-n",
            "--",
            "/bin/sh",
            "-c",
            command,
            **kwargs,
        )
    except FileNotFoundError:
        return ExecutionResult(
            exit_code=127,
            stdout="",
            stderr="未找到 sudo 可执行文件（此插件需要在已配置 NOPASSWD 的 Linux 环境下运行）",
            duration_ms=int((time.monotonic() - started) * 1000),
            timed_out=False,
        )
    except Exception as exc:
        return ExecutionResult(
            exit_code=-1,
            stdout="",
            stderr=f"启动进程失败: {exc}",
            duration_ms=int((time.monotonic() - started) * 1000),
            timed_out=False,
        )

    try:
        stdout_b, stderr_b = await asyncio.wait_for(
            proc.communicate(), timeout=max(1, int(timeout_seconds))
        )
        duration_ms = int((time.monotonic() - started) * 1000)
        return ExecutionResult(
            exit_code=int(proc.returncode if proc.returncode is not None else -1),
            stdout=_clip_for_storage(stdout_b or b""),
            stderr=_clip_for_storage(stderr_b or b""),
            duration_ms=duration_ms,
            timed_out=False,
        )
    except asyncio.TimeoutError:
        _terminate_process_group(proc)
        try:
            stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=3)
        except Exception:
            stdout_b, stderr_b = b"", b""
        duration_ms = int((time.monotonic() - started) * 1000)
        timeout_note = f"命令执行超过 {timeout_seconds} 秒，已强制终止。"
        stderr_text = _clip_for_storage(stderr_b or b"")
        combined_err = f"{stderr_text}\n{timeout_note}".strip()
        return ExecutionResult(
            exit_code=124,
            stdout=_clip_for_storage(stdout_b or b""),
            stderr=combined_err,
            duration_ms=duration_ms,
            timed_out=True,
        )


def _terminate_process_group(proc: asyncio.subprocess.Process) -> None:
    try:
        if os.name == "posix" and proc.pid:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        else:
            proc.kill()
    except ProcessLookupError:
        pass
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass
