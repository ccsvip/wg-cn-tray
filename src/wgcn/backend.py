"""Host operations. Windows overrides these; other platforms only support inspection."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from wgcn.errors import AppError
from wgcn.paths import AppPaths


@dataclass
class Completed:
    code: int
    out: str
    err: str
    argv: list[str]

    @property
    def text(self) -> str:
        return (self.err or self.out or "").strip()


class HostBackend:
    def __init__(self, paths: AppPaths) -> None:
        self.paths = paths

    def is_admin(self) -> bool:
        return False

    def wg_exe(self) -> str | None:
        return None

    def script_enabled(self) -> bool:
        return False

    def enable_scripts(self) -> None:
        raise AppError("只有 Windows 能写入 WireGuard 注册表。")

    def service_state(self) -> str:
        return "unknown"

    def run(self, argv: list[str], timeout: int) -> Completed:
        raise AppError("连接隧道只能在 Windows 上进行。")

    def lock_down(self, path: Path) -> None:
        if path.exists():
            path.chmod(0o600)

    def split_routes_installed(self) -> bool:
        state = self.paths.route_state
        return state.exists() and state.stat().st_size > 0

    def open_folder(self, path: Path) -> None:
        path.mkdir(parents=True, exist_ok=True)

    def elevate_and_exit(self) -> None:
        raise AppError("提权只在 Windows 上可用。")

    def handshake_text(self) -> str:
        return ""


def make_backend(paths: AppPaths) -> HostBackend:
    if os.name == "nt":
        from wgcn.winbackend import WindowsBackend

        return WindowsBackend(paths)
    return HostBackend(paths)
