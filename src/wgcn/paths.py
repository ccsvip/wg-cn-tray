"""On-disk layout. Secrets stay under this directory and are never uploaded."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


TUNNEL_NAME = "wgcn"
SERVICE_NAME = "WireGuardTunnel$wgcn"
APP_DIR_NAME = "WGChinaSplit"

POWERSHELL = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"

DEFAULT_CHINA_V4_URL = (
    "https://raw.githubusercontent.com/gaoyifan/china-operator-ip/ip-lists/china.txt"
)
DEFAULT_CHINA_V6_URL = (
    "https://raw.githubusercontent.com/gaoyifan/china-operator-ip/ip-lists/china6.txt"
)


def data_root() -> Path:
    override = os.environ.get("WGCN_DATA_DIR")
    if override:
        return Path(override)
    if os.name == "nt":
        base = os.environ.get("PROGRAMDATA", r"C:\ProgramData")
        return Path(base) / APP_DIR_NAME
    return Path.home() / ".local" / "share" / "wg-cn-tray"


def atomic_write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(text, encoding="utf-8", newline="\n")
    tmp.replace(path)


@dataclass(frozen=True)
class AppPaths:
    root: Path

    @property
    def settings(self) -> Path:
        return self.root / "settings.json"

    @property
    def imported(self) -> Path:
        return self.root / "imported.conf"

    @property
    def lists(self) -> Path:
        return self.root / "lists"

    @property
    def china_v4(self) -> Path:
        return self.lists / "china_ipv4.txt"

    @property
    def china_v6(self) -> Path:
        return self.lists / "china_ipv6.txt"

    @property
    def list_meta(self) -> Path:
        return self.lists / "meta.json"

    @property
    def runtime(self) -> Path:
        return self.root / "runtime"

    @property
    def runtime_conf(self) -> Path:
        return self.runtime / f"{TUNNEL_NAME}.conf"

    @property
    def route_script(self) -> Path:
        return self.runtime / "routes.ps1"

    @property
    def runtime_v4(self) -> Path:
        return self.runtime / "ipv4.txt"

    @property
    def runtime_v6(self) -> Path:
        return self.runtime / "ipv6.txt"

    @property
    def endpoints(self) -> Path:
        return self.runtime / "endpoints.txt"

    @property
    def route_state(self) -> Path:
        return self.runtime / "route-state.txt"

    @property
    def logs(self) -> Path:
        return self.root / "logs"

    @property
    def app_log(self) -> Path:
        return self.logs / "app.log"

    @property
    def route_log(self) -> Path:
        return self.logs / "routes.log"

    def ensure(self) -> None:
        for folder in (self.root, self.lists, self.runtime, self.logs):
            folder.mkdir(parents=True, exist_ok=True)
