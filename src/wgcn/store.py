"""Local settings. The WireGuard private key lives only in imported.conf."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass

from wgcn.paths import (
    DEFAULT_CHINA_V4_URL,
    DEFAULT_CHINA_V6_URL,
    AppPaths,
    atomic_write_text,
)


@dataclass
class Settings:
    split_mode: bool = True
    ipv6_split: bool = True
    script_consent: bool = False
    applied_mode: str = ""
    imported_from: str = ""
    china_v4_url: str = DEFAULT_CHINA_V4_URL
    china_v6_url: str = DEFAULT_CHINA_V6_URL


class Store:
    def __init__(self, paths: AppPaths) -> None:
        self.paths = paths

    def load(self) -> Settings:
        path = self.paths.settings
        if not path.exists():
            return Settings()
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            return Settings()
        settings = Settings()
        for key, value in raw.items():
            if hasattr(settings, key):
                setattr(settings, key, value)
        if settings.applied_mode not in {"", "split", "full"}:
            settings.applied_mode = ""
        return settings

    def save(self, settings: Settings) -> None:
        self.paths.ensure()
        atomic_write_text(
            self.paths.settings,
            json.dumps(asdict(settings), ensure_ascii=False, indent=2) + "\n",
        )
