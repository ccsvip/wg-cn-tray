"""Load, validate, and refresh the China prefix snapshot."""

from __future__ import annotations

import ipaddress
import json
import sys
from dataclasses import dataclass
from pathlib import Path

from wgcn.errors import AppError

_MIN_V4 = 500
_MIN_V6 = 50
_MAX_PREFIXES = 20000


def bundled_dir() -> Path:
    if getattr(sys, "frozen", False):
        meipass = Path(getattr(sys, "_MEIPASS"))
        candidate = meipass / "wgcn" / "resources"
        if candidate.is_dir():
            return candidate
    return Path(__file__).resolve().parent / "resources"


def bundled_file(name: str) -> Path:
    return bundled_dir() / name


@dataclass
class ListStats:
    ipv4: int
    ipv6: int
    source: str
    retrieved: str


def _usable(net: ipaddress.IPv4Network | ipaddress.IPv6Network) -> bool:
    if net.prefixlen == 0:
        return False
    return bool(net.is_global)


def parse_cidr_text(text: str, version: int) -> list[str]:
    found: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        token = line.split()[0]
        if "/" not in token:
            continue
        try:
            net = ipaddress.ip_network(token, strict=False)
        except ValueError:
            continue
        if net.version != version or not _usable(net):
            continue
        found.append(net)
    if len(found) > _MAX_PREFIXES:
        raise AppError(f"IPv{version} 列表超过 {_MAX_PREFIXES} 条，已拒绝。")
    collapsed = list(ipaddress.collapse_addresses(found))
    collapsed.sort(key=lambda item: (int(item.network_address), item.prefixlen))
    return [str(item) for item in collapsed]


def load_cidr_file(path: Path, version: int) -> list[str]:
    if not path.exists():
        return []
    return parse_cidr_text(path.read_text(encoding="utf-8"), version)


def _write_list(path: Path, cidrs: list[str], title: str) -> None:
    body = "\n".join(
        [
            f"# {title}",
            "# refreshed by wg-cn-tray",
            *cidrs,
            "",
        ]
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body, encoding="utf-8", newline="\n")


def accept_refresh(
    v4_text: str,
    v6_text: str | None,
    *,
    v4_path: Path,
    v6_path: Path,
    meta_path: Path,
    source: str,
    retrieved: str,
) -> ListStats:
    v4 = parse_cidr_text(v4_text, 4)
    if len(v4) < _MIN_V4:
        raise AppError(
            f"下载到的 IPv4 列表只有 {len(v4)} 条，不像有效的中国 IP 段，已保留原列表。"
        )
    v6: list[str] = []
    v6_warning = ""
    if v6_text is not None:
        v6 = parse_cidr_text(v6_text, 6)
        if len(v6) < _MIN_V6:
            v6 = load_cidr_file(v6_path, 6)
            v6_warning = "IPv6 列表无效，已保留上一份。"
    else:
        v6 = load_cidr_file(v6_path, 6)
    _write_list(v4_path, v4, "China IPv4")
    _write_list(v6_path, v6, "China IPv6")
    stats = ListStats(len(v4), len(v6), source, retrieved)
    payload = {
        "ipv4": stats.ipv4,
        "ipv6": stats.ipv6,
        "source": source,
        "retrieved": retrieved,
        "warning": v6_warning,
    }
    meta_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    if v6_warning:
        raise AppError(v6_warning + f" IPv4 已更新为 {len(v4)} 条。")
    return stats


def read_meta(path: Path) -> ListStats | None:
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return None
    return ListStats(
        int(data.get("ipv4", 0)),
        int(data.get("ipv6", 0)),
        str(data.get("source", "")),
        str(data.get("retrieved", "")),
    )


def ensure_bundled_copy(v4_path: Path, v6_path: Path, meta_path: Path) -> ListStats:
    """Copy the shipped snapshot into the data directory once."""
    existing = read_meta(meta_path)
    if existing and v4_path.exists() and existing.ipv4 > 0:
        return existing
    v4 = load_cidr_file(bundled_file("china_ipv4.txt"), 4)
    v6 = load_cidr_file(bundled_file("china_ipv6.txt"), 6)
    if len(v4) < _MIN_V4:
        raise AppError("安装包里的中国 IPv4 列表损坏。")
    _write_list(v4_path, v4, "China IPv4 bundled snapshot")
    _write_list(v6_path, v6, "China IPv6 bundled snapshot")
    source_note = "bundled gaoyifan/china-operator-ip ip-lists 2026-12-08"
    stats = ListStats(len(v4), len(v6), source_note, "2026-12-08")
    meta_path.parent.mkdir(parents=True, exist_ok=True)
    meta_path.write_text(
        json.dumps(
            {
                "ipv4": stats.ipv4,
                "ipv6": stats.ipv6,
                "source": stats.source,
                "retrieved": stats.retrieved,
                "warning": "",
            },
            ensure_ascii=False,
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    return stats
