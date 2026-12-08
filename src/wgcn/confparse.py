"""Parse a wg-quick config the way WireGuard for Windows accepts it.

Unknown keys are dropped from the runtime tunnel file because the official
parser rejects them. The original import is kept on disk unchanged.
"""

from __future__ import annotations

import base64
import ipaddress
from dataclasses import dataclass, field
from pathlib import Path

from wgcn.errors import AppError

_INTERFACE_KEYS = {
    "privatekey",
    "listenport",
    "mtu",
    "address",
    "dns",
    "preup",
    "postup",
    "predown",
    "postdown",
    "table",
}
_PEER_KEYS = {
    "publickey",
    "presharedkey",
    "allowedips",
    "endpoint",
    "persistentkeepalive",
}


@dataclass
class Peer:
    public_key: str
    preshared_key: str | None = None
    allowed_ips: list[str] = field(default_factory=list)
    endpoint: str | None = None
    endpoint_host: str | None = None
    keepalive: str | None = None


@dataclass
class Interface:
    private_key: str
    addresses: list[str] = field(default_factory=list)
    dns: list[str] = field(default_factory=list)
    listen_port: str | None = None
    mtu: str | None = None
    table: str | None = None
    pre_up: str | None = None
    post_up: str | None = None
    pre_down: str | None = None
    post_down: str | None = None


@dataclass
class Config:
    interface: Interface
    peers: list[Peer]


@dataclass
class ParseResult:
    config: Config
    warnings: list[str]


def _canonical_key(value: str, label: str) -> str:
    token = value.strip().strip('"').strip("'")
    pad = "=" * ((4 - len(token) % 4) % 4)
    try:
        raw = base64.b64decode(token + pad, validate=True)
    except Exception as exc:
        raise AppError(f"{label}不是有效的 Base64。") from exc
    if len(raw) != 32:
        raise AppError(f"{label}解码后必须正好是 32 字节。")
    return base64.b64encode(raw).decode("ascii")


def _split_list(value: str) -> list[str]:
    parts = [item.strip() for item in value.split(",")]
    if any(not item for item in parts):
        raise AppError("配置里有空的逗号分隔项。")
    return parts


def _check_port(value: str, label: str, *, allow_off: bool = False) -> str:
    token = value.strip()
    if allow_off and token.lower() == "off":
        return "off"
    if not token.isdigit():
        raise AppError(f"{label}必须是数字。")
    number = int(token)
    if number < 0 or number > 65535:
        raise AppError(f"{label}超出 0–65535。")
    return str(number)


def _check_mtu(value: str) -> str:
    token = _check_port(value, "MTU")
    if int(token) < 576:
        raise AppError("MTU 不能小于 576。")
    return token


def _check_address(value: str) -> None:
    try:
        ipaddress.ip_interface(value.strip())
    except ValueError as exc:
        raise AppError(f"Address 无法解析：{value.strip()}") from exc


def _check_allowed(value: str) -> None:
    try:
        ipaddress.ip_network(value.strip(), strict=False)
    except ValueError as exc:
        raise AppError(f"AllowedIPs 无法解析：{value.strip()}") from exc


def _check_dns_token(value: str) -> None:
    try:
        ipaddress.ip_address(value.strip())
        return
    except ValueError:
        pass
    if any(ch.isspace() for ch in value) or not value.strip():
        raise AppError(f"DNS 项无法解析：{value!r}")


def split_endpoint_host(endpoint: str) -> str:
    text = endpoint.strip()
    if text.startswith("["):
        end = text.find("]")
        if end < 0 or not text[end + 1 :].startswith(":"):
            raise AppError("IPv6 Endpoint 需要写成 [地址]:端口。")
        host = text[1:end]
        port = text[end + 2 :]
        _check_port(port, "Endpoint 端口")
        try:
            if not ipaddress.ip_address(host).version == 6:
                raise AppError("方括号里必须是 IPv6 地址。")
        except ValueError as exc:
            raise AppError("方括号里的 Endpoint 地址无效。") from exc
        return host
    if text.count(":") > 1:
        raise AppError("IPv6 Endpoint 需要写成 [地址]:端口。")
    host, sep, port = text.rpartition(":")
    if not sep:
        raise AppError("Endpoint 缺少端口。")
    _check_port(port, "Endpoint 端口")
    if not host:
        raise AppError("Endpoint 缺少主机。")
    return host


def _strip_inline_comment(line: str) -> str:
    in_single = False
    in_double = False
    for index, char in enumerate(line):
        if char == "'" and not in_double:
            in_single = not in_single
        elif char == '"' and not in_single:
            in_double = not in_double
        elif char == "#" and not in_single and not in_double:
            return line[:index]
    return line


def read_conf_text(path: Path) -> str:
    data = path.read_bytes()
    if data.startswith(b"\xff\xfe") or data.startswith(b"\xfe\xff"):
        return data.decode("utf-16")
    if data.startswith(b"\xef\xbb\xbf"):
        return data.decode("utf-8-sig")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("gbk", errors="replace")


def parse_conf(text: str) -> ParseResult:
    warnings: list[str] = []
    interface: Interface | None = None
    peers: list[Peer] = []
    section: str | None = None
    current: Peer | None = None
    ignored: set[str] = set()

    for raw_line in text.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith(";"):
            continue
        line = _strip_inline_comment(raw_line).strip()
        if not line:
            continue
        lower = line.lower()
        if lower == "[interface]":
            if interface is not None:
                raise AppError("配置里有多个 [Interface]，官方客户端只接受一个。")
            interface = Interface(private_key="")
            section = "interface"
            current = None
            continue
        if lower == "[peer]":
            if interface is None:
                raise AppError("[Peer] 出现在 [Interface] 之前。")
            current = Peer(public_key="")
            peers.append(current)
            section = "peer"
            continue
        if "=" not in line:
            raise AppError(f"无法识别的配置行：{line[:80]}")
        key, value = line.split("=", 1)
        key_name = key.strip()
        key_id = key_name.lower()
        if key_id in {"preup", "postup", "predown", "postdown"}:
            _, raw_value = raw_line.split("=", 1)
            value = raw_value.strip()
        else:
            value = value.strip()
        if not value:
            raise AppError(f"{key_name} 没有取值。")
        if section == "interface":
            assert interface is not None
            if key_id not in _INTERFACE_KEYS:
                ignored.add(key_name)
                continue
            if key_id == "privatekey":
                interface.private_key = _canonical_key(value, "私钥")
            elif key_id == "address":
                for item in _split_list(value):
                    _check_address(item)
                    interface.addresses.append(item)
            elif key_id == "dns":
                for item in _split_list(value):
                    _check_dns_token(item)
                    interface.dns.append(item)
            elif key_id == "listenport":
                interface.listen_port = _check_port(value, "ListenPort")
            elif key_id == "mtu":
                interface.mtu = _check_mtu(value)
            elif key_id == "table":
                token = value.lower()
                if token not in {"off", "auto", "main"} and not token.isdigit():
                    raise AppError("Table 只能是 off、auto、main 或路由表编号。")
                interface.table = value.strip()
            elif key_id == "preup":
                interface.pre_up = value
            elif key_id == "postup":
                interface.post_up = value
            elif key_id == "predown":
                interface.pre_down = value
            elif key_id == "postdown":
                interface.post_down = value
        elif section == "peer":
            assert current is not None
            if key_id not in _PEER_KEYS:
                ignored.add(key_name)
                continue
            if key_id == "publickey":
                current.public_key = _canonical_key(value, "对端公钥")
            elif key_id == "presharedkey":
                current.preshared_key = _canonical_key(value, "预共享密钥")
            elif key_id == "allowedips":
                for item in _split_list(value):
                    _check_allowed(item)
                    current.allowed_ips.append(item)
            elif key_id == "endpoint":
                current.endpoint = value.strip()
                current.endpoint_host = split_endpoint_host(value)
            elif key_id == "persistentkeepalive":
                current.keepalive = _check_port(value, "PersistentKeepalive", allow_off=True)
        else:
            raise AppError("配置项必须写在 [Interface] 或 [Peer] 里。")

    if interface is None or not interface.private_key:
        raise AppError("配置缺少 [Interface] 或 PrivateKey。")
    if not interface.addresses:
        raise AppError("配置缺少 Address。")
    if not peers:
        raise AppError("配置至少需要一个 [Peer]。")
    for peer in peers:
        if not peer.public_key:
            raise AppError("每个 [Peer] 都必须有 PublicKey。")
        if not peer.allowed_ips:
            raise AppError("每个 [Peer] 都必须有 AllowedIPs。")
        if peer.endpoint is None:
            warnings.append("有对端没有 Endpoint。客户端一般需要 Endpoint 才能主动连上服务器。")
    if ignored:
        names = "、".join(sorted(ignored))
        warnings.append(f"已忽略官方 WireGuard for Windows 不认识的字段：{names}。")
    hooks = [
        interface.pre_up,
        interface.post_up,
        interface.pre_down,
        interface.post_down,
    ]
    if any(hooks):
        warnings.append(
            "这份配置自带 PreUp/PostUp/PreDown/PostDown。"
            "分流模式下它们会和本程序的路由脚本一起以 Local System 身份执行，请确认来源可信。"
        )
    return ParseResult(Config(interface=interface, peers=peers), warnings)


def public_view(config: Config) -> dict[str, str]:
    """Fields safe to put on screen. Private material is reduced to a label."""
    peer = config.peers[0]
    endpoints = [item.endpoint for item in config.peers if item.endpoint]
    return {
        "addresses": ", ".join(config.interface.addresses),
        "dns": ", ".join(config.interface.dns) if config.interface.dns else "—",
        "endpoint": ", ".join(endpoints) if endpoints else "—",
        "public_key": peer.public_key,
        "private_key": "已隐藏",
        "preshared": "已隐藏" if any(item.preshared_key for item in config.peers) else "无",
        "peer_count": str(len(config.peers)),
    }


def covers_ipv4_default(config: Config) -> bool:
    for peer in config.peers:
        for token in peer.allowed_ips:
            try:
                net = ipaddress.ip_network(token, strict=False)
            except ValueError:
                continue
            if net.version == 4 and net.prefixlen == 0:
                return True
    return False
