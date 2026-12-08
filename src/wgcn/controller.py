"""Connect, disconnect, and import. Windows side effects go through Backend."""

from __future__ import annotations

import logging
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, replace
from datetime import date
from pathlib import Path

from wgcn.backend import HostBackend, make_backend
from wgcn.china import (
    bundled_file,
    ensure_bundled_copy,
    load_cidr_file,
    read_meta,
    accept_refresh,
)
from wgcn.confparse import Config, ParseResult, parse_conf, public_view, read_conf_text
from wgcn.errors import AppError, NeedScriptConsent
from wgcn.paths import POWERSHELL, SERVICE_NAME, AppPaths, atomic_write_text, data_root
from wgcn.redact import redact_text
from wgcn.routes import endpoint_lines, format_route_lines
from wgcn.store import Settings, Store
from wgcn.tunnelconf import render_tunnel

log = logging.getLogger(__name__)

_INSTALL_TIMEOUT = 180
_STOP_TIMEOUT = 90
_ROUTE_TIMEOUT = 180


@dataclass
class Snapshot:
    busy: bool = False
    admin: bool = False
    wg_path: str | None = None
    scripts: bool = False
    service: str = "unknown"
    split_mode: bool = True
    ipv6_split: bool = True
    applied_mode: str = ""
    has_config: bool = False
    endpoint: str = "—"
    addresses: str = "—"
    dns: str = "—"
    public_key: str = "—"
    private_key: str = "—"
    preshared: str = "—"
    peer_count: str = "0"
    ipv4_count: int = 0
    ipv6_count: int = 0
    list_label: str = ""
    imported_from: str = ""
    handshake: str = ""
    notice: str = ""
    last_error: str = ""


class Controller:
    def __init__(self, root: Path | None = None, backend: HostBackend | None = None) -> None:
        self.paths = AppPaths(root or data_root())
        self.paths.ensure()
        self.backend = backend or make_backend(self.paths)
        self.store = Store(self.paths)
        self._lock = threading.Lock()
        self._busy = False
        self._cached: Snapshot | None = None
        self._last_error = ""
        self._notice = ""

    def snapshot(self) -> Snapshot:
        acquired = self._lock.acquire(timeout=0.05)
        if not acquired:
            if self._cached is not None:
                return replace(self._cached, busy=True)
            return Snapshot(busy=True, last_error=self._last_error)
        try:
            snap = self._build_snapshot()
            self._cached = snap
            return snap
        finally:
            self._lock.release()

    def import_conf(self, source: Path) -> list[str]:
        with self._lock:
            if not source.is_file():
                raise AppError("找不到所选的配置文件。")
            text = read_conf_text(source)
            parsed = parse_conf(text)
            payload = text if text.endswith("\n") else text + "\n"
            atomic_write_text(self.paths.imported, payload)
            self.backend.lock_down(self.paths.imported)
            settings = self.store.load()
            settings.imported_from = str(source)
            self.store.save(settings)
            log.info("imported config from %s peers=%s", source, len(parsed.config.peers))
            return parsed.warnings

    def set_split_mode(self, enabled: bool) -> None:
        with self._lock:
            settings = self.store.load()
            settings.split_mode = enabled
            self.store.save(settings)

    def set_ipv6_split(self, enabled: bool) -> None:
        with self._lock:
            settings = self.store.load()
            settings.ipv6_split = enabled
            self.store.save(settings)

    def grant_script_consent(self) -> None:
        with self._lock:
            settings = self.store.load()
            settings.script_consent = True
            self.store.save(settings)

    def connect(self, *, enable_scripts: bool = False) -> None:
        with self._lock:
            self._busy = True
            try:
                self._connect_locked(enable_scripts=enable_scripts)
                self._last_error = ""
            except Exception as exc:
                if isinstance(exc, AppError) and not isinstance(exc, NeedScriptConsent):
                    self._last_error = str(exc)
                raise
            finally:
                self._busy = False

    def disconnect(self) -> None:
        with self._lock:
            self._busy = True
            try:
                self._require_admin()
                self._stop()
                self._run_routes("down")
                settings = self.store.load()
                settings.applied_mode = ""
                self.store.save(settings)
                self._last_error = ""
                log.info("disconnected")
            except Exception as exc:
                if isinstance(exc, AppError):
                    self._last_error = str(exc)
                raise
            finally:
                self._busy = False

    def refresh_lists(self) -> str:
        with self._lock:
            self._busy = True
            try:
                settings = self.store.load()
                try:
                    v4 = _fetch(settings.china_v4_url)
                    v6 = _fetch(settings.china_v6_url)
                except (urllib.error.URLError, TimeoutError, OSError) as exc:
                    raise AppError(f"下载中国 IP 列表失败：{exc}") from exc
                self.paths.ensure()
                stats = accept_refresh(
                    v4,
                    v6,
                    v4_path=self.paths.china_v4,
                    v6_path=self.paths.china_v6,
                    meta_path=self.paths.list_meta,
                    source=settings.china_v4_url,
                    retrieved=date.today().isoformat(),
                )
                log.info("refreshed china lists v4=%s v6=%s", stats.ipv4, stats.ipv6)
                return f"已更新：IPv4 {stats.ipv4} 条，IPv6 {stats.ipv6} 条。下次连接时生效。"
            except Exception as exc:
                if isinstance(exc, AppError):
                    self._last_error = str(exc)
                raise
            finally:
                self._busy = False

    def cleanup_routes(self) -> None:
        with self._lock:
            self._require_admin()
            self._prepare_script()
            self._run_routes("down")

    def uninstall_service(self) -> None:
        with self._lock:
            self._require_admin()
            wg = self._require_wg()
            self._stop()
            self._prepare_script()
            self._run_routes("down")
            state = self.backend.service_state()
            if state == "missing":
                return
            result = self.backend.run(
                [wg, "/uninstalltunnelservice", "wgcn"],
                timeout=_STOP_TIMEOUT,
            )
            if result.code != 0:
                raise AppError(f"移除隧道服务失败。{redact_text(result.text)[:500]}")
            settings = self.store.load()
            settings.applied_mode = ""
            self.store.save(settings)

    def elevate(self) -> None:
        self.backend.elevate_and_exit()

    def run_route_action(self, action: str) -> None:
        with self._lock:
            self._require_admin()
            self._prepare_script()
            self._run_routes(action)

    def doctor_lines(self) -> list[str]:
        snap = self.snapshot()
        lines = [
            f"平台: {__import__('os').name}",
            f"数据目录: {self.paths.root}",
            f"WireGuard: {snap.wg_path or '未安装'}",
            f"管理员: {'是' if snap.admin else '否'}",
            f"DangerousScriptExecution: {'已启用' if snap.scripts else '未启用'}",
            f"隧道服务: {snap.service}",
            f"已导入配置: {'是' if snap.has_config else '否'}",
            f"分流偏好: {'国内直连' if snap.split_mode else '全隧道'}",
            f"IPv4 段: {snap.ipv4_count}",
            f"IPv6 段: {snap.ipv6_count}",
            f"列表: {snap.list_label}",
        ]
        if __import__("os").name != "nt":
            lines.append("当前不是 Windows：隧道服务、注册表和路由 API 未执行。")
        else:
            self._prepare_script()
            result = self.backend.run(_route_argv(self.paths, "selftest"), timeout=60)
            detail = (result.out or result.err).strip().splitlines()
            lines.append("路由脚本自检: " + (detail[0] if detail else f"退出码 {result.code}"))
        return lines

    def _connect_locked(self, *, enable_scripts: bool) -> None:
        self._require_admin()
        wg = self._require_wg()
        parsed = self._load_imported()
        settings = self.store.load()
        mode = "split" if settings.split_mode else "full"
        if mode == "split" and not self.backend.script_enabled():
            if not enable_scripts:
                raise NeedScriptConsent(
                    "国内直连需要允许 WireGuard 执行路由脚本（DangerousScriptExecution）。"
                )
            self.backend.enable_scripts()
            settings.script_consent = True
            self.store.save(settings)
            if not self.backend.script_enabled():
                raise AppError("注册表 DangerousScriptExecution 未能设为 1。")
        if self.backend.service_state() == "running":
            self._stop()
        self._write_runtime(parsed.config, mode, settings)
        self._run_routes("down")
        try:
            self._start_or_install(wg)
            self._wait("running", _INSTALL_TIMEOUT)
            if mode == "split" and not self.backend.split_routes_installed():
                raise AppError(
                    "隧道起来了，但没有留下国内路由记录。"
                    "WireGuard 在未设置 DangerousScriptExecution 时会静默跳过 PreUp。"
                    "已尝试断开。请允许脚本执行后重试。"
                )
        except Exception as exc:
            if isinstance(exc, AppError):
                log.warning("connect failed: %s", exc)
            else:
                log.exception("connect failed, cleaning up")
            try:
                self._stop()
            except Exception:
                log.exception("stop after failed connect")
            try:
                self._run_routes("down")
            except Exception:
                log.exception("route cleanup after failed connect")
            raise
        settings = self.store.load()
        settings.applied_mode = mode
        self.store.save(settings)
        log.info("connected mode=%s", mode)

    def _build_snapshot(self) -> Snapshot:
        settings = self.store.load()
        try:
            stats = ensure_bundled_copy(
                self.paths.china_v4, self.paths.china_v6, self.paths.list_meta
            )
        except AppError as exc:
            stats = None
            list_label = str(exc)
            ipv4 = ipv6 = 0
        else:
            ipv4, ipv6 = stats.ipv4, stats.ipv6
            list_label = f"{stats.source}（{stats.retrieved}）"
        snap = Snapshot(
            busy=self._busy,
            admin=self.backend.is_admin(),
            wg_path=self.backend.wg_exe(),
            scripts=self.backend.script_enabled(),
            service=self.backend.service_state(),
            split_mode=bool(settings.split_mode),
            ipv6_split=bool(settings.ipv6_split),
            applied_mode=settings.applied_mode or "",
            imported_from=settings.imported_from,
            ipv4_count=ipv4,
            ipv6_count=ipv6,
            list_label=list_label,
            notice=self._notice,
            last_error=self._last_error,
        )
        if self.paths.imported.exists():
            try:
                parsed = parse_conf(read_conf_text(self.paths.imported))
            except AppError as exc:
                snap.last_error = str(exc)
            else:
                view = public_view(parsed.config)
                snap.has_config = True
                snap.endpoint = view["endpoint"]
                snap.addresses = view["addresses"]
                snap.dns = view["dns"]
                snap.public_key = view["public_key"]
                snap.private_key = view["private_key"]
                snap.preshared = view["preshared"]
                snap.peer_count = view["peer_count"]
        if snap.service == "running":
            snap.handshake = self.backend.handshake_text()
        return snap

    def _load_imported(self) -> ParseResult:
        if not self.paths.imported.exists():
            raise AppError("还没有导入 WireGuard 配置。请先在设置里选择 .conf 文件。")
        return parse_conf(read_conf_text(self.paths.imported))

    def _require_admin(self) -> None:
        if not self.backend.is_admin():
            raise AppError("此操作需要管理员权限。请在 UAC 提示中选择“是”，或以管理员身份重新运行。")

    def _require_wg(self) -> str:
        wg = self.backend.wg_exe()
        if not wg:
            raise AppError(
                "未检测到官方 WireGuard for Windows。"
                "请先从 https://www.wireguard.com/install/ 安装，再连接。"
                "本程序使用官方隧道服务，不会自带 WireGuard 驱动。"
            )
        return wg

    def _write_runtime(self, config: Config, mode: str, settings: Settings) -> None:
        self.paths.ensure()
        ensure_bundled_copy(self.paths.china_v4, self.paths.china_v6, self.paths.list_meta)
        v4 = load_cidr_file(self.paths.china_v4, 4)
        v6 = load_cidr_file(self.paths.china_v6, 6) if settings.ipv6_split else []
        if mode == "split" and len(v4) < 500:
            raise AppError("国内 IPv4 列表太短，拒绝连接。请更新 IP 段或恢复内置快照。")
        atomic_write_text(self.paths.runtime_v4, format_route_lines(v4))
        atomic_write_text(self.paths.runtime_v6, format_route_lines(v6))
        hosts = [peer.endpoint_host for peer in config.peers if peer.endpoint_host]
        atomic_write_text(self.paths.endpoints, endpoint_lines(hosts))
        script = self._prepare_script()
        rendered = render_tunnel(
            config,
            mode=mode,
            script_path=str(script) if mode == "split" else None,
        )
        atomic_write_text(self.paths.runtime_conf, rendered.text)
        self.backend.lock_down(self.paths.runtime_conf)
        self._notice = " ".join(rendered.warnings)
        for warning in rendered.warnings:
            log.warning("%s", warning)

    def _prepare_script(self) -> Path:
        template = bundled_file("routes.ps1").read_text(encoding="utf-8")
        replacements = {
            "__WGCN_STATE__": str(self.paths.route_state),
            "__WGCN_LOG__": str(self.paths.route_log),
            "__WGCN_V4__": str(self.paths.runtime_v4),
            "__WGCN_V6__": str(self.paths.runtime_v6),
            "__WGCN_ENDPOINTS__": str(self.paths.endpoints),
        }
        for key, value in replacements.items():
            if "'" in value or "\n" in value:
                raise AppError("数据目录路径含有脚本无法安全引用的字符。")
            template = template.replace(key, value)
        if "__WGCN_" in template:
            raise AppError("路由脚本模板替换不完整。")
        atomic_write_text(self.paths.route_script, template)
        return self.paths.route_script

    def _run_routes(self, action: str) -> None:
        if action not in {"up", "down", "selftest"}:
            raise AppError("未知的路由动作。")
        if not self.paths.route_script.exists():
            if action == "down":
                return
            self._prepare_script()
        result = self.backend.run(_route_argv(self.paths, action), timeout=_ROUTE_TIMEOUT)
        if result.code != 0 and action != "down":
            raise AppError(f"路由脚本失败（{action}，退出码 {result.code}）。{redact_text(result.text)[:500]}")
        if result.code != 0:
            log.warning("route %s exit %s %s", action, result.code, redact_text(result.text)[:300])

    def _start_or_install(self, wg: str) -> None:
        state = self.backend.service_state()
        conf = str(self.paths.runtime_conf)
        if state == "missing":
            result = self.backend.run(
                [wg, "/installtunnelservice", conf],
                timeout=_INSTALL_TIMEOUT,
            )
            if result.code != 0:
                again = self.backend.service_state()
                if again == "missing":
                    raise AppError(
                        "安装 WireGuard 隧道服务失败。"
                        f"{redact_text(result.text)[:600]}"
                    )
            self.backend.run(
                ["sc", "config", SERVICE_NAME, "start=", "demand"],
                timeout=30,
            )
            if self.backend.service_state() != "running":
                started = self.backend.run(["sc", "start", SERVICE_NAME], timeout=_INSTALL_TIMEOUT)
                if started.code not in (0, 1056) and self.backend.service_state() != "running":
                    raise AppError(f"启动隧道服务失败。{redact_text(started.text)[:600]}")
            return
        if state != "running":
            started = self.backend.run(["sc", "start", SERVICE_NAME], timeout=_INSTALL_TIMEOUT)
            if started.code not in (0, 1056):
                raise AppError(f"启动隧道服务失败。{redact_text(started.text)[:600]}")

    def _stop(self) -> None:
        state = self.backend.service_state()
        if state in {"missing", "stopped"}:
            return
        result = self.backend.run(["sc", "stop", SERVICE_NAME], timeout=_STOP_TIMEOUT)
        if result.code not in (0, 1062) and "1062" not in (result.out + result.err):
            log.warning("sc stop exit %s %s", result.code, result.text[:300])
        self._wait("stopped", _STOP_TIMEOUT)

    def _wait(self, want: str, timeout: int) -> None:
        deadline = time.monotonic() + timeout
        last = "unknown"
        while True:
            last = self.backend.service_state()
            if last == want or (want == "stopped" and last in {"stopped", "missing"}):
                return
            if time.monotonic() >= deadline:
                label = "启动" if want == "running" else "停止"
                raise AppError(f"等待隧道{label}超时（当前状态：{last}）。")
            time.sleep(0.4)


def _route_argv(paths: AppPaths, action: str) -> list[str]:
    return [
        POWERSHELL,
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-File",
        str(paths.route_script),
        "-Action",
        action,
    ]


def _fetch(url: str) -> str:
    if not url.lower().startswith(("https://", "http://")):
        raise AppError("IP 列表地址必须是 http 或 https。")
    request = urllib.request.Request(url, headers={"User-Agent": "wg-cn-tray/0.1"})
    with urllib.request.urlopen(request, timeout=60) as response:
        data = response.read(8_000_000)
    return data.decode("utf-8", errors="replace")
