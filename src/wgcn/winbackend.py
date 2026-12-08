"""Windows-only WireGuard service, registry, and process helpers.

These calls are not exercised on the Linux build VM. The command shape and
registry access flags are covered by unit tests; a real connect still has to
be confirmed on Windows.
"""

from __future__ import annotations

import ctypes
import os
import subprocess
import sys
from pathlib import Path

from wgcn.backend import Completed, HostBackend
from wgcn.errors import AppError
from wgcn.paths import SERVICE_NAME, TUNNEL_NAME, AppPaths
from wgcn.redact import redact_text
from wgcn.scparse import parse_sc_query

# 32-bit Python on 64-bit Windows would otherwise write Wow6432Node and
# WireGuard (64-bit) would not see DangerousScriptExecution.
KEY_WOW64_64KEY = 0x0100
_KEY_READ = 0x20019
_KEY_SET_VALUE = 0x0002
_CREATE_NO_WINDOW = 0x08000000
_REG_PATH = r"Software\WireGuard"
_REG_VALUE = "DangerousScriptExecution"


def decode_output(data: bytes) -> str:
    if not data:
        return ""
    if data.startswith(b"\xef\xbb\xbf"):
        return data.decode("utf-8-sig", errors="replace")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("gbk", errors="replace")


def wireguard_candidates() -> list[Path]:
    roots = [
        os.environ.get("ProgramW6432"),
        os.environ.get("ProgramFiles"),
        r"C:\Program Files",
    ]
    found: list[Path] = []
    seen: set[str] = set()
    for root in roots:
        if not root:
            continue
        path = Path(root) / "WireGuard" / "wireguard.exe"
        key = str(path).lower()
        if key not in seen:
            seen.add(key)
            found.append(path)
    return found


class WindowsBackend(HostBackend):
    def __init__(self, paths: AppPaths) -> None:
        super().__init__(paths)
        self._wg: str | None = None

    def is_admin(self) -> bool:
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False

    def wg_exe(self) -> str | None:
        if self._wg and Path(self._wg).exists():
            return self._wg
        for candidate in wireguard_candidates():
            if candidate.exists():
                self._wg = str(candidate)
                return self._wg
        located = self._from_uninstall()
        if located:
            self._wg = located
        return self._wg

    def _from_uninstall(self) -> str | None:
        import winreg

        roots = [
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
        ]
        try:
            access = _KEY_READ | KEY_WOW64_64KEY
        except Exception:
            return None
        for path in roots:
            try:
                root = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path, 0, access)
            except OSError:
                continue
            try:
                count = winreg.QueryInfoKey(root)[0]
                for index in range(count):
                    try:
                        name = winreg.EnumKey(root, index)
                        with winreg.OpenKey(root, name) as sub:
                            display, _ = winreg.QueryValueEx(sub, "DisplayName")
                    except OSError:
                        continue
                    if "wireguard" not in str(display).lower():
                        continue
                    for value_name in ("InstallLocation", "DisplayIcon"):
                        try:
                            raw, _ = winreg.QueryValueEx(sub, value_name)
                        except OSError:
                            continue
                        text = str(raw).strip().strip('"')
                        if value_name == "DisplayIcon":
                            text = text.split(",")[0].strip('"')
                            candidate = Path(text)
                        else:
                            candidate = Path(text) / "wireguard.exe"
                        if candidate.name.lower() != "wireguard.exe":
                            candidate = candidate / "wireguard.exe" if candidate.is_dir() else candidate
                        if candidate.is_file():
                            return str(candidate)
            finally:
                root.Close()
        return None

    def script_enabled(self) -> bool:
        import winreg

        try:
            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                _REG_PATH,
                0,
                _KEY_READ | KEY_WOW64_64KEY,
            ) as key:
                value, kind = winreg.QueryValueEx(key, _REG_VALUE)
        except OSError:
            return False
        if kind != winreg.REG_DWORD:
            return False
        return int(value) == 1

    def enable_scripts(self) -> None:
        import winreg

        try:
            key = winreg.CreateKeyEx(
                winreg.HKEY_LOCAL_MACHINE,
                _REG_PATH,
                0,
                _KEY_SET_VALUE | KEY_WOW64_64KEY,
            )
        except OSError as exc:
            raise AppError(
                "无法写入 HKLM\\Software\\WireGuard。"
                "请用管理员权限运行，或手动执行："
                "reg add HKLM\\Software\\WireGuard /v DangerousScriptExecution /t REG_DWORD /d 1 /f"
            ) from exc
        try:
            winreg.SetValueEx(key, _REG_VALUE, 0, winreg.REG_DWORD, 1)
        finally:
            key.Close()
        if not self.script_enabled():
            raise AppError("注册表已写入，但读回不是 1。若你在用 32 位 Python，请改用 64 位。")

    def service_state(self) -> str:
        result = self.run(["sc", "query", SERVICE_NAME], timeout=20)
        return parse_sc_query(result.code, result.out + "\n" + result.err)

    def run(self, argv: list[str], timeout: int) -> Completed:
        try:
            completed = subprocess.run(
                argv,
                capture_output=True,
                timeout=timeout,
                creationflags=_CREATE_NO_WINDOW,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            out = decode_output(exc.stdout or b"")
            err = decode_output(exc.stderr or b"")
            return Completed(124, redact_text(out), redact_text(err or "timeout"), list(argv))
        except OSError as exc:
            return Completed(127, "", redact_text(str(exc)), list(argv))
        return Completed(
            completed.returncode,
            redact_text(decode_output(completed.stdout)),
            redact_text(decode_output(completed.stderr)),
            list(argv),
        )

    def lock_down(self, path: Path) -> None:
        if not path.exists():
            return
        result = subprocess.run(
            [
                "icacls",
                str(path),
                "/inheritance:r",
                "/grant:r",
                "*S-1-5-18:F",
                "*S-1-5-32-544:F",
            ],
            capture_output=True,
            creationflags=_CREATE_NO_WINDOW,
            check=False,
        )
        if result.returncode != 0:
            detail = decode_output(result.stdout + result.stderr)[:400]
            raise AppError(f"无法收紧配置文件权限，已中止以免私钥对普通用户可读。{detail}")

    def open_folder(self, path: Path) -> None:
        path.mkdir(parents=True, exist_ok=True)
        os.startfile(path)  # type: ignore[attr-defined]

    def elevate_and_exit(self) -> None:
        if getattr(sys, "frozen", False):
            executable = sys.executable
            params = subprocess.list2cmdline(sys.argv[1:])
        else:
            executable = sys.executable
            params = subprocess.list2cmdline(["-m", "wgcn", *sys.argv[1:]])
        rc = int(ctypes.windll.shell32.ShellExecuteW(None, "runas", executable, params, None, 1))
        if rc <= 32:
            raise AppError("没有获得管理员权限（UAC 被拒绝或失败）。")
        # Leave this process immediately so the elevated copy can take the tray.
        os._exit(0)

    def handshake_text(self) -> str:
        wg = self.wg_exe()
        if not wg:
            return ""
        tool = Path(wg).with_name("wg.exe")
        if not tool.exists():
            return ""
        result = self.run([str(tool), "show", TUNNEL_NAME], timeout=15)
        if result.code != 0:
            return ""
        for line in (result.out + "\n" + result.err).splitlines():
            if "latest handshake" in line.lower():
                _, _, tail = line.partition(":")
                return "最近握手：" + tail.strip()
        if "interface:" in result.out.lower() or "peer:" in result.out.lower():
            return "服务已运行，尚未握手"
        return ""
