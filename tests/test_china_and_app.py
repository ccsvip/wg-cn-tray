from pathlib import Path

import pytest

from wgcn.backend import Completed
from wgcn.china import accept_refresh, bundled_file, load_cidr_file, parse_cidr_text
from wgcn.controller import Controller
from wgcn.errors import AppError, NeedScriptConsent
from wgcn.paths import SERVICE_NAME, AppPaths
from wgcn.winbackend import KEY_WOW64_64KEY, wireguard_candidates

FIXTURE = Path(__file__).resolve().parents[1] / "tests" / "fixtures" / "sample.conf"


def test_bundled_lists_are_global_and_practical():
    v4 = load_cidr_file(bundled_file("china_ipv4.txt"), 4)
    v6 = load_cidr_file(bundled_file("china_ipv6.txt"), 6)
    assert len(v4) >= 1000
    assert len(v6) >= 200
    assert all("/" in item for item in v4 + v6)
    text = bundled_file("routes.ps1").read_text(encoding="utf-8")
    for token in (
        "__WGCN_STATE__",
        "__WGCN_V4__",
        "__WGCN_V6__",
        "__WGCN_ENDPOINTS__",
        "CreateIpForwardEntry2",
        "DeleteIpForwardEntry2",
        "InitializeIpForwardEntry",
        "GetIpForwardTable",
        "5010",
        "1168",
        "WireGuard",
    ):
        assert token in text


def test_parse_cidr_filters_bogons_and_collapses():
    text = "\n".join(
        [
            "# comment",
            "1.0.0.0/24",
            "1.0.1.0/24",
            "10.0.0.0/8",
            "192.168.0.0/16",
            "0.0.0.0/0",
            "not-a-cidr",
            "2001:db8::/32",
        ]
    )
    v4 = parse_cidr_text(text, 4)
    assert v4 == ["1.0.0.0/23"]
    with pytest.raises(AppError):
        accept_refresh("1.2.3.0/24\n", None, v4_path=Path("x"), v6_path=Path("y"), meta_path=Path("z"), source="t", retrieved="t")


def test_registry_view_is_64bit_and_wg_path_is_official():
    assert KEY_WOW64_64KEY == 0x0100
    assert any(path.name.lower() == "wireguard.exe" and path.parent.name == "WireGuard" for path in wireguard_candidates())


class FakeBackend:
    def __init__(self, paths: AppPaths) -> None:
        self.paths = paths
        self.calls: list[list[str]] = []
        self.admin = True
        self.wg: str | None = r"C:\Program Files\WireGuard\wireguard.exe"
        self.scripts = True
        self.state = "missing"
        self.routes_ok = True

    def is_admin(self) -> bool:
        return self.admin

    def wg_exe(self) -> str | None:
        return self.wg

    def script_enabled(self) -> bool:
        return self.scripts

    def enable_scripts(self) -> None:
        self.scripts = True
        self.calls.append(["reg", "DangerousScriptExecution", "1"])

    def service_state(self) -> str:
        return self.state

    def run(self, argv: list[str], timeout: int) -> Completed:
        self.calls.append(list(argv))
        if any("installtunnelservice" in part for part in argv):
            self.state = "running"
            return Completed(0, "", "", list(argv))
        if argv[:2] == ["sc", "start"]:
            self.state = "running"
            return Completed(0, "", "", list(argv))
        if argv[:2] == ["sc", "stop"]:
            self.state = "stopped"
            return Completed(0, "", "", list(argv))
        if argv[:2] == ["sc", "config"]:
            return Completed(0, "", "", list(argv))
        if "/uninstalltunnelservice" in " ".join(argv):
            self.state = "missing"
            return Completed(0, "", "", list(argv))
        return Completed(0, "", "", list(argv))

    def lock_down(self, path: Path) -> None:
        if path.exists():
            path.chmod(0o600)

    def split_routes_installed(self) -> bool:
        if not self.routes_ok or self.state != "running":
            return False
        if not self.paths.runtime_conf.exists():
            return False
        return "PreUp" in self.paths.runtime_conf.read_text(encoding="utf-8")

    def open_folder(self, path: Path) -> None:
        path.mkdir(parents=True, exist_ok=True)

    def elevate_and_exit(self) -> None:
        raise AssertionError("elevate should not run in unit tests")

    def handshake_text(self) -> str:
        return "最近握手：1 second ago" if self.state == "running" else ""


def _controller(tmp_path: Path, **kwargs) -> tuple[Controller, FakeBackend]:
    paths = AppPaths(tmp_path)
    backend = FakeBackend(paths)
    for key, value in kwargs.items():
        setattr(backend, key, value)
    return Controller(tmp_path, backend), backend


def _joined(backend: FakeBackend) -> str:
    return "\n".join(" ".join(call) for call in backend.calls)


def test_split_connect_installs_service_and_rewrites_conf(tmp_path: Path):
    controller, backend = _controller(tmp_path)
    warnings = controller.import_conf(FIXTURE)
    assert warnings == []
    snap = controller.snapshot()
    assert snap.has_config
    assert snap.private_key == "已隐藏"
    assert "AAAA" not in snap.public_key
    assert snap.endpoint == "203.0.113.10:51820"
    controller.connect()
    text = (tmp_path / "runtime" / "wgcn.conf").read_text(encoding="utf-8")
    assert "0.0.0.0/1" in text
    assert "PreUp = " in text
    assert "-Action up" in text
    allowed = [line for line in text.splitlines() if line.startswith("AllowedIPs")]
    assert allowed and "0.0.0.0/0" not in allowed[0] and "::/0" not in allowed[0]
    script = (tmp_path / "runtime" / "routes.ps1").read_text(encoding="utf-8")
    assert "__WGCN_" not in script
    assert str(tmp_path) in script or "route-state.txt" in script
    joined = _joined(backend)
    assert "installtunnelservice" in joined
    assert SERVICE_NAME in joined
    assert "start=" in joined and "demand" in joined
    assert backend.state == "running"
    assert controller.store.load().applied_mode == "split"
    assert (tmp_path / "runtime" / "ipv4.txt").read_text(encoding="utf-8").count("\n") > 100
    endpoints = (tmp_path / "runtime" / "endpoints.txt").read_text(encoding="utf-8")
    assert "203.0.113.10" in endpoints
    mode = (tmp_path / "imported.conf").stat().st_mode & 0o777
    assert mode == 0o600


def test_split_requires_consent_and_wireguard(tmp_path: Path):
    controller, backend = _controller(tmp_path, scripts=False)
    controller.import_conf(FIXTURE)
    with pytest.raises(NeedScriptConsent):
        controller.connect()
    assert "installtunnelservice" not in _joined(backend)

    controller.connect(enable_scripts=True)
    assert ["reg", "DangerousScriptExecution", "1"] in backend.calls
    assert backend.state == "running"

    bare, bare_backend = _controller(tmp_path / "other", wg=None)
    bare.import_conf(FIXTURE)
    with pytest.raises(AppError, match="WireGuard"):
        bare.connect()
    assert bare_backend.calls == []


def test_not_admin_and_missing_config(tmp_path: Path):
    controller, backend = _controller(tmp_path, admin=False)
    with pytest.raises(AppError, match="管理员"):
        controller.connect()
    assert backend.calls == []
    admin, _backend = _controller(tmp_path / "empty")
    with pytest.raises(AppError, match="导入"):
        admin.connect()


def test_full_tunnel_keeps_default_route(tmp_path: Path):
    controller, backend = _controller(tmp_path, scripts=False)
    controller.import_conf(FIXTURE)
    controller.set_split_mode(False)
    controller.connect()
    text = (tmp_path / "runtime" / "wgcn.conf").read_text(encoding="utf-8")
    assert "AllowedIPs = 0.0.0.0/0, ::/0" in text
    assert "PreUp" not in text
    assert controller.store.load().applied_mode == "full"
    controller.disconnect()
    assert backend.state == "stopped"
    assert controller.store.load().applied_mode == ""
    assert any(call[:2] == ["sc", "stop"] for call in backend.calls)


def test_failed_route_install_rolls_back(tmp_path: Path):
    controller, backend = _controller(tmp_path, routes_ok=False)
    controller.import_conf(FIXTURE)
    with pytest.raises(AppError, match="路由"):
        controller.connect()
    assert backend.state == "stopped"
    assert any(call[:2] == ["sc", "stop"] for call in backend.calls)


def test_existing_service_is_started_not_reinstalled(tmp_path: Path):
    controller, backend = _controller(tmp_path, state="stopped")
    controller.import_conf(FIXTURE)
    controller.connect()
    joined = _joined(backend)
    assert "installtunnelservice" not in joined
    assert any(call[:2] == ["sc", "start"] for call in backend.calls)


def test_refresh_rejects_html(tmp_path: Path):
    controller, _backend = _controller(tmp_path)
    with pytest.raises(AppError):
        accept_refresh(
            "<html>nope</html>",
            None,
            v4_path=tmp_path / "a.txt",
            v6_path=tmp_path / "b.txt",
            meta_path=tmp_path / "m.json",
            source="unit",
            retrieved="2026-12-08",
        )


def test_cli_doctor_and_guard_on_non_windows(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]):
    monkeypatch.setenv("WGCN_DATA_DIR", str(tmp_path))
    from wgcn.__main__ import main

    assert main(["doctor"]) == 0
    doctor = capsys.readouterr().out
    assert "WireGuard" in doctor
    assert "IPv4" in doctor
    assert main(["routes", "down"]) == 2
    assert main([]) == 2
