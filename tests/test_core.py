import json
from pathlib import Path

import pytest

from wgcn.confparse import parse_conf, public_view, read_conf_text, split_endpoint_host
from wgcn.errors import AppError
from wgcn.paths import POWERSHELL
from wgcn.redact import redact_text
from wgcn.routes import dword_to_ipv4, ipv4_to_dword, prefix_mask_dword
from wgcn.scparse import parse_sc_query
from wgcn.tunnelconf import hook_command, render_tunnel, rewrite_allowed_ips

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests" / "fixtures" / "sample.conf"
PLACEHOLDER_KEYS = {
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
    "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
    "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=",
}


def _sample():
    return parse_conf(FIXTURE.read_text(encoding="utf-8")).config


def _allowed(text: str) -> list[str]:
    return [line.split("=", 1)[1].strip() for line in text.splitlines() if line.startswith("AllowedIPs")]


def test_parse_sample_and_mask_secrets():
    parsed = parse_conf(read_conf_text(FIXTURE))
    view = public_view(parsed.config)
    assert view["endpoint"] == "203.0.113.10:51820"
    assert view["addresses"] == "10.7.0.3/24"
    assert view["dns"] == "1.1.1.1, 1.0.0.1"
    assert view["private_key"] == "已隐藏"
    assert view["preshared"] == "已隐藏"
    assert "AAAA" not in "".join(view.values())
    assert parsed.config.interface.mtu == "1420"
    assert parsed.config.peers[0].keepalive == "25"
    assert parsed.config.peers[0].endpoint_host == "203.0.113.10"


def test_parse_rejects_bad_key_without_echoing_it():
    text = FIXTURE.read_text(encoding="utf-8").replace(
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        "not-a-real-key",
    )
    with pytest.raises(AppError) as caught:
        parse_conf(text)
    assert "not-a-real-key" not in str(caught.value)


def test_parse_requires_peer_and_single_interface():
    with pytest.raises(AppError, match="PrivateKey"):
        parse_conf("[Interface]\nAddress = 10.0.0.2/32\n")
    doubled = FIXTURE.read_text(encoding="utf-8") + "\n[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nAddress = 10.0.0.3/32\n"
    with pytest.raises(AppError, match="多个"):
        parse_conf(doubled)


def test_unknown_field_and_user_hook_warn():
    text = FIXTURE.read_text(encoding="utf-8").replace(
        "MTU = 1420\n",
        "MTU = 1420\nJc = 4\nPreUp = C:\\keep.bat\n",
    )
    parsed = parse_conf(text)
    assert any("Jc" in item for item in parsed.warnings)
    assert any("PreUp" in item for item in parsed.warnings)
    assert parsed.config.interface.pre_up == "C:\\keep.bat"


def test_ipv6_endpoint_host():
    assert split_endpoint_host("[2001:db8::10]:51820") == "2001:db8::10"
    with pytest.raises(AppError):
        split_endpoint_host("2001:db8::10:51820")


def test_split_rewrites_default_routes_only():
    rewritten, v4, v6 = rewrite_allowed_ips(["10.1.0.0/16", "0.0.0.0/0", "::/0"])
    assert v4 and v6
    assert "0.0.0.0/0" not in rewritten
    assert "::/0" not in rewritten
    assert rewritten[:4] == ["0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"]
    assert "10.1.0.0/16" in rewritten
    kept, had_v4, _had_v6 = rewrite_allowed_ips(["0.0.0.0/1", "128.0.0.0/1"])
    assert had_v4 is False
    assert kept == ["0.0.0.0/1", "128.0.0.0/1"]


def test_render_split_and_full():
    config = _sample()
    script = r"C:\ProgramData\WGChinaSplit\runtime\routes.ps1"
    split = render_tunnel(config, mode="split", script_path=script)
    allowed = _allowed(split.text)
    assert allowed
    for line in allowed:
        assert "0.0.0.0/0" not in line
        assert "::/0" not in line
        assert "0.0.0.0/1" in line
        assert "128.0.0.0/1" in line
        assert "::/1" in line
        assert "8000::/1" in line
    assert "PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" in split.text
    assert "PresharedKey = AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=" in split.text
    assert "Endpoint = 203.0.113.10:51820" in split.text
    assert "DNS = 1.1.1.1, 1.0.0.1" in split.text
    assert "MTU = 1420" in split.text
    assert f"-File {script} -Action up" in split.text
    assert "-Action down" in split.text
    assert "Table = off" not in split.text
    assert POWERSHELL in split.text

    full = render_tunnel(config, mode="full")
    assert "0.0.0.0/0" in _allowed(full.text)[0]
    assert "::/0" in _allowed(full.text)[0]
    assert "PreUp" not in full.text
    assert "PostDown" not in full.text


def test_split_chains_user_hook_and_drops_table_off():
    text = FIXTURE.read_text(encoding="utf-8").replace(
        "MTU = 1420\n",
        "MTU = 1420\nTable = off\nPreUp = C:\\user-up.bat\nPreDown = C:\\user-down.bat\n",
    )
    config = parse_conf(text).config
    rendered = render_tunnel(config, mode="split", script_path=r"C:\ProgramData\WGChinaSplit\runtime\routes.ps1")
    pre = next(line for line in rendered.text.splitlines() if line.startswith("PreUp"))
    down = next(line for line in rendered.text.splitlines() if line.startswith("PreDown"))
    assert pre.index("-Action up") < pre.index("user-up.bat")
    assert down.index("user-down.bat") < down.index("-Action down")
    assert any("Table = off" in item for item in rendered.warnings)
    assert "\nTable " not in rendered.text


def test_hook_quotes_paths_with_spaces():
    command = hook_command(r"C:\Program Files\WGChinaSplit\routes.ps1", "up")
    assert '"C:\\Program Files\\WGChinaSplit\\routes.ps1"' in command


def test_redact_conf():
    raw = FIXTURE.read_text(encoding="utf-8")
    hidden = redact_text(raw)
    assert "PrivateKey = <redacted>" in hidden
    assert "PresharedKey = <redacted>" in hidden
    assert "AAAAAAAA" not in hidden
    assert "203.0.113.10:51820" in hidden


def test_route_dwords_match_inet_addr_layout():
    assert ipv4_to_dword("1.2.3.4") == 0x04030201
    assert dword_to_ipv4(0x04030201) == "1.2.3.4"
    assert prefix_mask_dword(24) == 0x00FFFFFF
    assert prefix_mask_dword(32) == 0xFFFFFFFF


def test_sc_query_parser_ignores_type_line():
    sample = """
SERVICE_NAME: WireGuardTunnel$wgcn
        TYPE               : 10  WIN32_OWN_PROCESS
        STATE              : 4  RUNNING
        WIN32_EXIT_CODE    : 0  (0x0)
"""
    assert parse_sc_query(0, sample) == "running"
    assert parse_sc_query(0, "        状态              : 1  STOPPED\n") == "stopped"
    assert parse_sc_query(1060, "[SC] OpenService FAILED 1060:\n") == "missing"
    assert parse_sc_query(0, "TYPE               : 10  WIN32_OWN_PROCESS\n") == "unknown"


def test_no_real_secrets_or_user_endpoint_in_repo():
    import re

    key_re = re.compile(r"[A-Za-z0-9+/]{43}=")
    found: list[str] = []
    for path in ROOT.rglob("*"):
        if not path.is_file():
            continue
        if any(part in {".git", ".venv", "__pycache__", ".pytest_cache", "dist", "build"} for part in path.parts):
            continue
        if path.suffix.lower() in {".png", ".ico", ".exe", ".dll"}:
            continue
        text = path.read_text(encoding="utf-8", errors="ignore")
        assert ("154.201.77." + "98") not in text
        for match in key_re.findall(text):
            if match not in PLACEHOLDER_KEYS:
                found.append(f"{path}: {match}")
    assert found == []


def test_settings_roundtrip_has_no_key(tmp_path: Path):
    from wgcn.paths import AppPaths
    from wgcn.store import Settings, Store

    store = Store(AppPaths(tmp_path))
    settings = Settings(split_mode=False, imported_from=r"C:\Users\me\client.conf", script_consent=True)
    store.save(settings)
    loaded = store.load()
    assert loaded.split_mode is False
    assert loaded.script_consent is True
    raw = (tmp_path / "settings.json").read_text(encoding="utf-8")
    assert "PrivateKey" not in raw
    assert json.loads(raw)["imported_from"].endswith("client.conf")
