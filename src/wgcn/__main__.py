"""Entry point: tray UI, plus doctor / route / uninstall commands."""

from __future__ import annotations

import argparse
import os
import sys

from wgcn import __version__
from wgcn.controller import Controller
from wgcn.errors import AppError
from wgcn.paths import data_root
from wgcn.redact import setup_logging


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="wg-cn-tray",
        description="Windows 托盘：WireGuard 国内直连分流",
    )
    parser.add_argument("--version", action="version", version=f"wg-cn-tray {__version__}")
    sub = parser.add_subparsers(dest="cmd")
    sub.add_parser("doctor", help="检查 WireGuard、注册表、路由脚本")
    routes = sub.add_parser("routes", help="手动执行路由脚本（Windows）")
    routes.add_argument("action", choices=["up", "down", "selftest"])
    sub.add_parser("uninstall-service", help="停止并卸载 wgcn 隧道服务")
    args = parser.parse_args(argv)

    root = data_root()
    root.mkdir(parents=True, exist_ok=True)
    setup_logging(root / "logs" / "app.log")
    controller = Controller(root)

    try:
        if args.cmd == "doctor":
            print("\n".join(controller.doctor_lines()))
            return 0
        if args.cmd == "routes":
            if os.name != "nt":
                print("路由脚本只能在 Windows 上执行。当前环境只验证了脚本生成。")
                return 2
            controller.run_route_action(args.action)
            print(f"路由脚本 {args.action} 已执行。")
            return 0
        if args.cmd == "uninstall-service":
            controller.uninstall_service()
            print("隧道服务已移除。")
            return 0
    except AppError as exc:
        print(str(exc), file=sys.stderr)
        return 1

    if os.name != "nt":
        print("wg-cn-tray 的托盘界面和隧道服务只能在 Windows 上运行。")
        print("在这台机器上可以运行：python -m pytest")
        print("以及：python -m wgcn doctor")
        return 2

    from wgcn.ui import run_app

    run_app(controller)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
