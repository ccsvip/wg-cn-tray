"""System tray and the Simplified Chinese settings window."""

from __future__ import annotations

import logging
import queue
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from PIL import Image, ImageDraw
from pystray import Icon, Menu, MenuItem

from wgcn.controller import Controller, Snapshot
from wgcn.errors import AppError, NeedScriptConsent

log = logging.getLogger(__name__)

CONSENT = (
    "国内直连会在连接时把中国大陆 IP 段的路由指向你的物理网关，断开时删除。\n\n"
    "WireGuard 官方客户端默认不执行配置里的 PreUp / PreDown。需要写入注册表（管理员）：\n"
    "HKLM\\Software\\WireGuard\n"
    "名称 DangerousScriptExecution，类型 DWORD，值 1\n\n"
    "官方文档把这项称为危险选项：脚本以 Local System 运行，权限很高。"
    "本程序生成的脚本只调用 Windows 路由接口，不会上传密钥。\n\n"
    "注意：打开之后，这台电脑上其它 WireGuard 配置里的脚本也会一起执行。\n\n"
    "是否现在写入该注册表项？"
)

_SERVICE_TEXT = {
    "missing": "未连接（隧道服务尚未安装）",
    "stopped": "未连接",
    "running": "已连接",
    "pending": "正在切换",
    "unknown": "状态未知",
}


def _font(size: int = 10, weight: str = "normal") -> tuple[str, int, str]:
    return ("Microsoft YaHei UI", size, weight)


def _icon(color: str) -> Image.Image:
    image = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
    draw = ImageDraw.Draw(image)
    draw.ellipse((2, 2, 62, 62), fill=color)
    draw.polygon([(32, 12), (48, 20), (48, 36), (32, 52), (16, 36), (16, 20)], fill="white")
    draw.rectangle((28, 28, 36, 40), fill=color)
    return image


class TrayApp:
    def __init__(self, controller: Controller) -> None:
        self.controller = controller
        self.queue: queue.Queue = queue.Queue()
        self.worker: threading.Thread | None = None
        self.service = "unknown"
        self.busy = False
        self.split_mode = True
        self.applied = ""
        self._updating = False
        self.icon: Icon | None = None
        self.settings: tk.Toplevel | None = None
        self.vars: dict[str, tk.Variable] = {}

        self.root = tk.Tk()
        self.root.withdraw()
        self.root.title("WG 国内分流")
        self.mode_var = tk.StringVar(master=self.root, value="split")
        self.ipv6_var = tk.BooleanVar(master=self.root, value=True)
        self.error_var = tk.StringVar(master=self.root, value="")
        self.notice_var = tk.StringVar(master=self.root, value="")
        try:
            self.root.tk.call("tk", "scaling", 1.25)
        except tk.TclError:
            pass

    def start(self) -> None:
        image = _icon("#64748b")
        self.icon = Icon(
            "wgcn",
            image,
            "WG 国内分流 — 未连接",
            Menu(
                MenuItem("连接", self._on_connect, enabled=lambda item: not self.busy and self.service != "running"),
                MenuItem("断开", self._on_disconnect, enabled=lambda item: not self.busy and self.service == "running"),
                MenuItem("国内直连分流", self._on_toggle_split, checked=lambda item: self.split_mode),
                Menu.SEPARATOR,
                MenuItem("打开设置", self._on_open_settings, default=True),
                MenuItem("打开日志文件夹", self._on_open_logs),
                Menu.SEPARATOR,
                MenuItem("退出", self._on_quit),
            ),
        )
        threading.Thread(target=self.icon.run, name="wgcn-tray", daemon=True).start()
        self.root.after(200, self._drain)
        self.root.after(400, self._refresh)
        self.root.after(800, self._maybe_show_settings)
        self.root.after(4000, self._schedule_refresh)
        self.root.mainloop()

    def _maybe_show_settings(self) -> None:
        try:
            snap = self.controller.snapshot()
        except Exception:
            log.exception("initial snapshot")
            return
        self._apply_snap(snap)
        if not snap.has_config:
            self._show_settings()

    def _schedule_refresh(self) -> None:
        self._refresh()
        self.root.after(4000, self._schedule_refresh)

    def _drain(self) -> None:
        try:
            while True:
                callback = self.queue.get_nowait()
                callback()
        except queue.Empty:
            pass
        self.root.after(200, self._drain)

    def _refresh(self) -> None:
        if self.worker and self.worker.is_alive():
            self.busy = True
            self._paint()
            return

        def work() -> None:
            try:
                snap = self.controller.snapshot()
            except Exception as exc:
                log.exception("snapshot")
                self.queue.put(lambda message=str(exc): self._set_error(message))
                return
            self.queue.put(lambda current=snap: self._apply_snap(current))

        threading.Thread(target=work, daemon=True).start()

    def _apply_snap(self, snap: Snapshot) -> None:
        self.service = snap.service
        self.busy = snap.busy
        self.split_mode = snap.split_mode
        self.applied = snap.applied_mode
        self._paint()
        if self.settings is not None and self.settings.winfo_exists():
            self._fill_settings(snap)

    def _paint(self) -> None:
        if not self.icon:
            return
        if self.service == "running" and self.applied == "split":
            color = "#0f766e"
            tip = "WG 国内分流 — 已连接（国内直连）"
        elif self.service == "running" and self.applied == "full":
            color = "#1d4ed8"
            tip = "WG 国内分流 — 已连接（全隧道）"
        elif self.service == "running":
            color = "#1d4ed8"
            tip = "WG 国内分流 — 已连接"
        elif self.busy:
            color = "#b45309"
            tip = "WG 国内分流 — 正在处理"
        else:
            color = "#64748b"
            tip = "WG 国内分流 — 未连接"
        self.icon.icon = _icon(color)
        self.icon.title = tip
        try:
            self.icon.update_menu()
        except Exception:
            log.debug("tray menu update skipped", exc_info=True)

    def _on_connect(self, icon: Icon, item: MenuItem) -> None:
        self.queue.put(self._connect_clicked)

    def _on_disconnect(self, icon: Icon, item: MenuItem) -> None:
        self.queue.put(lambda: self._start_worker(self.controller.disconnect))

    def _on_toggle_split(self, icon: Icon, item: MenuItem) -> None:
        self.queue.put(self._toggle_split)

    def _on_open_settings(self, icon: Icon, item: MenuItem) -> None:
        self.queue.put(self._show_settings)

    def _on_open_logs(self, icon: Icon, item: MenuItem) -> None:
        self.queue.put(self._open_logs)

    def _on_quit(self, icon: Icon, item: MenuItem) -> None:
        self.queue.put(self._quit)

    def _toggle_split(self) -> None:
        target = not self.split_mode
        if self.service == "running" and self.applied and ((self.applied == "split") != target):
            if not messagebox.askyesno(
                "切换分流模式",
                "切换模式需要断开并重新连接当前隧道。是否继续？",
                parent=self._dialog_parent(),
            ):
                self._sync_mode_widgets()
                return
            self.controller.set_split_mode(target)
            self.split_mode = target
            enable = self._ask_script_consent()
            if enable is None:
                self.controller.set_split_mode(not target)
                self.split_mode = not target
                self._sync_mode_widgets()
                return

            def reconnect() -> None:
                self.controller.disconnect()
                self.controller.connect(enable_scripts=enable)

            self._start_worker(reconnect)
            return
        self.controller.set_split_mode(target)
        self.split_mode = target
        self._paint()
        self._refresh()

    def _ask_script_consent(self) -> bool | None:
        """Return True/False to pass to connect, or None if the user cancelled."""
        try:
            snap = self.controller.snapshot()
        except AppError as exc:
            messagebox.showerror("无法连接", str(exc), parent=self._dialog_parent())
            return None
        if not snap.split_mode or snap.scripts:
            return False
        if not messagebox.askyesno("允许路由脚本", CONSENT, parent=self._dialog_parent()):
            return None
        self.controller.grant_script_consent()
        return True

    def _connect_clicked(self) -> None:
        try:
            snap = self.controller.snapshot()
        except AppError as exc:
            messagebox.showerror("无法连接", str(exc), parent=self._dialog_parent())
            return
        self._apply_snap(snap)
        if not snap.admin:
            if messagebox.askyesno(
                "需要管理员权限",
                "连接隧道和修改路由需要管理员权限。是否现在弹出 UAC 并重新启动？",
                parent=self._dialog_parent(),
            ):
                try:
                    self.controller.elevate()
                except AppError as exc:
                    messagebox.showerror("提权失败", str(exc), parent=self._dialog_parent())
            return
        if not snap.wg_path:
            messagebox.showerror(
                "未安装 WireGuard",
                "未检测到官方 WireGuard for Windows。\n"
                "请先从 https://www.wireguard.com/install/ 安装后再连接。\n"
                "本程序不会自带 WireGuard 驱动。",
                parent=self._dialog_parent(),
            )
            self._show_settings()
            return
        if not snap.has_config:
            messagebox.showerror("还没有配置", "请先导入 WireGuard 的 .conf 文件。", parent=self._dialog_parent())
            self._show_settings()
            return
        enable = self._ask_script_consent()
        if enable is None:
            return
        self._start_worker(lambda: self.controller.connect(enable_scripts=enable))

    def _start_worker(self, fn) -> None:
        if self.worker and self.worker.is_alive():
            return
        self.busy = True
        self._paint()

        def work() -> None:
            try:
                fn()
                self.queue.put(lambda: self._finish(None))
            except NeedScriptConsent:
                self.queue.put(lambda: self._finish("需要允许 WireGuard 执行路由脚本后再连接。"))
            except AppError as exc:
                text = str(exc)
                self.queue.put(lambda message=text: self._finish(message))
            except Exception as exc:
                log.exception("background task")
                text = str(exc)
                self.queue.put(lambda message=text: self._finish("出现未预期的错误：" + message))

        self.worker = threading.Thread(target=work, name="wgcn-task", daemon=True)
        self.worker.start()

    def _finish(self, error: str | None) -> None:
        self.busy = False
        if error:
            messagebox.showerror("WG 国内分流", error, parent=self._dialog_parent())
        self._refresh()

    def _open_logs(self) -> None:
        try:
            self.controller.backend.open_folder(self.controller.paths.logs)
        except AppError as exc:
            messagebox.showerror("无法打开日志", str(exc), parent=self._dialog_parent())

    def _quit(self) -> None:
        if self.icon:
            try:
                self.icon.stop()
            except Exception:
                log.debug("icon stop", exc_info=True)
        self.root.destroy()

    def _dialog_parent(self) -> tk.Misc:
        if self.settings is not None and self.settings.winfo_exists():
            return self.settings
        return self.root

    def _show_settings(self) -> None:
        if self.settings is not None and self.settings.winfo_exists():
            self.settings.deiconify()
            self.settings.lift()
            self._refresh()
            return
        win = tk.Toplevel(self.root)
        self.settings = win
        win.title("WG 国内分流")
        win.geometry("560x760")
        win.minsize(480, 640)
        win.configure(bg="#f4f7f6")
        style = ttk.Style(win)
        try:
            style.theme_use("vista")
        except tk.TclError:
            style.theme_use("clam")
        style.configure("TLabel", font=_font(10), background="#f4f7f6")
        style.configure("Title.TLabel", font=_font(16, "bold"), background="#f4f7f6", foreground="#134e4a")
        style.configure("Hint.TLabel", font=_font(9), background="#f4f7f6", foreground="#3f4f4c")
        style.configure("Error.TLabel", font=_font(9), background="#f4f7f6", foreground="#b91c1c")
        style.configure("TFrame", background="#f4f7f6")
        style.configure("TButton", font=_font(10))
        style.configure("TRadiobutton", font=_font(10), background="#f4f7f6")
        style.configure("TCheckbutton", font=_font(10), background="#f4f7f6")

        frame = ttk.Frame(win, padding=16)
        frame.pack(fill="both", expand=True)
        ttk.Label(frame, text="WireGuard 国内直连", style="Title.TLabel").grid(row=0, column=0, columnspan=2, sticky="w")
        ttk.Label(
            frame,
            text="使用官方 WireGuard 隧道服务。密钥只保存在本机。",
            style="Hint.TLabel",
        ).grid(row=1, column=0, columnspan=2, sticky="w", pady=(2, 10))

        labels = [
            ("status", "状态"),
            ("wg", "WireGuard"),
            ("scripts", "路由脚本"),
            ("source", "配置来源"),
            ("endpoint", "端点"),
            ("address", "本机地址"),
            ("dns", "DNS"),
            ("public", "对端公钥"),
            ("private", "私钥"),
            ("psk", "预共享密钥"),
            ("lists", "国内 IP 段"),
            ("handshake", "握手"),
        ]
        self.vars = {key: tk.StringVar(value="—") for key, _title in labels}
        for index, (key, title) in enumerate(labels, start=2):
            ttk.Label(frame, text=title).grid(row=index, column=0, sticky="nw", pady=2, padx=(0, 8))
            wrap = 360 if key in {"public", "source", "lists", "wg"} else 380
            ttk.Label(frame, textvariable=self.vars[key], wraplength=wrap, justify="left").grid(
                row=index, column=1, sticky="w", pady=2
            )

        mode_row = 2 + len(labels)
        ttk.Label(frame, text="模式").grid(row=mode_row, column=0, sticky="nw", pady=(8, 2))
        mode_box = ttk.Frame(frame)
        mode_box.grid(row=mode_row, column=1, sticky="w", pady=(8, 2))
        ttk.Radiobutton(
            mode_box,
            text="国内直连分流",
            value="split",
            variable=self.mode_var,
            command=self._mode_changed,
        ).pack(anchor="w")
        ttk.Radiobutton(
            mode_box,
            text="全隧道",
            value="full",
            variable=self.mode_var,
            command=self._mode_changed,
        ).pack(anchor="w")
        ttk.Label(
            frame,
            text="分流时国外流量走隧道，国内 IP 走物理网关。为避开官方 kill-switch，AllowedIPs 会写成 /1 + /1，而不是字面 0.0.0.0/0。",
            style="Hint.TLabel",
            wraplength=500,
        ).grid(row=mode_row + 1, column=0, columnspan=2, sticky="w", pady=(4, 4))

        ttk.Checkbutton(
            frame,
            text="同时分流 IPv6（国内 IPv6 直连）",
            variable=self.ipv6_var,
            command=self._ipv6_changed,
        ).grid(row=mode_row + 2, column=0, columnspan=2, sticky="w")

        buttons = ttk.Frame(frame)
        buttons.grid(row=mode_row + 3, column=0, columnspan=2, sticky="ew", pady=(12, 4))
        ttk.Button(buttons, text="导入配置…", command=self._import).pack(side="left", padx=(0, 6))
        ttk.Button(buttons, text="连接", command=self._connect_clicked).pack(side="left", padx=(0, 6))
        ttk.Button(buttons, text="断开", command=lambda: self._start_worker(self.controller.disconnect)).pack(side="left", padx=(0, 6))
        ttk.Button(buttons, text="更新 IP 段", command=self._refresh_lists).pack(side="left")

        extra = ttk.Frame(frame)
        extra.grid(row=mode_row + 4, column=0, columnspan=2, sticky="ew", pady=(6, 4))
        ttk.Button(extra, text="打开日志文件夹", command=self._open_logs).pack(side="left", padx=(0, 6))
        ttk.Button(extra, text="清理残留路由", command=self._cleanup).pack(side="left", padx=(0, 6))
        ttk.Button(extra, text="移除隧道服务", command=self._uninstall).pack(side="left")

        ttk.Label(frame, textvariable=self.error_var, style="Error.TLabel", wraplength=520, justify="left").grid(
            row=mode_row + 5, column=0, columnspan=2, sticky="w", pady=(8, 0)
        )
        ttk.Label(frame, textvariable=self.notice_var, style="Hint.TLabel", wraplength=520, justify="left").grid(
            row=mode_row + 6, column=0, columnspan=2, sticky="w", pady=(4, 0)
        )
        frame.columnconfigure(1, weight=1)
        win.protocol("WM_DELETE_WINDOW", win.withdraw)
        self._refresh()

    def _fill_settings(self, snap: Snapshot) -> None:
        if not self.vars:
            return
        status = _SERVICE_TEXT.get(snap.service, snap.service)
        if snap.service == "running" and snap.applied_mode == "split":
            status = "已连接 · 国内直连"
        elif snap.service == "running" and snap.applied_mode == "full":
            status = "已连接 · 全隧道"
        if snap.busy:
            status += "（处理中）"
        self.vars["status"].set(status)
        self.vars["wg"].set(snap.wg_path or "未安装。请先安装官方 WireGuard for Windows。")
        self.vars["scripts"].set("已允许 DangerousScriptExecution" if snap.scripts else "未允许（仅国内直连需要）")
        self.vars["source"].set(snap.imported_from or ("已导入" if snap.has_config else "尚未导入"))
        self.vars["endpoint"].set(snap.endpoint)
        self.vars["address"].set(snap.addresses)
        self.vars["dns"].set(snap.dns)
        self.vars["public"].set(snap.public_key)
        self.vars["private"].set(snap.private_key if snap.has_config else "—")
        self.vars["psk"].set(snap.preshared if snap.has_config else "—")
        self.vars["lists"].set(f"IPv4 {snap.ipv4_count} 条，IPv6 {snap.ipv6_count} 条。{snap.list_label}")
        self.vars["handshake"].set(snap.handshake or "—")
        self._updating = True
        try:
            self.mode_var.set("split" if snap.split_mode else "full")
            self.ipv6_var.set(snap.ipv6_split)
        finally:
            self._updating = False
        self.error_var.set(snap.last_error)
        self.notice_var.set(snap.notice)

    def _sync_mode_widgets(self) -> None:
        self._updating = True
        try:
            self.mode_var.set("split" if self.split_mode else "full")
        finally:
            self._updating = False

    def _mode_changed(self) -> None:
        if self._updating:
            return
        desired = self.mode_var.get() == "split"
        if desired == self.split_mode:
            return
        self._toggle_split()

    def _ipv6_changed(self) -> None:
        if self._updating:
            return
        self.controller.set_ipv6_split(bool(self.ipv6_var.get()))

    def _import(self) -> None:
        selected = filedialog.askopenfilename(
            parent=self.settings or self.root,
            title="选择 WireGuard 配置",
            filetypes=[("WireGuard 配置", "*.conf"), ("所有文件", "*.*")],
        )
        if not selected:
            return
        try:
            warnings = self.controller.import_conf(Path(selected))
        except AppError as exc:
            messagebox.showerror("无法导入", str(exc), parent=self._dialog_parent())
            return
        self._refresh()
        if warnings:
            messagebox.showwarning("导入提示", "\n".join(warnings), parent=self._dialog_parent())

    def _refresh_lists(self) -> None:
        def task() -> None:
            message = self.controller.refresh_lists()
            self.queue.put(
                lambda text=message: messagebox.showinfo("IP 段已更新", text, parent=self._dialog_parent())
            )

        self._start_worker(task)

    def _cleanup(self) -> None:
        self._start_worker(self.controller.cleanup_routes)

    def _uninstall(self) -> None:
        if not messagebox.askyesno(
            "移除隧道服务",
            "将停止并卸载本程序安装的 WireGuard 隧道服务 wgcn，并尝试删除国内路由。是否继续？",
            parent=self._dialog_parent(),
        ):
            return
        self._start_worker(self.controller.uninstall_service)

    def _set_error(self, message: str) -> None:
        if self.vars.get("status"):
            self.error_var.set(message)


def run_app(controller: Controller) -> None:
    TrayApp(controller).start()
