# WG 国内分流

Windows 托盘小工具。导入一份 WireGuard 客户端配置后，可以一键连接 / 断开，并在 **国内直连分流** 和 **全隧道** 之间切换。

它不自带 WireGuard 驱动，也不实现自己的隧道。连接时调用已经安装的 **官方 WireGuard for Windows**，用它的隧道服务（`wireguard.exe /installtunnelservice`）拉起名为 `wgcn` 的隧道。私钥只写在本机，程序不会上传配置。

## 分流是怎么做的

国内直连时，隧道仍然覆盖全部地址，但国内网段会多一条更具体的路由，下一跳是你连上隧道之前的物理默认网关。Windows 按最长前缀匹配，所以这些国内地址走网卡直连，其余地址进隧道。断开时删掉这批路由。

这和 [auto-add-routes](https://github.com/lmc999/auto-add-routes) 的思路相同：保留“全隧道”的覆盖范围，另外把中国 IP 指回物理网关。路由脚本挂在官方客户端认识的 `PreUp` / `PreDown` 上。

有一个必须绕开的官方行为。WireGuard for Windows 在**只有一个对端、且 AllowedIPs 里出现字面量 `0.0.0.0/0` 或 `::/0`** 时，会打开 kill-switch 防火墙，把不经过隧道的包丢掉。那样国内路由虽然写上了，流量仍然出不去。官方编辑器在取消 “Block untunneled traffic” 时，就是把

```
0.0.0.0/0, ::/0
```

改写成等价的两半：

```
0.0.0.0/1, 128.0.0.0/1, ::/1, 8000::/1
```

覆盖范围一样，但不会触发那条防火墙。分流模式生成的隧道配置用的就是这个写法。全隧道模式则保持导入文件里的 AllowedIPs（一般就是 `0.0.0.0/0, ::/0`）。说明见官方文档 [netquirk.md](https://github.com/WireGuard/wireguard-windows/blob/master/docs/netquirk.md)。

`PreUp` 在隧道改路由之前运行，这时还能看到物理默认网关。脚本用 IP Helper 的 `CreateIpForwardEntry2` 写入路由（大约几千条，通常几秒）。`PreDown` 按状态文件把它们删掉。脚本失败时，托盘程序也会再清一次。

隧道服务被设成**手动启动**。退出托盘不会自动断开；重启电脑也不会自动连上。需要开机即连时，再自己把服务 `WireGuardTunnel$wgcn` 改成自动。

## 先安装官方客户端

1. 打开 <https://www.wireguard.com/install/>，安装 **WireGuard for Windows**。
2. 装好后应能看到 `C:\Program Files\WireGuard\wireguard.exe`。
3. 本程序发现不了这个文件时，连接会直接报错，不会尝试自己装驱动。

请使用 **64 位 Python** 运行或打包。32 位进程写注册表会进 `Wow6432Node`，64 位的 WireGuard 读不到。

## 从源码运行

在 Windows 上：

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
python -m pytest
python -m wgcn
```

托盘图标出现后，双击或选“打开设置”。没有配置时会直接打开设置窗口。

命令行：

```powershell
python -m wgcn doctor
python -m wgcn routes down
python -m wgcn uninstall-service
```

`doctor` 查看官方客户端、管理员权限、注册表和路由脚本能否编译。`routes down` 用来清掉残留的国内路由。

## 导入、连接、打开分流

1. 设置里点“导入配置…”，选择客户端 `.conf`。界面只显示端点、本机地址、DNS 和对端公钥。私钥和预共享密钥显示为“已隐藏”。
2. 模式选 **国内直连分流**（可顺手打开“同时分流 IPv6”）。
3. 点“连接”。如果还没允许脚本，会先说明风险并询问是否写入注册表。
4. 不是管理员时，会提示用 UAC 重新启动。
5. 托盘菜单同样可以连接、断开、切换“国内直连分流”。正在连接时切换模式会断开再连。
6. 选 **全隧道** 再连接，则按导入的 AllowedIPs 把流量送进隧道，不写国内路由。

导入的原始文件保存在本机；真正交给 WireGuard 的是另外生成的 `wgcn.conf`。

## 怎样确认分流生效

连接成功后：

1. 托盘提示“已连接（国内直连）”。设置里若官方 `wg.exe` 可用，会显示最近一次握手。
2. 管理员命令行执行 `route print -4`。国内网段（例如 `1.0.0.0/8` 里更细的前缀）的下一跳应是你家路由或宽带的网关，接口是物理网卡，而不是 WireGuard。
3. 用浏览器打开国内 IP 查询（如 <https://www.ip.cn>）应看到宽带地址；再访问 <https://1.1.1.1/cdn-cgi/trace> 一类境外站点，出口应是隧道服务器。
4. 断开后，再执行 `route print -4`，这批国内路由应消失。也可以点“清理残留路由”。
5. 改成全隧道再连，国内站点的出口也应变成隧道地址。

日志在“打开日志文件夹”。`app.log` 是托盘程序的，`routes.log` 是路由脚本的（网关、成功条数、失败条数）。

## DangerousScriptExecution

官方客户端默认**不执行**配置里的 `PreUp`、`PostUp`、`PreDown`、`PostDown`。注册表没打开时，它会在自己的日志里记一句然后跳过，隧道照样启动，国内路由却不会写上。所以分流模式会检查：

```
HKLM\Software\WireGuard
DangerousScriptExecution    REG_DWORD    1
```

管理员命令行也可以自己写：

```bat
reg add HKLM\Software\WireGuard /v DangerousScriptExecution /t REG_DWORD /d 1 /f
```

这是官方文档 [adminregistry.md](https://github.com/WireGuard/wireguard-windows/blob/master/docs/adminregistry.md) 里的开关，原文说明这些命令以 **Local System** 运行，权限很高，只应在你信任配置内容时打开。本程序第一次开分流时会用中文再确认一次，同意后才写入。

请注意：这个开关是机器级别的。打开之后，这台电脑上**别的** WireGuard 配置里的脚本也会执行。

本程序生成的脚本只做路由增删，路径在 `C:\ProgramData\WGChinaSplit\runtime\routes.ps1`。它不读取私钥。若你导入的 `.conf` 自己带了 PreUp 等钩子，分流模式下会和路由脚本串在一起，同样以 Local System 执行。导入时如果发现这些钩子，会弹出警告。

全隧道模式不依赖这个注册表项，除非你原来的配置自己就要跑脚本。

如果组策略禁止 PowerShell 脚本，`-ExecutionPolicy Bypass` 也会被拦住，PreUp 失败，连接会回滚。需要允许本机运行 `powershell.exe -File`。

WireGuard 把脚本交给 `cmd /c`。隧道名在环境变量 `WIREGUARD_TUNNEL_NAME` 里，Windows 上不要用 Linux 的 `%i`。

## 国内 IP 列表

安装包里带了一份 2026-12-08 的快照，来自 [gaoyifan/china-operator-ip](https://github.com/gaoyifan/china-operator-ip) 的 `ip-lists` 分支（`china.txt` / `china6.txt`），大约四千条 IPv4 和一千多条 IPv6。地址分配是事实数据，体积控制在一百 KB 以内。

设置里的“更新 IP 段”会重新下载这两份列表，校验至少有足够多的全球可路由前缀后才替换。下载失败则保留原来的。更新在下次连接时生效。默认地址写在 `%ProgramData%\WGChinaSplit\settings.json` 的 `china_v4_url` 和 `china_v6_url`，可以改成你自己的镜像。

程序会丢掉私网、回环、链路本地和 `0.0.0.0/0` 这种前缀，避免把局域网或隧道自己的地址指错。

## 数据放在哪里

都在本机 `C:\ProgramData\WGChinaSplit\`：

| 路径 | 内容 |
| --- | --- |
| `imported.conf` | 你导入的原始配置，含私钥 |
| `runtime\wgcn.conf` | 交给官方隧道服务的生成配置，含私钥 |
| `runtime\routes.ps1` | PreUp / PreDown 调用的路由脚本 |
| `runtime\ipv4.txt`、`ipv6.txt` | 这次连接要用的前缀 |
| `runtime\route-state.txt` | 已写入的路由，断开时按它删除 |
| `lists\` | 当前使用的中国 IP 快照 |
| `settings.json` | 分流开关等，不含密钥 |
| `logs\` | 程序日志和路由日志 |

写入含密钥的文件后，会用 `icacls` 去掉继承权限，只留给 SYSTEM 和管理员。请不要把 `imported.conf` 或 `runtime\wgcn.conf` 拷进仓库、网盘或聊天窗口。

仓库里的示例配置只用了占位密钥（32 字节全 0、全 1、全 2 的 Base64）和文档地址 `203.0.113.10`，不是真实账号。

## 开发与测试

逻辑（解析配置、改写 AllowedIPs、生成脚本、服务命令顺序）可以用 pytest 在任意系统上跑：

```powershell
pip install -e ".[dev]"
python -m pytest
```

本仓库的自动化测试是在 Linux 上跑的。下面这些调用了 Windows API，测试里用假的后端检查命令顺序，**没有在这台构建机器上真正连过隧道**：

- `wireguard.exe /installtunnelservice` 和 `sc` 控制 `WireGuardTunnel$wgcn`
- 注册表 `DangerousScriptExecution`（含 64 位视图 `KEY_WOW64_64KEY`）
- 路由脚本里的 `CreateIpForwardEntry2` / `GetIpForwardTable`
- 托盘图标和 UAC

请在一台装了官方客户端的 Windows 上按上一节走一遍连接、分流和断开。

## 打包

仓库里有 `scripts\build_windows.ps1`（PyInstaller，目录模式，不是单个 exe）：

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\build_windows.ps1
```

产物是 `dist\wg-cn-tray\wg-cn-tray.exe`。目标机器仍然要单独安装官方 WireGuard。第一次连接会要管理员权限。

## 限制

- DNS 不分流。配置里的 DNS 仍由 WireGuard 下发。国内域名若被解析到境外地址，流量还是会进隧道。
- 对端地址会额外加一条 /32 或 /128，强制从物理网关出去，避免握手被隧道吸进去。
- IPv6 国内路由依赖当时存在 IPv6 默认路由。没有的话只做 IPv4，并写进 `routes.log`。
- 路由在活动路由表里，不写永久路由。进程崩溃时可能留下路由，直到重启、点“清理残留路由”，或再连一次（连接前会先删上一份）。
- 不要和另一个已经占用默认路由的 VPN 叠在一起用，否则“物理网关”可能指到那个 VPN。
