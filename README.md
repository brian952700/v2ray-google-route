# gg · V2Ray Google 分流管理 v2.0.1

在 Debian 上管理 V2Fly V2Ray 的 Google 分流。指定域名走你添加的 VLESS 或 Shadowsocks 出口，其他流量默认从服务器直连。可选故障自动直连，探测由 V2Ray 内核完成。退出 `gg` 后没有常驻 Python 进程。

## 安装或升级

适用于 **Debian、root、Python 3.8+、curl**，无需 sudo 和第三方 Python 包。V2Ray 应已通过 systemd 直接启动，使用 `-c` 或 `-config` 指向一份传统 JSON 配置，包含 VMess 入站和 `outbounds` 数组。默认配置为 `/etc/v2ray/config.json`，默认服务为 `v2ray.service`。

在服务器的 root 终端执行以下命令。它会下载并运行当前主分支的脚本。

```sh
curl -fsSL https://raw.githubusercontent.com/brian952700/v2ray-google-route/main/v2ray-google-route.py -o v2ray-google-route.py && python3 ./v2ray-google-route.py
```

**已安装 gg**　重新运行上面的命令即可更新管理菜单。已登记的配置路径和服务名会自动沿用，无需重新粘贴链接。升级菜单本身不会重启 V2Ray。从 v2.0 升级后可直接选 **0** 退出，或选 **3** 检查私网拦截规则。域名列表仍为 22 项，无需通过菜单 5 重复应用。

**首次使用**　选择 **1**，输入配置路径和服务名，按回车可用默认值。粘贴完整的 `vless://` 或 `ss://` 链接，输入时不回显。查看变更摘要，校验通过后输入 `yes` 才会备份、替换和重启。安装后输入 `gg` 打开菜单。使用 `NO_COLOR=1 gg` 可关闭颜色。

## v2.0.1 首次接管规则

**只清理目标为 `warp-out` 的旧分流规则。** 仅在菜单 1 首次接管一份配置时执行。确认页显示将保留和移除的数量。回车取消，输入 `yes` 后才会备份并应用。

| 原配置内容 | 处理方式 |
| --- | --- |
| `outboundTag` 精确等于 `warp-out`，且不含 `balancerTag` | 移除这条路由。若同名目标实际是拦截、DNS 或 API，停止接管。 |
| `geoip:private` 指向 `blackhole`、API、直连及其他出口的规则 | 保留内容与相对顺序 |
| `warp-out-backup`、`WARP-OUT`、`balancerTag: warp-out` | 保留，不按相似名称或负载均衡器推断 |
| WARP 出口定义、已有负载均衡器、系统 WARP 服务 | 不删除，不卸载 |

新 Google 规则插入在最后一条拦截或 API 规则之后。若两类都没有，则放在规则列表开头。已有规则依旧按顺序匹配。首次接管会将可用的非 `warp-out` 直连出口放在首位，缺少时新增。已登记路径中若 gg 出口消失，需要先输入 `reset` 确认重新接管，清理范围仍相同。

> [!IMPORTANT]
> v2.0 首次接管曾替换整个 `routing.rules`。升级程序和菜单 5 都不会恢复当时移除的规则。菜单 3 可检查磁盘配置是否包含 `geoip:private` 指向 `blackhole` 的规则，即使出口标签叫 `block` 也能识别。该检查不判断实际流量或其他附加匹配条件。若缺失，请核对首次安装前的备份，只恢复需要的规则，避免用旧配置覆盖现有用户、入口和出口。

### 只读核对旧备份

以下命令适用于默认配置路径。它仅显示文件名和规则匹配结果，不写配置、不打印凭据、不重启服务。较早的备份可能来自同目录的其他配置，恢复前请核对来源。

```sh
python3 - <<'PY'
from pathlib import Path
import json

path = Path("/etc/v2ray/config.json")
for file in [path, *sorted(path.parent.glob(".v2ray-backup-*"))]:
    if not file.is_file() or file.is_symlink():
        continue
    try:
        data = json.loads(file.read_bytes())
        deny = {o["tag"] for o in data.get("outbounds", [])
                if o.get("tag") and o.get("protocol") == "blackhole"}
        rules = data.get("routing", {}).get("rules", [])
        found = any(r.get("outboundTag") in deny and isinstance(r.get("ip"), list)
                    and "geoip:private" in r["ip"] for r in rules)
        print(file.name, "含私网拦截规则" if found else "未找到私网拦截规则")
    except (OSError, ValueError, TypeError, AttributeError):
        print(file.name, "无法读取")
PY
```

## 菜单

| 选项 | 用途 |
| --- | --- |
| **1** 安装或重新配置 | 登记配置与服务，设置出口。已识别的 gg 配置不重复执行 WARP 清理。 |
| **2** 更换出口链接 | 可在 VLESS 与 Shadowsocks 之间切换，保留现有规则和故障回退设置。 |
| **3** 服务与出口状态 | 查看服务、主进程 PID、私网拦截规则、探测结果、预计线路和上次应用结果。 |
| **4** 故障自动直连 | 选择 1 开启、2 关闭、0 返回。首次启用时默认使用 30 秒间隔。 |
| **5** 应用本地分流规则 | 只更新 gg 管理的域名列表，保留原有规则顺序、出口、API 和回退设置。此操作不会联网下载脚本。 |
| **0** 退出 | 关闭菜单，不影响服务。 |

磁盘配置相同会跳过候选文件、备份和自动重启。若另一个程序改写了磁盘配置而服务尚未加载，可在菜单 5 提示“无需更新”后明确输入 `restart`。这会校验并重启当前配置，可能中断现有连接，不会重写配置或另外备份。

## 分流范围

| 流量 | 默认行为 |
| --- | --- |
| Gemini、AI Studio、部分 Google AI API、NotebookLM、Google 学术、Antigravity 相关指定域名 | 使用添加的出口 |
| Google 登录、账号管理和 OAuth，包括 `accounts.google.com`、`myaccount.google.com`、`oauth2.googleapis.com` | 使用添加的出口 |
| YouTube、YouTube Music 和普通网站的未匹配请求 | 本机直连。登录请求若命中上述账号域名，仍走添加的出口 |

域名列表见 [脚本中的 CURRENT_DOMAINS](v2ray-google-route.py)。需要客户端传递目标域名，或由已有流量识别配置取得域名。后续自行添加的规则仍按原顺序匹配，优先命中的规则会影响实际线路。

- **VLESS** 支持 TCP 或 WebSocket，可配 TLS，要求 `encryption=none`。不支持 REALITY、Vision、gRPC 或跳过证书校验。
- **Shadowsocks** 支持无 SIP003 插件的分享链接，包括旧式整段 Base64 编码。支持 AES-128-GCM、AES-256-GCM、ChaCha20-IETF-Poly1305。

## 故障回退与状态

默认关闭。开启后，V2Fly 通过添加的出口探测 `https://www.gstatic.com/generate_204`。一次探测完成后等待约 30 秒再探测。内核根据结果决定新连接的线路，无需脚本定时改配置或重启服务。

- 探测失败或首次探测尚未通过时，匹配规则的新连接可能直接使用**本机公网 IP**。出口恢复后，新连接切回添加的出口。已有连接可能要重新建立。切换时间取决于故障发生时点和探测耗时。
- “可达”表示探测请求得到响应。即使返回 HTTP 503，内核也可能判断出口可达。请单独核实目标服务的实际可用性。
- 菜单 3 使用支持 HTTP/2 的 curl，通过本机 Unix 套接字读取最近一次内核探测。超过 90 秒的结果标记为过期，线路显示待确认，界面不会自行切换线路。关闭回退时只显示固定策略。
- 旧版已启用回退但缺少状态接口时，用 **4 → 1** 补装。此操作会添加专用 API、入站和路由。若已有冲突的 API 或健康检查，脚本会停止操作。

## 校验、备份与恢复

- 写入前核对运行中的服务、配置路径、文件变化及原配置和新配置的内核校验结果。更新会重新排版 JSON，保留原配置属主和权限。
- 每次替换前在配置文件同目录创建私有备份。每次成功应用后，按配置路径保留 **首份 v2.x 备份和最近 5 份**，仅轮换本版创建的 `.v2ray-backup-gg2-*` 私有备份，旧版备份不参与轮换。备份和配置均含凭据，请妥善保管。
- 应用和回滚使用同一套检查。连续 3 次核对 `active (running)` 和稳定的主进程 PID，再核对实际加载的配置路径。应用失败会恢复原文件并尝试重启。若恢复也失败，请查看终端显示的备份路径和服务日志。
- 状态页分别显示实时服务与上次应用记录。手动重启不会改写 gg 的历史结果。即使历史记录损坏，仍可查看服务状态。
- 兼容已发布的 18、19、22 项域名列表，允许同一列表调整顺序。遇到未知自定义字段、重复域名或受管规则冲突时会停止更新。

| 文件 | 用途 |
| --- | --- |
| `/usr/local/bin/gg` | 菜单程序 |
| `/var/lib/v2ray-google-route/settings.json` | 配置路径及服务名 |
| `/var/lib/v2ray-google-route/last-application.json` | 上次操作的目标、时间和结果 |
| `/var/lib/v2ray-gg-observatory/status.sock` | 开启回退时使用的本地状态接口 |

## 回归测试

在仓库目录执行 `python3 test_gg.py`。测试只用临时目录和示例数据，模拟 systemd、服务重启和文件属主操作，无需 root 或实际节点。安装时只需下载主脚本。线上变更后可用菜单 3 检查状态，并通过现有客户端分别访问目标服务和普通网站。
