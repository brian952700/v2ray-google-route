# Debian V2Ray Google 服务分流

交互脚本面向由 systemd 管理、使用单个传统 JSON 配置文件的 V2Fly V2Ray 服务。需要 Python 3.8 或更新版本，无需安装 Python 第三方包。仓库只需放入本 README 和 `v2ray-google-route.py`。

## 运行

在 Debian 服务器的 root 终端下载并启动安装菜单：

```sh
curl -fsSL https://raw.githubusercontent.com/brian952700/v2ray-google-route/main/v2ray-google-route.py -o v2ray-google-route.py && python3 ./v2ray-google-route.py
```

选择 **1. 安装或重新配置**，输入配置文件绝对路径、systemd 服务名和完整的 `vless://` 或 `ss://` 链接。配置路径默认是 `/etc/v2ray/config.json`，服务名默认是 `v2ray.service`，按回车即可采用默认值。脚本会识别链接类型。配置校验通过后输入 `yes` 应用并重启。安装成功后，管理命令位于 `/usr/local/bin/gg`。

以后在 root 终端输入 `gg`，选择 **2. 更新出口链接**，粘贴新链接并确认。脚本使用已保存的配置路径和服务名，也支持在 VLESS 与 Shadowsocks 之间切换。已使用旧版脚本的用户首次运行新版时，选择 **1** 登记现有配置，并粘贴当前或新的出口链接。

分享链接输入时不回显。管理设置只保存配置路径和服务名。链接凭据写入 V2Ray 配置，配置保留原有属主和权限。请把含凭据的配置和备份留在服务器上。

确认页会显示配置路径、服务名和出口类型。校验结果、备份位置和重启状态各占一行。需要纯文本显示时，运行 `NO_COLOR=1 gg`。

在菜单选择 **3. 查看服务状态和上次应用结果**，可查看 systemd 当前状态、PID、启动时间，以及 `gg` 上次应用配置的结果。记录从新版首次确认应用时开始保存，包含时间和回滚结果。关掉终端后仍可查看。手动重启服务会影响当前状态，`gg` 的上次应用记录仍对应脚本的那次操作。

已登记过配置的用户，重新下载并运行新版脚本即可更新 `gg` 菜单。升级菜单本身无需重新输入出口链接或重启 V2Ray。

## 支持范围

- VLESS 支持 TCP 和 WebSocket，可使用 TLS，要求 `encryption=none`。REALITY、Vision、gRPC 和需要跳过 TLS 证书校验的链接超出脚本支持范围。
- Shadowsocks 支持无 SIP003 插件的标准 `ss://` 分享链接，支持 AES-128-GCM、AES-256-GCM 和 ChaCha20-IETF-Poly1305。
- Gemini、AI Studio、部分 Google AI API、NotebookLM、Google 学术和 Antigravity 的指定域名走新出口。规则清单位于脚本开头的 `GOOGLE_RULE`。共享登录域名仍可直连。分流要求 V2Ray 收到目标域名，或已有流量识别配置能取得域名。
- 默认出口为本机直连。现有拦截规则优先，现有直连规则排在新规则之后。若发现规则指向其它代理、负载均衡或未知出口，脚本会停止并提示冲突。
- 脚本核对运行中的服务使用了所输配置，校验原配置和新配置。输入 `yes` 后才备份、替换和重启。新配置启动失败时会恢复旧配置并尝试重启。备份路径会显示在终端。

服务显示运行后，请通过现有 VMess 客户端分别访问目标服务和普通网站，确认实际连通性。
