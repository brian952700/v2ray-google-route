# Debian V2Ray Google 服务分流

交互脚本面向由 systemd 管理、使用单个传统 JSON 配置文件的 V2Fly V2Ray 服务。需要 Python 3.8 或更新版本，无需安装 Python 第三方包。仓库只需放入本 README 和 `v2ray-google-route.py`。

## 运行

下载仓库中的 `v2ray-google-route.py` 到 Debian 服务器，在脚本所在目录执行：

```sh
sudo python3 v2ray-google-route.py
```

按提示输入配置文件的绝对路径、服务名、出口类型和完整分享链接。服务名默认是 `v2ray.service`。分享链接输入时不回显，请只在服务器终端粘贴。链接凭据会写入服务器配置，配置保留原有属主和权限。请确保本机的配置访问权限符合你的预期。不要把含凭据的配置或备份提交到仓库。

## 支持范围

- VLESS 支持 TCP 和 WebSocket，可使用 TLS，要求 `encryption=none`。REALITY、Vision、gRPC 和需要跳过 TLS 证书校验的链接超出脚本支持范围。
- Shadowsocks 支持无 SIP003 插件的标准 `ss://` 分享链接，支持 AES-128-GCM、AES-256-GCM 和 ChaCha20-IETF-Poly1305。
- Gemini、AI Studio、部分 Google AI API、NotebookLM、Google 学术和 Antigravity 的指定域名走新出口。规则清单位于脚本开头的 `GOOGLE_RULE`。共享登录域名仍可直连。分流要求 V2Ray 收到目标域名，或已有流量识别配置能取得域名。
- 默认出口为本机直连。现有拦截规则优先，现有直连规则排在新规则之后。若发现规则指向其它代理、负载均衡或未知出口，脚本会停止并提示冲突。
- 脚本核对运行中的服务使用了所输配置，校验原配置和新配置。输入 `yes` 后才备份、替换和重启。新配置启动失败时会恢复旧配置并尝试重启。备份路径会显示在终端。

服务显示运行后，请通过现有 VMess 客户端分别访问目标服务和普通网站，确认实际连通性。
