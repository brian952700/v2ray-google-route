#!/usr/bin/python3
# Managed by v2ray-google-route.
"""Interactively configure Google service routing on a V2Fly systemd server."""

import base64
import binascii
from datetime import datetime
import fcntl
import getpass
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from urllib.parse import parse_qsl, unquote, urlsplit
from uuid import UUID
import warnings


TAG = "google-services-egress"
FAILOVER_TAG = "gg-google-failover"
FALLBACK_TAG = "gg-google-direct-fallback"
STATUS_SOCKET = Path("/var/lib/v2ray-gg-observatory/status.sock")
STATUS_API = {"tag": "gg-observatory-api", "services": ["ObservatoryService"]}
STATUS_INBOUND = {
    "tag": "gg-observatory-in",
    "listen": f"{STATUS_SOCKET},0600",
    "protocol": "dokodemo-door",
    "settings": {"address": "127.0.0.1", "port": 1, "network": "tcp"},
}
STATUS_RULE = {
    "type": "field", "inboundTag": [STATUS_INBOUND["tag"]], "outboundTag": STATUS_API["tag"],
}
FAILOVER_BALANCER = {
    "tag": FAILOVER_TAG,
    "selector": [TAG],
    "strategy": {"type": "leastPing"},
    "fallbackTag": FALLBACK_TAG,
}
FALLBACK_OUTBOUND = {"tag": FALLBACK_TAG, "protocol": "freedom", "settings": {}}
FAILOVER_OBSERVATORY = {
    "subjectSelector": [TAG],
    "probeURL": "https://www.gstatic.com/generate_204",
    "probeInterval": "30s",
}
COMMAND_PATH = Path("/usr/local/bin/gg")
STATE_PATH = Path("/var/lib/v2ray-google-route/settings.json")
RESULT_PATH = STATE_PATH.with_name("last-application.json")
COMMAND_MARKER = b"#!/usr/bin/python3\n# Managed by v2ray-google-route.\n"
GOOGLE_ACCOUNT_DOMAINS = [
    "domain:accounts.google.com",
    "domain:myaccount.google.com",
    "full:oauth2.googleapis.com",
]
GOOGLE_RULE = {
    "type": "field",
    "domain": [
        "domain:gemini.google.com",
        "domain:bard.google.com",
        "domain:aistudio.google.com",
        "domain:ai.google.dev",
        "domain:gemini.google",
        "domain:deepmind.google",
        "domain:labs.google",
        "domain:notebooklm.google",
        "domain:notebooklm.google.com",
        "full:notebook.google.com",
        "full:generativelanguage.googleapis.com",
        "full:aiplatform.googleapis.com",
        r"regexp:^[a-z0-9-]+-aiplatform\.googleapis\.com$",
        "domain:antigravity.google",
        "full:cloudcode-pa.googleapis.com",
        "full:daily-cloudcode-pa.googleapis.com",
        "full:autopush-cloudcode-pa.googleapis.com",
        "domain:scholar.googleusercontent.com",
        r"regexp:^scholar\.google\.(com|[a-z]{2}|(com|co)\.[a-z]{2})$",
    ] + GOOGLE_ACCOUNT_DOMAINS,
    "outboundTag": TAG,
}
FAILOVER_RULE = {"type": "field", "domain": GOOGLE_RULE["domain"], "balancerTag": FAILOVER_TAG}
PREVIOUS_DOMAINS = [domain for domain in GOOGLE_RULE["domain"] if domain not in GOOGLE_ACCOUNT_DOMAINS]
PREVIOUS_FAILOVER_RULE = {**FAILOVER_RULE, "domain": PREVIOUS_DOMAINS}
SS_METHODS = {
    "aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305",
}


class SetupError(Exception):
    pass


def color(text, style):
    if (sys.stdout.isatty() and os.environ.get("TERM") != "dumb"
            and "NO_COLOR" not in os.environ):
        return f"\033[{style}m{text}\033[0m"
    return text


def heading(title):
    print()
    print(color(title, "1;36"))
    print(color("┄" * 30, "36"))


def status(label, message, style="36"):
    print(f"  {color(label, style)}  {message}", flush=True)


def prompt(label, default=None):
    suffix = f" [{default}]" if default is not None else ""
    return input(f"  {color(label, '1;36')}{suffix}：").strip() or default or ""


def base64_text(value):
    try:
        return base64.b64decode(
            value + "=" * (-len(value) % 4), altchars=b"-_", validate=True
        ).decode("utf-8")
    except (ValueError, binascii.Error):
        raise SetupError("Shadowsocks 链接的 Base64 编码无效。") from None


def endpoint(parts):
    if not parts.hostname or not parts.port or re.search(r"[\s%]", parts.hostname):
        raise SetupError("出口链接必须包含有效的主机和端口。")
    return parts.hostname, parts.port


def parse_outbound(link, protocol):
    if not link.startswith(protocol + "://"):
        raise SetupError("链接前缀与选择的类型不一致。")
    try:
        if protocol == "ss":
            payload = link[5:].split("#", 1)[0]
            if "?" in payload:
                payload, query = payload.split("?", 1)
                if query:
                    raise SetupError("此脚本支持无插件的标准 Shadowsocks 链接。")
            if "@" not in payload:
                payload = base64_text(unquote(payload))
            credentials, host = payload.rsplit("@", 1)
            host_parts = urlsplit("//" + host)
            if host_parts.path not in {"", "/"} or host_parts.username is not None:
                raise SetupError("Shadowsocks 链接的地址格式无效。")
            address, port = endpoint(host_parts)
            credentials = unquote(credentials)
            if ":" not in credentials:
                credentials = base64_text(credentials)
            method, password = credentials.split(":", 1)
            if method not in SS_METHODS or not password:
                raise SetupError("需要 AES-128-GCM、AES-256-GCM 或 ChaCha20-IETF-Poly1305 和非空密码。")
            return {
                "tag": TAG, "protocol": "shadowsocks",
                "settings": {"servers": [
                    {"address": address, "port": port, "method": method, "password": password},
                ]},
            }

        parts = urlsplit(link)
        address, port = endpoint(parts)
        pairs = parse_qsl(parts.query, keep_blank_values=True, strict_parsing=True)
        options = dict(pairs)
        supported = {"encryption", "type", "security", "sni", "alpn", "host",
                     "path", "headerType", "flow", "allowInsecure"}
        if len(pairs) != len(options) or options.keys() - supported:
            raise SetupError("VLESS 链接包含重复参数或当前脚本不支持的参数。")
        network = options.get("type", "tcp")
        security = options.get("security", "none")
        if (network not in {"tcp", "ws"} or security not in {"tls", "none"}
                or options.get("encryption", "none") != "none"
                or options.get("headerType", "none") != "none"
                or options.get("flow")
                or options.get("allowInsecure", "0").lower() not in {"0", "false", ""}):
            raise SetupError("仅支持常规 VLESS TCP 或 WS，可配 TLS。REALITY、Vision 和跳过证书校验均不支持。")
        if parts.password is not None or parts.path not in {"", "/"}:
            raise SetupError("VLESS 链接格式无效。")
        if network != "ws" and {"path", "host"} & options.keys():
            raise SetupError("VLESS 的 path 和 host 参数要求 WS 传输。")
        if security != "tls" and {"sni", "alpn"} & options.keys():
            raise SetupError("VLESS 的 sni 和 alpn 参数要求 TLS。")
        stream = {"network": network, "security": security}
        if network == "ws":
            stream["wsSettings"] = {"path": options.get("path") or "/"}
            if options.get("host"):
                stream["wsSettings"]["headers"] = {"Host": options["host"]}
        if security == "tls":
            stream["tlsSettings"] = {"serverName": options.get("sni") or address}
            if options.get("alpn"):
                stream["tlsSettings"]["alpn"] = options["alpn"].split(",")
        return {
            "tag": TAG, "protocol": "vless", "streamSettings": stream,
            "settings": {"vnext": [{
                "address": address, "port": port,
                "users": [{"id": str(UUID(unquote(parts.username or ""))), "encryption": "none"}],
            }]},
        }
    except (ValueError, AttributeError):
        raise SetupError("出口链接格式无效。请检查 UUID、地址和端口。") from None


def command(args, **kwargs):
    return subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          timeout=120, check=False, **kwargs)


def service_core(service, path):
    result = command(["systemctl", "show", "-p", "MainPID", "--value", service])
    pid = result.stdout.strip()
    if result.returncode or not pid.isdigit() or int(pid) <= 0:
        raise SetupError("指定服务必须正在运行，才能核对它实际加载的配置。")
    process = Path("/proc") / pid.decode()
    args = os.fsdecode((process / "cmdline").read_bytes()).rstrip("\0").split("\0")
    core = (process / "exe").resolve(strict=True)
    cwd = (process / "cwd").resolve(strict=True)
    flags = args[1:]
    if (core.name != "v2ray" or any(
        arg.partition("=")[0].lstrip("-") in {"d", "confdir", "configdir"}
        for arg in flags if arg.startswith("-")
    )):
        raise SetupError("需要由 v2ray 直接运行并通过单文件加载配置的 systemd 服务。")
    config_paths = []
    for index, arg in enumerate(flags):
        flag, separator, value = arg.partition("=")
        if flag.lstrip("-") in {"c", "config"} and flag.startswith("-"):
            config_paths.append((cwd / (value if separator else flags[index + 1])).resolve())
        if flag.lstrip("-") in {"format"} and flag.startswith("-"):
            if (value if separator else flags[index + 1]).lower() != "json":
                raise SetupError("此脚本支持 V2Ray 的传统 JSON 配置格式。")
    if config_paths != [path]:
        raise SetupError("配置路径必须与该服务进程显式加载的唯一配置文件一致。")
    env = os.environ.copy()
    for entry in (process / "environ").read_bytes().split(b"\0"):
        key, _, value = os.fsdecode(entry).partition("=")
        if key in {"V2RAY_LOCATION_ASSET", "v2ray.location.asset",
                   "V2RAY_LOCATION_CONFIG", "v2ray.location.config"}:
            env[key] = value
    return str(core), cwd, env


def validate(path, candidate, core, cwd, env):
    for flags in (["test", "-format", "json", "-c"], ["-test", "-format", "json", "-config"]):
        if command([core, *flags, str(path)], cwd=cwd, env=env).returncode == 0:
            if command([core, *flags, str(candidate)], cwd=cwd, env=env).returncode:
                raise SetupError("V2Ray 未通过新配置校验。请检查内核版本和出口传输兼容性。")
            return
    raise SetupError("V2Ray 未通过原配置校验，或此版本的校验命令不受支持。")


def is_direct(outbound):
    return (outbound.get("protocol") == "freedom"
            and not (outbound.get("settings") or {}).get("redirect")
            and not outbound.get("proxySettings")
            and not (outbound.get("streamSettings") or {}).get("sockopt", {}).get("dialerProxy"))


def merge(config, outbound, failover=None):
    outbounds = config.get("outbounds")
    if not isinstance(outbounds, list) or not any(
        item.get("protocol") == "vmess" for item in config.get("inbounds", [])
    ):
        raise SetupError("需要包含 VMess 入站和 outbounds 数组的传统 JSON 配置。")
    routing = config.setdefault("routing", {})
    rules = routing.setdefault("rules", [])
    balancers = routing.get("balancers", [])
    by_tag = {}
    for entry in outbounds:
        tag = entry.get("tag")
        if tag and tag in by_tag:
            raise SetupError("现有配置有重复的出口标签。")
        if tag:
            by_tag[tag] = entry
    old_outbound = next((item for item in outbounds if item.get("tag") == TAG), None)
    previous_rule = {**GOOGLE_RULE, "domain": PREVIOUS_DOMAINS}
    original_rule = {
        **GOOGLE_RULE,
        "domain": [domain for domain in PREVIOUS_DOMAINS if domain != "full:notebook.google.com"],
    }
    known_rules = (GOOGLE_RULE, previous_rule, original_rule, FAILOVER_RULE, PREVIOUS_FAILOVER_RULE)
    managed_rules = [rule for rule in rules if rule in known_rules]
    if len(managed_rules) != int(old_outbound is not None):
        raise SetupError("现有配置已部分占用脚本使用的出口或规则。")
    remaining = [rule for rule in rules if rule not in managed_rules and rule != STATUS_RULE]
    existing_failover = any(rule in managed_rules for rule in (FAILOVER_RULE, PREVIOUS_FAILOVER_RULE))
    managed_balancers = [item for item in balancers if item.get("tag") == FAILOVER_TAG]
    managed_direct = next((item for item in outbounds if item.get("tag") == FALLBACK_TAG), None)
    if existing_failover:
        if (managed_balancers != [FAILOVER_BALANCER] or managed_direct != FALLBACK_OUTBOUND
                or config.get("observatory") != FAILOVER_OBSERVATORY):
            raise SetupError("现有自动直连配置不完整，无法安全更新。")
    elif managed_balancers or managed_direct:
        raise SetupError("配置中已有相同名称的自动直连出口或负载均衡器。")
    if failover is None:
        failover = existing_failover
    configure_status_api(config, rules, failover)
    if failover and (any(key in config for key in ("burstObservatory", "multiObservatory"))
                     or ("observatory" in config and not existing_failover)
                     or any(tag.startswith(TAG) and tag != TAG for tag in by_tag)):
        raise SetupError("现有出口标签或健康检查与自动直连功能冲突。")
    block_rules = []
    direct_rules = []
    for rule in remaining:
        if rule.get("outboundTag") == FALLBACK_TAG:
            raise SetupError("已有规则引用自动直连的保留出口标签。")
        target = by_tag.get(rule.get("outboundTag"), {})
        blocks = target.get("protocol") == "blackhole"
        if rule.get("balancerTag") or not (blocks or is_direct(target)):
            raise SetupError("已有规则指向其它代理、负载均衡或未知出口，需先处理规则冲突。")
        (block_rules if blocks else direct_rules).append(rule)

    freedom = next((item for item in outbounds if item is not managed_direct and is_direct(item)), None)
    if freedom is None:
        freedom = {"protocol": "freedom", "settings": {}}
    config["outbounds"] = [freedom] + [
        item for item in outbounds if item is not freedom and item is not old_outbound
        and item is not managed_direct
    ] + [outbound]
    routing["rules"] = ([STATUS_RULE] if failover else []) + block_rules + [
        FAILOVER_RULE if failover else GOOGLE_RULE
    ] + direct_rules
    if failover:
        config["outbounds"].append(FALLBACK_OUTBOUND)
        routing["balancers"] = [item for item in balancers if item not in managed_balancers] + [FAILOVER_BALANCER]
        config["observatory"] = FAILOVER_OBSERVATORY
    elif existing_failover:
        routing["balancers"] = [item for item in balancers if item not in managed_balancers]
        if not routing["balancers"]:
            del routing["balancers"]
        del config["observatory"]


def configure_status_api(config, rules, enabled):
    inbounds = config["inbounds"]
    matches = [item for item in inbounds if item.get("tag") == STATUS_INBOUND["tag"]]
    status_rules = [rule for rule in rules if rule == STATUS_RULE]
    current_api = config.get("api")
    managed = current_api == STATUS_API and matches == [STATUS_INBOUND] and status_rules == [STATUS_RULE]
    if (matches or status_rules or (current_api or {}).get("tag") == STATUS_API["tag"]) and not managed:
        raise SetupError("现有配置占用了 gg 出口状态接口的保留标签。")
    if enabled:
        if current_api is not None and not managed:
            raise SetupError("已有独立的 V2Ray API 配置，无法自动添加 gg 出口状态接口。")
        if not managed:
            inbounds.append(STATUS_INBOUND)
            config["api"] = STATUS_API
    elif managed:
        inbounds.remove(STATUS_INBOUND)
        del config["api"]


def prepare_status_socket(service):
    result = command(["systemctl", "show", "-p", "MainPID", "--value", "--", service])
    pid = result.stdout.strip().decode()
    if result.returncode or not pid.isdigit() or int(pid) <= 0:
        raise SetupError("无法确认 V2Ray 进程身份。")
    owner = (Path("/proc") / pid).stat().st_uid
    directory = STATUS_SOCKET.parent
    try:
        directory.mkdir(mode=0o700)
    except FileExistsError:
        pass
    else:
        os.chown(directory, owner, -1)
    metadata = directory.lstat()
    if not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != owner or stat.S_IMODE(metadata.st_mode) != 0o700:
        raise SetupError(f"出口状态目录的属主或权限不匹配：{directory}")


def protobuf_varint(data, offset):
    value = 0
    for shift in range(0, 70, 7):
        byte = data[offset]
        offset += 1
        value |= (byte & 0x7f) << shift
        if byte < 0x80:
            return value, offset
    raise ValueError("Invalid protobuf varint")


def protobuf_fields(data):
    offset = 0
    while offset < len(data):
        key, offset = protobuf_varint(data, offset)
        value, offset = protobuf_varint(data, offset)
        if key & 7 == 0:
            yield key >> 3, value
        elif key & 7 == 2 and value <= len(data) - offset:
            yield key >> 3, data[offset:offset + value]
            offset += value
        else:
            raise ValueError("Invalid observatory response")


def read_observation():
    method = "/v2ray.core.app.observatory.command.ObservatoryService/GetOutboundStatus"
    args = [
        "curl", "-fsS", "--noproxy", "*", "--max-time", "3", "--http2-prior-knowledge",
        "--unix-socket", str(STATUS_SOCKET), "-H", "Content-Type: application/grpc",
        "-H", "TE: trailers", "--data-binary", "@-", "http://localhost" + method,
    ]
    try:
        if not stat.S_ISSOCK(STATUS_SOCKET.lstat().st_mode):
            raise ValueError("Not a local socket")
        result = command(args, input=b"\0" * 5)
        data = result.stdout
        if result.returncode or len(data) < 5 or data[0] != 0 or int.from_bytes(data[1:5], "big") != len(data) - 5:
            raise ValueError("Invalid gRPC response")
        report = dict(protobuf_fields(data[5:]))[1]
        for key, outbound in protobuf_fields(report):
            if key == 1:
                fields = dict(protobuf_fields(outbound))
                if fields.get(4) == TAG.encode():
                    return bool(fields.get(1, 0)), fields.get(2, 0), fields.get(6)
    except (OSError, ValueError, IndexError, KeyError, TypeError, subprocess.SubprocessError):
        raise SetupError("无法读取内核探测状态。请检查本机 curl 是否支持 HTTP/2，以及 V2Ray 状态接口是否已启动。") from None
    return None


def show_outbound_status(path, state):
    config = json.loads(path.read_bytes())
    rules = config.get("routing", {}).get("rules", [])
    if not any(rule in rules for rule in (FAILOVER_RULE, PREVIOUS_FAILOVER_RULE)):
        if GOOGLE_RULE in rules or any(rule.get("outboundTag") == TAG for rule in rules):
            status("出口探测", "自动直连关闭，未启用持续探测。")
            status("新连接", "匹配分流规则时固定使用添加的出口。")
        else:
            status("出口", "该配置中没有 gg 管理的分流出口。")
        return
    if state != "active":
        status("出口探测", "服务未运行，当前出口无法确认。", "33")
        return
    if config.get("api") != STATUS_API or STATUS_RULE not in rules:
        status("出口探测", "请在菜单 4 中重新启用自动直连，以安装状态接口。", "33")
        return
    observation = read_observation()
    if observation is None:
        status("出口探测", "等待首次探测结果。", "33")
        status("新连接", "探测通过前使用本机直连。", "33")
        return
    alive, delay, timestamp = observation
    usable = alive and delay < 99999999
    status("出口探测", f"正常（{delay} ms）" if usable else "探测未通过。", "32" if usable else "33")
    status("新连接", "使用添加的出口。" if usable else "已回退到本机直连。", "32" if usable else "33")
    if timestamp:
        print(f"  探测时间  {datetime.fromtimestamp(timestamp).astimezone().isoformat(timespec='seconds')}")


def write_file(path, data, source, metadata, prefix):
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=prefix, delete=False) as stream:
        temporary = Path(stream.name)
        try:
            stream.write(data)
            stream.flush()
            if source:
                os.fchown(stream.fileno(), metadata.st_uid, metadata.st_gid)
                shutil.copystat(source, temporary)
            os.fsync(stream.fileno())
        except BaseException:
            temporary.unlink(missing_ok=True)
            raise
    return temporary


def restart(service):
    if command(["systemctl", "restart", service]).returncode:
        return False
    for _ in range(3):
        time.sleep(1)
        if command(["systemctl", "is-active", "--quiet", service]).returncode:
            return False
    return True


def record_application(path, service, result):
    data = json.dumps({
        "path": str(path),
        "service": service,
        "time": datetime.now().astimezone().isoformat(timespec="seconds"),
        "result": result,
    }).encode()
    temporary = write_file(RESULT_PATH, data, None, None, ".gg-result-")
    try:
        os.replace(temporary, RESULT_PATH)
    finally:
        temporary.unlink(missing_ok=True)


def finish_application(path, service, result):
    try:
        record_application(path, service, result)
    except OSError:
        status("提示", "无法保存最终结果，请以本次终端输出为准。", "33")


def show_service_status(target):
    heading("服务状态与上次应用结果")
    saved = json.loads(RESULT_PATH.read_bytes()) if RESULT_PATH.exists() else {}
    path, service = target or (Path(saved.get("path", "/etc/v2ray/config.json")),
                               saved.get("service", "v2ray.service"))
    print(f"  服务  {service}\n  配置  {path}\n")
    result = command([
        "systemctl", "show", "--no-pager", "-p", "LoadState", "-p", "ActiveState",
        "-p", "SubState", "-p", "MainPID", "-p", "ActiveEnterTimestamp", "--", service,
    ])
    fields = dict(line.split("=", 1) for line in os.fsdecode(result.stdout).splitlines() if "=" in line)
    if result.returncode or fields.get("LoadState") != "loaded" or not fields.get("ActiveState"):
        status("当前", "无法读取服务状态，请检查 systemd 服务名。", "33")
    else:
        state = fields["ActiveState"]
        status("当前", f"{state} ({fields.get('SubState') or '未知'})",
               "32" if state == "active" else "33")
        pid = fields.get("MainPID")
        if pid and pid != "0":
            print(f"  进程 PID  {pid}")
        if state == "active" and fields.get("ActiveEnterTimestamp"):
            print(f"  启动时间  {fields['ActiveEnterTimestamp']}")
    print()
    try:
        show_outbound_status(path, fields.get("ActiveState") if not result.returncode else None)
    except (SetupError, OSError, ValueError, OverflowError) as error:
        message = str(error) if isinstance(error, SetupError) else "无法读取出口状态。"
        status("出口探测", message, "33")
    print()
    if (saved.get("path"), saved.get("service")) != (str(path), service):
        status("上次应用", "此配置没有 gg 的应用记录。", "33")
        return
    messages = {
        "success": ("新配置的重启和状态检查通过。", "32"),
        "rolled_back": ("新配置重启或状态检查失败，已恢复原配置，服务已运行。", "33"),
        "recovery_failed": ("新配置重启或状态检查失败，服务恢复也未通过检查。", "31"),
        "pending": ("已开始应用，最终结果未记录。", "33"),
    }
    message, style = messages.get(saved.get("result"), ("结果未知。", "33"))
    status("上次应用", message, style)
    print(f"  记录时间  {saved.get('time', '未知')}")


def install(path, service, outbound, failover=None, *, first_install=False):
    heading("确认配置")
    print(f"  配置文件  {path}\n  服务名称  {service}")
    core, cwd, env = service_core(service, path)
    metadata = path.stat()
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
        raise SetupError("配置必须是普通文件，且不能有多个硬链接。")
    original = path.read_bytes()
    config = json.loads(original)
    existing_outbound = next((item for item in config.get("outbounds", [])
                              if item.get("tag") == TAG), None)
    if outbound is None:
        outbound = existing_outbound
        if outbound is None:
            raise SetupError("请先通过菜单安装分流出口。")
    if first_install and existing_outbound is None:
        rules = config.get("routing", {}).get("rules", [])
        if rules:
            status("旧规则", f"检测到 {len(rules)} 条 routing.rules。确认后将全部替换，原配置会先备份。", "33")
            config["routing"]["rules"] = []
    merge(config, outbound, failover)
    protocol = {"vless": "VLESS", "shadowsocks": "Shadowsocks"}[outbound["protocol"]]
    fallback_label = "开启" if FAILOVER_RULE in config["routing"]["rules"] else "关闭"
    print(f"  出口类型  {protocol}\n  故障直连  {fallback_label}\n")
    status("校验", "正在检查服务和 V2Ray 配置…")
    data = (json.dumps(config, ensure_ascii=False, indent=2) + "\n").encode()
    candidate = write_file(path, data, path, metadata, ".v2ray-candidate-")
    try:
        validate(path, candidate, core, cwd, env)
        status("通过", "原配置和新配置均通过 V2Ray 校验。", "32")
        status("提示", "重启 V2Ray 时，现有连接可能短暂中断。", "33")
        print()
        if prompt("输入 yes 应用并重启", "回车取消").lower() != "yes":
            status("取消", "已返回管理菜单。", "33")
            return False
        if path.stat().st_ino != metadata.st_ino or path.read_bytes() != original:
            raise SetupError("配置文件已被其它程序修改，请重新运行脚本。")
        if service_core(service, path)[:2] != (core, cwd):
            raise SetupError("V2Ray 进程的运行方式已变更，请重新运行脚本。")
        if fallback_label == "开启":
            prepare_status_socket(service)
        backup = write_file(path, original, None, metadata, ".v2ray-backup-")
        status("备份", str(backup))
        record_application(path, service, "pending")
        status("重启", f"正在重启 {service} 并检查运行状态…")
        os.replace(candidate, path)
        try:
            if not restart(service):
                raise SetupError("服务重启或状态检查失败。")
            service_core(service, path)
        except BaseException:
            try:
                restore = write_file(path, original, path, metadata, ".v2ray-restore-")
                os.replace(restore, path)
                restored = restart(service)
            except (OSError, subprocess.SubprocessError, KeyboardInterrupt):
                restored = False
            finish_application(path, service, "rolled_back" if restored else "recovery_failed")
            if restored:
                raise SetupError("新配置未成功启动，已恢复原配置且服务正在运行。") from None
            raise SetupError(f"服务恢复检查失败，请检查 systemd。原配置备份位于 {backup}") from None
        finish_application(path, service, "success")
        status("完成", f"{service} 正在运行。", "32")
        return True
    finally:
        candidate.unlink(missing_ok=True)


def prompt_target():
    default_path = "/etc/v2ray/config.json"
    raw_path = Path(prompt("配置文件绝对路径", default_path))
    if not raw_path.is_absolute():
        raise SetupError("请使用绝对路径。")
    path = raw_path.resolve(strict=True)
    service = prompt("systemd 服务名", "v2ray.service")
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.@-]*", service):
        raise SetupError("systemd 服务名格式无效。")
    if not service.endswith(".service"):
        service += ".service"
    return path, service


def prompt_outbound():
    print()
    status("出口", "支持 vless:// 和 ss://，粘贴后按回车。")
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        link = getpass.getpass("  出口链接（输入不回显）：").strip()
    protocol = link.partition("://")[0]
    if protocol not in {"vless", "ss"}:
        raise SetupError("请粘贴以 vless:// 或 ss:// 开头的完整出口链接。")
    return parse_outbound(link, protocol)


def prepare_manager(script):
    directory = STATE_PATH.parent
    directory.mkdir(mode=0o700, exist_ok=True)
    state_dir = directory.lstat()
    if (not stat.S_ISDIR(state_dir.st_mode) or state_dir.st_uid != 0
            or stat.S_IMODE(state_dir.st_mode) != 0o700):
        raise SetupError(f"管理目录必须由 root 所有且权限为 0700：{directory}")
    if COMMAND_PATH.exists() or COMMAND_PATH.is_symlink():
        current = COMMAND_PATH.lstat()
        if (not stat.S_ISREG(current.st_mode) or current.st_uid != 0
                or not COMMAND_PATH.read_bytes().startswith(COMMAND_MARKER)):
            raise SetupError(f"{COMMAND_PATH} 已被其它程序占用。")
    data = script.read_bytes().replace(b"\r\n", b"\n")
    if not data.startswith(COMMAND_MARKER):
        raise SetupError("安装脚本格式无效，请重新下载。")
    return data


def install_manager_file(target, data, mode):
    temporary = write_file(target, data, None, None, ".gg-install-")
    try:
        temporary.chmod(mode)
        os.replace(temporary, target)
    finally:
        temporary.unlink(missing_ok=True)


def save_manager(script_data, path, service):
    install_manager_file(COMMAND_PATH, script_data, 0o755)
    settings = json.dumps({"path": str(path), "service": service}) + "\n"
    install_manager_file(STATE_PATH, settings.encode(), 0o600)
    status("完成", "以后在终端输入 gg 打开管理菜单。", "32")


def menu(script, script_data):
    target = None
    if STATE_PATH.exists():
        settings = json.loads(STATE_PATH.read_bytes())
        target = (Path(settings["path"]), settings["service"])
        if script != COMMAND_PATH:
            install_manager_file(COMMAND_PATH, script_data, 0o755)
            status("完成", "gg 菜单已更新。", "32")
    while True:
        heading("V2Ray · Google 分流管理")
        if target:
            path, service = target
            print(f"  服务  {service}\n  配置  {path}")
        else:
            print("  尚未登记 V2Ray 配置")
        print()
        print(f"  {color('1', '1;36')}  安装或重新配置")
        print(f"  {color('2', '1;36')}  更新出口链接")
        print(f"  {color('3', '1;36')}  查看服务状态和上次应用结果")
        print(f"  {color('4', '1;36')}  设置出口故障时自动直连")
        print(f"  {color('5', '1;36')}  更新分流规则")
        print(f"  {color('0', '1;36')}  退出\n")
        choice = prompt("请选择")
        try:
            if choice == "0":
                return
            if choice == "1":
                heading("安装或重新配置")
                path, service = prompt_target()
                if install(path, service, prompt_outbound(), first_install=True):
                    save_manager(script_data, path, service)
                    target = (path, service)
            elif choice == "2" and target:
                heading("更新出口链接")
                path, service = target
                install(path, service, prompt_outbound())
            elif choice == "3":
                show_service_status(target)
                prompt("按回车返回主菜单")
            elif choice == "4" and target:
                heading("设置出口故障时自动直连")
                print("  1  开启\n  2  关闭\n  0  返回")
                mode = prompt("请选择", "0")
                if mode in {"1", "2"}:
                    install(*target, None, failover=mode == "1")
                elif mode != "0":
                    status("提示", "请输入 0、1 或 2。", "33")
            elif choice == "5" and target:
                heading("更新分流规则")
                status("规则", "将应用当前脚本的域名规则，沿用现有出口和故障回退设置。")
                install(*target, None)
            elif choice in {"2", "4", "5"}:
                status("提示", "请先选择 1 完成安装。", "33")
            else:
                status("提示", "请输入 0 到 5。", "33")
        except SetupError as error:
            status("错误", str(error), "31")
        except (OSError, ValueError, subprocess.SubprocessError, getpass.GetPassWarning) as error:
            status("错误", f"操作失败（{type(error).__name__}）。请检查文件路径、JSON 格式与服务状态。", "31")


def main():
    script = Path(__file__).resolve()
    if not sys.stdin.isatty():
        raise SetupError("请在 Debian 服务器终端运行此脚本。")
    if os.geteuid() != 0:
        if script == COMMAND_PATH:
            if os.access("/usr/bin/sudo", os.X_OK):
                os.execv("/usr/bin/sudo", ["sudo", "--", str(COMMAND_PATH)])
            raise SetupError("请切换到 root 后运行 gg。")
        raise SetupError("请在 root 终端使用 python3 运行此脚本。")
    with open("/run/lock/v2ray-google-route.lock", "a", opener=private_lock) as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        menu(script, prepare_manager(script))


def private_lock(path, flags):
    return os.open(path, flags | os.O_NOFOLLOW, 0o600)


if __name__ == "__main__":
    try:
        main()
    except SetupError as error:
        sys.exit(str(error))
    except (EOFError, KeyboardInterrupt):
        sys.exit("已取消。")
    except BlockingIOError:
        sys.exit("已有脚本实例正在运行。")
    except (OSError, subprocess.SubprocessError, ValueError, TypeError, AttributeError,
            IndexError, getpass.GetPassWarning) as error:
        sys.exit(f"操作失败（{type(error).__name__}）。请检查文件路径、JSON 格式与服务状态。")
