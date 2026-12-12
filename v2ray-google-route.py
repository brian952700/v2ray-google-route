#!/usr/bin/python3
# Managed by v2ray-google-route.
"""Interactively configure Google service routing on a V2Fly systemd server."""

import base64
import binascii
from datetime import datetime
import fcntl
import getpass
import hashlib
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


VERSION = "2.0.1"
WARP_TAG = "warp-out"
STALE_SECONDS = 90
BACKUP_COUNT = 5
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
# Released lists are immutable. Append a new snapshot when changing the rules.
DOMAINS_19 = (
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
)
DOMAINS_18 = tuple(d for d in DOMAINS_19 if d != "full:notebook.google.com")
DOMAINS_22 = DOMAINS_19 + (
    "domain:accounts.google.com",
    "domain:myaccount.google.com",
    "full:oauth2.googleapis.com",
)
CURRENT_DOMAINS = DOMAINS_22
KNOWN_DOMAINS = tuple(frozenset(ds) for ds in (DOMAINS_18, DOMAINS_19, DOMAINS_22, CURRENT_DOMAINS))
GOOGLE_RULE = {"type": "field", "domain": list(CURRENT_DOMAINS), "outboundTag": TAG}
FAILOVER_RULE = {"type": "field", "domain": list(CURRENT_DOMAINS), "balancerTag": FAILOVER_TAG}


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
    print(color("┄" * 36, "90"))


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
            legacy = "@" not in payload
            if legacy:
                payload = base64_text(unquote(payload))
            credentials, host = payload.rsplit("@", 1)
            host_parts = urlsplit("//" + host)
            if host_parts.path not in {"", "/"} or host_parts.username is not None:
                raise SetupError("Shadowsocks 链接的地址格式无效。")
            address, port = endpoint(host_parts)
            if not legacy:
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


def command(args, timeout=120, **kwargs):
    return subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          timeout=timeout, check=False, **kwargs)


def service_core(service, path, expected_pid=None):
    result = command(["systemctl", "show", "-p", "MainPID", "--value", "--", service], timeout=8)
    pid = result.stdout.strip()
    if result.returncode or not pid.isdigit() or int(pid) <= 0:
        raise SetupError("指定服务必须正在运行，才能核对它实际加载的配置。")
    if expected_pid is not None and pid.decode() != expected_pid:
        raise SetupError("核对配置时主进程已变化。")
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
        if (flag.lstrip("-") in {"c", "config", "format"} and flag.startswith("-")
                and not separator and index + 1 >= len(flags)):
            raise SetupError("服务的配置参数不完整。")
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
            if candidate != path and command([core, *flags, str(candidate)], cwd=cwd, env=env).returncode:
                raise SetupError("V2Ray 未通过新配置校验。请检查内核版本和出口传输兼容性。")
            return
    raise SetupError("V2Ray 未通过原配置校验，或此版本的校验命令不受支持。")


def is_direct(outbound):
    return (outbound.get("protocol") == "freedom"
            and not (outbound.get("settings") or {}).get("redirect")
            and not outbound.get("proxySettings")
            and not (outbound.get("streamSettings") or {}).get("sockopt", {}).get("dialerProxy"))


def unique_keys(items):
    result = dict(items)
    if len(result) != len(items):
        raise SetupError("JSON 存在同名字段，已停止以免丢失配置。")
    return result


def decode_config(data):
    try:
        cfg = json.loads(data, object_pairs_hook=unique_keys)
    except json.JSONDecodeError as error:
        raise SetupError(f"配置不是标准 JSON，请检查第 {error.lineno} 行、第 {error.colno} 列。") from None
    if not isinstance(cfg, dict) or not isinstance(cfg.get("routing", {}), dict):
        raise SetupError("配置根节点和 routing 必须是 JSON 对象。")
    for obj, name in ((cfg, "inbounds"), (cfg, "outbounds"),
                      (cfg.get("routing", {}), "rules"), (cfg.get("routing", {}), "balancers")):
        entries = obj.get(name, [])
        if not isinstance(entries, list) or not all(isinstance(v, dict) for v in entries):
            raise SetupError(f"配置中的 {name} 必须是对象数组。")
    return cfg


def managed_rule(rules):
    found = [r for r in rules if r.get("outboundTag") == TAG or r.get("balancerTag") == FAILOVER_TAG]
    if not found:
        return None
    if len(found) != 1:
        raise SetupError("有多条规则引用 gg 出口，已停止以保留原规则。")
    rule = found[0]
    domains = rule.get("domain")
    template = FAILOVER_RULE if "balancerTag" in rule else GOOGLE_RULE
    if (not isinstance(domains, list) or not all(isinstance(d, str) for d in domains)
            or rule != {**template, "domain": domains}):
        raise SetupError("gg 规则包含自定义字段或类型异常，已保留原配置。")
    keys = frozenset(domains)
    if len(keys) != len(domains) or keys not in KNOWN_DOMAINS:
        delta = len(keys.symmetric_difference(CURRENT_DOMAINS))
        raise SetupError(f"gg 域名列表有重复项或未知修改（与本版相差 {delta} 项），请先核对。")
    return rule


def merge(config, outbound, failover=None, *, rules_only=False, update_domains=True):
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
    old = by_tag.get(TAG)
    rule = managed_rule(rules)
    if (old is None) != (rule is None) or (rules_only and rule is None):
        raise SetupError("gg 出口或规则不完整，已保留现有配置。")
    if old is not None and old.get("protocol") not in {"vless", "shadowsocks"}:
        raise SetupError("gg 出口标签已被其他协议占用。")
    active = rule is not None and "balancerTag" in rule
    bal = [b for b in balancers if b.get("tag") == FAILOVER_TAG]
    direct = by_tag.get(FALLBACK_TAG)
    if active:
        if (bal != [FAILOVER_BALANCER] or direct != FALLBACK_OUTBOUND
                or config.get("observatory") != FAILOVER_OBSERVATORY):
            raise SetupError("自动直连配置不完整，已停止更新。")
    elif bal or direct:
        raise SetupError("配置中存在同名的自动直连出口或负载均衡器。")
    enabled = active if failover is None else failover
    if enabled and (any(key in config for key in ("burstObservatory", "multiObservatory"))
                    or ("observatory" in config and not active)
                    or any(t.startswith(TAG) and t != TAG for t in by_tag)):
        raise SetupError("现有出口标签或健康检查与自动直连功能冲突。")
    if any(r.get("outboundTag") == FALLBACK_TAG for r in rules):
        raise SetupError("已有其他规则引用自动直连的保留出口。")

    if rule is not None:
        # Preserve rule priority, all non-gg entries and the user's outbound order.
        new_rule = dict(FAILOVER_RULE if enabled else GOOGLE_RULE)
        if not update_domains or set(rule["domain"]) == set(CURRENT_DOMAINS):
            new_rule["domain"] = rule["domain"]
        rules[rules.index(rule)] = new_rule
        if rules_only:
            return
        outbounds[outbounds.index(old)] = outbound
        if failover is None:
            return
    else:
        # Keep every existing rule in order, including local exceptions and API routes.
        freedom = next((entry for entry in outbounds
                        if entry.get("tag") != WARP_TAG and is_direct(entry)), None)
        if freedom is not None:
            outbounds.remove(freedom)
        outbounds.insert(0, freedom or {"protocol": "freedom", "settings": {}})
        outbounds.append(outbound)
        protected = {t for t, o in by_tag.items() if o.get("protocol") == "blackhole"}
        api_tag = (config.get("api") or {}).get("tag")
        if api_tag:
            protected.add(api_tag)
        position = max((i + 1 for i, r in enumerate(rules) if r.get("outboundTag") in protected),
                       default=0)
        rules.insert(position, dict(FAILOVER_RULE if enabled else GOOGLE_RULE))
        if not enabled:
            return

    configure_status_api(config, rules, enabled)
    if enabled and STATUS_RULE not in rules:
        rules.insert(0, STATUS_RULE)
    elif not enabled and STATUS_RULE in rules:
        rules.remove(STATUS_RULE)
    if enabled and not active:
        outbounds.append(FALLBACK_OUTBOUND)
        routing.setdefault("balancers", []).append(FAILOVER_BALANCER)
        config["observatory"] = FAILOVER_OBSERVATORY
    elif active and not enabled:
        outbounds.remove(direct)
        balancers.remove(bal[0])
        if not balancers:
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
        if any(item.get("tag") == STATUS_API["tag"] for item in config["outbounds"]):
            raise SetupError("已有出口占用 gg 状态接口的标签。")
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
        "curl", "-q", "-fsS", "--noproxy", "*", "--max-time", "3", "--http2-prior-knowledge",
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
    if state != "active":
        status("当前线路", "服务未运行或状态未知，无法确认。", "33")
        return
    cfg = decode_config(path.read_bytes())
    rules = cfg.get("routing", {}).get("rules", [])
    present = has_private_block(cfg)
    status("私网规则", ("配置含 " if present else "未找到 ") + "geoip:private → blackhole",
           "32" if present else "33")
    warp_count = sum(is_warp_rule(r) for r in rules)
    if warp_count:
        status("现有规则", f"仍有 {warp_count} 条指向 {WARP_TAG}。", "33")
    rule = managed_rule(rules)
    exits = cfg.get("outbounds", [])
    targets = [o for o in exits if o.get("tag") == TAG]
    if rule is None or len(targets) != 1:
        status("分流出口", "未找到完整的 gg 配置。", "33")
        return
    protocol = {"vless": "VLESS", "shadowsocks": "Shadowsocks"}.get(targets[0].get("protocol"))
    status("出口协议", protocol or "未知")
    status("默认出口", "本机直连" if exits and is_direct(exits[0]) else "自定义，请核对配置")
    if "balancerTag" not in rule:
        status("故障回退", "已关闭 · 未持续探测")
        status("分流策略", "匹配时固定使用添加的出口")
        return
    if (cfg.get("observatory") != FAILOVER_OBSERVATORY
            or FAILOVER_BALANCER not in cfg["routing"].get("balancers", [])
            or FALLBACK_OUTBOUND not in exits):
        status("当前线路", "回退配置异常，无法确认。", "33")
        return
    status("故障回退", "已开启 · 30 秒")
    if (cfg.get("api") != STATUS_API or STATUS_RULE not in rules
            or STATUS_INBOUND not in cfg.get("inbounds", [])):
        status("出口探测", "请用菜单 4 → 1 补装状态接口。", "33")
        return
    observation = read_observation()
    if observation is None:
        status("出口探测", "等待首次结果，预计暂走本机直连。", "33")
        return
    alive, delay, timestamp = observation
    age = int(time.time()) - timestamp if isinstance(timestamp, int) else -1
    if age < 0 or age > STALE_SECONDS:
        status("最近探测", f"{age} 秒前 · 已过期" if age >= 0 else "时间异常或缺失", "33")
        status("当前线路", "待确认，请稍后再查。", "33")
        return
    usable = alive and delay < 99999999
    detail = f"可达 · {delay} ms" if usable else "未通过"
    style = "32" if usable else "33"
    status("最近探测", f"{detail} · {age} 秒前", style)
    status("匹配规则", "新连接预计走添加的出口" if usable else "新连接预计回退到本机直连", style)


def write_file(path, data, source, metadata, prefix):
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=prefix, delete=False) as stream:
        temporary = Path(stream.name)
        try:
            stream.write(data)
            stream.flush()
            if source:
                os.fchown(stream.fileno(), metadata.st_uid, metadata.st_gid)
                shutil.copystat(source, temporary)
                os.utime(temporary, None)
            os.fsync(stream.fileno())
        except BaseException:
            temporary.unlink(missing_ok=True)
            raise
    return temporary


def service_fields(service):
    result = command([
        "systemctl", "show", "--no-pager", "-p", "LoadState", "-p", "ActiveState",
        "-p", "SubState", "-p", "MainPID", "-p", "ActiveEnterTimestamp", "--", service,
    ], timeout=8)
    fields = dict(line.split("=", 1) for line in os.fsdecode(result.stdout).splitlines() if "=" in line)
    if result.returncode or fields.get("LoadState") != "loaded" or not fields.get("ActiveState"):
        raise SetupError("无法读取服务状态，请检查 systemd 服务名。")
    return fields


def running_pid(fields):
    pid = fields.get("MainPID", "")
    if (fields.get("ActiveState") == "active" and fields.get("SubState") == "running"
            and pid.isdigit() and int(pid) > 0):
        return pid
    return None


def restart(service, path):
    if command(["systemctl", "restart", "--", service]).returncode:
        raise SetupError("systemd 重启命令失败。")
    pid = None
    for _ in range(3):
        time.sleep(1)
        current = running_pid(service_fields(service))
        if not current or (pid and current != pid):
            raise SetupError("观察期间服务停止或主进程发生变化。")
        pid = current
    service_core(service, path, expected_pid=pid)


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


def read_record():
    try:
        value = json.loads(RESULT_PATH.read_bytes())
        if not isinstance(value, dict) or not all(
            isinstance(value.get(k), str) for k in ("path", "service", "result", "time")
        ):
            raise ValueError
        if (not Path(value["path"]).is_absolute() or
                not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.@-]*\.service", value["service"])):
            raise ValueError
        return value
    except FileNotFoundError:
        return {}
    except (OSError, ValueError):
        return None


def show_service_status(target):
    heading("服务与出口状态")
    saved = read_record()
    path, service = target or (Path((saved or {}).get("path", "/etc/v2ray/config.json")),
                               (saved or {}).get("service", "v2ray.service"))
    print(f"  服务名称  {service}\n  配置文件  {path}\n")
    try:
        fields = service_fields(service)
        pid = running_pid(fields)
        state = fields["ActiveState"]
        detail = fields.get("SubState", "未知")
        status("服务状态", f"{state} ({detail})" + (f" · PID {pid}" if pid else ""), "32" if pid else "33")
        if pid:
            if fields.get("ActiveEnterTimestamp"):
                status("启动时间", fields["ActiveEnterTimestamp"])
            core, cwd, env = service_core(service, path, expected_pid=pid)
            try:
                version = command([core, "version"], cwd=cwd, env=env, timeout=3)
                match = re.search(rb"V2Ray ([0-9.]+)", version.stdout)
                if match:
                    status("内核版本", match.group(1).decode())
            except (OSError, subprocess.SubprocessError):
                pass
        print()
        show_outbound_status(path, state if pid else None)
    except (SetupError, OSError, ValueError, TypeError, AttributeError,
            OverflowError, subprocess.SubprocessError) as error:
        status("状态查询", str(error) if isinstance(error, SetupError) else "读取失败，请核对服务和配置。", "33")
    print()
    if saved is None:
        status("上次应用", "历史记录不可用。", "33")
        return
    if (saved.get("path"), saved.get("service")) != (str(path), service):
        status("上次应用", "此配置暂无应用记录。", "33")
        return
    messages = {
        "success": ("重启和配置路径检查通过。", "32"),
        "rolled_back": ("应用失败，已恢复原配置并通过重启检查。", "33"),
        "recovery_failed": ("应用和恢复检查均未通过，请检查服务及备份。", "31"),
        "replace_failed": ("替换失败，未发起重启。", "31"),
        "restart_failed": ("手动重新加载未通过检查，磁盘配置未改写。", "31"),
        "pending": ("操作中断或未记录最终结果。", "33"),
    }
    message, style = messages.get(saved.get("result"), ("结果未知。", "33"))
    status("上次应用", message, style)
    status("记录时间", saved["time"])


def backup_prefix(path):
    key = hashlib.sha256(os.fsencode(path)).hexdigest()[:16]
    return f".v2ray-backup-gg2-{key}-"


def rotate_backups(path):
    # Only rotate matching private files created by v2. Never touch v1 backups.
    pattern = re.compile(re.escape(backup_prefix(path)) + r"\d{19}-[a-z0-9_]{8}")
    owned = []
    for item in path.parent.iterdir():
        if pattern.fullmatch(item.name):
            meta = item.lstat()
            if (stat.S_ISREG(meta.st_mode) and meta.st_uid == 0 and meta.st_nlink == 1
                    and stat.S_IMODE(meta.st_mode) == 0o600):
                owned.append(item)
    for obsolete in sorted(owned)[1:-BACKUP_COUNT]:
        obsolete.unlink()


def is_warp_rule(rule):
    # Exact outbound reference only. Do not infer ownership from a name fragment,
    # a domain, a balancer, a port or the outbound protocol.
    return rule.get("outboundTag") == WARP_TAG and "balancerTag" not in rule


def has_private_block(config):
    deny = {o["tag"] for o in config.get("outbounds", [])
            if o.get("tag") and o.get("protocol") == "blackhole"}
    return any(r.get("outboundTag") in deny and isinstance(r.get("ip"), list)
               and "geoip:private" in r["ip"]
               for r in config.get("routing", {}).get("rules", []))


def takeover(config, registered):
    rules = config.get("routing", {}).get("rules", [])
    kept = [r for r in rules if not is_warp_rule(r)]
    removed = len(rules) - len(kept)
    if removed and ((config.get("api") or {}).get("tag") == WARP_TAG
                    or any(o.get("tag") == WARP_TAG and o.get("protocol") in {"blackhole", "dns"}
                           for o in config.get("outbounds", []))):
        raise SetupError("warp-out 被拦截、DNS 或 API 占用，已停止接管，未修改配置。")
    if registered:
        status("注意", "此路径已登记，但 gg 出口已消失，可能被其他程序改写。", "33")
        if prompt("输入 reset 重新接管，回车取消") != "reset":
            status("取消", "已保留原配置。", "33")
            return False
    if rules:
        status("原有规则", f"共 {len(rules)} 条 · 保留 {len(kept)} 条")
        if removed:
            status("WARP 清理", f"确认后仅移除指向 {WARP_TAG} 的 {removed} 条规则，保留出口定义。", "33")
        else:
            status("WARP 清理", f"未发现指向 {WARP_TAG} 的规则，不删除任何原规则。", "32")
        if has_private_block(config):
            status("私网规则", "保留 geoip:private → blackhole", "32")
        rules[:] = kept
    return True


def check_unchanged(path, metadata, original, service, core, cwd):
    current = path.stat()
    if (not os.path.samestat(current, metadata) or current.st_nlink != 1
            or (current.st_mode, current.st_uid, current.st_gid) !=
               (metadata.st_mode, metadata.st_uid, metadata.st_gid)
            or path.read_bytes() != original):
        raise SetupError("配置或权限已被其他程序修改，请重新操作。")
    if service_core(service, path)[:2] != (core, cwd):
        raise SetupError("服务运行方式已变化，请重新操作。")


def apply_changes(path, service, candidate, original, metadata):
    prefix = f"{backup_prefix(path)}{time.time_ns()}-"
    backup = write_file(path, original, None, metadata, prefix)
    status("备份位置", str(backup))
    record_application(path, service, "pending")
    try:
        os.replace(candidate, path)
    except OSError:
        finish_application(path, service, "replace_failed")
        raise SetupError("替换配置失败，未重启服务。请检查目录权限和磁盘空间。") from None
    try:
        status("正在应用", f"重启 {service} 并核对主进程和配置…")
        restart(service, path)
    except BaseException as error:
        restored = False
        try:
            restore = write_file(path, original, path, metadata, ".v2ray-restore-")
            try:
                os.replace(restore, path)
            finally:
                restore.unlink(missing_ok=True)
            restart(service, path)
            restored = True
        except (SetupError, OSError, subprocess.SubprocessError, KeyboardInterrupt, ValueError):
            pass
        finish_application(path, service, "rolled_back" if restored else "recovery_failed")
        reason = str(error) if isinstance(error, SetupError) else "应用中断或服务检查失败。"
        if restored:
            raise SetupError(reason + "已恢复原配置，重启检查通过。") from None
        raise SetupError(f"{reason}恢复检查失败，请检查 systemd。备份位于 {backup}") from None
    finish_application(path, service, "success")
    status("应用成功", f"{service} 正在运行。", "32")
    try:
        rotate_backups(path)
    except OSError:
        status("备份提示", "未能完成备份轮换，已保留本次配置。", "33")


def install(path, service, outbound, failover=None, *, first_install=False, registered=False):
    heading("确认配置")
    print(f"  配置文件  {path}\n  服务名称  {service}")
    core, cwd, env = service_core(service, path)
    metadata = path.stat()
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
        raise SetupError("配置必须是普通文件，且不能有多个硬链接。")
    original = path.read_bytes()
    config = decode_config(original)
    existing = next((o for o in config.get("outbounds", []) if o.get("tag") == TAG), None)
    rules_only = outbound is None and failover is None
    if existing is None:
        if not first_install or outbound is None:
            raise SetupError("找不到 gg 出口，请先用菜单 1 核对并登记配置。")
        if not takeover(config, registered):
            return False
    if outbound is None:
        outbound = existing
    old_count = 0
    if rules_only:
        old = managed_rule(config.get("routing", {}).get("rules", []))
        old_count = len(old["domain"]) if old else 0
    merge(config, outbound, failover, rules_only=rules_only, update_domains=rules_only or first_install)
    rule = managed_rule(config["routing"]["rules"])
    enabled = "balancerTag" in rule
    protocol = {"vless": "VLESS", "shadowsocks": "Shadowsocks"}[outbound["protocol"]]
    status("出口协议", protocol)
    status("故障回退", "已开启 · 30 秒" if enabled else "已关闭")
    if rules_only:
        status("匹配条件", f"{old_count} → {len(CURRENT_DOMAINS)} 项")
    previous = json.loads(original)
    if failover is True and STATUS_RULE not in previous.get("routing", {}).get("rules", []):
        status("状态接口", "将添加本机专用的探测接口、入站及路由。")
    if config == previous:
        status("无需更新", "磁盘配置相同，跳过写入、备份和自动重启。", "32")
        if first_install:
            return True
        if rules_only and prompt("如需强制重启，输入 restart，回车返回") == "restart":
            validate(path, path, core, cwd, env)
            check_unchanged(path, metadata, original, service, core, cwd)
            record_application(path, service, "pending")
            try:
                restart(service, path)
            except BaseException:
                finish_application(path, service, "restart_failed")
                raise
            finish_application(path, service, "success")
            status("重启成功", f"{service} 正在运行。", "32")
        return False
    data = (json.dumps(config, ensure_ascii=False, indent=2, allow_nan=False) + "\n").encode()
    status("校验配置", "正在检查原配置与新配置…")
    candidate = write_file(path, data, path, metadata, ".v2ray-candidate-")
    try:
        validate(path, candidate, core, cwd, env)
        status("校验通过", "重启时现有连接可能短暂中断。", "33")
        if prompt("输入 yes 应用并重启，回车取消").lower() != "yes":
            status("已取消", "原配置未改动。", "33")
            return False
        if enabled and config.get("api") == STATUS_API:
            prepare_status_socket(service)
        check_unchanged(path, metadata, original, service, core, cwd)
        apply_changes(path, service, candidate, original, metadata)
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


def update_manager(data):
    if COMMAND_PATH.exists() and COMMAND_PATH.read_bytes() == data:
        if stat.S_IMODE(COMMAND_PATH.stat().st_mode) != 0o755:
            COMMAND_PATH.chmod(0o755)
        return False
    install_manager_file(COMMAND_PATH, data, 0o755)
    return True


def save_manager(script_data, path, service):
    update_manager(script_data)
    settings = (json.dumps({"path": str(path), "service": service}) + "\n").encode()
    if not STATE_PATH.exists() or STATE_PATH.read_bytes() != settings:
        install_manager_file(STATE_PATH, settings, 0o600)
    status("登记完成", "以后输入 gg 打开管理菜单。", "32")


def saved_target():
    if not STATE_PATH.exists():
        return None
    try:
        settings = json.loads(STATE_PATH.read_bytes())
        path, service = Path(settings["path"]), settings["service"]
        if not path.is_absolute() or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.@-]*\.service", service):
            raise ValueError
        return path, service
    except (ValueError, TypeError, KeyError):
        raise SetupError(f"管理设置损坏，请核对 {STATE_PATH} 的 path 和 service。原配置未动。") from None


def menu(script, script_data):
    target = saved_target()
    if target and script != COMMAND_PATH:
        if update_manager(script_data):
            status("更新成功", f"gg v{VERSION} 已安装，V2Ray 未重启。", "32")
        else:
            status("无需更新", f"已安装相同的 gg v{VERSION}。", "32")
    while True:
        heading(f"V2Ray · Google 分流管理    v{VERSION}")
        if target:
            path, service = target
            print(f"  服务  {service}\n  配置  {path}")
        else:
            print("  尚未登记配置，请先选择 1")
        print()
        for number, text in (("1", "安装或重新配置"), ("2", "更换出口链接"),
                             ("3", "服务与出口状态"), ("4", "故障自动直连"),
                             ("5", "应用本地分流规则"), ("0", "退出")):
            if number == "0":
                print()
            print(f"  {color(number, '1;36')}  {text}")
        print(color("┄" * 36, "90"))
        choice = prompt("请选择 [0-5]")
        try:
            if choice == "0":
                return
            if choice == "1":
                heading("安装或重新配置")
                path, service = prompt_target()
                known = target is not None and target[0] == path
                if install(path, service, prompt_outbound(), first_install=True, registered=known):
                    save_manager(script_data, path, service)
                    target = (path, service)
            elif choice == "2" and target:
                heading("更换出口链接")
                install(*target, prompt_outbound())
            elif choice == "3":
                show_service_status(target)
                prompt("按回车返回主菜单")
            elif choice == "4" and target:
                heading("故障自动直连")
                status("说明", "开启后约每 30 秒探测，失败时新连接使用本机 IP。", "33")
                print("\n  1  开启\n  2  关闭\n  0  返回")
                mode = prompt("请选择", "0")
                if mode in {"1", "2"}:
                    install(*target, None, failover=mode == "1")
                elif mode != "0":
                    status("提示", "请输入 0、1 或 2。", "33")
            elif choice == "5" and target:
                heading("应用本地分流规则")
                status("规则来源", f"gg v{VERSION} 内置列表 · 不联网下载")
                install(*target, None)
            elif choice in {"2", "4", "5"}:
                status("提示", "请先选择 1 完成安装。", "33")
            else:
                status("提示", "请输入 0 到 5。", "33")
        except SetupError as error:
            status("错误", str(error), "31")
        except subprocess.TimeoutExpired:
            status("超时", "服务或校验命令响应超时，请用菜单 3 检查状态。", "31")
        except OSError as error:
            status("文件或命令错误", f"{error.strerror or type(error).__name__} · 请检查路径和权限。", "31")
        except getpass.GetPassWarning:
            status("输入失败", "当前终端无法隐藏链接，请切换到交互式终端。", "31")
        except (ValueError, KeyError, TypeError, AttributeError, IndexError, subprocess.SubprocessError):
            status("操作失败", "请核对 JSON 各字段的类型、出口配置和服务状态。", "31")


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
