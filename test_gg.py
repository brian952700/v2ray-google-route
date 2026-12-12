"""Local regression tests. Never touches systemd, /etc or a live proxy."""
import base64
import copy
from contextlib import redirect_stdout
import io
import json
import os
from pathlib import Path
import runpy
import stat
import sys
import tempfile
import time
import types
import unittest
from unittest.mock import Mock, patch


SCRIPT = Path(__file__).with_name("v2ray-google-route.py")
if os.name == "nt":
    with patch.dict(sys.modules, {"fcntl": types.ModuleType("fcntl")}):
        gg = runpy.run_path(str(SCRIPT))
else:
    gg = runpy.run_path(str(SCRIPT))
G = gg["install"].__globals__
ERR = gg["SetupError"]
SERVICE = "v2ray.service"
UUID = "e90d2e40-e02c-47d7-b331-77bf23eaec08"
BASE = {
    "inbounds": [{"protocol": "vmess", "listen": "127.0.0.1", "port": 31111,
                  "settings": {"clients": [{"id": UUID}]}}],
    "outbounds": [{"protocol": "freedom", "tag": "direct"}],
}
SS = gg["parse_outbound"]("ss://aes-128-gcm:sample@127.0.0.1:31112", "ss")
VLESS = gg["parse_outbound"](
    f"vless://{UUID}@example.test:443?type=ws&security=tls&host=ws.test&path=%2Fdemo", "vless"
)


def managed(auto=False):
    cfg = copy.deepcopy(BASE)
    gg["merge"](cfg, SS, auto)
    return copy.deepcopy(cfg)


class Routing(unittest.TestCase):
    def test_share_links(self):
        stream = VLESS["streamSettings"]
        self.assertEqual(stream["tlsSettings"]["serverName"], "example.test")
        self.assertEqual(stream["wsSettings"], {"path": "/demo", "headers": {"Host": "ws.test"}})
        encoded = base64.urlsafe_b64encode(b"aes-128-gcm:p%41:ss@host.test:443").decode().rstrip("=")
        creds = base64.urlsafe_b64encode(b"aes-128-gcm:p%41:ss").decode().rstrip("=")
        for link in [encoded, creds + "@[::1]:443/", "aes-128-gcm:p%2541%3Ass@host.test:443"]:
            server = gg["parse_outbound"]("ss://" + link, "ss")["settings"]["servers"][0]
            self.assertEqual(server["password"], "p%41:ss")
        for url in [f"vless://{UUID}@example.test:443?security=reality", "ss://a:b@x:1?plugin=foo"]:
            with self.assertRaises(ERR):
                gg["parse_outbound"](url, url.split(":")[0])

    def test_rules_only_preserves_priority_api_and_outbounds(self):
        for auto in (False, True):
            for old in ("DOMAINS_18", "DOMAINS_19", "DOMAINS_22"):
                cfg = managed(auto)
                cfg["outbounds"].append({"tag": "deny", "protocol": "blackhole"})
                rules = cfg["routing"]["rules"]
                rules[-1]["domain"] = list(reversed(gg[old]))
                rules.extend([{"type": "field", "domain": ["full:ok.test"], "outboundTag": "direct"},
                              {"type": "field", "domain": ["domain:test"], "outboundTag": "deny"}])
                expected = copy.deepcopy(cfg)
                if old != "DOMAINS_22":
                    expected["routing"]["rules"][-3]["domain"] = list(gg["CURRENT_DOMAINS"])
                gg["merge"](cfg, SS, rules_only=True)
                self.assertEqual(cfg, expected)

    def test_legacy_auto_api_is_only_added_explicitly(self):
        cfg = managed(True)
        cfg["routing"]["rules"].pop(0)
        cfg["inbounds"].pop()
        del cfg["api"]
        original = copy.deepcopy(cfg)
        gg["merge"](cfg, SS, rules_only=True)
        self.assertEqual(cfg, original)
        gg["merge"](cfg, SS, True)
        self.assertEqual(cfg, managed(True))

    def test_toggle_and_change_link(self):
        cfg = managed(True)
        self.assertEqual(cfg["observatory"]["probeInterval"], "30s")
        gg["merge"](cfg, VLESS)
        self.assertIn(VLESS, cfg["outbounds"])
        self.assertIn(gg["FAILOVER_RULE"], cfg["routing"]["rules"])
        gg["merge"](cfg, VLESS, False)
        self.assertEqual(cfg["inbounds"], BASE["inbounds"])
        self.assertNotIn("api", cfg)
        self.assertNotIn("observatory", cfg)
        self.assertNotIn("balancers", cfg["routing"])
        self.assertEqual(cfg["outbounds"], BASE["outbounds"] + [VLESS])

    def test_unknown_rule_not_overwritten(self):
        for extra in [{"domain": ["full:unknown.test"]}, {"port": "443"},
                      {"domain": list(gg["CURRENT_DOMAINS"]) + [gg["CURRENT_DOMAINS"][0]]}]:
            cfg = managed()
            cfg["routing"]["rules"][0].update(extra)
            with self.assertRaises(ERR):
                gg["merge"](cfg, SS, rules_only=True)
        with self.assertRaises(ERR):
            gg["decode_config"](b'{"routing": {}, "routing": {}}')

    def test_conflicts(self):
        for addon in [{"api": {"tag": "custom"}}, {"observatory": {"probeInterval": "1m"}}]:
            with self.assertRaises(ERR):
                gg["merge"]({**managed(), **addon}, SS, True)

    def test_restart_requires_stable_pid_and_correct_path(self):
        def fields(pid):
            return {"MainPID": pid, "ActiveState": "active", "SubState": "running"}
        for pids in (["12", "12", "12"], ["12", "13"], ["0"]):
            verify = Mock()
            with patch.dict(G, {"command": Mock(return_value=types.SimpleNamespace(returncode=0)),
                                "service_core": verify,
                                "service_fields": Mock(side_effect=[fields(p) for p in pids])}), \
                    patch.object(time, "sleep"):
                if len(pids) == 3:
                    gg["restart"](SERVICE, SCRIPT)
                    verify.assert_called_once_with(SERVICE, SCRIPT, expected_pid="12")
                else:
                    with self.assertRaises(ERR):
                        gg["restart"](SERVICE, SCRIPT)
        self.assertIsNone(gg["running_pid"]({**fields("12"), "SubState": "exited"}))


class Install(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.path = self.root / "config.json"
        self.result = self.root / "last.json"
        self.log = io.StringIO()
        self.restart = Mock()
        self.validate = Mock()
        self.core = ("v2ray", self.root, {})
        for ctx in [redirect_stdout(self.log), patch("os.fchown", create=True),
                    patch.dict(G, {"service_core": Mock(return_value=self.core),
                                   "validate": self.validate, "restart": self.restart,
                                   "prepare_status_socket": Mock(), "RESULT_PATH": self.result,
                                   "STATE_PATH": self.root / "state.json",
                                   "COMMAND_PATH": self.root / "gg"})]:
            ctx.__enter__()
            self.addCleanup(ctx.__exit__, None, None, None)

    def save(self, cfg):
        self.path.write_bytes(json.dumps(cfg).encode())
        return self.path.read_bytes()

    def apply(self, outbound=None, answers=("yes",), **options):
        with patch("builtins.input", side_effect=answers):
            return gg["install"](self.path, SERVICE, outbound, **options)

    def test_noop_skips_all_writes(self):
        for auto in (True, False):
            original = self.save(managed(auto))
            self.apply(answers=[""])
            self.apply(SS, answers=[])
            self.apply(failover=auto, answers=[])
            self.assertEqual(original, self.path.read_bytes())
        self.validate.assert_not_called()
        self.restart.assert_not_called()
        self.assertEqual(list(self.root.iterdir()), [self.path])

    def test_manual_restart(self):
        original = self.save(managed())
        self.apply(answers=["restart"])
        self.restart.assert_called_once_with(SERVICE, self.path)
        self.assertEqual(original, self.path.read_bytes())
        self.assertFalse(list(self.root.glob(".v2ray-backup-*")))

    def test_takeover_and_cancel(self):
        cfg = copy.deepcopy(BASE)
        cfg["routing"] = {"rules": [{"type": "field", "outboundTag": "direct", "port": 443}]}
        original = self.save(cfg)
        for answers, known in [([""], False), (["yes"], True), (["reset", ""], True)]:
            self.assertFalse(self.apply(SS, answers, first_install=True, registered=known))
            self.assertEqual(self.path.read_bytes(), original)
        self.restart.assert_not_called()
        with self.assertRaises(ERR):
            self.apply(SS)
        self.assertTrue(self.apply(SS, ["reset", "yes"], first_install=True, registered=True))
        expected = managed()
        expected["routing"]["rules"].extend(cfg["routing"]["rules"])
        self.assertEqual(json.loads(self.path.read_bytes()), expected)
        self.assertEqual(next(self.root.glob(".v2ray-backup-*")).read_bytes(), original)
        self.assertEqual(gg["read_record"]()["result"], "success")
        self.assertFalse(list(self.root.glob(".v2ray-candidate-*")))

    def test_first_install_only_drops_exact_warp_out_rules(self):
        cfg = copy.deepcopy(BASE)
        cfg["api"] = {"tag": "api", "services": ["StatsService"]}
        cfg["outbounds"].extend([{"tag": "block", "protocol": "blackhole"},
                                 {"tag": "warp-out", "protocol": "socks"},
                                 {"tag": "warp-out-backup", "protocol": "socks"}])
        api = {"type": "field", "inboundTag": ["api-in"], "outboundTag": "api"}
        block = {"type": "field", "ip": ["geoip:private"], "outboundTag": "block"}
        warp = {"type": "field", "port": "443", "outboundTag": "warp-out"}
        similar = dict(warp, outboundTag="warp-out-backup")
        balance = {"type": "field", "port": "53", "balancerTag": "warp-out"}
        direct = {"type": "field", "domain": ["full:warp-out"], "outboundTag": "direct"}
        cfg["routing"] = {"domainStrategy": "AsIs", "balancers": [{"tag": "warp-out", "selector": ["x"]}],
                          "rules": [api, warp, block, similar, dict(warp, port="80"), balance, direct]}
        original = self.save(cfg)
        self.assertFalse(self.apply(SS, [""], first_install=True))
        self.assertEqual(self.path.read_bytes(), original)
        self.assertTrue(self.apply(SS, first_install=True))
        result = json.loads(self.path.read_bytes())
        self.assertTrue(gg["has_private_block"](result))
        self.assertEqual(result["routing"]["rules"], [api, block, gg["GOOGLE_RULE"], similar, balance, direct])
        self.assertEqual(result["routing"]["balancers"], cfg["routing"]["balancers"])
        self.assertEqual(result["outbounds"], cfg["outbounds"] + [SS])
        self.assertEqual(result["api"], cfg["api"])
        self.assertEqual(next(self.root.glob(".v2ray-backup-*")).read_bytes(), original)
        self.assertIn("保留 5 条", self.log.getvalue())

    def test_warp_out_matching_is_exact_and_only_on_first_install(self):
        rule = {"type": "field", "outboundTag": "warp-out", "port": "443"}
        for tag in ("warp", "WARP-OUT", "warp-out-alt", "other-warp-out"):
            self.assertFalse(gg["is_warp_rule"](dict(rule, outboundTag=tag)))
        self.assertFalse(gg["is_warp_rule"](dict(rule, balancerTag="pool")))
        cfg = managed()
        cfg["routing"]["rules"].append(rule)
        self.save(cfg)
        self.assertTrue(self.apply(VLESS, first_install=True, registered=True))
        self.assertIn(rule, json.loads(self.path.read_bytes())["routing"]["rules"])
        self.apply(answers=[""])
        self.assertIn(rule, json.loads(self.path.read_bytes())["routing"]["rules"])

    def test_protected_target_name_collision_aborts(self):
        cfg = copy.deepcopy(BASE)
        cfg["outbounds"].append({"tag": "warp-out", "protocol": "blackhole"})
        cfg["routing"] = {"rules": [{"type": "field", "ip": ["geoip:private"], "outboundTag": "warp-out"}]}
        original = self.save(cfg)
        with self.assertRaises(ERR):
            self.apply(SS, first_install=True)
        self.assertEqual(self.path.read_bytes(), original)
        self.restart.assert_not_called()

    def test_warp_freedom_not_promoted_to_default(self):
        cfg = copy.deepcopy(BASE)
        cfg["outbounds"] = [{"tag": "warp-out", "protocol": "freedom", "sendThrough": "127.0.0.2"}]
        self.save(cfg)
        self.assertTrue(self.apply(SS, first_install=True))
        result = json.loads(self.path.read_bytes())
        self.assertEqual(result["outbounds"][0], {"protocol": "freedom", "settings": {}})
        self.assertEqual(result["outbounds"][1], cfg["outbounds"][0])

    def test_change_while_confirming(self):
        self.save(managed())
        def changed(_):
            self.path.write_bytes(b"{}")
            return "yes"
        with self.assertRaises(ERR):
            self.apply(VLESS, answers=changed)
        self.assertEqual(self.path.read_bytes(), b"{}")
        self.restart.assert_not_called()

    def test_failed_validation(self):
        original = self.save(managed())
        self.validate.side_effect = ERR("invalid")
        with self.assertRaises(ERR):
            self.apply(VLESS)
        self.assertEqual(self.path.read_bytes(), original)
        self.assertEqual(list(self.root.iterdir()), [self.path])

    def test_replace_failure_record(self):
        original = self.save(managed())
        replace = os.replace
        def failed(src, dst):
            if dst == self.path:
                raise OSError("simulated")
            replace(src, dst)
        with patch("os.replace", side_effect=failed), self.assertRaises(ERR):
            self.apply(VLESS)
        self.assertEqual(original, self.path.read_bytes())
        self.assertEqual(gg["read_record"]()["result"], "replace_failed")
        self.restart.assert_not_called()

    def test_rollback_and_failed_recovery(self):
        for recovery, result in [(None, "rolled_back"), (ERR("wrong path"), "recovery_failed")]:
            original = self.save(managed())
            self.restart.reset_mock()
            self.restart.side_effect = [ERR("restart error"), recovery]
            with self.assertRaises(ERR):
                self.apply(VLESS)
            self.assertEqual(original, self.path.read_bytes())
            self.assertEqual(self.restart.call_count, 2)
            self.assertEqual(gg["read_record"]()["result"], result)

    def test_backup_rotation(self):
        prefix = gg["backup_prefix"](self.path)
        items = [self.root / f"{prefix}{10**18 + i}-abcdefgh" for i in range(9)]
        legacy = self.root / ".v2ray-backup-legacy"
        unrelated = self.root / (gg["backup_prefix"](self.root / "other.json") + "1000000000000000001-abcdefgh")
        for p in items + [legacy, unrelated]:
            p.write_bytes(b"x")
        meta = types.SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_uid=0, st_nlink=1)
        with patch.object(Path, "lstat", return_value=meta):
            gg["rotate_backups"](self.path)
        self.assertEqual(set(self.root.iterdir()), {items[0], *items[-5:], legacy, unrelated})

    def test_status_fresh_stale_and_stopped(self):
        self.save(managed(True))
        now = int(time.time())
        for state, sample, msg in [
            ("active", (True, 12, now), "可达"),
            ("active", (False, 99999999, now), "回退到本机直连"),
            ("active", (True, 12, now - 3600), "已过期"),
            ("active", None, "等待首次"),
            ("inactive", None, "服务未运行"),
        ]:
            out = io.StringIO()
            with patch.dict(G, {"read_observation": lambda: sample}), redirect_stdout(out):
                gg["show_outbound_status"](self.path, state)
            self.assertIn(msg, out.getvalue())
        self.save(managed())
        gg["show_outbound_status"](self.path, "inactive")
        self.assertNotIn("固定使用", self.log.getvalue())

    def test_bad_history_does_not_break_live_status(self):
        self.save(managed())
        self.result.write_bytes(b"{")
        fields = {"ActiveState": "active", "SubState": "running", "MainPID": "123"}
        with patch.dict(G, {"service_fields": lambda _: fields,
                            "command": Mock(return_value=types.SimpleNamespace(stdout=b"V2Ray 5.44.1"))}):
            gg["show_service_status"]((self.path, SERVICE))
        self.assertIn("PID 123", self.log.getvalue())
        self.assertIn("历史记录不可用", self.log.getvalue())

    def test_manager_upgrade_does_not_rewrite_same_file(self):
        self.save(managed())
        gg["save_manager"](SCRIPT.read_bytes(), self.path, SERVICE)
        with patch.dict(G, {"install_manager_file": Mock()}) as env, \
                patch("builtins.input", side_effect=["5", "", "0"]):
            gg["menu"](SCRIPT, SCRIPT.read_bytes())
            env["install_manager_file"].assert_not_called()
        self.assertEqual(gg["saved_target"](), (self.path, SERVICE))
        self.assertNotIn("sample", G["STATE_PATH"].read_text())
        self.restart.assert_not_called()


if __name__ == "__main__":
    unittest.main(verbosity=2)
