import http.client
import json
import os
import socket
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import analyze_logs
import backend
import fwclient
from fw.eventlog import EventLog
from fw.rules import Rule, RuleSet, classify
from fw.service import Service, load_config
from http.server import ThreadingHTTPServer


def free_port(kind=socket.SOCK_STREAM):
    s = socket.socket(socket.AF_INET, kind)
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def R(**kw):
    d = dict(action="deny", proto="TCP")
    d.update(kw)
    return d


class TestRules(unittest.TestCase):
    def test_defaults_and_validation(self):
        r = Rule.from_dict({"action": "DENY"})
        self.assertEqual((r.action, r.proto, r.priority, r.enabled, r.direction), ("deny", "TCP", 100, True, "any"))
        for bad in ({"action": "drop"}, {"proto": "ICMP"}, {"src_ip_cidr": "300.1.1.1"}, {"dst_port": 70000},
                    {"src_port": "x"}, {"priority": -1}, {"enabled": "yes"}, {"direction": "up"}, {"color": 1}):
            with self.assertRaises(ValueError, msg=str(bad)):
                Rule.from_dict(bad)

    def test_cidr_is_normalised(self):
        self.assertEqual(Rule.from_dict({"src_ip_cidr": "10.1.2.3/8"}).to_dict()["src_ip_cidr"], "10.0.0.0/8")
        self.assertEqual(Rule.from_dict({"src_ip_cidr": "any"}).to_dict()["src_ip_cidr"], "0.0.0.0/0")

    def test_match_ip_port_proto_direction(self):
        rs = RuleSet()
        rs.add(R(src_ip_cidr="10.0.0.0/24", dst_port=80, direction="in", priority=1))
        self.assertIsNotNone(rs.decide("in", "TCP", "10.0.0.5", 1234, "1.1.1.1", 80))
        self.assertIsNone(rs.decide("in", "TCP", "10.0.1.5", 1234, "1.1.1.1", 80))   # інша підмережа
        self.assertIsNone(rs.decide("in", "TCP", "10.0.0.5", 1234, "1.1.1.1", 81))   # інший порт
        self.assertIsNone(rs.decide("in", "UDP", "10.0.0.5", 1234, "1.1.1.1", 80))   # інший протокол
        self.assertIsNone(rs.decide("out", "TCP", "10.0.0.5", 1234, "1.1.1.1", 80))  # інший напрямок

    def test_src_port_match(self):
        rs = RuleSet()
        rs.add(R(src_port=5555))
        self.assertIsNotNone(rs.decide("in", "TCP", "1.2.3.4", 5555, "5.6.7.8", 1))
        self.assertIsNone(rs.decide("in", "TCP", "1.2.3.4", 5556, "5.6.7.8", 1))

    def test_priority_lower_number_wins(self):
        rs = RuleSet()
        rs.add(R(action="deny", src_ip_cidr="10.0.0.0/8", priority=20))
        rs.add(R(action="allow", src_ip_cidr="10.0.0.0/24", priority=5))
        self.assertEqual(rs.decide("in", "TCP", "10.0.0.9", 1, "2.2.2.2", 1).action, "allow")
        self.assertEqual(rs.decide("in", "TCP", "10.9.0.9", 1, "2.2.2.2", 1).action, "deny")

    def test_disabled_rule_ignored(self):
        rs = RuleSet()
        rid = rs.add(R(src_ip_cidr="10.0.0.1/32", enabled=False))["rule"]["id"]
        self.assertIsNone(rs.decide("in", "TCP", "10.0.0.1", 1, "2.2.2.2", 1))
        rs.update(rid, {"enabled": True})
        self.assertIsNotNone(rs.decide("in", "TCP", "10.0.0.1", 1, "2.2.2.2", 1))

    def test_ipv6(self):
        rs = RuleSet()
        rs.add(R(src_ip_cidr="fd00::/8"))
        self.assertIsNotNone(rs.decide("in", "TCP", "fd00::1", 1, "::1", 1))
        self.assertIsNone(rs.decide("in", "TCP", "10.0.0.1", 1, "::1", 1))

    def test_hits_counter(self):
        rs = RuleSet()
        rs.add(R(src_ip_cidr="1.1.1.1/32"))
        for _ in range(3):
            rs.decide("in", "TCP", "1.1.1.1", 1, "2.2.2.2", 1)
        self.assertEqual(rs.list()[0]["hits"], 3)

    def test_ids_are_not_reused(self):
        rs = RuleSet()
        a = rs.add(R(dst_port=1))["rule"]["id"]
        rs.delete(a)
        self.assertEqual(rs.add(R(dst_port=2))["rule"]["id"], a + 1)


class TestConflicts(unittest.TestCase):
    def setUp(self):
        self.rs = RuleSet()
        self.base = self.rs.add(R(src_ip_cidr="10.0.0.1/32", priority=10))["rule"]["id"]

    def test_duplicate_rejected_any_priority(self):
        r = self.rs.add(R(src_ip_cidr="10.0.0.1/32", priority=50))
        self.assertEqual((r["status"], r["error"], r["existing_id"]), (409, "duplicate_rule", self.base))

    def test_same_conditions_same_priority_rejected(self):
        r = self.rs.add(R(action="allow", src_ip_cidr="10.0.0.1/32", priority=10))
        self.assertEqual((r["status"], r["error"]), (409, "conflict_same_priority"))

    def test_overlap_same_priority_rejected(self):
        r = self.rs.add(R(action="allow", src_ip_cidr="10.0.0.0/24", priority=10))
        self.assertEqual((r["status"], r["error"]), (409, "overlap_same_priority"))

    def test_same_conditions_other_priority_warns(self):
        r = self.rs.add(R(action="allow", src_ip_cidr="10.0.0.1/32", priority=50))
        self.assertTrue(r["ok"])
        self.assertEqual(r["warnings"][0]["code"], "conflict_shadowed")
        self.assertEqual(r["warnings"][0]["winner_id"], self.base)

    def test_partial_overlap_warns_and_winner(self):
        r = self.rs.add(R(action="allow", src_ip_cidr="10.0.0.0/24", priority=5))
        self.assertEqual(r["warnings"][0]["code"], "overlap_conflict")
        self.assertEqual(r["warnings"][0]["winner_id"], r["rule"]["id"])

    def test_same_action_overlap_is_fine(self):
        r = self.rs.add(R(src_ip_cidr="10.0.0.0/24", priority=20))
        self.assertTrue(r["ok"] and not r["warnings"])

    def test_no_overlap_no_finding(self):
        for kw in ({"src_ip_cidr": "10.0.0.2/32"}, {"proto": "UDP"}):
            r = self.rs.add(R(action="allow", priority=10, **kw))
            self.assertTrue(r["ok"], kw)
        # різні порти не перекриваються
        a = self.rs.add(R(action="allow", dst_port=443, priority=70))
        b = self.rs.add(R(action="deny", dst_port=22, priority=70))
        self.assertTrue(a["ok"] and b["ok"])

    def test_in_and_out_rules_do_not_overlap(self):
        rs = RuleSet()
        self.assertTrue(rs.add(R(direction="in", dst_port=80, priority=5))["ok"])
        r = rs.add(R(action="allow", direction="out", dst_port=80, priority=5))
        self.assertTrue(r["ok"] and not r["warnings"])
        self.assertEqual(rs.add(R(action="allow", direction="any", dst_port=80, priority=5))["error"], "overlap_same_priority")

    def test_disabled_rules_not_checked(self):
        r = self.rs.add(R(action="allow", src_ip_cidr="10.0.0.1/32", priority=10, enabled=False))
        self.assertTrue(r["ok"] and not r["warnings"])

    def test_enabling_conflicting_rule_is_checked(self):
        rid = self.rs.add(R(action="allow", src_ip_cidr="10.0.0.1/32", priority=10, enabled=False))["rule"]["id"]
        r = self.rs.update(rid, {"enabled": True})
        self.assertEqual((r["status"], r["error"]), (409, "conflict_same_priority"))
        self.assertFalse(self.rs.get(rid)["enabled"])
        self.assertTrue(self.rs.update(rid, {"enabled": True, "priority": 3})["ok"])

    def test_update_does_not_conflict_with_itself(self):
        self.assertTrue(self.rs.update(self.base, {"comment": "x", "priority": 11})["ok"])

    def test_analyze_unreachable_and_ambiguous(self):
        rs = RuleSet()
        rs.replace_all([dict(R(action="allow", src_ip_cidr="10.0.0.0/8", priority=1), id=1),
                        dict(R(src_ip_cidr="10.1.0.0/16", priority=5), id=2),
                        dict(R(action="allow", src_ip_cidr="10.1.0.0/16", priority=5), id=3)])
        an = rs.analyze()
        self.assertEqual({u["rule"]: u["kind"] for u in an["unreachable"]}, {2: "shadowed", 3: "redundant"})
        self.assertTrue(any(c["ambiguous"] for c in an["conflicts"]))

    def test_classify_is_symmetric_for_reject(self):
        a, b = Rule.from_dict(R(src_ip_cidr="10.0.0.0/24", priority=1)), Rule.from_dict(R(action="allow", priority=1))
        self.assertEqual(classify(a, b)["severity"], classify(b, a)["severity"])


class TestPersistence(unittest.TestCase):
    def test_save_load_and_atomic_reload(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "rules.json")
            rs = RuleSet(p)
            rs.add(R(src_ip_cidr="1.2.3.4/32", priority=3, comment="тест"))
            rs.add(R(dst_port=22, priority=4))
            rs2 = RuleSet(p)
            rs2.load()
            self.assertEqual([r["comment"] for r in rs2.list()][0], "тест")
            self.assertEqual(len(rs2), 2)
            with open(p, "w") as f:
                json.dump({"rules": [R(proto="ICMP")]}, f)
            with self.assertRaises(ValueError):
                rs2.load()
            self.assertEqual(len(rs2), 2)  # некоректний файл не псує поточну таблицю

    def test_replace_all_rejects_duplicate_ids(self):
        with self.assertRaises(ValueError):
            RuleSet().replace_all([dict(R(), id=1), dict(R(dst_port=1), id=1)])


class TestLog(unittest.TestCase):
    def test_write_rotate_and_ring(self):
        with tempfile.TemporaryDirectory() as d:
            lg = EventLog(os.path.join(d, "e.jsonl"), max_bytes=400, backups=2)
            for i in range(30):
                lg.write("x.test", i=i, text="я" * 20)
            files = sorted(os.listdir(d))
            self.assertEqual(files, ["e.jsonl", "e.jsonl.1", "e.jsonl.2"])
            self.assertEqual(lg.last(3)[-1]["i"], 29)
            with open(os.path.join(d, "e.jsonl"), encoding="utf-8") as f:
                rec = json.loads(f.readline())
            self.assertIn("ts", rec)
            self.assertTrue(rec["ts"].endswith("Z"))


class Env(unittest.TestCase):
    """Піднімає справжній брандмауер із TCP- та UDP-службою та цільові сервери."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.http_port, cls.udp_port = free_port(), free_port(socket.SOCK_DGRAM)
        cls.srv = ThreadingHTTPServer(("127.0.0.1", cls.http_port), backend.H)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        threading.Thread(target=backend.udp_echo, args=("127.0.0.1", cls.udp_port), daemon=True).start()
        cls.tcp_port, cls.fw_udp, cls.admin_port = free_port(), free_port(socket.SOCK_DGRAM), free_port()
        cfg = {"admin": {"host": "127.0.0.1", "port": cls.admin_port, "token": "s3cret"},
               "logging": {"path": "events.jsonl"}, "rules_file": "rules.json",
               "services": [{"name": "web", "proto": "TCP", "listen_host": "127.0.0.1", "listen_port": cls.tcp_port,
                             "target_host": "127.0.0.1", "target_port": cls.http_port},
                            {"name": "dns", "proto": "UDP", "listen_host": "127.0.0.1", "listen_port": cls.fw_udp,
                             "target_host": "127.0.0.1", "target_port": cls.udp_port}]}
        with open(os.path.join(cls.tmp.name, "config.json"), "w") as f:
            json.dump(cfg, f)
        cls.svc = Service(load_config(os.path.join(cls.tmp.name, "config.json")), cls.tmp.name).start()
        cls.log_path = os.path.join(cls.tmp.name, "events.jsonl")

    @classmethod
    def tearDownClass(cls):
        cls.svc.stop()
        cls.srv.shutdown()
        cls.tmp.cleanup()

    def setUp(self):
        for r in self.svc.rules.list():
            self.svc.rules.delete(r["id"])

    def api(self, method, path, body=None, token="s3cret"):
        c = http.client.HTTPConnection("127.0.0.1", self.admin_port, timeout=5)
        h = {"Content-Type": "application/json"}
        if token is not None:
            h["X-Admin-Token"] = token
        c.request(method, path, json.dumps(body) if body is not None else None, h)
        r = c.getresponse()
        data = json.loads(r.read() or b"{}")
        c.close()
        return r.status, data

    def get(self, src="127.0.0.1"):
        return fwclient.http("127.0.0.1", self.tcp_port, src, timeout=3)

    def events(self):
        time.sleep(0.15)
        with open(self.log_path, encoding="utf-8") as f:
            return [json.loads(l) for l in f if l.strip()]


class TestProxy(Env):
    def test_default_allow_passes_and_is_logged(self):
        ok, msg = self.get()
        self.assertTrue(ok, msg)
        e = [x for x in self.events() if x["event"] == "tcp.connect"][-1]
        self.assertEqual((e["action"], e["rule_id"], e["src_ip"]), ("allow", 0, "127.0.0.1"))
        self.assertIn("політика за замовчуванням", e["reason"])

    def test_deny_by_source_resets_and_logs(self):
        self.svc.rules.add(R(src_ip_cidr="127.0.0.2/32", priority=10, comment="блок"))
        ok, msg = self.get("127.0.0.2")
        self.assertFalse(ok)
        self.assertIn("reset", msg)
        self.assertTrue(self.get("127.0.0.3")[0])
        e = [x for x in self.events() if x.get("action") == "deny"][-1]
        for k in ("ts", "proto", "src_ip", "src_port", "dst_ip", "dst_port", "reason", "rule_id", "direction"):
            self.assertIn(k, e)
        self.assertEqual((e["proto"], e["direction"], e["src_ip"]), ("TCP", "in", "127.0.0.2"))
        self.assertIn("блок", e["reason"])

    def test_hot_toggle_without_restart(self):
        rid = self.svc.rules.add(R(src_ip_cidr="127.0.0.2/32", priority=10))["rule"]["id"]
        self.assertFalse(self.get("127.0.0.2")[0])
        self.svc.rules.update(rid, {"enabled": False})
        self.assertTrue(self.get("127.0.0.2")[0])
        self.svc.rules.update(rid, {"enabled": True})
        self.assertFalse(self.get("127.0.0.2")[0])
        self.svc.rules.delete(rid)
        self.assertTrue(self.get("127.0.0.2")[0])

    def test_higher_priority_allow_overrides_deny(self):
        self.svc.rules.add(R(src_ip_cidr="127.0.0.2/32", priority=10))
        self.assertFalse(self.get("127.0.0.2")[0])
        self.svc.rules.add(R(action="allow", src_ip_cidr="127.0.0.0/24", priority=5))
        self.assertTrue(self.get("127.0.0.2")[0])

    def test_outbound_stage_blocks_by_target_port(self):
        self.svc.rules.add(R(direction="out", dst_port=self.http_port, priority=20, comment="заборона цілі"))
        ok, _ = self.get()
        self.assertFalse(ok)
        e = [x for x in self.events() if x.get("action") == "deny"][-1]
        self.assertEqual((e["direction"], e["target_port"]), ("out", self.http_port))

    def test_inbound_rule_by_listen_port(self):
        self.svc.rules.add(R(direction="in", dst_port=self.tcp_port, priority=20))
        self.assertFalse(self.get()[0])

    def test_default_policy_deny(self):
        self.svc.fw.default_policy = "deny"
        try:
            self.assertFalse(self.get()[0])
            self.svc.rules.add(R(action="allow", src_ip_cidr="127.0.0.1/32", priority=1))
            self.assertTrue(self.get()[0])
        finally:
            self.svc.fw.default_policy = "allow"

    def test_udp_allow_and_deny(self):
        ok, msg = fwclient.udp("127.0.0.1", self.fw_udp, "127.0.0.3", "ping")
        self.assertTrue(ok and "echo:ping" in msg, msg)
        self.svc.rules.add(R(proto="UDP", src_ip_cidr="127.0.0.3/32", priority=10))
        self.assertFalse(fwclient.udp("127.0.0.1", self.fw_udp, "127.0.0.3", "ping", timeout=1)[0])
        self.assertTrue(fwclient.udp("127.0.0.1", self.fw_udp, "127.0.0.4", "ping")[0])
        e = [x for x in self.events() if x["event"] == "udp.packet" and x["action"] == "deny"][-1]
        self.assertEqual((e["proto"], e["bytes"]), ("UDP", 4))

    def test_tcp_rule_does_not_affect_udp(self):
        self.svc.rules.add(R(src_ip_cidr="127.0.0.3/32", priority=10))
        self.assertTrue(fwclient.udp("127.0.0.1", self.fw_udp, "127.0.0.3", "x")[0])


class TestAdminAPI(Env):
    def test_crud_flow(self):
        c, d = self.api("POST", "/rules", R(src_ip_cidr="127.0.0.2/32", priority=10, comment="a"))
        self.assertEqual(c, 201)
        rid = d["id"]
        self.assertEqual(self.api("GET", "/rules")[1][0]["comment"], "a")
        self.assertEqual(self.api("GET", f"/rules/{rid}")[1]["priority"], 10)
        self.assertEqual(self.api("PATCH", f"/rules/{rid}", {"enabled": False})[0], 200)
        self.assertFalse(self.api("GET", f"/rules/{rid}")[1]["enabled"])
        self.assertEqual(self.api("DELETE", f"/rules/{rid}")[0], 200)
        self.assertEqual(self.api("GET", f"/rules/{rid}")[0], 404)
        self.assertEqual(self.api("DELETE", f"/rules/{rid}")[0], 404)

    def test_validation_errors(self):
        self.assertEqual(self.api("POST", "/rules", R(proto="ICMP"))[0], 400)
        self.assertEqual(self.api("POST", "/rules", R(dst_port=99999))[0], 400)
        self.assertEqual(self.api("PATCH", "/rules/1", {"id": 5})[0], 400)  # id змінювати не можна
        self.assertEqual(self.api("PATCH", "/rules/999", {"enabled": False})[0], 404)

    def test_conflict_codes_over_http(self):
        self.api("POST", "/rules", R(src_ip_cidr="127.0.0.2/32", priority=10))
        c, d = self.api("POST", "/rules", R(src_ip_cidr="127.0.0.2/32", priority=50))
        self.assertEqual((c, d["error"]), (409, "duplicate_rule"))
        c, d = self.api("POST", "/rules", R(action="allow", src_ip_cidr="127.0.0.2/32", priority=10))
        self.assertEqual((c, d["error"]), (409, "conflict_same_priority"))
        c, d = self.api("POST", "/rules", R(action="allow", src_ip_cidr="127.0.0.0/24", priority=5))
        self.assertEqual((c, d["warnings"][0]["code"]), (201, "overlap_conflict"))
        self.assertTrue(self.api("GET", "/conflicts")[1]["conflicts"])

    def test_auth_required_and_logged(self):
        self.assertEqual(self.api("GET", "/rules", token=None)[0], 401)
        self.assertEqual(self.api("GET", "/rules", token="wrong")[0], 401)
        self.assertEqual(self.api("POST", "/rules", R(), token="wrong")[0], 401)
        self.assertEqual(len(self.svc.rules), 0)
        self.assertTrue(any(e["event"] == "admin.auth_fail" for e in self.events()))

    def test_admin_actions_are_audited(self):
        rid = self.api("POST", "/rules", R(dst_port=2222, priority=9))[1]["id"]
        self.api("PATCH", f"/rules/{rid}", {"enabled": False})
        self.api("DELETE", f"/rules/{rid}")
        ev = [e["event"] for e in self.events() if e["event"].startswith("admin.")]
        for name in ("admin.rule_add", "admin.rule_update", "admin.rule_delete"):
            self.assertIn(name, ev)

    def test_reload_from_file_applies_hot(self):
        with open(self.svc.rules_file, "w", encoding="utf-8") as f:
            json.dump({"rules": [dict(R(src_ip_cidr="127.0.0.2/32", priority=10), id=7)]}, f)
        c, d = self.api("POST", "/reload")
        self.assertEqual((c, d["rules"]), (200, 1))
        self.assertFalse(self.get("127.0.0.2")[0])
        with open(self.svc.rules_file, "w", encoding="utf-8") as f:
            f.write("{не json")
        self.assertEqual(self.api("POST", "/reload")[0], 400)
        self.assertFalse(self.get("127.0.0.2")[0])  # стара таблиця лишилась

    def test_events_and_stats_endpoints(self):
        self.get()
        c, d = self.api("GET", "/events?last=5&event=tcp.connect")
        self.assertEqual(c, 200)
        self.assertTrue(all(e["event"] == "tcp.connect" for e in d))
        self.assertGreater(self.api("GET", "/stats")[1]["allow"], 0)

    def test_non_loopback_admin_requires_token(self):
        with self.assertRaises(ValueError):
            with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
                json.dump({"admin": {"host": "0.0.0.0", "port": 1, "token": ""}}, f)
            load_config(f.name)


class TestAnalyzer(unittest.TestCase):
    def mk(self, d, lines):
        p = os.path.join(d, "e.jsonl")
        with open(p, "w", encoding="utf-8") as f:
            for l in lines:
                f.write(json.dumps(l, ensure_ascii=False) + "\n")
            f.write("{пошкоджений рядок\n")
        return p

    def flow(self, ts, src, dport, action="deny", rid=1):
        return {"ts": ts, "event": "tcp.connect", "proto": "TCP", "direction": "in", "src_ip": src, "src_port": 5000,
                "dst_ip": "127.0.0.1", "dst_port": dport, "action": action, "rule_id": rid, "reason": f"правило #{rid}"}

    def test_scan_burst_filters_and_corrupt_line(self):
        with tempfile.TemporaryDirectory() as d:
            ev = [self.flow(f"2026-01-01T10:00:0{i}.000Z", "10.0.0.9", 8000 + i) for i in range(6)]
            ev.append(self.flow("2026-01-01T10:01:00.000Z", "10.0.0.1", 80, "allow", 0))
            ev.append({"ts": "2026-01-01T10:02:00.000Z", "event": "admin.auth_fail", "remote": "10.0.0.7"})
            p = self.mk(d, ev)
            loaded = analyze_logs.load([p])
            self.assertEqual(len(loaded), 8)
            args = analyze_logs.argparse.Namespace(scan_ports=3, burst=5, window=10.0, toggles=4)
            text = "\n".join(m for _, m in analyze_logs.anomalies(loaded, args))
            self.assertIn("сканування портів", text)
            self.assertIn("сплеск відмов", text)
            self.assertIn("Admin API без правильного токена", text)
            self.assertEqual(analyze_logs.anomalies(loaded, args)[0][0], "ВИСОКИЙ")
            ns = analyze_logs.argparse.Namespace(event=None, src="10.0.0.9", dst=None, proto="tcp", action="deny",
                                                 direction=None, sport=None, dport=8002, tport=None, rule=None, reason="ПРАВИЛО",
                                                 since=None, until=None, last=None)
            self.assertEqual(len(analyze_logs.apply_filters(loaded, ns)), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
