"""Складання й запуск служби: конфігурація -> таблиця правил, журнал, проксі-служби, Admin API."""
import json
import os
import threading

from .admin import make_server
from .core import Firewall
from .eventlog import EventLog
from .proxy import TCPService, UDPService
from .rules import RuleSet

DEFAULT_CONFIG = {
    "default_policy": "allow",
    "admin": {"host": "127.0.0.1", "port": 8081, "token": ""},
    "logging": {"path": "logs/events.jsonl", "max_bytes": 1048576, "backups": 5, "log_allowed": True},
    "rules_file": "rules.json",
    "services": [],
    "rules": [],
}


def load_config(path):
    with open(path, encoding="utf-8") as f:
        user = json.load(f)
    cfg = {k: (dict(v) if isinstance(v, dict) else v) for k, v in DEFAULT_CONFIG.items()}
    for k, v in user.items():
        if isinstance(cfg.get(k), dict) and isinstance(v, dict):
            cfg[k].update(v)
        else:
            cfg[k] = v
    if cfg["default_policy"] not in ("allow", "deny"):
        raise ValueError("default_policy: допустимі значення allow або deny")
    admin = cfg["admin"]
    if admin["host"] not in ("127.0.0.1", "localhost", "::1") and not admin.get("token"):
        raise ValueError("Admin API на не-loopback адресі потребує admin.token у конфігурації")
    for s in cfg["services"]:
        for key in ("proto", "listen_host", "listen_port", "target_host", "target_port"):
            if key not in s:
                raise ValueError(f"служба {s}: відсутнє поле {key}")
        if str(s["proto"]).upper() not in ("TCP", "UDP"):
            raise ValueError(f"служба {s.get('name')}: proto має бути TCP або UDP")
    return cfg


class Service:
    def __init__(self, cfg, base_dir="."):
        self.cfg = cfg
        join = lambda p: p if os.path.isabs(p) else os.path.join(base_dir, p)
        lg = cfg["logging"]
        self.log = EventLog(join(lg["path"]), lg["max_bytes"], lg["backups"])
        self.rules_file = join(cfg["rules_file"]) if cfg.get("rules_file") else None
        self.rules = RuleSet(self.rules_file)
        self.fw = Firewall(self.rules, self.log, cfg["default_policy"], lg.get("log_allowed", True))
        self.services, self.admin, self._threads = [], None, []
        self.startup_notes = []

    def _load_rules(self):
        if self.rules_file and os.path.exists(self.rules_file):
            an = self.rules.load(self.rules_file)
            self.startup_notes.append(f"правила завантажено з {self.rules_file}: {len(self.rules)}")
        else:
            an = self.rules.replace_all(self.cfg.get("rules", []), save=True)
            self.startup_notes.append(f"початкові правила з конфігурації: {len(self.rules)}")
        if an["conflicts"] or an["duplicates"]:
            self.startup_notes.append(f"УВАГА: у таблиці {len(an['duplicates'])} дублікатів і {len(an['conflicts'])} конфліктів")

    def start(self):
        self._load_rules()
        for i, s in enumerate(self.cfg["services"], 1):
            name = s.get("name") or f"{s['proto'].lower()}-{s['listen_port']}"
            cls = TCPService if str(s["proto"]).upper() == "TCP" else UDPService
            svc = cls(self.fw, name, s["listen_host"], int(s["listen_port"]), s["target_host"], int(s["target_port"]))
            svc.start()
            self.services.append(svc)
        a = self.cfg["admin"]
        self.admin = make_server(self.fw, a["host"], int(a["port"]), a.get("token", ""), self.rules_file)
        t = threading.Thread(target=self.admin.serve_forever, daemon=True, name="admin")
        t.start()
        self.log.write("server.start", services=[f"{s.name_}:{s.listen[1]}" for s in self.services],
                       admin=f"{a['host']}:{a['port']}", rules=len(self.rules), default_policy=self.fw.default_policy,
                       auth="token" if a.get("token") else "none")
        return self

    def reload_rules(self):
        an = self.rules.load(self.rules_file)
        self.log.write("admin.reload", remote="signal", rules=len(self.rules), conflicts=len(an["conflicts"]))
        return an

    def stop(self):
        for s in self.services:
            s.stop()
        if self.admin:
            self.admin.shutdown()
            self.admin.server_close()
        self.log.write("server.stop")
