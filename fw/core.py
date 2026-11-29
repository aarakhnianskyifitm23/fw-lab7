"""Ядро брандмауера: рішення за таблицею правил, політика за замовчуванням, статистика та журнал."""
import threading
import time


class Firewall:
    """Модель: з'єднання клієнта проходить два етапи перевірки.
    in  - вхідний етап: клієнт -> служба брандмауера (src = клієнт, dst = адреса й порт, на які слухає служба);
    out - вихідний етап: брандмауер -> цільовий сервер (src = локальна адреса, порт 0, dst = цільові адреса й порт).
    Рішення «deny» на будь-якому етапі відхиляє з'єднання; запис журналу один на з'єднання (або дейтаграму)."""

    def __init__(self, ruleset, log, default_policy="allow", log_allowed=True):
        self.rules, self.log = ruleset, log
        self.default_policy = default_policy
        self.log_allowed = log_allowed
        self.started = time.time()
        self._lock = threading.Lock()
        self.stats = {"allow": 0, "deny": 0, "tcp": 0, "udp": 0, "admin": 0}

    def decide(self, direction, proto, src, dst):
        r = self.rules.decide(direction, proto, src[0], src[1], dst[0], dst[1])
        if r is None:
            action = self.default_policy
            reason = f"жодне правило не підійшло (політика за замовчуванням: {action})"
            return action, 0, reason
        reason = f"спрацювало правило #{r.id} ({r.action}, пріоритет {r.priority})"
        if r.comment:
            reason += f": {r.comment}"
        return r.action, r.id, reason

    def check_flow(self, proto, service, client, local, target, **extra):
        """Повертає True, якщо потік дозволено. Пише одну подію журналу."""
        out_src = (local[0], 0)
        a1, id1, why1 = self.decide("in", proto, client, local)
        if a1 == "deny":
            action, rid, why, stage = a1, id1, why1, "in"
        else:
            a2, id2, why2 = self.decide("out", proto, out_src, target)
            if a2 == "deny":
                action, rid, why, stage = a2, id2, why2, "out"
            else:
                action, rid, why, stage = "allow", (id1 or id2), (why1 if id1 else why2), "in"
        with self._lock:
            self.stats[action] += 1
            self.stats[proto.lower()] += 1
        if action == "deny" or self.log_allowed:
            self.log.write("tcp.connect" if proto == "TCP" else "udp.packet", direction=stage, proto=proto,
                           src_ip=client[0], src_port=client[1], dst_ip=local[0], dst_port=local[1],
                           target_ip=target[0], target_port=target[1], action=action, rule_id=rid, reason=why,
                           service=service, **extra)
        return action == "allow"

    def snapshot(self):
        with self._lock:
            s = dict(self.stats)
        s["uptime_s"] = int(time.time() - self.started)
        s["rules"] = len(self.rules)
        s["default_policy"] = self.default_policy
        return s
