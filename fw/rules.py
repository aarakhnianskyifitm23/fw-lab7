"""Таблиця правил: структура правила, зіставлення пакета, виявлення дублікатів і конфліктів.

Порядок оцінювання: правила сортуються за (priority, id); менше число = вищий пріоритет; спрацьовує перше, що підійшло.
Вимкнені правила (enabled = false) не беруть участі ні в зіставленні, ні в перевірці конфліктів.
"""
import ipaddress
import json
import os
import tempfile
import threading

ACTIONS = ("allow", "deny")
PROTOS = ("TCP", "UDP")
DIRECTIONS = ("in", "out", "any")
FIELDS = ("action", "src_ip_cidr", "dst_ip_cidr", "src_port", "dst_port", "proto", "direction", "priority",
          "enabled", "comment")


def _net(value, name):
    if value in (None, "", "any", "ANY"):
        value = "0.0.0.0/0"
    try:
        return ipaddress.ip_network(str(value).strip(), strict=False)
    except ValueError:
        raise ValueError(f"{name}: некоректна адреса або CIDR: {value!r}")


def _port(value, name):
    try:
        v = int(value)
    except (TypeError, ValueError):
        raise ValueError(f"{name}: порт має бути цілим числом 0..65535 (0 = будь-який)")
    if isinstance(value, bool) or not 0 <= v <= 65535:
        raise ValueError(f"{name}: порт має бути в межах 0..65535 (0 = будь-який)")
    return v


def net_overlap(a, b):
    if a.prefixlen == 0 or b.prefixlen == 0:
        return True
    return a.version == b.version and a.overlaps(b)


def net_covers(x, y):
    """x повністю містить y."""
    if x.prefixlen == 0:
        return True
    return x.version == y.version and y.subnet_of(x)


def net_equal(a, b):
    return (a.prefixlen == 0 and b.prefixlen == 0) or (a.version == b.version and a == b)


class Rule:
    def __init__(self, id=0, action="deny", src_ip_cidr="any", dst_ip_cidr="any", src_port=0, dst_port=0,
                 proto="TCP", direction="any", priority=100, enabled=True, comment=""):
        self.id = int(id)
        self.action = str(action).lower()
        if self.action not in ACTIONS:
            raise ValueError("action: допустимі значення allow або deny")
        self.src_net = _net(src_ip_cidr, "src_ip_cidr")
        self.dst_net = _net(dst_ip_cidr, "dst_ip_cidr")
        self.src_port = _port(src_port, "src_port")
        self.dst_port = _port(dst_port, "dst_port")
        self.proto = str(proto).upper()
        if self.proto not in PROTOS:
            raise ValueError("proto: допустимі значення TCP або UDP")
        self.direction = str(direction).lower()
        if self.direction not in DIRECTIONS:
            raise ValueError("direction: допустимі значення in, out або any")
        try:
            self.priority = int(priority)
        except (TypeError, ValueError):
            raise ValueError("priority: має бути цілим числом (менше число = вищий пріоритет)")
        if isinstance(priority, bool) or not 0 <= self.priority <= 100000:
            raise ValueError("priority: допустимий діапазон 0..100000")
        if not isinstance(enabled, bool):
            raise ValueError("enabled: має бути true або false")
        self.enabled = enabled
        self.comment = str(comment or "")[:200]
        self.hits = 0

    @classmethod
    def from_dict(cls, d, rid=0):
        if not isinstance(d, dict):
            raise ValueError("правило має бути JSON-об'єктом")
        unknown = set(d) - set(FIELDS) - {"id", "hits"}
        if unknown:
            raise ValueError("невідомі поля: " + ", ".join(sorted(unknown)))
        kw = {k: d[k] for k in FIELDS if k in d}
        return cls(id=d.get("id", rid) or rid, **kw)

    def to_dict(self, with_hits=True):
        d = {"id": self.id, "action": self.action, "src_ip_cidr": str(self.src_net), "dst_ip_cidr": str(self.dst_net),
             "src_port": self.src_port, "dst_port": self.dst_port, "proto": self.proto, "direction": self.direction,
             "priority": self.priority, "enabled": self.enabled, "comment": self.comment}
        if with_hits:
            d["hits"] = self.hits
        return d

    def copy(self):
        return Rule.from_dict(self.to_dict(False))

    def matches(self, direction, proto, src, src_port, dst, dst_port):
        if self.proto != proto:
            return False
        if self.direction != "any" and self.direction != direction:
            return False
        if self.src_port and self.src_port != src_port:
            return False
        if self.dst_port and self.dst_port != dst_port:
            return False
        if self.src_net.prefixlen and (src.version != self.src_net.version or src not in self.src_net):
            return False
        if self.dst_net.prefixlen and (dst.version != self.dst_net.version or dst not in self.dst_net):
            return False
        return True

    def describe(self):
        return (f"#{self.id} {self.action} {self.proto} {self.direction} {self.src_net}:{self.src_port or '*'} -> "
                f"{self.dst_net}:{self.dst_port or '*'} пріоритет {self.priority}")


def _dir_compat(a, b):
    return a.direction == "any" or b.direction == "any" or a.direction == b.direction


def overlap(a, b):
    """Чи існує пакет, що підпадає під обидва правила."""
    return (a.proto == b.proto and _dir_compat(a, b) and net_overlap(a.src_net, b.src_net)
            and net_overlap(a.dst_net, b.dst_net)
            and (not a.src_port or not b.src_port or a.src_port == b.src_port)
            and (not a.dst_port or not b.dst_port or a.dst_port == b.dst_port))


def same_conditions(a, b):
    return (a.proto == b.proto and a.direction == b.direction and net_equal(a.src_net, b.src_net)
            and net_equal(a.dst_net, b.dst_net) and a.src_port == b.src_port and a.dst_port == b.dst_port)


def covers(x, y):
    """Правило x охоплює всі пакети правила y."""
    return (x.proto == y.proto and (x.direction == "any" or x.direction == y.direction)
            and net_covers(x.src_net, y.src_net) and net_covers(x.dst_net, y.dst_net)
            and (not x.src_port or x.src_port == y.src_port) and (not x.dst_port or x.dst_port == y.dst_port))


def classify(new, old):
    """Порівняння нового правила з наявним. Повертає словник-знахідку або None."""
    if not overlap(new, old):
        return None
    same = same_conditions(new, old)
    if new.action == old.action:
        if same:
            return {"code": "duplicate_rule", "severity": "reject", "with_id": old.id,
                    "message": f"дублікат правила #{old.id}: однакові умови та однакова дія"}
        return None
    if new.priority == old.priority:
        code = "conflict_same_priority" if same else "overlap_same_priority"
        what = "однакові умови" if same else "умови перекриваються"
        return {"code": code, "severity": "reject", "with_id": old.id,
                "message": f"{what}, протилежні дії й однаковий пріоритет з правилом #{old.id}: порядок спрацювання неоднозначний"}
    winner = new.id if new.priority < old.priority else old.id
    code = "conflict_shadowed" if same else "overlap_conflict"
    what = "однакові умови" if same else "умови частково перекриваються"
    tail = ("друге правило ніколи не спрацює" if same else "у спільній частині діє правило з вищим пріоритетом")
    return {"code": code, "severity": "warning", "with_id": old.id, "winner_id": winner,
            "message": f"{what} з правилом #{old.id}, протилежні дії; {tail} (переважає {'нове' if winner == new.id else '#' + str(old.id)})"}


class RuleSet:
    def __init__(self, path=None):
        self._lock = threading.RLock()
        self._rules = {}
        self._next = 1
        self._active = ()
        self.path = path

    # --- службові ---
    def _rebuild(self):
        self._active = tuple(sorted((r for r in self._rules.values() if r.enabled), key=lambda r: (r.priority, r.id)))

    def _order(self, enabled_only=False):
        rs = [r for r in self._rules.values() if r.enabled or not enabled_only]
        return sorted(rs, key=lambda r: (r.priority, r.id))

    def _check(self, rule, exclude_id=None):
        if not rule.enabled:
            return []
        out = []
        for x in self._order(True):
            if x.id == exclude_id:
                continue
            f = classify(rule, x)
            if f:
                out.append(f)
        return out

    def save(self):
        if not self.path:
            return
        d = os.path.dirname(os.path.abspath(self.path))
        os.makedirs(d, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=d, suffix=".tmp")
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump({"version": 1, "rules": [r.to_dict(False) for r in self._order()]}, f, ensure_ascii=False, indent=2)
        os.replace(tmp, self.path)

    # --- читання ---
    def list(self):
        with self._lock:
            return [r.to_dict() for r in self._order()]

    def get(self, rid):
        with self._lock:
            r = self._rules.get(rid)
            return r.to_dict() if r else None

    def __len__(self):
        return len(self._rules)

    def decide(self, direction, proto, src_ip, src_port, dst_ip, dst_port):
        """Повертає перше правило, що підійшло, або None. Без блокувань: працює над незмінним знімком."""
        try:
            s, d = ipaddress.ip_address(src_ip), ipaddress.ip_address(dst_ip)
        except ValueError:
            return None
        for r in self._active:
            if r.matches(direction, proto, s, src_port, d, dst_port):
                r.hits += 1
                return r
        return None

    # --- зміна ---
    def add(self, data):
        rule = Rule.from_dict(data)
        with self._lock:
            findings = self._check(rule)
            rejects = [f for f in findings if f["severity"] == "reject"]
            if rejects:
                return {"ok": False, "status": 409, "error": rejects[0]["code"], "existing_id": rejects[0]["with_id"],
                        "message": rejects[0]["message"], "findings": findings}
            rule.id = self._next
            self._next += 1
            for f in findings:
                if f.get("winner_id") == 0:  # переможцем є щойно додане правило
                    f["winner_id"] = rule.id
            self._rules[rule.id] = rule
            self._rebuild()
            self.save()
            return {"ok": True, "status": 201, "rule": rule.to_dict(), "warnings": findings}

    def update(self, rid, patch):
        if not isinstance(patch, dict):
            raise ValueError("тіло запиту має бути JSON-об'єктом")
        bad = set(patch) - set(FIELDS)
        if bad:
            raise ValueError("не можна змінювати поля: " + ", ".join(sorted(bad)))
        with self._lock:
            old = self._rules.get(rid)
            if not old:
                return {"ok": False, "status": 404, "error": "not_found"}
            data = old.to_dict(False)
            data.update(patch)
            cand = Rule.from_dict(data, rid)
            cand.id = rid
            findings = self._check(cand, exclude_id=rid)
            rejects = [f for f in findings if f["severity"] == "reject"]
            if rejects:
                return {"ok": False, "status": 409, "error": rejects[0]["code"], "existing_id": rejects[0]["with_id"],
                        "message": rejects[0]["message"], "findings": findings}
            cand.hits = old.hits
            self._rules[rid] = cand
            self._rebuild()
            self.save()
            return {"ok": True, "status": 200, "rule": cand.to_dict(), "warnings": findings, "before": old.to_dict(False)}

    def delete(self, rid):
        with self._lock:
            r = self._rules.pop(rid, None)
            if not r:
                return {"ok": False, "status": 404, "error": "not_found"}
            self._rebuild()
            self.save()
            return {"ok": True, "status": 200, "deleted": r.to_dict(False)}

    def replace_all(self, items, save=False):
        """Повна заміна таблиці (завантаження з файлу). Некоректний набір не змінює поточну таблицю."""
        if not isinstance(items, list):
            raise ValueError("очікується список правил")
        new, nxt = {}, 1
        for i, d in enumerate(items, 1):
            try:
                r = Rule.from_dict(d)
            except ValueError as e:
                raise ValueError(f"правило №{i}: {e}")
            if r.id and r.id in new:
                raise ValueError(f"правило №{i}: повторний id {r.id}")
            if r.id:
                nxt = max(nxt, r.id + 1)
            new[r.id or -i] = r
        for k in [k for k in new if k < 0]:
            r = new.pop(k)
            r.id = nxt
            nxt += 1
            new[r.id] = r
        with self._lock:
            self._rules = new
            self._next = max(nxt, 1)
            self._rebuild()
            if save:
                self.save()
        return self.analyze()

    def load(self, path=None):
        path = path or self.path
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        items = data.get("rules") if isinstance(data, dict) else data
        return self.replace_all(items)

    # --- аналіз ---
    def analyze(self):
        with self._lock:
            order = self._order(True)
            res = {"total": len(self._rules), "enabled": len(order), "duplicates": [], "conflicts": [], "unreachable": []}
            for i, a in enumerate(order):
                for b in order[i + 1:]:
                    if not overlap(a, b):
                        continue
                    same = same_conditions(a, b)
                    if a.action == b.action:
                        if same:
                            res["duplicates"].append({"rules": [a.id, b.id], "message": f"#{a.id} і #{b.id}: однакові умови та дія"})
                        continue
                    res["conflicts"].append({"rules": [a.id, b.id], "kind": "same_conditions" if same else "partial_overlap",
                                             "winner": a.id, "ambiguous": a.priority == b.priority,
                                             "message": f"#{a.id} ({a.action}, пр. {a.priority}) і #{b.id} ({b.action}, пр. {b.priority})"})
                for x in order[:i]:
                    if covers(x, a):
                        res["unreachable"].append({"rule": a.id, "covered_by": x.id,
                                                   "kind": "redundant" if x.action == a.action else "shadowed",
                                                   "message": f"#{a.id} повністю охоплено правилом #{x.id} з вищим пріоритетом"})
                        break
            return res
