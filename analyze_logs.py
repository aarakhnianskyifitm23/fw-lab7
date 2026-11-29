#!/usr/bin/env python3
"""Аналіз журналу брандмауера (JSONL): пошук за критеріями, статистика, виявлення аномалій, перевірка rules.json."""
import argparse
import collections
import json
import sys
from datetime import datetime, timezone

from fw.rules import RuleSet


def load(paths):
    ev = []
    for p in paths:
        with open(p, encoding="utf-8") as f:
            for i, line in enumerate(f, 1):
                line = line.strip()
                if not line:
                    continue
                try:
                    ev.append(json.loads(line))
                except json.JSONDecodeError:
                    print(f"[пропущено пошкоджений рядок {p}:{i}]", file=sys.stderr)
    return sorted(ev, key=lambda e: e.get("ts", ""))


def parse_ts(s):
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)


def apply_filters(ev, a):
    def ok(e):
        if a.event and not e.get("event", "").startswith(a.event):
            return False
        for arg, key in ((a.src, "src_ip"), (a.dst, "dst_ip"), (a.proto, "proto"), (a.action, "action"), (a.direction, "direction")):
            if arg and str(e.get(key, "")).lower() != arg.lower():
                return False
        for arg, key in ((a.sport, "src_port"), (a.dport, "dst_port"), (a.tport, "target_port"), (a.rule, "rule_id")):
            if arg is not None and e.get(key) != arg:
                return False
        if a.reason and a.reason.lower() not in str(e.get("reason", "")).lower():
            return False
        if a.since and e.get("ts", "") < a.since:
            return False
        if a.until and e.get("ts", "") > a.until:
            return False
        return True
    out = [e for e in ev if ok(e)]
    return out[-a.last:] if a.last else out


def short(e):
    if "src_ip" in e and e.get("event", "").startswith(("tcp.", "udp.")):
        arrow = f"{e['src_ip']}:{e.get('src_port', '')} -> {e.get('dst_ip', '')}:{e.get('dst_port', '')}"
        tgt = f" (ціль {e['target_ip']}:{e['target_port']})" if "target_ip" in e else ""
        return (f"{e['ts']} {e['event']:<11} {e.get('proto', ''):<3} {e.get('direction', ''):<3} {arrow}{tgt} "
                f"{str(e.get('action', '')).upper():<5} правило={e.get('rule_id', '-')} | {e.get('reason', e.get('err', ''))}")
    rest = {k: v for k, v in e.items() if k not in ("ts", "event")}
    return f"{e['ts']} {e['event']:<19} {json.dumps(rest, ensure_ascii=False)[:170]}"


def anomalies(ev, a):
    out = []
    flows = [e for e in ev if e.get("event") in ("tcp.connect", "udp.packet")]
    denies = [e for e in flows if e.get("action") == "deny"]
    by_src = collections.defaultdict(list)
    for e in denies:
        by_src[e["src_ip"]].append(e)
    for ip, es in by_src.items():
        ports = sorted({e["dst_port"] for e in es})
        if len(ports) >= a.scan_ports:
            out.append(("ВИСОКИЙ", f"схоже на сканування портів: {ip} отримав відмови на {len(ports)} різних портах {ports}"))
        ts = [parse_ts(e["ts"]) for e in es]
        best, j = 0, 0
        for i in range(len(ts)):
            while (ts[i] - ts[j]).total_seconds() > a.window:
                j += 1
            best = max(best, i - j + 1)
        if best >= a.burst:
            out.append(("ВИСОКИЙ", f"сплеск відмов: {best} відхилених запитів від {ip} за {a.window:g} с"))
    admin_fail = [e for e in ev if e.get("event") == "admin.auth_fail"]
    if admin_fail:
        srcs = sorted({e.get("remote", "?") for e in admin_fail})
        out.append(("ВИСОКИЙ", f"{len(admin_fail)} спроб доступу до Admin API без правильного токена (джерела: {', '.join(srcs)})"))
    rej = [e for e in ev if e.get("event") == "admin.rule_rejected"]
    if rej:
        codes = collections.Counter(e.get("error", "?") for e in rej)
        out.append(("СЕРЕДНІЙ", f"{len(rej)} відхилених змін таблиці правил: {dict(codes)}"))
    toggles = collections.Counter(e.get("rule_id") for e in ev
                                  if e.get("event") == "admin.rule_update" and "enabled" in (e.get("changes") or {}))
    for rid, n in toggles.items():
        if n >= a.toggles:
            out.append(("НИЗЬКИЙ", f"правило #{rid} вмикали/вимикали {n} разів: перевірте, чи це очікувана поведінка"))
    warn = [e for e in ev if e.get("event") == "admin.rule_add" and e.get("warnings")]
    if warn:
        out.append(("НИЗЬКИЙ", f"{len(warn)} правил додано з попередженням про перекриття: {sorted({w for e in warn for w in e['warnings']})}"))
    errs = [e for e in ev if e.get("event", "").endswith(".error") or e.get("event") == "tcp.limit"]
    if errs:
        out.append(("СЕРЕДНІЙ", f"{len(errs)} помилок проксі (недоступна ціль, перевищення лімітів)"))
    order = {"ВИСОКИЙ": 0, "СЕРЕДНІЙ": 1, "НИЗЬКИЙ": 2}
    return sorted(out, key=lambda x: order[x[0]])


def summary(ev, a):
    flows = [e for e in ev if e.get("event") in ("tcp.connect", "udp.packet")]
    denies = [e for e in flows if e.get("action") == "deny"]
    print(f"Записів у вибірці: {len(ev)}")
    print("Події: " + ", ".join(f"{k}={v}" for k, v in sorted(collections.Counter(e["event"] for e in ev).items())))
    if flows:
        print(f"Потоків: {len(flows)} (дозволено {len(flows) - len(denies)}, відхилено {len(denies)}); "
              f"TCP={sum(e['proto'] == 'TCP' for e in flows)}, UDP={sum(e['proto'] == 'UDP' for e in flows)}")
    if denies:
        print("Відхилено за правилами: " + str(dict(collections.Counter(e.get('rule_id') for e in denies))))
        print("Топ відхилених джерел: " + str(collections.Counter(e["src_ip"] for e in denies).most_common(5)))
        print("Цільові порти відмов: " + str(dict(collections.Counter(e["dst_port"] for e in denies))))
        print(f"Перша відмова: {denies[0]['ts']}; остання: {denies[-1]['ts']}")
    adm = collections.Counter(e["event"] for e in ev if e["event"].startswith("admin."))
    if adm:
        print("Дії адміністратора: " + ", ".join(f"{k}={v}" for k, v in sorted(adm.items())))


def main():
    ap = argparse.ArgumentParser(description="Аналізатор журналу брандмауера")
    ap.add_argument("files", nargs="*", help="файли журналу JSONL (за замовчуванням logs/events.jsonl)")
    ap.add_argument("--event", help="префікс події: tcp, udp, admin, admin.rule_add ...")
    ap.add_argument("--src"); ap.add_argument("--dst"); ap.add_argument("--proto"); ap.add_argument("--action")
    ap.add_argument("--direction", help="in або out (етап, на якому ухвалено рішення)")
    ap.add_argument("--sport", type=int); ap.add_argument("--dport", type=int, help="порт, на який звернувся клієнт")
    ap.add_argument("--tport", type=int, help="цільовий порт сервера")
    ap.add_argument("--rule", type=int, help="номер правила")
    ap.add_argument("--reason", help="підрядок у причині (без урахування регістру)")
    ap.add_argument("--since"); ap.add_argument("--until")
    ap.add_argument("--last", type=int, help="лише останні N записів вибірки")
    ap.add_argument("--show", action="store_true", help="друкувати записи вибірки")
    ap.add_argument("--json", action="store_true", help="виводити записи як JSON")
    ap.add_argument("--rules", help="перевірити файл правил на дублікати й конфлікти (разом із журналом: ще й правила без спрацювань)")
    ap.add_argument("--scan-ports", type=int, default=3, help="поріг різних портів для виявлення сканування")
    ap.add_argument("--burst", type=int, default=5); ap.add_argument("--window", type=float, default=10.0)
    ap.add_argument("--toggles", type=int, default=4)
    a = ap.parse_args()
    rules_only = bool(a.rules) and not a.files
    try:
        ev = [] if rules_only else load(a.files or ["logs/events.jsonl"])
    except OSError as e:
        print(f"ПОМИЛКА: {e}", file=sys.stderr)
        return 2
    sel = apply_filters(ev, a)
    filtered = any(v not in (None, False) for k, v in vars(a).items()
                   if k in ("event", "src", "dst", "proto", "action", "direction", "sport", "dport", "tport", "rule", "reason", "since", "until", "last"))
    if a.show or filtered:
        for e in sel:
            print(json.dumps(e, ensure_ascii=False) if a.json else short(e))
        print(f"-- записів: {len(sel)}")
        if not a.rules:
            return 0
    found = []
    if not rules_only:
        summary(sel, a)
        print()
        found = anomalies(sel, a)
    if a.rules:
        rs = RuleSet()
        an = rs.load(a.rules)
        hit = {e.get("rule_id") for e in ev if e.get("event") in ("tcp.connect", "udp.packet")}
        for d in an["duplicates"]:
            found.append(("СЕРЕДНІЙ", f"у файлі правил дублікат: {d['message']}"))
        for c in an["conflicts"]:
            found.append(("ВИСОКИЙ" if c["ambiguous"] else "НИЗЬКИЙ", f"у файлі правил конфлікт: {c['message']} ({'неоднозначний' if c['ambiguous'] else 'розв’язується пріоритетом, переважає #' + str(c['winner'])})"))
        for u in an["unreachable"]:
            found.append(("СЕРЕДНІЙ", f"недосяжне правило: {u['message']}"))
        for r in ([] if rules_only else rs.list()):
            if r["enabled"] and r["id"] not in hit:
                found.append(("НИЗЬКИЙ", f"правило #{r['id']} не спрацьовувало жодного разу (можливо, зайве)"))
    if rules_only:
        print(f"Перевірка файлу правил {a.rules}: правил {an['total']}, увімкнених {an['enabled']}")
    print("Нетипові випадки:" if found else "Нетипових випадків не виявлено.")
    for lvl, msg in found:
        print(f"  [{lvl}] {msg}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
