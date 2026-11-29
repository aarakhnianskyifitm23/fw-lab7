#!/usr/bin/env python3
"""Консольний інтерфейс керування брандмауером через Admin API.
Адреса й токен: --url / --token або змінні оточення FW_URL, FW_TOKEN."""
import argparse
import json
import os
import sys
import urllib.error
import urllib.request


def call(a, method, path, body=None):
    req = urllib.request.Request(a.url.rstrip("/") + path, method=method,
                                 data=json.dumps(body).encode() if body is not None else None)
    req.add_header("Content-Type", "application/json")
    if a.token:
        req.add_header("X-Admin-Token", a.token)
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read() or b"{}")
        except json.JSONDecodeError:
            return e.code, {}
    except urllib.error.URLError as e:
        print(f"ПОМИЛКА: Admin API недоступний ({e.reason})", file=sys.stderr)
        sys.exit(2)


def fmt_rules(rules):
    if not rules:
        print("(правил немає)")
        return
    h = f"{'ID':>3} {'ПР':>4} {'ДІЯ':<5} {'ПРОТО':<5} {'НАПР':<4} {'ДЖЕРЕЛО':<18} {'ПОРТ':>5} {'ПРИЗНАЧЕННЯ':<18} {'ПОРТ':>5} {'УВІМК':<5} {'СПРАЦ':>5}  КОМЕНТАР"
    print(h)
    for r in rules:
        print(f"{r['id']:>3} {r['priority']:>4} {r['action']:<5} {r['proto']:<5} {r['direction']:<4} {r['src_ip_cidr']:<18} "
              f"{r['src_port'] or '*':>5} {r['dst_ip_cidr']:<18} {r['dst_port'] or '*':>5} {'так' if r['enabled'] else 'ні':<5} "
              f"{r.get('hits', 0):>5}  {r['comment']}")


def show_result(code, data, ok_msg):
    if code in (200, 201):
        print(ok_msg(data))
        for w in data.get("warnings", []):
            print(f"  ПОПЕРЕДЖЕННЯ [{w['code']}]: {w['message']}")
        return 0
    if code == 409:
        print(f"ВІДХИЛЕНО [{data.get('error')}] (HTTP 409): {data.get('message')}")
    elif code == 404:
        print("ПОМИЛКА: правила з таким id немає (HTTP 404)")
    elif code == 401:
        print("ПОМИЛКА: потрібен правильний токен (HTTP 401)")
    else:
        print(f"ПОМИЛКА (HTTP {code}): {data.get('message') or data.get('error')}")
    return 1


def main():
    ap = argparse.ArgumentParser(description="Керування брандмауером")
    ap.add_argument("--url", default=os.environ.get("FW_URL", "http://127.0.0.1:8081"))
    ap.add_argument("--token", default=os.environ.get("FW_TOKEN", ""))
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list", help="показати таблицю правил")
    s = sub.add_parser("show"); s.add_argument("id", type=int)
    s = sub.add_parser("add", help="додати правило")
    s.add_argument("--action", required=True, choices=["allow", "deny"])
    s.add_argument("--proto", default="TCP", choices=["TCP", "UDP"])
    s.add_argument("--src", default="any"); s.add_argument("--dst", default="any")
    s.add_argument("--sport", type=int, default=0); s.add_argument("--dport", type=int, default=0)
    s.add_argument("--direction", default="any", choices=["in", "out", "any"])
    s.add_argument("--priority", type=int, default=100)
    s.add_argument("--comment", default=""); s.add_argument("--disabled", action="store_true")
    for n in ("enable", "disable", "delete"):
        s = sub.add_parser(n); s.add_argument("id", type=int)
    s = sub.add_parser("set", help="змінити поля правила")
    s.add_argument("id", type=int)
    s.add_argument("--action", choices=["allow", "deny"]); s.add_argument("--priority", type=int)
    s.add_argument("--src"); s.add_argument("--dst"); s.add_argument("--sport", type=int); s.add_argument("--dport", type=int)
    s.add_argument("--proto", choices=["TCP", "UDP"]); s.add_argument("--direction", choices=["in", "out", "any"])
    s.add_argument("--comment")
    sub.add_parser("conflicts", help="аналіз дублікатів, перекриттів і недосяжних правил")
    sub.add_parser("reload", help="перечитати rules.json без перезапуску")
    sub.add_parser("stats")
    s = sub.add_parser("events"); s.add_argument("--last", type=int, default=10); s.add_argument("--action")
    a = ap.parse_args()

    if a.cmd == "list":
        c, d = call(a, "GET", "/rules")
        if c != 200:
            return show_result(c, d, str)
        fmt_rules(d)
    elif a.cmd == "show":
        c, d = call(a, "GET", f"/rules/{a.id}")
        print(json.dumps(d, ensure_ascii=False, indent=2)) if c == 200 else show_result(c, d, str)
    elif a.cmd == "add":
        body = {"action": a.action, "proto": a.proto, "src_ip_cidr": a.src, "dst_ip_cidr": a.dst, "src_port": a.sport,
                "dst_port": a.dport, "direction": a.direction, "priority": a.priority, "comment": a.comment,
                "enabled": not a.disabled}
        c, d = call(a, "POST", "/rules", body)
        return show_result(c, d, lambda d: f"Правило додано, id = {d['id']}")
    elif a.cmd in ("enable", "disable"):
        c, d = call(a, "PATCH", f"/rules/{a.id}", {"enabled": a.cmd == "enable"})
        return show_result(c, d, lambda d: f"Правило {a.id} {'увімкнено' if a.cmd == 'enable' else 'вимкнено'}")
    elif a.cmd == "delete":
        c, d = call(a, "DELETE", f"/rules/{a.id}")
        return show_result(c, d, lambda d: f"Правило {a.id} видалено")
    elif a.cmd == "set":
        m = {"action": "action", "priority": "priority", "src": "src_ip_cidr", "dst": "dst_ip_cidr", "sport": "src_port",
             "dport": "dst_port", "proto": "proto", "direction": "direction", "comment": "comment"}
        body = {m[k]: v for k, v in vars(a).items() if k in m and v is not None}
        if not body:
            print("ПОМИЛКА: не вказано жодного поля для зміни")
            return 1
        c, d = call(a, "PATCH", f"/rules/{a.id}", body)
        return show_result(c, d, lambda d: f"Правило {a.id} змінено")
    elif a.cmd == "conflicts":
        c, d = call(a, "GET", "/conflicts")
        if c != 200:
            return show_result(c, d, str)
        print(f"Увімкнених правил: {d['enabled']} із {d['total']}")
        for x in d["duplicates"]:
            print(f"  ДУБЛІКАТ: {x['message']}")
        for x in d["conflicts"]:
            kind = "однакові умови" if x["kind"] == "same_conditions" else "часткове перекриття"
            print(f"  КОНФЛІКТ ({kind}): {x['message']}; переважає #{x['winner']}; неоднозначність: {'так' if x['ambiguous'] else 'ні'}")
        for x in d["unreachable"]:
            print(f"  {'ЗАЙВЕ' if x['kind'] == 'redundant' else 'НЕДОСЯЖНЕ'}: {x['message']}")
        if not (d["duplicates"] or d["conflicts"] or d["unreachable"]):
            print("  Проблем не виявлено")
    elif a.cmd == "reload":
        c, d = call(a, "POST", "/reload")
        return show_result(c, d, lambda d: f"Таблицю перезавантажено: {d['rules']} правил, конфліктів {len(d['analysis']['conflicts'])}, дублікатів {len(d['analysis']['duplicates'])}")
    elif a.cmd == "stats":
        c, d = call(a, "GET", "/stats")
        print(json.dumps(d, ensure_ascii=False, indent=2))
    elif a.cmd == "events":
        c, d = call(a, "GET", f"/events?last={a.last}" + (f"&action={a.action}" if a.action else ""))
        for e in d:
            print(json.dumps(e, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
