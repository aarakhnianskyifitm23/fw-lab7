#!/usr/bin/env python3
"""Програмний брандмауер (user-space L3/L4 проксі). Запуск: python firewall.py --config config.json"""
import argparse
import os
import signal
import sys
import threading

from fw.service import Service, load_config


def main():
    ap = argparse.ArgumentParser(description="Програмний брандмауер ЛР №7")
    ap.add_argument("--config", default="config.json")
    ap.add_argument("--log", help="шлях до журналу (перекриває конфігурацію)")
    ap.add_argument("--rules-file", help="файл таблиці правил (перекриває конфігурацію)")
    ap.add_argument("--admin-port", type=int)
    a = ap.parse_args()
    try:
        cfg = load_config(a.config)
        if a.log:
            cfg["logging"]["path"] = a.log
        if a.rules_file:
            cfg["rules_file"] = a.rules_file
        if a.admin_port:
            cfg["admin"]["port"] = a.admin_port
        svc = Service(cfg, os.path.dirname(os.path.abspath(a.config))).start()
    except (OSError, ValueError) as e:
        print(f"ПОМИЛКА запуску: {e}", file=sys.stderr)
        return 2
    ad = cfg["admin"]
    print(f"Admin API: http://{ad['host']}:{ad['port']}  (автентифікація: {'токен' if ad.get('token') else 'немає, лише loopback'})")
    for s in svc.services:
        print(f"Служба {s.name_}: {type(s).__name__[:3]} {s.listen[0]}:{s.listen[1]} -> {s.target[0]}:{s.target[1]}")
    print(f"Політика за замовчуванням: {cfg['default_policy']} | журнал: {svc.log.path}")
    for n in svc.startup_notes:
        print(n)
    stop = threading.Event()
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    if hasattr(signal, "SIGHUP"):
        signal.signal(signal.SIGHUP, lambda *_: svc.reload_rules())
    stop.wait()
    print("Зупинка служби...")
    svc.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
