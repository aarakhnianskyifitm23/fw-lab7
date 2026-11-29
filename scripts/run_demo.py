#!/usr/bin/env python3
"""Повний демонстраційний прогін ЛР7 -> outputs/demo_session.txt (+ logs/events.jsonl, rules.json).
Запуск: python scripts/run_demo.py. Клієнти імітуються вихідними адресами 127.0.0.2 (ноутбук), 127.0.0.3 (гість), 127.0.0.4 (сканер)."""
import json
import os
import re
import subprocess
import sys
import time
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.chdir(ROOT)
PY = sys.executable
os.makedirs("outputs", exist_ok=True)
OUT = open("outputs/demo_session.txt", "w", encoding="utf-8")
N = [0]
procs = []


def say(s=""):
    print(s, flush=True)
    OUT.write(s + "\n")
    OUT.flush()


def run(title, cmd, env=None):
    N[0] += 1
    say(f"\n# {N[0]}. {title}")
    say("$ " + " ".join(c if " " not in c else f"'{c}'" for c in cmd).replace(PY, "python"))
    r = subprocess.run([PY if c == "python" else c for c in cmd], capture_output=True, text=True, env=env)
    text = (r.stdout + r.stderr).rstrip()
    if text:
        say(text)
    return text


def rid(text):
    return int(re.search(r"id = (\d+)", text).group(1))


def delete_all():
    for r in json.loads(urllib.request.urlopen("http://127.0.0.1:8081/rules").read()):
        req = urllib.request.Request(f"http://127.0.0.1:8081/rules/{r['id']}", method="DELETE")
        urllib.request.urlopen(req).read()


def wait_http(url, tries=50, token=None):
    for _ in range(tries):
        try:
            req = urllib.request.Request(url, headers={"X-Admin-Token": token} if token else {})
            urllib.request.urlopen(req, timeout=0.5).read()
            return True
        except urllib.error.HTTPError:
            return True
        except Exception:
            time.sleep(0.1)
    return False


def start(args):
    p = subprocess.Popen([PY, *args], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    procs.append(p)
    return p


def cleanup():
    for f in ("rules.json", "rules_remote.json", "logs/events.jsonl", "logs/remote_events.jsonl"):
        if os.path.exists(f):
            os.remove(f)
    for i in range(1, 6):
        for b in ("logs/events.jsonl", "logs/remote_events.jsonl"):
            if os.path.exists(f"{b}.{i}"):
                os.remove(f"{b}.{i}")


def main():
    cleanup()
    say("==================== СЕРЕДОВИЩЕ ====================")
    say(f"Python {sys.version.split()[0]}; клієнти: 127.0.0.2 (ноутбук), 127.0.0.3 (гість), 127.0.0.4 (сканер)")
    start(["backend.py"])
    fw = start(["firewall.py", "--config", "config.json"])
    if not wait_http("http://127.0.0.1:8081/health"):
        say("ПОМИЛКА: брандмауер не запустився")
        return 1
    time.sleep(0.3)
    H = lambda src, port=8080: ["python", "fwclient.py", "http", "--port", str(port), "--source-ip", src]
    CTL = ["python", "fwctl.py"]

    say("\n==================== 1. ЗАПУСК І ПОРОЖНЯ ТАБЛИЦЯ ====================")
    run("Таблиця правил порожня", CTL + ["list"])
    run("Запит із 127.0.0.2: правил немає, політика allow -> проходить", H("127.0.0.2"))

    say("\n==================== 2. DENY ЗА ДЖЕРЕЛОМ (без перезапуску) ====================")
    run("Додати deny TCP для 127.0.0.2/32, пріоритет 10", CTL + ["add", "--action", "deny", "--src", "127.0.0.2/32", "--priority", "10", "--comment", "блок ноутбука"])
    run("Таблиця після додавання", CTL + ["list"])
    run("Запит із 127.0.0.2 -> відхилено", H("127.0.0.2"))
    run("Запит із 127.0.0.3 -> проходить (правило стосується лише 127.0.0.2)", H("127.0.0.3"))
    run("Журнал: відхилені з'єднання", ["python", "analyze_logs.py", "--action", "deny"])

    say("\n==================== 3. ДИНАМІЧНЕ КЕРУВАННЯ ====================")
    run("Вимкнути правило 1", CTL + ["disable", "1"])
    run("Запит із 127.0.0.2 -> проходить", H("127.0.0.2"))
    run("Увімкнути правило 1", CTL + ["enable", "1"])
    run("Запит із 127.0.0.2 -> знову відхилено", H("127.0.0.2"))
    run("Змінити пріоритет і коментар без перезапуску", CTL + ["set", "1", "--priority", "15", "--comment", "блок ноутбука (оновлено)"])
    run("Видалити правило 1", CTL + ["delete", "1"])
    run("Запит із 127.0.0.2 -> проходить; таблиця порожня", H("127.0.0.2"))

    say("\n==================== 4. ПОРТ, НАПРЯМОК І ПРОТОКОЛ ====================")
    o = run("Додати deny для вихідного етапу на порт цілі 9000 (direction=out)", CTL + ["add", "--action", "deny", "--dport", "9000", "--direction", "out", "--priority", "20", "--comment", "заборона порту 9000"])
    run("Запит із 127.0.0.3 -> відхилено правилом вихідного етапу", H("127.0.0.3"))
    run("Журнал: direction = out, цільовий порт 9000", ["python", "analyze_logs.py", "--direction", "out", "--action", "deny"])
    run(f"Видалити правило {rid(o)}", CTL + ["delete", str(rid(o))])
    run("UDP-ехо через брандмауер із 127.0.0.3 -> відповідь є", ["python", "fwclient.py", "udp", "--source-ip", "127.0.0.3", "--text", "hello-udp"])
    o = run("Додати deny UDP для 127.0.0.3/32", CTL + ["add", "--action", "deny", "--proto", "UDP", "--src", "127.0.0.3/32", "--priority", "30", "--comment", "блок UDP гостя"])
    run("UDP із 127.0.0.3 -> дейтаграму відкинуто (тайм-аут)", ["python", "fwclient.py", "udp", "--source-ip", "127.0.0.3", "--text", "hello-udp"])
    run("UDP із 127.0.0.4 -> відповідь є", ["python", "fwclient.py", "udp", "--source-ip", "127.0.0.4", "--text", "hello-udp"])
    run("TCP із 127.0.0.3 не зачеплено UDP-правилом -> проходить", H("127.0.0.3"))
    run("Журнал: UDP-пакети", ["python", "analyze_logs.py", "--proto", "UDP"])
    run(f"Видалити правило {rid(o)}", CTL + ["delete", str(rid(o))])

    say("\n==================== 5. ПРІОРИТЕТИ ТА КОНФЛІКТИ ====================")
    base = run("Базове правило deny 127.0.0.2/32, пріоритет 10", CTL + ["add", "--action", "deny", "--src", "127.0.0.2/32", "--priority", "10", "--comment", "базове"])
    run("Точний дублікат (інший пріоритет) -> відхилено, HTTP 409", CTL + ["add", "--action", "deny", "--src", "127.0.0.2/32", "--priority", "50"])
    run("Протилежна дія, ті самі умови й пріоритет -> відхилено", CTL + ["add", "--action", "allow", "--src", "127.0.0.2/32", "--priority", "10"])
    run("Перекриття ширшою мережею, протилежна дія, той самий пріоритет -> відхилено", CTL + ["add", "--action", "allow", "--src", "127.0.0.0/24", "--priority", "10"])
    run("Ті самі умови, протилежна дія, інший пріоритет -> додано з попередженням", CTL + ["add", "--action", "allow", "--src", "127.0.0.2/32", "--priority", "50", "--comment", "недосяжне allow"])
    wide = run("Часткове перекриття, вищий пріоритет -> додано з попередженням", CTL + ["add", "--action", "allow", "--src", "127.0.0.0/24", "--priority", "5", "--comment", "allow для підмережі"])
    run("Аналіз конфліктів усієї таблиці", CTL + ["conflicts"])
    run("Таблиця правил у порядку оцінювання", CTL + ["list"])
    run("Запит із 127.0.0.2 -> проходить завдяки allow з вищим пріоритетом", H("127.0.0.2"))
    wid = str(rid(wide))
    run(f"Вимкнути правило {wid} (allow для підмережі)", CTL + ["disable", wid])
    run("Запит із 127.0.0.2 -> знову відхилено базовим deny", H("127.0.0.2"))
    run(f"Увімкнути правило {wid} назад: дозволено, бо пріоритети різні", CTL + ["enable", wid])
    delete_all()

    say("\n==================== 6. ВИЯВЛЕННЯ СКАНУВАННЯ ====================")
    run("Додати deny для 127.0.0.4/32 (імітація заборони сканера)", CTL + ["add", "--action", "deny", "--src", "127.0.0.4/32", "--priority", "10", "--comment", "блок сканера"])
    run("Сканування чотирьох портів брандмауера з 127.0.0.4", ["python", "fwclient.py", "scan", "--source-ip", "127.0.0.4"])
    run("Повторне сканування (сплеск запитів)", ["python", "fwclient.py", "scan", "--source-ip", "127.0.0.4"])

    say("\n==================== 7. ГАРЯЧЕ ПЕРЕЗАВАНТАЖЕННЯ З ФАЙЛУ ====================")
    run("Файл rules.json, збережений службою після змін", ["cat", "rules.json"])
    new = {"rules": [{"id": 1, "action": "deny", "src_ip_cidr": "127.0.0.3/32", "proto": "TCP", "priority": 10, "comment": "з файлу"}]}
    with open("rules.json", "w", encoding="utf-8") as f:
        json.dump(new, f, ensure_ascii=False, indent=2)
    say("\n(вручну замінено вміст rules.json: єдине правило deny для 127.0.0.3/32)")
    run("Перезавантажити таблицю без перезапуску служби", CTL + ["reload"])
    run("Запит із 127.0.0.3 -> відхилено правилом із файлу", H("127.0.0.3"))
    run("Запит із 127.0.0.4 -> проходить (старої таблиці вже немає)", H("127.0.0.4"))
    with open("rules.json", "w", encoding="utf-8") as f:
        f.write("{некоректний json")
    say("\n(вручну пошкоджено rules.json)")
    run("Перезавантаження пошкодженого файлу -> відмова, стара таблиця лишається", CTL + ["reload"])
    run("Запит із 127.0.0.3 -> усе ще відхилено", H("127.0.0.3"))
    with open("rules.json", "w", encoding="utf-8") as f:
        json.dump(new, f, ensure_ascii=False, indent=2)
    say("\n(вручну відновлено коректний rules.json)")
    run("Перезавантажити виправлений файл", CTL + ["reload"])

    say("\n==================== 8. ВІДДАЛЕНЕ КЕРУВАННЯ З ТОКЕНОМ ====================")
    run("Admin API на 0.0.0.0 без токена не запускається", ["python", "firewall.py", "--config", "examples/config.no_token.json"])
    fw2 = start(["firewall.py", "--config", "examples/config.token.json"])
    wait_http("http://127.0.0.1:8082/health", token="demo-token-lab7")
    R = ["python", "fwctl.py", "--url", "http://127.0.0.1:8082"]
    run("Запит до Admin API без токена -> 401", R + ["list"])
    run("Запит із хибним токеном -> 401", R + ["--token", "wrong", "list"])
    run("Додати правило з правильним токеном", R + ["--token", "demo-token-lab7", "add", "--action", "deny", "--dst", "10.0.0.0/8", "--dport", "22", "--priority", "10", "--comment", "заборона SSH у 10.0.0.0/8"])
    run("Таблиця віддаленого екземпляра", R + ["--token", "demo-token-lab7", "list"])
    time.sleep(0.3)
    run("Журнал віддаленого екземпляра: дії адміністратора й невдалі спроби", ["python", "analyze_logs.py", "logs/remote_events.jsonl", "--event", "admin"])
    run("Аналіз журналу віддаленого екземпляра", ["python", "analyze_logs.py", "logs/remote_events.jsonl"])
    fw2.terminate()

    say("\n==================== 9. ЖУРНАЛ ТА АНАЛІЗ ====================")
    run("Останні записи журналу (формат JSON Lines)", ["tail", "-n", "4", "logs/events.jsonl"])
    run("Зведення й аномалії", ["python", "analyze_logs.py"])
    run("Пошук: джерело 127.0.0.4, TCP, відмови", ["python", "analyze_logs.py", "--src", "127.0.0.4", "--proto", "TCP", "--action", "deny"])
    run("Пошук за текстом причини «сканера»", ["python", "analyze_logs.py", "--reason", "сканера", "--last", "3"])
    run("Дії адміністратора (останні 8)", ["python", "analyze_logs.py", "--event", "admin", "--last", "8"])
    run("Перевірка файлу правил із проблемами (дублікати, конфлікти, недосяжні правила)", ["python", "analyze_logs.py", "--rules", "examples/rules_with_problems.json"])
    run("Статистика служби", CTL + ["stats"])

    fw.terminate()
    for p in procs:
        p.terminate()
    return 0


if __name__ == "__main__":
    try:
        rc = main()
    finally:
        for p in procs:
            if p.poll() is None:
                p.terminate()
    sys.exit(rc)
