#!/usr/bin/env python3
"""Тестовий клієнт: HTTP через TCP-службу, UDP-дейтаграма, послідовне сканування портів.
Можна задати вихідну адресу (--source-ip 127.0.0.2) для імітації різних клієнтів. Код виходу 0 = відповідь отримано."""
import argparse
import socket
import sys


def http(host, port, src, path="/", timeout=3):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        if src:
            s.bind((src, 0))
        s.connect((host, port))
        s.sendall(f"GET {path} HTTP/1.0\r\nHost: demo\r\n\r\n".encode())
        data = b""
        while True:
            c = s.recv(4096)
            if not c:
                break
            data += c
        if not data:
            return False, "ВІДХИЛЕНО: з'єднання закрито без відповіді"
        status = data.split(b"\r\n", 1)[0].decode(errors="replace")
        body = data.split(b"\r\n\r\n", 1)[-1].decode(errors="replace")
        return True, f"{status}  тіло: {body}"
    except ConnectionResetError:
        return False, "ВІДХИЛЕНО: Connection reset by peer"
    except socket.timeout:
        return False, "ТАЙМАУТ: відповіді немає"
    except OSError as e:
        return False, f"ПОМИЛКА: {e}"
    finally:
        s.close()


def udp(host, port, src, text, timeout=1.5):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        if src:
            s.bind((src, 0))
        s.sendto(text.encode(), (host, port))
        data, _ = s.recvfrom(65535)
        return True, f"ВІДПОВІДЬ: {data.decode(errors='replace')}"
    except socket.timeout:
        return False, "ТАЙМАУТ: відповіді немає (дейтаграму відкинуто або втрачено)"
    except OSError as e:
        return False, f"ПОМИЛКА: {e}"
    finally:
        s.close()


def main():
    ap = argparse.ArgumentParser(description="Тестовий клієнт брандмауера")
    sub = ap.add_subparsers(dest="cmd", required=True)
    h = sub.add_parser("http")
    h.add_argument("--host", default="127.0.0.1")
    h.add_argument("--port", type=int, default=8080)
    h.add_argument("--path", default="/")
    u = sub.add_parser("udp")
    u.add_argument("--host", default="127.0.0.1")
    u.add_argument("--port", type=int, default=5300)
    u.add_argument("--text", default="ping")
    sc = sub.add_parser("scan")
    sc.add_argument("--host", default="127.0.0.1")
    sc.add_argument("--ports", default="8080,8090,8100,8110")
    for p in (h, u, sc):
        p.add_argument("--source-ip")
    a = ap.parse_args()
    if a.cmd == "http":
        ok, msg = http(a.host, a.port, a.source_ip, a.path)
        print(msg)
    elif a.cmd == "udp":
        ok, msg = udp(a.host, a.port, a.source_ip, a.text)
        print(msg)
    else:
        ok = False
        for p in [int(x) for x in a.ports.split(",")]:
            r, msg = http(a.host, p, a.source_ip)
            ok = ok or r
            print(f"порт {p}: {msg}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
