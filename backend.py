#!/usr/bin/env python3
"""Демонстраційні «цільові сервери»: HTTP на 9000 і UDP-ехо на 9001 (щоб демо не залежало від Інтернету)."""
import argparse
import json
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class H(BaseHTTPRequestHandler):
    def do_GET(self):
        body = json.dumps({"backend": "ok", "path": self.path, "client": self.client_address[0]}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


def udp_echo(host, port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((host, port))
    while True:
        data, addr = s.recvfrom(65535)
        s.sendto(b"echo:" + data, addr)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--http", type=int, default=9000)
    ap.add_argument("--udp", type=int, default=9001)
    a = ap.parse_args()
    threading.Thread(target=udp_echo, args=(a.host, a.udp), daemon=True).start()
    srv = ThreadingHTTPServer((a.host, a.http), H)
    print(f"Цільові сервери: HTTP {a.host}:{a.http}, UDP-ехо {a.host}:{a.udp}")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
