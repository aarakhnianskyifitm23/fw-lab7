"""TCP- і UDP-проксі: кожне з'єднання (TCP) та кожна дейтаграма (UDP) проходять перевірку за таблицею правил."""
import socket
import struct
import threading
import time


def _resolve(host, port, proto):
    t = socket.SOCK_STREAM if proto == "TCP" else socket.SOCK_DGRAM
    return socket.getaddrinfo(host, port, socket.AF_INET, t)[0][4][0]


def _reset_close(conn):
    """Закриття з RST: клієнт одразу бачить «Connection reset by peer»."""
    try:
        conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    except OSError:
        pass
    conn.close()


def _pipe(a, b, idle):
    try:
        a.settimeout(idle)
        while True:
            data = a.recv(65536)
            if not data:
                try:
                    b.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
                return
            b.sendall(data)
    except OSError:
        for s in (a, b):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


class TCPService(threading.Thread):
    def __init__(self, fw, name, listen_host, listen_port, target_host, target_port, max_conn=200, idle=120):
        super().__init__(daemon=True, name=f"tcp-{name}")
        self.fw, self.name_, self.target = fw, name, (target_host, target_port)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((listen_host, listen_port))
        self.sock.listen(128)
        self.sock.settimeout(0.5)
        self.listen = self.sock.getsockname()
        self.sem = threading.BoundedSemaphore(max_conn)
        self.idle = idle
        self._halt = threading.Event()

    def run(self):
        while not self._halt.is_set():
            try:
                conn, addr = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._serve_conn, args=(conn, addr), daemon=True).start()

    def _serve_conn(self, conn, addr):
        if not self.sem.acquire(blocking=False):
            self.fw.log.write("tcp.limit", proto="TCP", src_ip=addr[0], src_port=addr[1], service=self.name_,
                              reason="перевищено ліміт одночасних з'єднань служби")
            _reset_close(conn)
            return
        up = None
        try:
            local = conn.getsockname()
            try:
                tip = _resolve(self.target[0], self.target[1], "TCP")
            except OSError as e:
                self.fw.log.write("tcp.error", proto="TCP", src_ip=addr[0], src_port=addr[1], service=self.name_,
                                  err=f"не вдалося визначити адресу {self.target[0]}: {e}")
                conn.close()
                return
            if not self.fw.check_flow("TCP", self.name_, addr, local, (tip, self.target[1])):
                _reset_close(conn)
                return
            try:
                up = socket.create_connection((tip, self.target[1]), timeout=5)
            except OSError as e:
                self.fw.log.write("tcp.error", proto="TCP", src_ip=addr[0], src_port=addr[1], service=self.name_,
                                  target_ip=tip, target_port=self.target[1], err=str(e))
                conn.close()
                return
            t = threading.Thread(target=_pipe, args=(up, conn, self.idle), daemon=True)
            t.start()
            _pipe(conn, up, self.idle)
            t.join(self.idle + 1)
        finally:
            for s in (conn, up):
                if s:
                    try:
                        s.close()
                    except OSError:
                        pass
            self.sem.release()

    def stop(self):
        self._halt.set()
        try:
            self.sock.close()
        except OSError:
            pass


class UDPService(threading.Thread):
    def __init__(self, fw, name, listen_host, listen_port, target_host, target_port, session_ttl=30):
        super().__init__(daemon=True, name=f"udp-{name}")
        self.fw, self.name_, self.target = fw, name, (target_host, target_port)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((listen_host, listen_port))
        self.sock.settimeout(0.5)
        self.listen = self.sock.getsockname()
        self.ttl = session_ttl
        self.sessions = {}
        self._mu = threading.Lock()
        self._halt = threading.Event()
        self._local = {}

    def _local_ip(self, client_ip):
        if self.listen[0] != "0.0.0.0":
            return self.listen[0]
        ip = self._local.get(client_ip)
        if ip is None:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                s.connect((client_ip, 9))
                ip = s.getsockname()[0]
            except OSError:
                ip = "0.0.0.0"
            finally:
                s.close()
            self._local[client_ip] = ip
        return ip

    def run(self):
        while not self._halt.is_set():
            try:
                data, addr = self.sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                tip = _resolve(self.target[0], self.target[1], "UDP")
            except OSError as e:
                self.fw.log.write("udp.error", proto="UDP", src_ip=addr[0], src_port=addr[1], service=self.name_, err=str(e))
                continue
            local = (self._local_ip(addr[0]), self.listen[1])
            if not self.fw.check_flow("UDP", self.name_, addr, local, (tip, self.target[1]), bytes=len(data)):
                continue
            try:
                self._session(addr, tip).send(data)
            except OSError as e:
                self.fw.log.write("udp.error", proto="UDP", src_ip=addr[0], src_port=addr[1], service=self.name_, err=str(e))

    def _session(self, addr, tip):
        with self._mu:
            s = self.sessions.get(addr)
            if s is None:
                s = _UDPSession(self, addr, tip)
                self.sessions[addr] = s
                s.start()
            s.touch()
            return s

    def stop(self):
        self._halt.set()
        try:
            self.sock.close()
        except OSError:
            pass


class _UDPSession(threading.Thread):
    """Односпрямована відповідь: сокет до цілі та потік, що повертає відповіді клієнту, поки сесія активна."""

    def __init__(self, svc, client, tip):
        super().__init__(daemon=True)
        self.svc, self.client = svc, client
        self.up = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.up.connect((tip, svc.target[1]))
        self.up.settimeout(1.0)
        self.last = time.time()

    def touch(self):
        self.last = time.time()

    def send(self, data):
        self.up.send(data)

    def run(self):
        while time.time() - self.last < self.svc.ttl and not self.svc._halt.is_set():
            try:
                resp = self.up.recv(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                self.svc.sock.sendto(resp, self.client)
            except OSError:
                break
        with self.svc._mu:
            self.svc.sessions.pop(self.client, None)
        self.up.close()
