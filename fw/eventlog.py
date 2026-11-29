"""Журнал подій у форматі JSON Lines (один JSON-об'єкт на рядок) з ротацією файлу та кільцевим буфером."""
import collections
import json
import os
import threading
import time
from datetime import datetime, timezone


def now_iso():
    t = time.time()
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + f"{int(t * 1000) % 1000:03d}Z"


class EventLog:
    def __init__(self, path, max_bytes=1_048_576, backups=5, ring=1000):
        self.path, self.max_bytes, self.backups = path, max_bytes, backups
        self._lock = threading.Lock()
        self.ring = collections.deque(maxlen=ring)
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)

    def _rotate(self):
        for i in range(self.backups - 1, 0, -1):
            src, dst = f"{self.path}.{i}", f"{self.path}.{i + 1}"
            if os.path.exists(src):
                os.replace(src, dst)
        if self.backups > 0:
            os.replace(self.path, f"{self.path}.1")
        else:
            os.remove(self.path)

    def write(self, event, **fields):
        rec = {"ts": now_iso(), "event": event}
        rec.update({k: v for k, v in fields.items() if v is not None})
        line = json.dumps(rec, ensure_ascii=False, separators=(", ", ": "))
        with self._lock:
            try:
                if os.path.exists(self.path) and os.path.getsize(self.path) + len(line) > self.max_bytes:
                    self._rotate()
            except OSError:
                pass
            with open(self.path, "a", encoding="utf-8") as f:
                f.write(line + "\n")
            self.ring.append(rec)
        return rec

    def last(self, n=20, **flt):
        with self._lock:
            items = list(self.ring)
        for k, v in flt.items():
            if v:
                items = [r for r in items if str(r.get(k, "")).lower() == str(v).lower()]
        return items[-n:]
