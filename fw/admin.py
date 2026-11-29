"""Admin API (HTTP/JSON) для керування таблицею правил без перезапуску служби."""
import hmac
import json
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

RULE_PATH = re.compile(r"^/rules/(\d+)$")


def make_server(fw, host, port, token="", rules_file=None):
    class Handler(BaseHTTPRequestHandler):
        server_version = "FwAdmin/1.0"

        def log_message(self, *a):  # власний журнал замість stderr
            pass

        def _send(self, code, payload):
            body = json.dumps(payload, ensure_ascii=False).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _auth(self):
            if not token:
                return True
            got = self.headers.get("X-Admin-Token", "")
            if hmac.compare_digest(got.encode(), token.encode()):
                return True
            fw.log.write("admin.auth_fail", remote=self.client_address[0], method=self.command, path=self.path,
                         reason="відсутній або хибний X-Admin-Token")
            self._send(401, {"error": "unauthorized"})
            return False

        def _body(self):
            n = int(self.headers.get("Content-Length") or 0)
            if n > 65536:
                raise ValueError("тіло запиту завелике")
            raw = self.rfile.read(n) if n else b"{}"
            try:
                return json.loads(raw or b"{}")
            except json.JSONDecodeError:
                raise ValueError("некоректний JSON")

        def _audit(self, event, **kw):
            fw.stats["admin"] += 1
            fw.log.write(event, remote=self.client_address[0], **kw)

        def _dispatch(self, fn):
            if not self._auth():
                return
            try:
                fn(urlparse(self.path))
            except ValueError as e:
                self._audit("admin.rule_rejected", error="bad_request", reason=str(e))
                self._send(400, {"error": "bad_request", "message": str(e)})
            except Exception as e:  # не валимо службу через помилку обробника
                self._send(500, {"error": "internal", "message": str(e)})

        def do_GET(self):
            self._dispatch(self._get)

        def do_POST(self):
            self._dispatch(self._post)

        def do_PATCH(self):
            self._dispatch(self._patch)

        def do_DELETE(self):
            self._dispatch(self._delete)

        def _get(self, u):
            m = RULE_PATH.match(u.path)
            if u.path == "/health":
                self._send(200, {"status": "ok", "uptime_s": int(fw.snapshot()["uptime_s"])})
            elif u.path == "/rules":
                self._send(200, fw.rules.list())
            elif m:
                r = fw.rules.get(int(m.group(1)))
                self._send(200 if r else 404, r or {"error": "not_found"})
            elif u.path == "/conflicts":
                self._send(200, fw.rules.analyze())
            elif u.path == "/stats":
                self._send(200, fw.snapshot())
            elif u.path == "/events":
                q = {k: v[0] for k, v in parse_qs(u.query).items()}
                n = int(q.pop("last", 20))
                flt = {k: q[k] for k in ("action", "proto", "event", "src_ip") if k in q}
                self._send(200, fw.log.last(n, **flt))
            else:
                self._send(404, {"error": "not_found"})

        def _post(self, u):
            if u.path == "/rules":
                data = self._body()
                res = fw.rules.add(data)
                if res["ok"]:
                    self._audit("admin.rule_add", rule_id=res["rule"]["id"], rule=res["rule"],
                                warnings=[w["code"] for w in res["warnings"]] or None)
                    self._send(201, {"id": res["rule"]["id"], "rule": res["rule"], "warnings": res["warnings"]})
                else:
                    self._audit("admin.rule_rejected", error=res["error"], existing_id=res.get("existing_id"),
                                rule=data, reason=res["message"])
                    self._send(409, {k: res[k] for k in ("error", "existing_id", "message")})
            elif u.path == "/reload":
                if not rules_file:
                    return self._send(400, {"error": "no_rules_file"})
                try:
                    an = fw.rules.load(rules_file)
                except (OSError, ValueError) as e:
                    self._audit("admin.reload_failed", reason=str(e))
                    return self._send(400, {"error": "reload_failed", "message": str(e)})
                self._audit("admin.reload", rules=len(fw.rules), conflicts=len(an["conflicts"]),
                            duplicates=len(an["duplicates"]))
                self._send(200, {"ok": True, "rules": len(fw.rules), "analysis": an})
            else:
                self._send(404, {"error": "not_found"})

        def _patch(self, u):
            m = RULE_PATH.match(u.path)
            if not m:
                return self._send(404, {"error": "not_found"})
            rid, patch = int(m.group(1)), self._body()
            res = fw.rules.update(rid, patch)
            if res["ok"]:
                self._audit("admin.rule_update", rule_id=rid, changes=patch, rule=res["rule"],
                            warnings=[w["code"] for w in res["warnings"]] or None)
                self._send(200, {"ok": True, "rule": res["rule"], "warnings": res["warnings"]})
            elif res["status"] == 404:
                self._send(404, {"error": "not_found"})
            else:
                self._audit("admin.rule_rejected", rule_id=rid, error=res["error"], reason=res["message"], changes=patch)
                self._send(409, {k: res[k] for k in ("error", "existing_id", "message")})

        def _delete(self, u):
            m = RULE_PATH.match(u.path)
            if not m:
                return self._send(404, {"error": "not_found"})
            res = fw.rules.delete(int(m.group(1)))
            if res["ok"]:
                self._audit("admin.rule_delete", rule_id=int(m.group(1)), rule=res["deleted"])
                self._send(200, {"ok": True})
            else:
                self._send(404, {"error": "not_found"})

    srv = ThreadingHTTPServer((host, port), Handler)
    srv.daemon_threads = True
    return srv
