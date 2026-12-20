#!/usr/bin/env python3
"""
SysMon - konsola SSH/Telnet (diagTerm). Usługa wewnętrzna w sieci Dockera: przyjmuje żądania TYLKO od portalu
(nagłówek X-Term-Key = SYSMON_TERM_KEY). Portal sprawdza uprawnienia i to, czy urządzenie jest dostępne z portalu.

Każda sesja to proces ssh albo telnet pod pseudoterminalem (pty). Hasło wpisuje użytkownik w terminalu jak w zwykłym
kliencie - usługa go nie zapisuje. Wyjście jest buforowane; przeglądarka odpytuje o nowe bajty (long-poll).

API (JSON, wszystko z kluczem):
  POST   /sessions                  {proto: ssh|telnet, host, port, user}  -> {id}
  POST   /sessions/<id>/input       {data: base64}                          -> {ok}
  GET    /sessions/<id>/output?since=N&wait=S                               -> {data: base64, next, closed}
  POST   /sessions/<id>/resize      {cols, rows}                            -> {ok}
  DELETE /sessions/<id>                                                    -> {ok}
  GET    /health                                                           -> {ok}

Ten sam plik wykorzystuje usługa tunelu (sysmon_tunnel.py): bierze z niego sesje i API, a połączenie prowadzi przez agenta.
"""

import base64
import hmac
import ipaddress
import json
import os
import pty
import re
import signal
import struct
import termios
import threading
import time
import fcntl
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

KEY = os.environ.get("SYSMON_TERM_KEY", "")
PORT = int(os.environ.get("TERM_PORT", "7681"))
BIND = os.environ.get("TERM_BIND", "0.0.0.0")
IDLE_SECONDS = 900          # sesja bez aktywności zamykana po 15 minutach
MAX_SESSIONS = 8
MAX_BUFFER = 512 * 1024     # bufor wyjścia na sesję (starsze bajty odrzucane)
MAX_WAIT = 2.0
HOST_RE = re.compile(r"^[A-Za-z0-9.-]{1,253}$")
USER_RE = re.compile(r"^[A-Za-z0-9._@-]{0,64}$")

# Te same opcje co skany portalu (scan_ssh_args) - stare urządzenia (Cisco, FortiOS) też się zalogują.
SSH_OPTS = [
    "-o", "StrictHostKeyChecking=no",
    "-o", "UserKnownHostsFile=/dev/null",
    "-o", "GlobalKnownHostsFile=/dev/null",
    "-o", "LogLevel=ERROR",
    "-o", "ConnectTimeout=12",
    "-o", "ServerAliveInterval=15",
    "-o", "ServerAliveCountMax=4",
    "-o", "PubkeyAuthentication=no",
    "-o", "KexAlgorithms=+diffie-hellman-group14-sha1,diffie-hellman-group-exchange-sha1,diffie-hellman-group1-sha1",
    "-o", "HostKeyAlgorithms=+ssh-rsa",
    "-o", "PubkeyAcceptedAlgorithms=+ssh-rsa",
    "-o", "Ciphers=+aes128-cbc,aes256-cbc,3des-cbc",
]

SESSIONS = {}
SESSIONS_LOCK = threading.Lock()


class TermError(Exception):
    def __init__(self, status, error):
        super().__init__(error)
        self.status = status
        self.error = error


class Session:
    def __init__(self, argv):
        self.id = uuid.uuid4().hex
        self.last = time.time()
        self.cond = threading.Condition()
        self.buf = bytearray()
        self.base = 0            # numer bajtu, od którego zaczyna się bufor
        self.closed = False
        self.pid, self.fd = pty.fork()
        if self.pid == 0:        # proces potomny: ssh/telnet z pty jako terminal sterujący
            env = {"TERM": "xterm-256color", "LANG": "C.UTF-8", "HOME": "/tmp", "PATH": os.environ.get("PATH", "")}
            try:
                os.execvpe(argv[0], argv, env)
            finally:
                os._exit(127)
        self.resize(100, 30)
        threading.Thread(target=self._reader, daemon=True).start()

    def _reader(self):
        while True:
            try:
                data = os.read(self.fd, 4096)
            except OSError:
                data = b""
            if not data:
                break
            with self.cond:
                self.buf += data
                if len(self.buf) > MAX_BUFFER:
                    drop = len(self.buf) - MAX_BUFFER
                    del self.buf[:drop]
                    self.base += drop
                self.cond.notify_all()
        try:
            os.waitpid(self.pid, 0)
        except ChildProcessError:
            pass
        with self.cond:
            self.closed = True
            self.cond.notify_all()

    def read(self, since, wait):
        with self.cond:
            deadline = time.time() + wait
            while self.base + len(self.buf) <= since and not self.closed:
                remaining = deadline - time.time()
                if remaining <= 0:
                    break
                self.cond.wait(remaining)
            since = max(since, self.base)
            data = bytes(self.buf[since - self.base:])
            self.last = time.time()
            return data, since + len(data), self.closed

    def write(self, data):
        self.last = time.time()
        if not self.closed:
            os.write(self.fd, data)

    def resize(self, cols, rows):
        try:
            fcntl.ioctl(self.fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
        except OSError:
            pass

    def close(self):
        try:
            os.kill(self.pid, signal.SIGHUP)
        except OSError:
            pass
        time.sleep(0.3)
        try:
            os.kill(self.pid, signal.SIGKILL)
        except OSError:
            pass
        try:
            os.close(self.fd)
        except OSError:
            pass
        with self.cond:
            self.closed = True
            self.cond.notify_all()


def build_argv(proto, host, port, user):
    if proto == "telnet":
        return ["telnet", host, str(port)]
    argv = ["ssh", "-tt", *SSH_OPTS, "-p", str(port)]
    if user:
        argv += ["-l", user]
    return argv + ["--", host]


def valid_host(host):
    if not host:
        return False
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return bool(HOST_RE.match(host))


def open_session(proto, host, port, user, argv=None):
    """Sprawdza dane i otwiera sesję. argv(proto, host, port, user) podaje inne polecenie niż połączenie wprost (tunel)."""
    proto, host, user = str(proto or ""), str(host or "").strip(), str(user or "").strip()
    try:
        port = int(port or (22 if proto == "ssh" else 23))
    except (TypeError, ValueError):
        raise TermError(400, "bad_port")
    if proto not in ("ssh", "telnet") or not valid_host(host) or not (1 <= port <= 65535) or not USER_RE.match(user):
        raise TermError(400, "bad_request")
    with SESSIONS_LOCK:
        if len(SESSIONS) >= MAX_SESSIONS:
            raise TermError(429, "too_many_sessions")
        s = Session((argv or build_argv)(proto, host, port, user))
        SESSIONS[s.id] = s
    print(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] konsola: otwarto {proto} {host}:{port} sesja {s.id}", flush=True)
    return s


def get_session(sid):
    with SESSIONS_LOCK:
        s = SESSIONS.get(str(sid))
    if not s:
        raise TermError(404, "no_session")
    return s


def close_session(sid):
    with SESSIONS_LOCK:
        s = SESSIONS.pop(str(sid), None)
    if not s:
        raise TermError(404, "no_session")
    s.close()
    print(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] konsola: zamknięto sesję {sid}", flush=True)


def janitor():
    while True:
        time.sleep(30)
        now = time.time()
        with SESSIONS_LOCK:
            for sid, s in list(SESSIONS.items()):
                if (now - s.last > IDLE_SECONDS) or (s.closed and now - s.last > 60):
                    s.close()
                    del SESSIONS[sid]


class Handler(BaseHTTPRequestHandler):
    server_version = "sysmon-term"

    def log_message(self, fmt, *args):
        pass  # bez logowania każdego odpytania; zdarzenia sesji idą na stdout

    def _send(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def open(self, body):
        return open_session(body.get("proto"), body.get("host"), body.get("port"), body.get("user"))

    def _authorized(self):
        if not KEY:
            self._send(503, {"ok": False, "error": "term_disabled"})
            return False
        if not hmac.compare_digest(self.headers.get("X-Term-Key", ""), KEY):
            self._send(403, {"ok": False, "error": "forbidden"})
            return False
        return True

    def _body(self, limit=65536):
        length = int(self.headers.get("Content-Length") or 0)
        if length > limit:
            raise ValueError("za duże")
        raw = self.rfile.read(length) if length else b""
        return json.loads(raw or b"{}")

    def _session(self, sid):
        with SESSIONS_LOCK:
            return SESSIONS.get(sid)

    def do_GET(self):
        url = urlparse(self.path)
        if url.path == "/health":
            return self._send(200, {"ok": True})
        if not self._authorized():
            return
        parts = url.path.strip("/").split("/")
        if len(parts) == 3 and parts[0] == "sessions" and parts[2] == "output":
            s = self._session(parts[1])
            if not s:
                return self._send(404, {"ok": False, "error": "no_session"})
            q = parse_qs(url.query)
            since = int((q.get("since") or ["0"])[0])
            wait = min(MAX_WAIT, max(0.0, float((q.get("wait") or ["1"])[0])))
            data, nxt, closed = s.read(since, wait)
            return self._send(200, {"ok": True, "data": base64.b64encode(data).decode(), "next": nxt, "closed": closed})
        self._send(404, {"ok": False, "error": "not_found"})

    def do_POST(self):
        if not self._authorized():
            return
        parts = urlparse(self.path).path.strip("/").split("/")
        try:
            body = self._body()
        except (ValueError, json.JSONDecodeError):
            return self._send(400, {"ok": False, "error": "bad_json"})
        if parts == ["sessions"]:
            try:
                s = self.open(body)
            except TermError as exc:
                return self._send(exc.status, {"ok": False, "error": exc.error})
            return self._send(200, {"ok": True, "id": s.id})
        if len(parts) == 3 and parts[0] == "sessions":
            s = self._session(parts[1])
            if not s:
                return self._send(404, {"ok": False, "error": "no_session"})
            if parts[2] == "input":
                try:
                    s.write(base64.b64decode(str(body.get("data", "")), validate=True))
                except (ValueError, OSError):
                    return self._send(400, {"ok": False, "error": "bad_input"})
                return self._send(200, {"ok": True})
            if parts[2] == "resize":
                cols = max(20, min(400, int(body.get("cols", 100))))
                rows = max(5, min(200, int(body.get("rows", 30))))
                s.resize(cols, rows)
                return self._send(200, {"ok": True})
        self._send(404, {"ok": False, "error": "not_found"})

    def do_DELETE(self):
        if not self._authorized():
            return
        parts = urlparse(self.path).path.strip("/").split("/")
        if len(parts) == 2 and parts[0] == "sessions":
            try:
                close_session(parts[1])
            except TermError as exc:
                return self._send(exc.status, {"ok": False, "error": exc.error})
            return self._send(200, {"ok": True})
        self._send(404, {"ok": False, "error": "not_found"})


def main():
    if not KEY:
        print("Ustaw SYSMON_TERM_KEY (ten sam klucz widzi portal). Bez niego usługa nie przyjmuje żądań.", flush=True)
    threading.Thread(target=janitor, daemon=True).start()
    server = ThreadingHTTPServer((BIND, PORT), Handler)
    server.daemon_threads = True
    print(f"sysmon-term słucha na porcie {PORT}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
