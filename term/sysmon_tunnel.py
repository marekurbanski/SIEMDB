#!/usr/bin/env python3
"""
Tunel SSH między portalem a agentami relay (kontener sysmon_tunnel).

Tryb serwer (listen):  ta usługa łączy się z agentem (ssh na jego port) i utrzymuje połączenie.
Tryb klient (uplink):  agent łączy się z portem SSH tego kontenera i wystawia w tunelu swój serwer SSH; dalej tak samo.

Gdy połączenie stoi, w obu trybach działa to samo:
  - agent ma w tunelu wejście do API portalu - tylko do trzech adresów potrzebnych agentowi (Gateway), bez dostępu do panelu,
  - portal wysyła agentowi skrypty (put), a konsola SSH/Telnet idzie przez agenta do urządzenia (connect).

API dla portalu (nagłówek X-Term-Key, jak w sysmon_term.py):
  GET  /keys                                         -> klucze publiczne: portalu i serwera SSH tunelu
  PUT  /agents            {agents: [...]}            -> pełna lista agentów; zmiany działają od razu
  GET  /agents                                       -> stan tuneli {id: {connected, since, error}}
  POST /agents/<id>/exec  {command, stdin, timeout}  -> {code, stdout, stderr}
  POST /sessions          {agent, proto, host, port, user} i reszta API konsoli jak w sysmon_term.py

Klucze prywatne są w /keys i nie opuszczają kontenera. Klucze hostów agentów są z góry znane (portal tworzy je razem
z paczką), więc nie ma pytania "czy ufasz temu hostowi" i nie da się podstawić innego agenta.
"""

import base64
import http.client
import json
import os
import re
import signal
import socket
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

import sysmon_term as term

KEYS = "/keys"
RUN = "/run/tunnel"
CONNS = os.path.join(RUN, "conns")               # kto jest połączony: plik <odcisk klucza>.<pid procesu sshd>
SSH_PORT = int(os.environ.get("TUNNEL_SSH_PORT", "2222"))
GATE_PORT = int(os.environ.get("TUNNEL_GATE_PORT", "17683"))
PORTAL = urlparse(os.environ.get("SYSMON_PORTAL_URL", "http://app:80"))
API_SOCK = "/run/sysmon/api.sock"                 # gniazdo API po stronie agenta
MAX_INGEST = max(1, int(os.environ.get("TUNNEL_INGEST_WORKERS", "4")))   # ile paczek portal zapisuje naraz
MAX_BODY = 64 * 1024 * 1024
API_PATHS = {("POST", "/v1/relay/ingest"), ("GET", "/v1/relay/jobs"), ("GET", "/v1/relay/credentials")}
ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
PUB_RE = re.compile(r"^ssh-ed25519 [A-Za-z0-9+/=]{60,100}$")


def log(msg):
    print(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] {msg}", flush=True)


def write(path, text, mode=0o600):
    tmp = path + ".tmp"
    with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode), "w", encoding="utf-8") as fh:
        fh.write(text)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def fingerprint(pub):
    """Odcisk klucza w zapisie, jaki podaje sshd (%f)."""
    import hashlib
    return "SHA256:" + base64.b64encode(hashlib.sha256(base64.b64decode(pub.split()[1])).digest()).decode().rstrip("=")


def safe(name):
    return name.replace("/", "_")


class Agent:
    """Jeden agent: pilnuje, żeby połączenie portal -> agent stało."""

    def __init__(self, cfg):
        self.cfg = cfg
        self.id = cfg["id"]
        self.ctl = os.path.join(RUN, "ctl", f"{cfg['tunnel_port']}")
        self.known = os.path.join(RUN, "ctl", f"{cfg['tunnel_port']}.known")
        self.connected = False
        self.since = None
        self.error = ""
        self.stopping = threading.Event()
        self.proc = None
        write(self.known, f"agent-{cfg['tunnel_port']} {cfg['host_key']}\n")
        threading.Thread(target=self._keep, daemon=True).start()

    def base(self):
        c = self.cfg
        host, port = (c["host"], c["port"]) if c["mode"] == "listen" else ("127.0.0.1", c["tunnel_port"])
        return ["-F", "none", "-o", f"ControlPath={self.ctl}", "-o", f"UserKnownHostsFile={self.known}", "-o", f"HostKeyAlias=agent-{c['tunnel_port']}",
                "-o", "StrictHostKeyChecking=yes", "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "LogLevel=ERROR",
                "-i", os.path.join(KEYS, "portal"), "-p", str(port), "-l", "root", host]

    def status(self):
        return {"connected": self.connected, "since": self.since, "error": self.error}

    def stop(self):
        self.stopping.set()
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
        if self.cfg["mode"] == "uplink":
            kick(fingerprint(self.cfg["client_key"]))

    def _listening(self):
        """Tryb klient: czy agent już wystawił swój port w tunelu."""
        try:
            socket.create_connection(("127.0.0.1", self.cfg["tunnel_port"]), timeout=2).close()
            return True
        except OSError:
            return False

    def _keep(self):
        delay = 2
        while not self.stopping.is_set():
            if self.cfg["mode"] == "uplink" and not self._listening():
                self.error = "agent nie jest połączony"
                self.stopping.wait(3)
                continue
            if os.path.exists(self.ctl):
                os.unlink(self.ctl)
            cmd = ["ssh", "-M", "-N", "-T", "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=3", "-o", "ExitOnForwardFailure=yes"]
            if self.cfg["mode"] == "listen":
                cmd += ["-R", f"{API_SOCK}:127.0.0.1:{GATE_PORT}"]
            self.proc = subprocess.Popen(cmd + self.base(), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
            threading.Thread(target=self._watch, args=(self.proc,), daemon=True).start()
            err = (self.proc.communicate()[1] or "").strip().splitlines()
            was = self.connected
            self.connected, self.since = False, None
            if self.stopping.is_set():
                break
            self.error = explain(err[-1] if err else "połączenie zostało zerwane")
            if was:
                log(f"tunel {self.id}: zerwany - {self.error}")
                delay = 2
            self.stopping.wait(delay)
            delay = min(30, delay * 2)

    def _watch(self, proc):
        while proc.poll() is None:
            if os.path.exists(self.ctl) and subprocess.run(["ssh", "-O", "check"] + self.base(), capture_output=True).returncode == 0:
                self.connected, self.since, self.error = True, int(time.time()), ""
                log(f"tunel {self.id}: zestawiony")
                break
            time.sleep(0.3)
        # Tryb serwer: po zerwaniu łącza stara sesja u agenta potrafi umrzeć po nowej i zabrać jej gniazdo API. SSH tego nie zgłosi.
        while self.cfg["mode"] == "listen" and proc.poll() is None and not self.stopping.wait(30):
            try:
                bad = self.run("ping", timeout=20).returncode != 0
            except term.TermError:
                bad = True
            if bad and proc.poll() is None:
                log(f"tunel {self.id}: agent nie ma wejścia do API - zestawiam od nowa")
                proc.terminate()
                return

    def command(self, *args):
        return ["ssh", "-T"] + self.base() + ["--", " ".join(args)]

    def run(self, command, stdin=b"", timeout=60):
        if not self.connected:
            raise term.TermError(503, "agent_offline")
        try:
            p = subprocess.run(self.command(command), input=stdin, capture_output=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            raise term.TermError(504, "agent_timeout")
        return p


def explain(err):
    for text, plain in {
        "Host key verification failed": "pod tym adresem odpowiada ktoś inny niż ten agent (inny klucz serwera) - sprawdź adres i port albo pobierz paczkę ponownie",
        "Permission denied": "agent odrzucił klucz portalu - uruchom na nim ostatnio pobraną paczkę",
        "Connection refused": "nic nie słucha pod tym adresem i portem - sprawdź, czy agent działa",
        "timed out": "brak odpowiedzi - sprawdź adres, port i zaporę",
        "No route to host": "brak trasy do agenta",
        "Could not resolve": "nieznana nazwa hosta",
        "remote port forwarding failed": "agent nie pozwolił otworzyć wejścia do API",
    }.items():
        if text in err:
            return plain
    return err[:300]


AGENTS = {}
AGENTS_LOCK = threading.Lock()


def set_agents(items):
    """Doprowadza tunele do stanu z listy portalu: nowe zestawia, zmienione zestawia od nowa, usunięte i odcięte zrywa."""
    wanted = {}
    for a in items:
        mode = a.get("mode")
        cfg = {"id": str(a.get("id", "")), "mode": mode, "tunnel_port": int(a.get("tunnel_port") or 0), "host_key": str(a.get("host_key", "")),
               "client_key": str(a.get("client_key", "")), "host": str(a.get("host") or ""), "port": int(a.get("port") or 0)}
        if not ID_RE.match(cfg["id"]) or mode not in ("listen", "uplink") or not 1024 < cfg["tunnel_port"] < 65536 or not PUB_RE.match(cfg["host_key"]):
            continue
        if mode == "listen" and (not term.valid_host(cfg["host"]) or not 0 < cfg["port"] < 65536):
            continue
        if mode == "uplink" and not PUB_RE.match(cfg["client_key"]):
            continue
        wanted[cfg["id"]] = cfg
    with AGENTS_LOCK:
        gone = [a for i, a in AGENTS.items() if wanted.get(i) != a.cfg]
        for a in gone:
            del AGENTS[a.id]
        # Najpierw lista kluczy, potem zrywanie - odcięty agent nie wróci w międzyczasie.
        lines = {fingerprint(c["client_key"]): f'restrict,port-forwarding,permitlisten="127.0.0.1:{c["tunnel_port"]}",permitopen="127.0.0.1:{GATE_PORT}" {c["client_key"]}'
                 for c in wanted.values() if c["mode"] == "uplink"}
        write(os.path.join(RUN, "allowed.json"), json.dumps(lines), 0o644)
        for a in gone:
            a.stop()
        for i, cfg in wanted.items():
            if i not in AGENTS:
                AGENTS[i] = Agent(cfg)
    write(os.path.join(KEYS, "agents.json"), json.dumps(list(wanted.values())))


def get_agent(agent_id):
    with AGENTS_LOCK:
        a = AGENTS.get(str(agent_id))
    if not a:
        raise term.TermError(404, "unknown_agent")
    return a


def kick(fp):
    """Zrywa połączenia przychodzące zalogowane tym kluczem."""
    for name in os.listdir(CONNS):
        key, _, pid = name.rpartition(".")
        if key != safe(fp):
            continue
        try:
            with open(f"/proc/{pid}/comm", encoding="utf-8") as fh:
                if fh.read().startswith("sshd"):
                    os.kill(int(pid), signal.SIGTERM)
        except (OSError, ValueError):
            pass
        os.unlink(os.path.join(CONNS, name))


def authorized_keys(fp):
    """Wywołuje to sshd dla każdego logowania (AuthorizedKeysCommand): klucz agenta albo nic. Zapisuje, który proces go obsługuje."""
    try:
        with open(os.path.join(RUN, "allowed.json"), encoding="utf-8") as fh:
            line = json.load(fh).get(fp)
    except (OSError, ValueError):
        line = None
    if line:
        open(os.path.join(CONNS, f"{safe(fp)}.{os.getppid()}"), "w").close()
        print(line)


def cleaner():
    """Usuwa ślady zakończonych połączeń."""
    while True:
        time.sleep(60)
        for name in os.listdir(CONNS):
            if not os.path.exists(f"/proc/{name.rpartition('.')[2]}"):
                try:
                    os.unlink(os.path.join(CONNS, name))
                except OSError:
                    pass


# --- wejście do API portalu dla agentów ---

INGEST_SLOTS = threading.BoundedSemaphore(MAX_INGEST)


class Gateway(BaseHTTPRequestHandler):
    """Przepuszcza tylko adresy z API_PATHS. Tożsamość agenta sprawdza portal (klucz agenta w nagłówku Authorization)."""
    server_version = "SysMonTunnel"
    timeout = 60

    def log_message(self, fmt, *args):
        pass

    def _reply(self, code, body, ctype="application/json"):
        try:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except OSError:
            self.close_connection = True      # tunel zerwał się w trakcie odpowiedzi; agent ponowi

    def _forward(self, method):
        if (method, self.path) not in API_PATHS:
            return self._reply(404, b'{"ok":false,"error":"not_found"}')
        length = int(self.headers.get("Content-Length") or 0)
        if length > MAX_BODY:
            return self._reply(413, b'{"ok":false,"error":"too_large"}')
        body = self.rfile.read(length) if length else None
        ingest = method == "POST"
        # Portal zapisuje najwyżej MAX_INGEST paczek naraz. Reszta agentów czeka z danymi w swojej kolejce.
        if ingest and not INGEST_SLOTS.acquire(timeout=20):
            return self._reply(503, b'{"ok":false,"error":"busy"}')
        try:
            headers = {k: self.headers[k] for k in ("Content-Type", "X-Sysmon-Encoding", "X-Sysmon-Agent", "X-Sysmon-Version", "Authorization") if self.headers.get(k)}
            headers["X-Sysmon-Tunnel"] = term.KEY
            conn = http.client.HTTPConnection(PORTAL.hostname, PORTAL.port or 80, timeout=600)
            conn.request(method, "/api.php" + self.path, body=body, headers=headers)
            resp = conn.getresponse()
            data = resp.read()
            conn.close()
        except (OSError, http.client.HTTPException):
            return self._reply(502, b'{"ok":false,"error":"portal_unavailable"}')
        finally:
            if ingest:
                INGEST_SLOTS.release()
        self._reply(resp.status, data)

    def do_GET(self):
        self._forward("GET")

    def do_POST(self):
        self._forward("POST")


# --- API dla portalu ---

def bridge(agent, host, port):
    """Telnet nie umie korzystać z ProxyCommand: jednorazowy port lokalny, z którego ruch idzie przez agenta."""
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    srv.settimeout(15)

    def serve():
        try:
            conn, _ = srv.accept()
        except OSError:
            return
        finally:
            srv.close()
        with conn:
            p = subprocess.Popen(agent.command("connect", host, str(port)), stdin=conn.fileno(), stdout=conn.fileno(), stderr=subprocess.DEVNULL)
            p.wait()
            try:
                conn.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    threading.Thread(target=serve, daemon=True).start()
    return srv.getsockname()[1]


def quote(arg):
    return "'" + arg.replace("'", "'\\''").replace("%", "%%") + "'"


class Api(term.Handler):
    server_version = "sysmon-tunnel"

    def open(self, body):
        agent = get_agent(body.get("agent"))
        if not agent.connected:
            raise term.TermError(503, "agent_offline")

        def argv(proto, host, port, user):
            if proto == "telnet":
                return ["telnet", "127.0.0.1", str(bridge(agent, host, port))]
            cmd = term.build_argv(proto, host, port, user)
            proxy = " ".join(quote(a) for a in agent.command("connect", host, str(port)))
            return cmd[:1] + ["-o", "ProxyCommand=" + proxy] + cmd[1:]

        def proxy_for(host, port):
            # Hop za agentem: do urządzenia pośredniczącego też prowadzi agent.
            return " ".join(quote(a) for a in agent.command("connect", host, str(port)))

        return term.open_session(body.get("proto"), body.get("host"), body.get("port"), body.get("user"), argv, jump=body.get("jump"), proxy_for=proxy_for)

    def do_GET(self):
        path = urlparse(self.path).path.strip("/")
        if path not in ("keys", "agents"):
            return super().do_GET()
        if not self._authorized():
            return
        if path == "keys":
            return self._send(200, {"ok": True, "portal": read_pub("portal"), "server": read_pub("server"), "gate_port": GATE_PORT})
        with AGENTS_LOCK:
            return self._send(200, {"ok": True, "agents": {i: a.status() for i, a in AGENTS.items()}})

    def do_PUT(self):
        if not self._authorized():
            return
        try:
            items = self._body(8 * 1024 * 1024)["agents"]
            set_agents([a for a in items if isinstance(a, dict)])
        except (ValueError, KeyError, TypeError):
            return self._send(400, {"ok": False, "error": "bad_json"})
        self._send(200, {"ok": True})

    def do_POST(self):
        parts = urlparse(self.path).path.strip("/").split("/")
        if len(parts) != 3 or parts[0] != "agents" or parts[2] != "exec":
            return super().do_POST()
        if not self._authorized():
            return
        try:
            body = self._body(MAX_BODY)
            p = get_agent(parts[1]).run(str(body["command"]), base64.b64decode(str(body.get("stdin", ""))), min(300, int(body.get("timeout", 60))))
        except term.TermError as exc:
            return self._send(exc.status, {"ok": False, "error": exc.error})
        except (ValueError, KeyError, TypeError):
            return self._send(400, {"ok": False, "error": "bad_json"})
        self._send(200, {"ok": True, "code": p.returncode, "stdout": p.stdout.decode(errors="replace")[-20000:], "stderr": p.stderr.decode(errors="replace")[-2000:]})


def read_pub(name):
    with open(os.path.join(KEYS, name + ".pub"), encoding="utf-8") as fh:
        return " ".join(fh.read().split()[:2])


SSHD = f"""Port {SSH_PORT}
HostKey {KEYS}/server
AuthorizedKeysFile none
AuthorizedKeysCommand /usr/local/bin/sysmon-tunnel-keys %f
AuthorizedKeysCommandUser root
AllowUsers tunnel
AuthenticationMethods publickey
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM no
AllowTcpForwarding yes
AllowStreamLocalForwarding no
GatewayPorts no
X11Forwarding no
PermitTTY no
ForceCommand /bin/false
MaxAuthTries 2
MaxStartups 50:30:200
ClientAliveInterval 15
ClientAliveCountMax 3
LogLevel ERROR
PidFile none
# Za NAT i w Docker Desktop wiele agentów ma ten sam adres źródłowy - kara za jednego odcięłaby wszystkich.
PerSourcePenalties no
"""


def main():
    os.umask(0o077)
    for d in (RUN, CONNS, os.path.join(RUN, "ctl"), "/run/sshd"):
        os.makedirs(d, exist_ok=True)
    for d in (CONNS, os.path.join(RUN, "ctl")):
        for name in os.listdir(d):
            os.unlink(os.path.join(d, name))
    os.chmod("/run/sshd", 0o755)
    for name in ("portal", "server"):
        if not os.path.exists(os.path.join(KEYS, name)):
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", f"sysmon-{name}", "-f", os.path.join(KEYS, name)], check=True)
            log(f"Utworzono klucz {name}.")
    write(os.path.join(RUN, "sshd_config"), SSHD)
    # Ostatnia lista agentów z dysku: tunele wracają od razu, bez czekania na portal.
    try:
        with open(os.path.join(KEYS, "agents.json"), encoding="utf-8") as fh:
            set_agents(json.load(fh))
    except (OSError, ValueError):
        set_agents([])
    if not term.KEY:
        log("Brak SYSMON_TERM_KEY w .env - usługa nie przyjmie żądań portalu.")
    for target in (term.janitor, cleaner):
        threading.Thread(target=target, daemon=True).start()
    gate = ThreadingHTTPServer(("127.0.0.1", GATE_PORT), Gateway)
    gate.daemon_threads = True
    threading.Thread(target=gate.serve_forever, daemon=True).start()
    api = ThreadingHTTPServer((term.BIND, term.PORT), Api)
    api.daemon_threads = True
    threading.Thread(target=api.serve_forever, daemon=True).start()
    signal.signal(signal.SIGTERM, lambda *_: os._exit(0))
    log(f"Tunel dla agentów: SSH na porcie {SSH_PORT}")
    sshd = subprocess.Popen(["/usr/sbin/sshd", "-D", "-e", "-f", os.path.join(RUN, "sshd_config")])
    log(f"sshd zakończył się kodem {sshd.wait()}")
    sys.exit(1)


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "keys":
        authorized_keys(sys.argv[2])
    else:
        main()
