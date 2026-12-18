#!/usr/bin/env python3
"""
SysMon - agent relay (łańcuch agentów).

Agent:
  1. co `scan.interval_seconds` wykrywa swoją sieć: trasę do 1.1.1.1 (następny hop = brama), podsieć bramy
     (najwyżej /24), ping całej podsieci i broadcast (`ping -b`), tablicę ARP hosta. Wynik idzie do portalu jako
     rekord „discovery” (bezpośrednio albo przez inne agenty),
  2. przyjmuje po HTTPS paczki od innych agentów (POST /v1/relay/ingest) i zapisuje je w kolejce,
  3. co `forward.interval_seconds` wysyła całą kolejkę do `upstream` - następnego hopa albo portalu.
     Dopisuje swoje ID do trasy. Gdy wysyłka się nie uda, kolejka zostaje na dysku i idzie przy następnej próbie.

Agent nie ma pliku z celami do uzupełniania. Konfiguracja to zmienne z .env (ID, sekret, następny hop).

Wymagania: Python 3.8+ (tylko biblioteka standardowa), `ip` i `ping` (pakiety iproute2, iputils-ping w obrazie).
Wykrywanie widzi prawdziwą sieć tylko wtedy, gdy kontener działa w sieci hosta (Linux, network_mode: host).

Użycie:
  python3 sysmon_relay.py /config/agent.json          # działa w pętli
  python3 sysmon_relay.py /config/agent.json --once   # jedno wykrycie + jedna wysyłka i koniec (test)

Token między agentami: HMAC-SHA256(secret, "ID|RRRRMMDDGG" w UTC). Nadawca podaje swoje ID w nagłówku X-Sysmon-Agent.
"""

import gzip
import hashlib
import hmac
import ipaddress
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

AGENT_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
MAX_QUEUE = 50000          # najwięcej rekordów trzymanych w kolejce (ochrona dysku)
MAX_BATCH = 500            # rekordów w jednej paczce wysyłanej dalej
MAX_BODY = 64 * 1024 * 1024
MAX_SWEEP_PREFIX = 24      # większych podsieci nie przeszukujemy (najwyżej 254 hosty)
SWEEP_WORKERS = 64
IGNORED_IFACE_PREFIXES = ("lo", "docker", "br-", "veth", "virbr", "cni", "flannel")


def log(msg):
    print(f"[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] {msg}", flush=True)


def utc_now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S+00:00")


def token_for(agent_id, secret, epoch):
    stamp = datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y%m%d%H")
    return hmac.new(secret.encode(), f"{agent_id}|{stamp}".encode(), hashlib.sha256).hexdigest()


def token_ok(agent_id, secret, token):
    now = time.time()
    return any(hmac.compare_digest(token_for(agent_id, secret, t), token) for t in (now, now - 3600))


# --- wykrywanie sieci ---

def run_cmd(cmd, timeout=10):
    """Uruchamia polecenie i zwraca stdout (pusty tekst, gdy go nie ma albo się nie uda)."""
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return proc.stdout
    except (OSError, subprocess.TimeoutExpired):
        return ""


def gateway_to_internet():
    """Trasa do 1.1.1.1: zwraca (brama, interfejs, adres źródłowy). Brama to pierwszy hop w tę stronę."""
    out = run_cmd(["ip", "-4", "route", "get", "1.1.1.1"])
    gw = re.search(r"\bvia (\d+\.\d+\.\d+\.\d+)", out)
    dev = re.search(r"\bdev (\S+)", out)
    src = re.search(r"\bsrc (\d+\.\d+\.\d+\.\d+)", out)
    return (
        gw.group(1) if gw else "",
        dev.group(1) if dev else "",
        src.group(1) if src else "",
    )


def sweep_network(src, prefix):
    """Podsieć, którą przeszukujemy: podsieć adresu źródłowego, najwyżej /24 (większe są przycinane do /24)."""
    use = max(prefix, MAX_SWEEP_PREFIX)
    return ipaddress.ip_network(f"{src}/{use}", strict=False)


def local_prefix(dev, src):
    """Prefiks adresu źródłowego na danym interfejsie (z `ip -4 -o addr show`)."""
    out = run_cmd(["ip", "-4", "-o", "addr", "show", "dev", dev])
    m = re.search(rf"\binet {re.escape(src)}/(\d+)", out)
    return int(m.group(1)) if m else MAX_SWEEP_PREFIX


PING_TTL_RE = re.compile(r"ttl=(\d+)", re.IGNORECASE)
PING_TIME_RE = re.compile(r"time[=<]\s*([\d.]+)\s*ms", re.IGNORECASE)
PING_FROM_RE = re.compile(r"from (\d+\.\d+\.\d+\.\d+)")

# Te same porty co na portalu (discovery_tcp_ports w app/lib/discovery.php) - wynik ma wyglądać tak samo.
DISCOVERY_PORTS = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 465, 515, 554, 587, 631, 902, 993, 995,
                   1433, 1521, 1883, 3306, 3389, 5000, 5432, 5900, 5985, 8006, 8080, 8291, 8443, 8728, 9100, 10000]
BANNER_PORTS = {21, 22, 25, 110, 143, 587, 902}   # usługi, które same wysyłają baner powitalny
PORT_TIMEOUT = 0.8
PORT_WORKERS = 64


def _ping_info(text):
    """Z wyjścia ping: TTL i czas odpowiedzi (None, gdy brak)."""
    ttl = PING_TTL_RE.search(text)
    rtt = PING_TIME_RE.search(text)
    return {"ttl": int(ttl.group(1)) if ttl else None, "rtt": float(rtt.group(1)) if rtt else None}


def ping_one(ip):
    proc = subprocess.run(["ping", "-c", "1", "-W", "1", str(ip)], capture_output=True, text=True, timeout=5)
    if proc.returncode != 0:
        return None
    return _ping_info(proc.stdout)


def ping_sweep(net):
    """Ping każdego hosta podsieci. Zwraca {ip: {ttl, rtt}} tylko dla hostów, które odpowiedziały."""
    hosts = [str(h) for h in net.hosts()][:254]
    alive = {}
    with ThreadPoolExecutor(max_workers=SWEEP_WORKERS) as pool:
        for ip, info in zip(hosts, pool.map(_safe_ping, hosts)):
            if info is not None:
                alive[ip] = info
    return alive


def _safe_ping(ip):
    try:
        return ping_one(ip)
    except (OSError, subprocess.TimeoutExpired):
        return None


def ping_broadcast(net):
    """`ping -b` na adres rozgłoszeniowy podsieci - odpowiadają hosty, które to obsługują. Najlepsze starania.
    Zwraca {ip: {ttl, rtt}} dla każdej odpowiedzi."""
    out = run_cmd(["ping", "-b", "-c", "2", "-W", "2", str(net.broadcast_address)], timeout=15)
    found = {}
    for line in out.splitlines():
        m = PING_FROM_RE.search(line)
        if m:
            found.setdefault(m.group(1), _ping_info(line))
    return found


def probe_port(ip, port):
    """Jeden port TCP. Zwraca baner (może być pusty), gdy port jest otwarty, albo None."""
    try:
        sock = socket.create_connection((ip, port), timeout=PORT_TIMEOUT)
    except OSError:
        return None
    banner = ""
    try:
        if port in BANNER_PORTS:
            sock.settimeout(0.6)
            data = sock.recv(200)
            banner = re.sub(r"[^\x20-\x7e]+", " ", data.decode("latin-1")).strip()[:200]
    except OSError:
        pass
    finally:
        sock.close()
    return banner


def probe_ports(ips):
    """Porty z listy DISCOVERY_PORTS na każdym hoście. Zwraca {ip: {port: baner}} (tylko otwarte)."""
    tasks = [(ip, port) for ip in ips for port in DISCOVERY_PORTS]
    result = {ip: {} for ip in ips}
    if not tasks:
        return result
    with ThreadPoolExecutor(max_workers=PORT_WORKERS) as pool:
        for (ip, port), banner in zip(tasks, pool.map(lambda t: probe_port(*t), tasks)):
            if banner is not None:
                result[ip][port] = banner
    return result


def reverse_name(ip):
    """Nazwa hosta z DNS (odwrotne zapytanie). Pusty tekst, gdy brak."""
    try:
        name, _ = socket.getnameinfo((ip, 0), socket.NI_NAMEREQD)
        return name
    except (OSError, UnicodeError):
        return ""


def names_for(ips):
    """Nazwy DNS dla hostów (równolegle)."""
    if not ips:
        return {}
    with ThreadPoolExecutor(max_workers=PORT_WORKERS) as pool:
        return dict(zip(ips, pool.map(reverse_name, ips)))


def arp_table(net):
    """Tablica ARP z /proc/net/arp: ip -> mac, tylko kompletne wpisy z tej podsieci."""
    table = {}
    try:
        with open("/proc/net/arp", encoding="utf-8") as fh:
            next(fh, None)
            for line in fh:
                parts = line.split()
                if len(parts) < 6:
                    continue
                ip, flags, mac = parts[0], parts[2], parts[3]
                try:
                    if int(flags, 16) & 0x2 and mac != "00:00:00:00:00:00" and ipaddress.ip_address(ip) in net:
                        table[ip] = mac.lower()
                except ValueError:
                    continue
    except OSError:
        pass
    return table


def discover_network():
    """Jedno wykrycie: zwraca (sieć, brama, {ip: {mac, ping: {ttl, rtt} | None}}) albo None, gdy nie ma trasy.
    ping ma ok=True/False: hosty z samej tablicy ARP nie odpowiedziały na ping, ale są w sieci."""
    gw, dev, src = gateway_to_internet()
    if not src or not dev:
        log("Brak trasy do 1.1.1.1 (nie znaleziono interfejsu) - pomijam wykrywanie sieci.")
        return None
    if dev.startswith(IGNORED_IFACE_PREFIXES):
        log(f"Trasa do 1.1.1.1 idzie przez interfejs {dev} (wirtualny) - wykrywanie może być niepełne.")
    prefix = local_prefix(dev, src)
    net = sweep_network(src, prefix)
    pings = ping_broadcast(net)
    for ip, info in ping_sweep(net).items():
        pings.setdefault(ip, info)
    macs = arp_table(net)
    found = {}
    for ip in set(pings) | set(macs):
        found[ip] = {"mac": macs.get(ip, ""), "ping": pings.get(ip)}
    return net, gw, found


class Queue:
    """Kolejka rekordów na dysku. Rekord zostaje w kolejce, dopóki upstream go nie potwierdzi."""

    def __init__(self, path):
        self.path = path
        self.lock = threading.Lock()
        self.items = []
        try:
            with open(path, encoding="utf-8") as fh:
                self.items = json.load(fh)
        except (OSError, ValueError):
            self.items = []

    def _save(self):
        os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(self.items, fh, ensure_ascii=False)
        os.replace(tmp, self.path)

    def add(self, records):
        with self.lock:
            room = MAX_QUEUE - len(self.items)
            if room <= 0:
                return -1
            self.items.extend(records[:room])
            self._save()
            return min(len(records), room)

    def batch(self):
        with self.lock:
            return list(self.items[:MAX_BATCH])

    def remove(self, sent):
        with self.lock:
            keys = {r["_key"] for r in sent}
            self.items = [r for r in self.items if r.get("_key") not in keys]
            self._save()

    def size(self):
        with self.lock:
            return len(self.items)


def load_config(path):
    try:
        with open(path, encoding="utf-8") as fh:
            cfg = json.load(fh)
    except FileNotFoundError:
        # Bez pliku agent działa z samych zmiennych środowiskowych (SYSMON_AGENT_ID, SYSMON_RELAY_SECRET, ...).
        cfg = {}
    except ValueError as exc:
        raise SystemExit(f"{path} nie jest poprawnym JSON-em: {exc}")
    # Zmienne środowiska mają pierwszeństwo przed plikiem (wygodne w docker-compose / .env).
    env = os.environ
    if env.get("SYSMON_AGENT_ID"):
        cfg["agent_id"] = env["SYSMON_AGENT_ID"]
    if env.get("SYSMON_RELAY_SECRET"):
        cfg["secret"] = env["SYSMON_RELAY_SECRET"]
    if env.get("SCAN_INTERVAL_SECONDS", "").isdigit():
        cfg.setdefault("scan", {})["interval_seconds"] = int(env["SCAN_INTERVAL_SECONDS"])
    if "SYSMON_UPSTREAM_URL" in env:
        cfg.setdefault("upstream", {})["url"] = env["SYSMON_UPSTREAM_URL"]
    if env.get("SYSMON_INSECURE_TLS") == "1":
        cfg.setdefault("upstream", {})["insecure_tls"] = True
    if env.get("RELAY_PORT", "").isdigit():
        cfg.setdefault("listen", {})["port"] = int(env["RELAY_PORT"])
    if env.get("SYSMON_MODE"):
        cfg["mode"] = env["SYSMON_MODE"]
    cfg.setdefault("mode", "uplink")
    if cfg["mode"] not in ("uplink", "listen"):
        raise SystemExit("mode: dozwolone „uplink” (agent wysyła do portalu) albo „listen” (portal pobiera z agenta)")
    if cfg["mode"] == "listen" and not cfg.get("listen", {}).get("port"):
        raise SystemExit("Tryb listen wymaga portu nasłuchu (RELAY_PORT albo listen.port).")
    for key in ("agent_id", "secret"):
        if not cfg.get(key) or str(cfg[key]).startswith("ZMIEN"):
            raise SystemExit(f"Ustaw „{key}” w .env (SYSMON_AGENT_ID / SYSMON_RELAY_SECRET). Patrz README.")
    if not AGENT_ID_RE.match(cfg["agent_id"]):
        raise SystemExit("agent_id: dozwolone litery, cyfry, . _ - (do 64 znaków)")
    cfg.setdefault("listen", {})
    cfg["listen"].setdefault("host", "0.0.0.0")
    cfg["listen"].setdefault("port", 8443)
    cfg["listen"].setdefault("cert", "/config/tls/cert.pem")
    cfg["listen"].setdefault("key", "/config/tls/key.pem")
    cfg.setdefault("upstream", {})
    cfg.setdefault("scan", {})
    cfg["scan"].setdefault("interval_seconds", 900)
    cfg.setdefault("forward", {"interval_seconds": 60})
    cfg.setdefault("queue_file", "/data/queue.json")
    cfg.setdefault("php_script", "/app/app/cli/relay_scan.php")
    cfg.setdefault("scan_timeout_seconds", 1800)
    return cfg


def _write_json(path, data):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, ensure_ascii=False)


class Relay:
    def __init__(self, cfg):
        self.cfg = cfg
        self.agent_id = cfg["agent_id"]
        self.secret = cfg["secret"]
        self.queue = Queue(cfg["queue_file"])
        self.last_scan = None
        self.last_forward = None
        self.lock = threading.Lock()
        self.mode = cfg["mode"]
        self.portal_jobs = self._load_portal_jobs()

    # --- tryb listen: portal sam wysyła zlecenia i dane dostępowe ---
    def _jobs_file(self):
        return os.path.join(os.path.dirname(self.cfg["queue_file"]) or ".", "portal_jobs.json")

    def _load_portal_jobs(self):
        try:
            with open(self._jobs_file(), encoding="utf-8") as fh:
                data = json.load(fh)
            return data if isinstance(data, list) else []
        except (OSError, ValueError):
            return []

    def sync(self, sender, token, raw):
        """Portal (tryb listen) przysyła dane dostępowe, zlecenia i potwierdzenia odbioru; agent odsyła kolejkę."""
        if self.mode != "listen":
            return 404, {"status": "error", "message": "Ten agent działa w trybie uplink - nie przyjmuje sync."}
        if sender != "portal" or not token_ok("portal", self.secret, token or ""):
            return 401, {"status": "error", "message": "Token nieprawidłowy albo wygasł."}
        try:
            body = json.loads(raw.decode("utf-8") or "{}")
        except ValueError:
            return 400, {"status": "error", "message": "Treść nie jest JSON-em."}
        creds = body.get("credentials")
        if isinstance(creds, list):
            _write_json(self._cred_file(), creds)
        jobs = body.get("jobs")
        if isinstance(jobs, list):
            self.portal_jobs = jobs
            _write_json(self._jobs_file(), jobs)
        ack = body.get("ack") or []
        if isinstance(ack, list) and ack:
            self.queue.remove([{"_key": str(k)} for k in ack if isinstance(k, str)])
        out, keys = [], []
        for rec in self.queue.batch():
            clean = {k: v for k, v in rec.items() if k != "_key"}
            if clean.get("path") and clean["path"][-1] != self.agent_id:
                clean["path"] = clean["path"] + [self.agent_id]
            out.append(clean)
            keys.append(rec.get("_key"))
        # keys wracają do portalu; portal potwierdza je w następnym sync (ack), dopiero wtedy znikają z kolejki.
        return 200, {"status": "ok", "sent_by": self.agent_id, "records": out, "keys": keys, "time": utc_now()}

    # --- wykrywanie własnej sieci ---
    def discover_once(self):
        now = utc_now()
        result = discover_network()
        if result is None:
            return 0
        net, gw, found = result
        # Te same dane, które portal zbiera dla swoich hostów: ping (TTL, czas), porty TCP z banerami, nazwa DNS.
        ips = sorted(found, key=ipaddress.ip_address)
        ports = probe_ports(ips)
        names = names_for(ips)
        hosts = []
        for ip in ips:
            info = found[ip]
            ping = info["ping"]
            hosts.append({
                "ip": ip,
                "mac": info["mac"],
                "ping": {
                    "ok": ping is not None,
                    "ttl": ping["ttl"] if ping else None,
                    "rtt": ping["rtt"] if ping else None,
                },
                "hostname": names.get(ip, ""),
                "ports": {str(port): banner for port, banner in ports.get(ip, {}).items()},
            })
        record = {
            "kind": "discovery",
            "origin": self.agent_id,
            "path": [self.agent_id],
            "collected_at": now,
            "network": str(net),
            "gateway": gw,
            "hosts": hosts,
            "_key": f"{self.agent_id}|discovery|{now}",
        }
        added = self.queue.add([record])
        with self.lock:
            self.last_scan = now
        log(f"Wykrywanie {net}: brama {gw or '-'}, hostów {len(hosts)}. W kolejce: {self.queue.size()}")
        return added

    # --- dane dostępowe z łańcucha ---
    def _cred_file(self):
        return os.path.join(os.path.dirname(self.cfg["queue_file"]) or ".", "credentials.json")

    def cached_credentials(self):
        try:
            with open(self._cred_file(), encoding="utf-8") as fh:
                data = json.load(fh)
            return data if isinstance(data, list) else []
        except (OSError, ValueError):
            return []

    def fetch_credentials(self):
        """Pobiera całą listę dostępów z następnego hopa (ten przekazuje ją z portalu). Bez łączności - ostatnia kopia."""
        if self.mode == "listen":
            return self.cached_credentials()  # w trybie listen portal przysyła je w sync
        up = self.cfg["upstream"].get("url", "").rstrip("/")
        if not up:
            return self.cached_credentials()
        req = urllib.request.Request(up + "/v1/relay/credentials", method="GET")
        req.add_header("X-Sysmon-Agent", self.agent_id)
        req.add_header("Authorization", "Bearer " + token_for(self.agent_id, self.secret, time.time()))
        ctx = None
        if up.startswith("https://") and self.cfg["upstream"].get("insecure_tls"):
            ctx = ssl._create_unverified_context()
        try:
            with urllib.request.urlopen(req, timeout=60, context=ctx) as resp:
                reply = json.loads(resp.read().decode("utf-8") or "{}")
        except (urllib.error.URLError, urllib.error.HTTPError, OSError, ValueError) as exc:
            log(f"Nie pobrano danych dostępowych z {up}: {exc} - używam ostatniej kopii.")
            return self.cached_credentials()
        creds = reply.get("credentials") if isinstance(reply, dict) else None
        if not isinstance(creds, list):
            return self.cached_credentials()
        os.makedirs(os.path.dirname(self._cred_file()) or ".", exist_ok=True)
        tmp = self._cred_file() + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(creds, fh, ensure_ascii=False)
        os.replace(tmp, self._cred_file())
        return creds

    # --- zlecenia RCE dla urządzeń za tym agentem ---
    def _rce_done_file(self):
        return os.path.join(os.path.dirname(self.cfg["queue_file"]) or ".", "rce_done.json")

    def _rce_done(self):
        try:
            with open(self._rce_done_file(), encoding="utf-8") as fh:
                data = json.load(fh)
            return {int(x) for x in data} if isinstance(data, list) else set()
        except (OSError, ValueError, TypeError):
            return set()

    def _rce_mark_done(self, done):
        os.makedirs(os.path.dirname(self._rce_done_file()) or ".", exist_ok=True)
        tmp = self._rce_done_file() + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(sorted(done)[-500:], fh)
        os.replace(tmp, self._rce_done_file())

    def fetch_jobs(self):
        """Zlecenia RCE z następnego hopa (lista dla całego łańcucha - agent bierze swoje). Bez łączności - pusto."""
        if self.mode == "listen":
            return list(self.portal_jobs)  # w trybie listen zlecenia przychodzą w sync
        up = self.cfg["upstream"].get("url", "").rstrip("/")
        if not up:
            return []
        req = urllib.request.Request(up + "/v1/relay/jobs", method="GET")
        req.add_header("X-Sysmon-Agent", self.agent_id)
        req.add_header("Authorization", "Bearer " + token_for(self.agent_id, self.secret, time.time()))
        ctx = None
        if up.startswith("https://") and self.cfg["upstream"].get("insecure_tls"):
            ctx = ssl._create_unverified_context()
        try:
            with urllib.request.urlopen(req, timeout=60, context=ctx) as resp:
                reply = json.loads(resp.read().decode("utf-8") or "{}")
        except (urllib.error.URLError, urllib.error.HTTPError, OSError, ValueError) as exc:
            log(f"Nie pobrano zleceń RCE z {up}: {exc}")
            return []
        jobs = reply.get("jobs") if isinstance(reply, dict) else None
        return jobs if isinstance(jobs, list) else []

    def _rce_record(self, job_id, status, message, output):
        record = {
            "kind": "rce_result", "origin": self.agent_id, "path": [self.agent_id],
            "run_id": job_id, "status": status, "message": str(message)[:500], "output": str(output)[-200000:],
            "collected_at": utc_now(), "_key": f"{self.agent_id}|rce|{job_id}",
        }
        self.queue.add([record])

    def run_jobs(self):
        """Wykonuje zlecenia RCE dla urządzeń z danymi dostępowymi tego agenta i odsyła wyniki do portalu."""
        jobs = [j for j in self.fetch_jobs() if isinstance(j, dict) and j.get("agent") == self.agent_id]
        if not jobs:
            return 0
        done = self._rce_done()
        creds = self.cached_credentials()
        ran = 0
        for job in jobs:
            job_id = int(job.get("id") or 0)
            if job_id <= 0 or job_id in done:
                continue
            cred = next((c for c in creds
                         if c.get("origin") == self.agent_id and c.get("host") == job.get("ip")
                         and int(c.get("port") or 0) == int(job.get("port") or 0)
                         and c.get("connection_type") == job.get("connection")), None)
            if cred is None:
                self._rce_record(job_id, "error", "Brak danych dostępowych na agencie dla tego adresu i portu.", "")
            else:
                res = self._run_rce_php(cred, job)
                self._rce_record(job_id, res["status"], res["message"], res["output"])
            done.add(job_id)
            ran += 1
        self._rce_mark_done(done)
        if ran:
            log(f"Zlecenia RCE: wykonano {ran}")
        return ran

    def _run_rce_php(self, cred, job):
        payload = {
            "target": {"device_type": cred.get("device_type", ""), "host": cred.get("host", ""), "port": cred.get("port", 22),
                       "connection_type": cred.get("connection_type", "ssh"), "username": cred.get("username", ""),
                       "password_enc": cred.get("password_enc", ""), "verify_tls": cred.get("verify_tls", 0)},
            "script": {"connection": job.get("connection", "ssh"), "device_kind": job.get("device_kind", ""), "body": job.get("body", "")},
        }
        env = dict(os.environ)
        env["SYSMON_RELAY_SECRET"] = self.secret
        try:
            proc = subprocess.run(["php", self.cfg.get("rce_script", "/app/app/cli/relay_rce.php")], input=json.dumps(payload),
                                  capture_output=True, text=True, env=env, timeout=self.cfg.get("scan_timeout_seconds", 1800))
        except (OSError, subprocess.TimeoutExpired) as exc:
            return {"status": "error", "message": f"Nie uruchomiono wykonania: {exc}", "output": ""}
        lines = [ln for ln in proc.stdout.splitlines() if ln.strip()]
        try:
            res = json.loads(lines[-1]) if lines else {}
        except ValueError:
            res = {}
        if not isinstance(res, dict) or not res:
            return {"status": "error", "message": "Brak wyniku z relay_rce.php: " + (proc.stderr[-300:] or "pusty wynik"), "output": proc.stdout[-100000:]}
        return {"status": res.get("status", "error"), "message": res.get("message", ""), "output": res.get("output", "")}

    def scan_credentials(self, creds):
        """Skan urządzeń, do których agent ma dane dostępowe (origin = ten agent). Ten sam kod co portal."""
        own = [c for c in creds if isinstance(c, dict) and c.get("origin") == self.agent_id]
        if not own:
            return 0
        targets = []
        for c in own:
            host = str(c.get("host", ""))
            targets.append({
                "id": f"{host}:{c.get('port', 22)}",
                "name": host,
                "device_type": str(c.get("device_type", "")),
                "host": host,
                "port": int(c.get("port", 22) or 22),
                "connection_type": str(c.get("connection_type", "ssh")),
                "username": str(c.get("username", "")),
                "password_enc": str(c.get("password_enc", "")),
                "verify_tls": bool(c.get("verify_tls", 0)),
            })
        run_file = os.path.join(os.path.dirname(self.cfg["queue_file"]) or ".", "run-targets.json")
        os.makedirs(os.path.dirname(run_file) or ".", exist_ok=True)
        with open(run_file, "w", encoding="utf-8") as fh:
            json.dump({"targets": targets}, fh, ensure_ascii=False)
        os.chmod(run_file, 0o600)
        env = dict(os.environ, SYSMON_RELAY_SECRET=self.secret)
        log(f"Skan {len(targets)} urządzeń z danymi dostępowymi...")
        try:
            proc = subprocess.run(["php", self.cfg["php_script"], run_file], capture_output=True, text=True,
                                  timeout=self.cfg["scan_timeout_seconds"], env=env)
        except (OSError, subprocess.TimeoutExpired) as exc:
            log(f"Skan nie wykonany: {exc}")
            return 0
        if proc.returncode != 0:
            log(f"relay_scan.php zakończył się kodem {proc.returncode}: {proc.stderr.strip()[:500]}")
            return 0
        try:
            data = json.loads(proc.stdout)
        except ValueError:
            log("relay_scan.php nie zwrócił poprawnego JSON-a.")
            return 0
        now = utc_now()
        records = []
        for res in data.get("results", []):
            rec = {
                "origin": self.agent_id,
                "path": [self.agent_id],
                "collected_at": now,
                "_key": f"{self.agent_id}|{now}|{len(records)}|{res.get('target', {}).get('host', '')}",
            }
            rec.update(res)
            records.append(rec)
        added = self.queue.add(records)
        log(f"Skan gotowy: {len(records)} urządzeń, w kolejce: {self.queue.size()}")
        return added

    # --- wysyłka do następnego hopa ---
    def forward_once(self):
        if self.mode == "listen":
            return True  # w trybie listen portal sam odbiera kolejkę przez sync
        up = self.cfg["upstream"].get("url", "").rstrip("/")
        if not up:
            return False
        batch = self.queue.batch()
        if not batch:
            return True
        records = []
        for rec in batch:
            out = {k: v for k, v in rec.items() if k != "_key"}
            if out["path"][-1] != self.agent_id:
                out["path"] = out["path"] + [self.agent_id]
            records.append(out)
        body = json.dumps({"sent_by": self.agent_id, "sent_at": utc_now(), "records": records}, ensure_ascii=False).encode("utf-8")
        gz = gzip.compress(body)
        req = urllib.request.Request(up + "/v1/relay/ingest", data=gz, method="POST")
        req.add_header("Content-Type", "application/json")
        req.add_header("Content-Encoding", "gzip")
        req.add_header("X-Sysmon-Encoding", "gzip")
        req.add_header("X-Sysmon-Agent", self.agent_id)
        req.add_header("Authorization", "Bearer " + token_for(self.agent_id, self.secret, time.time()))
        ctx = None
        if up.startswith("https://") and self.cfg["upstream"].get("insecure_tls"):
            ctx = ssl._create_unverified_context()
        try:
            with urllib.request.urlopen(req, timeout=120, context=ctx) as resp:
                reply = json.loads(resp.read().decode("utf-8") or "{}")
        except urllib.error.HTTPError as exc:
            log(f"Wysyłka odrzucona przez {up}: HTTP {exc.code} {exc.read()[:300]!r}")
            return False
        except (urllib.error.URLError, OSError, ValueError) as exc:
            log(f"Brak połączenia z {up}: {exc}")
            return False
        self.queue.remove(batch)
        with self.lock:
            self.last_forward = utc_now()
        log(f"Wysłano {len(records)} rekordów do {up} (przyjęto {reply.get('accepted', '?')}). W kolejce: {self.queue.size()}")
        return True

    # --- przyjmowanie od innych agentów ---
    def ingest(self, sender, token, raw):
        if not AGENT_ID_RE.match(sender or ""):
            return 400, {"status": "error", "message": "Brak lub złe ID nadawcy (nagłówek X-Sysmon-Agent)."}
        if not token_ok(sender, self.secret, token or ""):
            return 401, {"status": "error", "message": "Token nieprawidłowy albo wygasł."}
        try:
            body = json.loads(raw.decode("utf-8"))
        except ValueError:
            return 400, {"status": "error", "message": "Treść nie jest JSON-em."}
        records = body.get("records")
        if not isinstance(records, list):
            return 400, {"status": "error", "message": "Brak listy „records”."}
        clean, errors = [], []
        for idx, rec in enumerate(records):
            path = rec.get("path") if isinstance(rec, dict) else None
            origin = rec.get("origin") if isinstance(rec, dict) else None
            if not isinstance(path, list) or not path or not origin or path[0] != origin or path[-1] != sender:
                errors.append({"index": idx, "message": "Trasa nie zaczyna się źródłem albo nie kończy nadawcą."})
                continue
            target_host = rec.get("target", {}).get("host", "") if isinstance(rec.get("target"), dict) else ""
            rec["_key"] = f"{origin}|{rec.get('collected_at', '')}|{idx}|{target_host}|{sender}|{utc_now()}"
            clean.append(rec)
        added = self.queue.add(clean) if clean else 0
        if added < 0:
            return 507, {"status": "error", "message": "Kolejka pełna - spróbuj później."}
        return 200, {"status": "ok" if not errors else "partial", "accepted": added, "rejected": len(errors), "errors": errors[:20], "time": utc_now()}


def make_handler(relay):
    class Handler(BaseHTTPRequestHandler):
        server_version = "SysMonRelay/1.0"

        def log_message(self, fmt, *args):  # ciche logi HTTP; swoje piszemy przez log()
            return

        def _send(self, code, obj):
            data = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_POST(self):
            if self.path.rstrip("/") == "/v1/relay/sync":
                length = int(self.headers.get("Content-Length") or 0)
                if length > MAX_BODY:
                    return self._send(413, {"status": "error", "message": "Paczka za duża."})
                auth = self.headers.get("Authorization") or ""
                token = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
                code, obj = relay.sync(self.headers.get("X-Sysmon-Agent") or "", token, self.rfile.read(length))
                return self._send(code, obj)
            if self.path.rstrip("/") != "/v1/relay/ingest":
                return self._send(404, {"status": "error", "message": "Dostępne: POST /v1/relay/ingest, POST /v1/relay/sync"})
            length = int(self.headers.get("Content-Length") or 0)
            if length > MAX_BODY:
                return self._send(413, {"status": "error", "message": "Paczka za duża."})
            raw = self.rfile.read(length)
            if (self.headers.get("Content-Encoding") or "").lower() == "gzip":
                try:
                    raw = gzip.decompress(raw)
                except OSError:
                    return self._send(400, {"status": "error", "message": "Złe gzip."})
            auth = self.headers.get("Authorization") or ""
            token = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
            code, obj = relay.ingest(self.headers.get("X-Sysmon-Agent"), token, raw)
            if code == 200:
                log(f"Przyjęto paczkę od {self.headers.get('X-Sysmon-Agent')}: {obj.get('accepted')} rekordów")
            self._send(code, obj)

        def do_GET(self):
            if self.path.rstrip("/") == "/v1/relay/status":
                return self._send(200, {"agent_id": relay.agent_id, "queue": relay.queue.size(), "last_scan": relay.last_scan, "last_forward": relay.last_forward})
            if self.path.rstrip("/") == "/v1/relay/credentials":
                sender = self.headers.get("X-Sysmon-Agent") or ""
                auth = self.headers.get("Authorization") or ""
                token = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
                if not AGENT_ID_RE.match(sender) or not token_ok(sender, relay.secret, token):
                    return self._send(401, {"status": "error", "message": "Token nieprawidłowy albo wygasł."})
                # Lista idzie z następnego hopa (proxy), a gdy go nie ma - z lokalnej kopii.
                creds = relay.fetch_credentials()
                return self._send(200, {"status": "ok", "credentials": creds, "time": utc_now()})
            if self.path.rstrip("/") == "/v1/relay/jobs":
                sender = self.headers.get("X-Sysmon-Agent") or ""
                auth = self.headers.get("Authorization") or ""
                token = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
                if not AGENT_ID_RE.match(sender) or not token_ok(sender, relay.secret, token):
                    return self._send(401, {"status": "error", "message": "Token nieprawidłowy albo wygasł."})
                return self._send(200, {"status": "ok", "jobs": relay.fetch_jobs(), "time": utc_now()})
            self._send(404, {"status": "error", "message": "Dostępne: POST /v1/relay/ingest, POST /v1/relay/sync, GET /v1/relay/status, GET /v1/relay/credentials, GET /v1/relay/jobs"})

    return Handler


def ensure_cert(listen):
    """Brak certyfikatu? Tworzy samopodpisany (openssl jest w obrazie). Działa tak samo na Linuksie i Windows."""
    cert, key = listen.get("cert"), listen.get("key")
    if not (cert and key) or (os.path.exists(cert) and os.path.exists(key)):
        return True
    os.makedirs(os.path.dirname(cert) or ".", exist_ok=True)
    cmd = ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "3650",
           "-subj", "/CN=sysmon-relay", "-keyout", key, "-out", cert]
    try:
        subprocess.run(cmd, check=True, capture_output=True)
        log(f"Utworzono samopodpisany certyfikat: {cert}")
        return True
    except (OSError, subprocess.CalledProcessError) as exc:
        log(f"Nie udało się utworzyć certyfikatu ({exc}).")
        return False


def serve(relay):
    listen = relay.cfg["listen"]
    if not listen.get("port"):
        log("Brak listen.port - agent nie przyjmuje danych od innych agentów (tylko wysyła).")
        return None
    httpd = ThreadingHTTPServer((listen.get("host", "0.0.0.0"), int(listen["port"])), make_handler(relay))
    if listen.get("cert") and listen.get("key") and ensure_cert(listen):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(listen["cert"], listen["key"])
        httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
        log(f"Nasłuch HTTPS na {listen.get('host', '0.0.0.0')}:{listen['port']}")
    else:
        log("UWAGA: brak cert/key - nasłuch działa po zwykłym HTTP. W produkcji podaj certyfikat.")
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd


def main():
    if len(sys.argv) < 2:
        raise SystemExit("Użycie: sysmon_relay.py /config/agent.json [--once]")
    cfg = load_config(sys.argv[1])
    relay = Relay(cfg)
    once = "--once" in sys.argv
    if relay.mode == "listen":
        log(f"Agent relay „{relay.agent_id}” w trybie LISTEN - portal pobiera dane na porcie {cfg['listen']['port']}")
    else:
        log(f"Agent relay „{relay.agent_id}” w trybie UPLINK - wysyła do portalu: {cfg['upstream'].get('url') or 'brak adresu portalu'}")
    if once:
        relay.discover_once()
        relay.scan_credentials(relay.fetch_credentials())
        relay.run_jobs()
        relay.forward_once()
        return
    serve(relay)

    def scanner():
        while True:
            try:
                relay.discover_once()
                relay.scan_credentials(relay.fetch_credentials())
            except Exception as exc:  # pętla nie może paść
                log(f"Błąd skanu: {exc}")
            time.sleep(cfg["scan"]["interval_seconds"])

    def forwarder():
        while True:
            try:
                relay.forward_once()
            except Exception as exc:
                log(f"Błąd wysyłki: {exc}")
            time.sleep(cfg["forward"]["interval_seconds"])

    def jobber():
        while True:
            try:
                relay.run_jobs()
            except Exception as exc:  # pętla nie może paść
                log(f"Błąd zleceń RCE: {exc}")
            time.sleep(60)

    threading.Thread(target=scanner, daemon=True).start()
    if relay.mode == "uplink":
        threading.Thread(target=forwarder, daemon=True).start()
    threading.Thread(target=jobber, daemon=True).start()
    while True:
        time.sleep(3600)


if __name__ == "__main__":
    main()
