#!/usr/bin/env python3
"""
SysMon - skrypty agenta relay. Tę część portal wymienia sam przez tunel; stała część to launcher.py i gate.py.

  - co SCAN_INTERVAL_SECONDS wykrywa swoją sieć (ping, ARP, porty, nazwy DNS) i skanuje urządzenia, do których ma dane
    dostępowe - tym samym kodem PHP co portal, kilka naraz (z portalu; SYSMON_SCAN_WORKERS tylko do pierwszego kontaktu),
  - wykonuje zlecenia (skrypty RCE) z portalu,
  - wyniki zapisuje w kolejce na dysku i wysyła po API portalu przez tunel. Bez tunelu skanuje dalej, a wyniki czekają,
  - odbiera logi (syslog, UDP i TCP) od urządzeń ze swojej sieci i oddaje je portalowi tą samą drogą,
  - hasła urządzeń trzyma tylko w pamięci i tylko zaszyfrowane; odszyfrowuje je dopiero proces, który się łączy.

Wejście do API to gniazdo /run/sysmon/api.sock - istnieje tylko wtedy, gdy tunel stoi.
Token: HMAC-SHA256(klucz agenta, "ID|RRRRMMDDGG" w UTC).
"""

import base64
import errno
import gzip
import hashlib
import hmac
import http.client
import ipaddress
import json
import os
import random
import re
import selectors
import shutil
import socket
import socketserver
import struct
import sqlite3
import subprocess
import sys
import threading
import time
import zlib
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

MAX_QUEUE = 200000         # najwięcej rekordów w kolejce (ochrona dysku); potem znikają najstarsze
MAX_BATCH = 50            # rekordów w jednej paczce
MAX_BATCH_BYTES = 4 * 1024 * 1024
MAX_SWEEP_PREFIX = 24      # większych podsieci nie przeszukujemy (najwyżej 254 hosty)
SWEEP_WORKERS = 64
IGNORED_IFACE_PREFIXES = ("lo", "docker", "br-", "veth", "virbr", "cni", "flannel")

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = "/data"
CODE_DIR = os.path.join(DATA, "code")
STATE = os.path.join(CODE_DIR, "state.json")
SOCK = "/run/sysmon/api.sock"
RESTART = 75               # launcher.py: uruchom przygotowaną wersję
CONFIRM_SECONDS = int(os.environ.get("SYSMON_CONFIRM_SECONDS") or 300)   # tyle czasu z działającym tunelem ma nowa wersja na dogadanie się z portalem
SCAN_INTERVAL = max(60, int(os.environ.get("SCAN_INTERVAL_SECONDS") or 900))
SCAN_WORKERS = max(1, min(100, int(os.environ.get("SYSMON_SCAN_WORKERS") or 10)))
SCAN_TIMEOUT = 900         # jedno urządzenie
# Szybkie sprawdzanie (ping + port zarządzania) co kilka minut, osobno od pełnego skanu; odstęp z portalu (0 = wyłączone).
HEALTH_INTERVAL = max(0, min(3600, int(os.environ.get("SYSMON_HEALTH_INTERVAL") or 300)))
HEALTH_TCP_TIMEOUT = 3.0
HEALTH_TCP_BATCH = 2000    # połączeń otwartych naraz
HEALTH_CHUNK = 5000        # wyników w jednym rekordzie dla portalu
SYSLOG_PORT = int(os.environ.get("SYSMON_SYSLOG_PORT") or 514)     # 0 = agent nie odbiera logów
SYSLOG_MAX_LINE = 16 * 1024
SYSLOG_MAX_QUEUE = 500000  # linii na dysku; potem znikają najstarsze
SYSLOG_MAX_MEMORY = 50000  # linii czekających na zapis (zalew logów nie może zająć całej pamięci)
SYSLOG_BATCH = 2000


def log(msg):
    print(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] {msg}", flush=True)


def utc_now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def read_json(path):
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def write_json(path, data):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(data, fh, ensure_ascii=False)
    os.replace(tmp, path)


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
BANNER_PORTS = {21, 22, 25, 110, 143, 587, 902}
WEB_PORTS = {80, 443, 8080, 8443}                   # tu agent czyta certyfikat TLS albo stronę (relay_fingerprint.php)   # usługi, które same wysyłają baner powitalny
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


# Sieci dodatkowe (routowane): ustawiane w portalu, przychodzą razem z danymi dostępowymi.
EXTRA_MIN_PREFIX = 16
EXTRA_MAX_ADDRESSES = 262144
ICMP_RATE = max(50, int(os.environ.get("SYSMON_ICMP_RATE") or 1000))   # zapytań ping na sekundę


def usable_network(net):
    """Sieć IPv4 do przeszukania: każda zwykła, także publiczna (sieci wewnętrzne bywają adresowane publicznymi
    pulami). Odpada 0.0.0.0/8, loopback, link-local i multicast / zarezerwowane (od 224.0.0.0)."""
    return (net.version == 4 and not net.is_loopback and not net.is_link_local and not net.is_multicast
            and not net.is_reserved and not net.overlaps(ipaddress.ip_network("0.0.0.0/8")))


def extra_networks_from(value):
    """Lista sieci od portalu -> [IPv4Network], zwykłe IPv4 (także publiczne), najwyżej /16, razem do EXTRA_MAX_ADDRESSES adresów."""
    nets, total = [], 0
    for item in value if isinstance(value, list) else []:
        try:
            net = ipaddress.ip_network(str(item), strict=False)
        except ValueError:
            continue
        if not usable_network(net) or net.prefixlen < EXTRA_MIN_PREFIX or net in nets:
            continue
        if total + net.num_addresses > EXTRA_MAX_ADDRESSES:
            break
        total += net.num_addresses
        nets.append(net)
    return nets


def _icmp_checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    total = (total >> 16) + (total & 0xFFFF)
    total += total >> 16
    return ~total & 0xFFFF


def _icmp_packet(ident, seq):
    payload = b"sysmon-relay" + struct.pack("!d", time.time())
    header = struct.pack("!BBHHH", 8, 0, 0, ident, seq)
    return struct.pack("!BBHHH", 8, 0, _icmp_checksum(header + payload), ident, seq) + payload


def icmp_sweep(net, rate=ICMP_RATE, wait=2.0):
    """Szybki ping całej sieci jednym gniazdem ICMP (bez procesu ping na adres) - na duże sieci, np. /16.
    Zwraca {ip: {ttl, rtt}} albo None, gdy system nie pozwala na surowe gniazdo (brak roota / CAP_NET_RAW)."""
    return icmp_ping((str(h) for h in (net.hosts() if net.prefixlen < 31 else iter(net))), rate, wait)


def icmp_ping(ips, rate=ICMP_RATE, wait=2.0):
    """Ping listy adresów IPv4 jednym gniazdem ICMP. Zwraca {ip: {ttl, rtt}} dla odpowiadających albo None (brak surowego gniazda)."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    except OSError:
        return None
    ident = random.randint(1, 0xFFFF)
    sent, alive = {}, {}

    def drain(timeout):
        end = time.monotonic() + timeout
        while True:
            left = end - time.monotonic()
            if left <= 0:
                return
            sock.settimeout(left)
            try:
                data, addr = sock.recvfrom(2048)
            except socket.timeout:
                return
            except OSError:
                return
            ihl = (data[0] & 0x0F) * 4
            if len(data) < ihl + 8 or data[ihl] != 0:
                continue
            if struct.unpack("!H", data[ihl + 4:ihl + 6])[0] != ident:
                continue
            ip = addr[0]
            if ip in sent and ip not in alive:
                alive[ip] = {"ttl": data[8], "rtt": round((time.monotonic() - sent[ip]) * 1000, 2)}

    try:
        started = time.monotonic()
        for count, ip in enumerate(ips):
            try:
                sock.sendto(_icmp_packet(ident, count & 0xFFFF), (ip, 0))
                sent[ip] = time.monotonic()
            except OSError:
                pass        # brak trasy do części adresów - pomijamy
            # Tempo: najwyżej `rate` zapytań na sekundę; w przerwach zbieramy odpowiedzi.
            ahead = (count + 1) / rate - (time.monotonic() - started)
            if ahead > 0:
                drain(ahead)
        drain(wait)
    finally:
        sock.close()
    return alive


def sweep_routed(net):
    """Sieć za routerem: ping każdego adresu (bez rozgłoszenia i ARP - nie przechodzą przez router).
    Zwraca {ip: {mac: "", ping}}."""
    pings = icmp_sweep(net)
    if pings is None:
        log(f"Sieć {net}: brak surowego gniazda ICMP - pinguję po jednym adresie (wolniej).")
        hosts = [str(h) for h in (net.hosts() if net.prefixlen < 31 else net)]
        pings = {}
        with ThreadPoolExecutor(max_workers=SWEEP_WORKERS) as pool:
            for ip, info in zip(hosts, pool.map(_safe_ping, hosts)):
                if info is not None:
                    pings[ip] = info
    return {ip: {"mac": "", "ping": info} for ip, info in pings.items()}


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


def _tcp_state(err):
    if err == 0:
        return "open"
    if err == errno.ECONNREFUSED:
        return "refused"        # host żyje, port zamknięty
    if err in (errno.EHOSTUNREACH, errno.ENETUNREACH):
        return "unreachable"
    if err == errno.ETIMEDOUT:
        return "timeout"
    return "error"


def tcp_check_many(pairs, timeout=HEALTH_TCP_TIMEOUT, batch=HEALTH_TCP_BATCH):
    """Połączenia TCP z wieloma (ip, port) naraz, nieblokująco i bez logowania.
    Zwraca {(ip, port): (stan, ms)}: open, refused (host żyje), unreachable, timeout, error."""
    out = {}
    pairs = list(dict.fromkeys(pairs))
    for start in range(0, len(pairs), batch):
        sel = selectors.DefaultSelector()
        began = time.monotonic()
        pending = 0
        for ip, port in pairs[start:start + batch]:
            try:
                sock = socket.socket(socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_STREAM)
                sock.setblocking(False)
                err = sock.connect_ex((ip, port))
            except OSError as exc:
                out[(ip, port)] = (_tcp_state(exc.errno or -1), None)
                continue
            if err in (errno.EINPROGRESS, errno.EWOULDBLOCK, errno.EAGAIN, errno.EALREADY):
                sel.register(sock, selectors.EVENT_WRITE, (ip, port))
                pending += 1
            else:
                out[(ip, port)] = (_tcp_state(err), 0)
                sock.close()
        while pending:
            left = timeout - (time.monotonic() - began)
            if left <= 0:
                break
            for key, _ in sel.select(left):
                sock = key.fileobj
                err = sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                out[key.data] = (_tcp_state(err), int((time.monotonic() - began) * 1000))
                sel.unregister(sock)
                sock.close()
                pending -= 1
        for key in list(sel.get_map().values()):
            out[key.data] = ("timeout", None)
            sel.unregister(key.fileobj)
            key.fileobj.close()
        sel.close()
    return out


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


MAX_SWEEP_NETWORKS = 8      # najwyżej tyle sieci komputera agenta przeszukujemy w jednym wykrywaniu


def local_networks():
    """Sieci do przeszukania: każda sieć IPv4 (także publiczna), w której komputer agenta ma adres (bez interfejsów Dockera
    i wirtualnych). Pierwsza jest sieć interfejsu z bramą domyślną. W sieci Dockera (Docker Desktop) agent widzi
    tylko sieć kontenera - wtedy tylko ona. Zwraca [(sieć, adres źródłowy, interfejs)]."""
    gw, dev, src = gateway_to_internet()
    found = []
    if src and dev:
        found.append((sweep_network(src, local_prefix(dev, src)), src, dev))
    if os.environ.get("SYSMON_NET") != "bridge":
        out = run_cmd(["ip", "-4", "-o", "addr", "show", "scope", "global"])
        for iface, addr, prefix in re.findall(r"^\d+:\s+(\S+)\s+inet (\d+\.\d+\.\d+\.\d+)/(\d+)", out, re.M):
            if iface.startswith(IGNORED_IFACE_PREFIXES):
                continue
            net = sweep_network(addr, int(prefix))
            if usable_network(net) and not any(net.overlaps(n) for n, _, _ in found):
                found.append((net, addr, iface))
    return gw, found[:MAX_SWEEP_NETWORKS]


def sweep_one(net):
    """Hosty jednej sieci: ping rozgłoszeniowy, ping każdego adresu i tablica ARP.
    Zwraca {ip: {mac, ping: {ttl, rtt} | None}} - hosty z samej tablicy ARP nie odpowiedziały na ping, ale są w sieci."""
    pings = ping_broadcast(net)
    for ip, info in ping_sweep(net).items():
        pings.setdefault(ip, info)
    macs = arp_table(net)
    return {ip: {"mac": macs.get(ip, ""), "ping": pings.get(ip)} for ip in set(pings) | set(macs)}


def discover_network(extra=()):
    """Jedno wykrywanie we wszystkich sieciach komputera agenta i w sieciach dodatkowych (routowanych) z portalu.
    Zwraca (sieci, brama, {ip: {mac, ping}}) albo None, gdy agent nie ma żadnej sieci."""
    gw, nets = local_networks()
    if not nets and not extra:
        log("Brak adresu IPv4 na interfejsach - pomijam wykrywanie sieci.")
        return None
    if nets and nets[0][2].startswith(IGNORED_IFACE_PREFIXES):
        log(f"Trasa do 1.1.1.1 idzie przez interfejs {nets[0][2]} (wirtualny) - wykrywanie może być niepełne.")
    found = {}
    for net, _, iface in nets:
        hosts = sweep_one(net)
        log(f"Sieć {net} ({iface}): hostów {len(hosts)}.")
        for ip, info in hosts.items():
            found.setdefault(ip, info)
    swept = [net for net, _, _ in nets]
    for net in extra:
        if any(net.subnet_of(n) for n in swept):
            continue        # już przeszukana jako sieć własna agenta
        began = time.time()
        hosts = sweep_routed(net)
        log(f"Sieć dodatkowa {net}: hostów {len(hosts)} ({int(time.time() - began)} s).")
        for ip, info in hosts.items():
            found.setdefault(ip, info)
        swept.append(net)
    return swept, gw, found


class Queue:
    """Kolejka wyników na dysku (SQLite). Rekord znika dopiero po potwierdzeniu przez portal."""

    def __init__(self, path):
        self.lock = threading.Lock()
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("CREATE TABLE IF NOT EXISTS queue (id INTEGER PRIMARY KEY AUTOINCREMENT, body BLOB NOT NULL)")
        self.db.execute("CREATE TABLE IF NOT EXISTS done (job INTEGER PRIMARY KEY)")      # wykonane zlecenia
        self.db.commit()

    def add(self, record, job=None):
        """Zapis wyniku. Przy zleceniu w tej samej transakcji zostaje ślad, że już je wykonano."""
        body = zlib.compress(json.dumps(record, ensure_ascii=False).encode("utf-8"))
        with self.lock, self.db:
            self.db.execute("INSERT INTO queue (body) VALUES (?)", (body,))
            self.db.execute("DELETE FROM queue WHERE id <= (SELECT MAX(id) FROM queue) - ?", (MAX_QUEUE,))
            if job is not None:
                self.db.execute("INSERT OR IGNORE INTO done (job) VALUES (?)", (job,))
                self.db.execute("DELETE FROM done WHERE job < ?", (job - 5000,))

    def batch(self, limit):
        """Najstarsze rekordy: (ostatni numer, lista), najwyżej limit sztuk i około MAX_BATCH_BYTES."""
        out, size, last = [], 0, 0
        with self.lock:
            rows = self.db.execute("SELECT id, body FROM queue ORDER BY id LIMIT ?", (limit,)).fetchall()
        for rid, body in rows:
            plain = zlib.decompress(body)
            if out and size + len(plain) > MAX_BATCH_BYTES:
                break
            out.append(json.loads(plain))
            size += len(plain)
            last = rid
        return last, out

    def remove(self, last):
        with self.lock, self.db:
            self.db.execute("DELETE FROM queue WHERE id <= ?", (last,))

    def size(self):
        with self.lock:
            return self.db.execute("SELECT COUNT(*) FROM queue").fetchone()[0]

    def was_done(self, job):
        with self.lock:
            return self.db.execute("SELECT 1 FROM done WHERE job = ?", (job,)).fetchone() is not None


class SyslogQueue:
    """Osobna kolejka logów - ich zalew nie może wyprzeć wyników skanów. Wiersz: [czas odebrania, adres nadawcy, linia]."""

    def __init__(self, path):
        self.lock = threading.Lock()
        self.rows, self.received, self.dropped, self.last = [], 0, 0, None
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=NORMAL")
        self.db.execute("CREATE TABLE IF NOT EXISTS lines (id INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER, ip TEXT, line TEXT)")
        self.db.commit()
        self.disk = self.db.execute("SELECT COUNT(*) FROM lines").fetchone()[0]

    def add(self, ip, data):
        line = data[:SYSLOG_MAX_LINE].decode("utf-8", "replace").replace("\x00", "").strip()
        if not line:
            return
        with self.lock:
            if len(self.rows) >= SYSLOG_MAX_MEMORY:
                self.dropped += 1
                return
            self.last = int(time.time())
            self.received += 1
            self.rows.append((self.last, ip[7:] if ip.startswith("::ffff:") else ip, " ".join(line.splitlines())))

    def flush(self):
        with self.lock:
            rows, self.rows = self.rows, []
            if not rows:
                return
            with self.db:
                self.db.executemany("INSERT INTO lines (at, ip, line) VALUES (?, ?, ?)", rows)
                self.disk += len(rows)
                over = self.disk - SYSLOG_MAX_QUEUE
                if over > 0:
                    self.db.execute("DELETE FROM lines WHERE id IN (SELECT id FROM lines ORDER BY id LIMIT ?)", (over,))
                    self.disk -= over
                    self.dropped += over

    def batch(self):
        with self.lock:
            rows = self.db.execute("SELECT id, at, ip, line FROM lines ORDER BY id LIMIT ?", (SYSLOG_BATCH,)).fetchall()
        out, size, last = [], 0, 0
        for rid, at, ip, line in rows:
            size += len(line)
            if out and size > MAX_BATCH_BYTES // 2:
                break
            out.append([at, ip, line])
            last = rid
        return last, out

    def remove(self, last):
        with self.lock, self.db:
            self.disk -= self.db.execute("DELETE FROM lines WHERE id <= ?", (last,)).rowcount


def read_syslog_stream(stream):
    """Linie z TCP: zakończone znakiem nowej linii albo poprzedzone długością (RFC 6587)."""
    while True:
        head = stream.read(1)
        if not head:
            return
        if head.isdigit():
            size = head
            while len(size) < 7:
                char = stream.read(1)
                if not char.isdigit():
                    break
                size += char
            if char == b" ":
                yield stream.read(int(size))
                continue
            head = size + char
        if head == b"\n":
            continue
        yield head + stream.readline(SYSLOG_MAX_LINE * 2)


class SyslogUdp(socketserver.BaseRequestHandler):
    def handle(self):
        self.server.queue.add(self.client_address[0], self.request[0])


class SyslogTcp(socketserver.StreamRequestHandler):
    timeout = 3600

    def handle(self):
        if not self.server.slots.acquire(blocking=False):
            return
        try:
            for line in read_syslog_stream(self.rfile):
                self.server.queue.add(self.client_address[0], line)
        except (OSError, ValueError):
            pass
        finally:
            self.server.slots.release()


class UdpServer(socketserver.UDPServer):
    allow_reuse_address = True
    max_packet_size = 65535

    def server_bind(self):
        self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 * 1024 * 1024)
        super().server_bind()


class TcpServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def handle_error(self, request, client_address):
        pass


class PortalError(Exception):
    status = 0


class NoTunnel(PortalError):
    """Tunel nie stoi. Bez wpisu w logu - zgłasza to launcher.py."""


class UnixConnection(http.client.HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(self.timeout)
        self.sock.connect(SOCK)


class Agent:
    def __init__(self):
        self.agent_id = os.environ["SYSMON_AGENT_ID"].strip()
        self.secret = os.environ["SYSMON_RELAY_SECRET"].strip()
        self.queue = Queue(os.path.join(DATA, "queue.db"))
        own = read_json(os.path.join(HERE, "package.json"))
        self.version, self.build = str(own.get("version", "")), str(own.get("build", ""))
        self.pending = os.environ.get("SYSMON_PENDING") == "1"
        self.credentials = None       # ostatnia lista z portalu, tylko w pamięci
        self.extra_networks = []      # sieci dodatkowe (routowane) z portalu
        self.lock = threading.Lock()
        self.send_errors = 0          # kolejne odmowy portalu dla paczki wyników
        self.working = 0              # trwające skany i zlecenia
        self.running = {"scan": 0, "job": 0}   # instancje w toku (wykres na Monitorze portalu)
        # Ile urządzeń naraz i co ile pełny skan: z portalu (Ustawienia → Skanowanie albo strona Relay), zmienne środowiska tylko na start.
        self.scan_workers, self.scan_interval = SCAN_WORKERS, SCAN_INTERVAL
        self.health_interval = HEALTH_INTERVAL      # szybkie sprawdzanie (sekundy, 0 = wyłączone) - też z portalu
        self.stopping = False
        self.logs = SyslogQueue(os.path.join(DATA, "syslog.db")) if SYSLOG_PORT > 0 else None
        self.logs_error = ""

    # --- API portalu przez tunel ---
    def info(self):
        return {"version": self.version, "build": self.build, "image": read_json("/app/package.json").get("image", 0),
                "failed": read_json(STATE).get("failed") or {}, "queue": self.queue.size(), "syslog": self.syslog_info(),
                "running": {"scans": self.running["scan"], "jobs": self.running["job"], "workers": self.scan_workers, "interval": self.scan_interval,
                            "health": self.health_interval}}

    def count(self, kind, delta):
        with self.lock:
            self.running[kind] = max(0, self.running[kind] + delta)

    def call(self, method, path, body=None, timeout=60):
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d%H")
        headers = {
            "Host": "portal",
            "X-Sysmon-Agent": self.agent_id,
            "Authorization": "Bearer " + hmac.new(self.secret.encode(), f"{self.agent_id}|{stamp}".encode(), hashlib.sha256).hexdigest(),
            "X-Sysmon-Version": base64.b64encode(json.dumps(self.info()).encode()).decode(),
        }
        data = None
        if body is not None:
            data = gzip.compress(json.dumps(body, ensure_ascii=False).encode("utf-8"), 5)
            headers.update({"Content-Type": "application/json", "X-Sysmon-Encoding": "gzip"})
        conn = UnixConnection("portal", timeout=timeout)
        try:
            conn.request(method, path, body=data, headers=headers)
            resp = conn.getresponse()
            raw = resp.read()
            try:
                reply = json.loads(raw.decode("utf-8") or "{}")
            except ValueError:
                reply = {"error": "nieczytelna odpowiedź"}
                resp.status = resp.status if resp.status != 200 else 500
        except (FileNotFoundError, ConnectionRefusedError):
            raise NoTunnel("brak tunelu z portalem")
        except (OSError, http.client.HTTPException, ValueError) as exc:
            raise PortalError(f"brak odpowiedzi portalu ({exc or type(exc).__name__})")
        finally:
            conn.close()
        if resp.status != 200 or not isinstance(reply, dict):
            err = PortalError(f"HTTP {resp.status}: {reply.get('message') or reply.get('error') if isinstance(reply, dict) else ''}")
            err.status = resp.status
            raise err
        self.confirm()
        return reply

    # --- aktualizacja skryptów ---
    def confirm(self):
        """Nowa wersja dogadała się z portalem - zostaje."""
        with self.lock:
            if not self.pending:
                return
            self.pending = False
        state = read_json(STATE)
        if state.get("active") == self.build:
            state.update(pending=False, failed={})
            state.pop("reason", None)
            write_json(STATE, state)
            keep = {state.get("active"), state.get("previous")}
            for name in os.listdir(CODE_DIR):
                if name not in keep and os.path.isdir(os.path.join(CODE_DIR, name)):
                    shutil.rmtree(os.path.join(CODE_DIR, name), ignore_errors=True)
        log(f"Wersja {self.version} ({self.build}) działa i ma kontakt z portalem.")

    def watch_updates(self):
        """Nowa wersja na dysku: koniec pracy, gdy skończą się skany i zlecenia. Nowa wersja bez kontaktu z portalem: wycofanie."""
        online = 0
        while True:
            time.sleep(3)
            state = read_json(STATE)
            if state.get("pending") and state.get("active") not in ("", None, self.build):
                with self.lock:
                    self.stopping = True      # nie zaczynamy nowych skanów
                    idle = self.working == 0
                if idle:
                    if self.logs:
                        self.logs.flush()
                    sys.stdout.flush()
                    os._exit(RESTART)
            # Liczy się tylko czas z działającym tunelem: zerwane łącze to nie wina nowej wersji.
            if self.pending and self.tunnel_up():
                online += 3
                if online >= CONFIRM_SECONDS:
                    state["reason"] = "nowa wersja nie dogadała się z portalem mimo działającego tunelu"
                    write_json(STATE, state)
                    os._exit(1)

    @staticmethod
    def tunnel_up():
        s = socket.socket(socket.AF_UNIX)
        s.settimeout(3)
        try:
            s.connect(SOCK)
            return True
        except OSError:
            return False
        finally:
            s.close()

    def begin(self):
        with self.lock:
            if self.stopping:
                return False
            self.working += 1
            return True

    def end(self):
        with self.lock:
            self.working -= 1

    # --- wykrywanie własnej sieci ---
    def discover(self):
        now = utc_now()
        self.load_credentials()       # razem z nimi przychodzą sieci dodatkowe
        result = discover_network(self.extra_networks)
        if result is None:
            return
        nets, gw, found = result
        # Te same dane, które portal zbiera dla swoich hostów: ping (TTL, czas), porty TCP z banerami, nazwa DNS.
        ips = sorted(found, key=ipaddress.ip_address)
        ports = self.fingerprint(probe_ports(ips))
        names = names_for(ips)
        hosts = []
        for ip in ips:
            ping = found[ip]["ping"]
            hosts.append({
                "ip": ip,
                "mac": found[ip]["mac"],
                "ping": {"ok": ping is not None, "ttl": ping["ttl"] if ping else None, "rtt": ping["rtt"] if ping else None},
                "hostname": names.get(ip, ""),
                "ports": {str(port): banner for port, banner in ports.get(ip, {}).items()},
            })
        self.queue.add({"kind": "discovery", "origin": self.agent_id, "path": [self.agent_id], "collected_at": now,
                        "network": ", ".join(str(n) for n in nets), "gateway": gw, "hosts": hosts})
        log(f"Wykrywanie {', '.join(str(n) for n in nets)}: brama {gw or '-'}, hostów {len(hosts)}.")

    def fingerprint(self, ports):
        """Certyfikat TLS i strona WWW (porty 443 / 8443 / 80 / 8080) - te same reguły co na portalu
        (app/cli/relay_fingerprint.php). Uzupełnia banery tych portów; przy błędzie zostawia porty bez zmian."""
        web = {ip: {str(p): b for p, b in found.items()} for ip, found in ports.items() if set(found) & WEB_PORTS}
        if not web:
            return ports
        try:
            out = json.loads(self.php("relay_fingerprint.php", web, 120).stdout or "{}")
        except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
            log(f"Certyfikaty TLS i strony WWW pominięte: {exc}")
            return ports
        read = 0
        for ip, found in (out.items() if isinstance(out, dict) else []):
            if ip not in ports or not isinstance(found, dict):
                continue
            for port, banner in found.items():
                port = int(port) if str(port).isdigit() else 0
                if port in ports[ip] and isinstance(banner, str) and banner and not ports[ip][port]:
                    ports[ip][port] = banner[:250]
                    read += 1
        log(f"Certyfikaty TLS i strony WWW: hostów {len(web)}, odczytano {read}.")
        return ports

    # --- skan urządzeń ---
    def load_credentials(self):
        # Zaraz po starcie tunel dopiero wstaje - bez tego pierwszy skan czekałby cały odstęp.
        for _ in range(60):
            if self.credentials is not None or self.tunnel_up():
                break
            time.sleep(1)
        try:
            reply = self.call("GET", "/v1/relay/credentials")
            creds = reply.get("credentials")
            self.credentials = [c for c in creds if isinstance(c, dict)] if isinstance(creds, list) else []
            self.extra_networks = extra_networks_from(reply.get("networks"))
            self.apply_settings(reply.get("settings"))
        except PortalError as exc:
            if self.credentials is None:
                log(f"Nie mam jeszcze danych dostępowych: {exc}")
            else:
                log(f"{exc} - skanuję z ostatnią listą urządzeń.")
        return self.credentials or []

    def apply_settings(self, cfg):
        if not isinstance(cfg, dict):
            return
        try:
            workers = max(1, min(100, int(cfg.get("scan_workers") or self.scan_workers)))
            interval = max(300, min(86400, int(cfg.get("scan_interval") or self.scan_interval)))
            health = self.health_interval if cfg.get("health_interval") is None else int(cfg.get("health_interval"))
            health = 0 if health <= 0 else max(60, min(3600, health))
        except (TypeError, ValueError):
            return
        if (workers, interval, health) != (self.scan_workers, self.scan_interval, self.health_interval):
            log(f"Ustawienia z portalu: {workers} urządzeń naraz, pełny skan co {interval // 60} min, "
                + (f"szybkie sprawdzanie co {health // 60} min." if health else "szybkie sprawdzanie wyłączone."))
            self.scan_workers, self.scan_interval, self.health_interval = workers, interval, health

    def php(self, script, data, timeout):
        env = dict(os.environ, SYSMON_RELAY_SECRET=self.secret)
        return subprocess.run(["php", os.path.join(HERE, "app/cli", script)], input=json.dumps(data), capture_output=True, text=True, errors="replace", env=env, timeout=timeout)

    def scan_one(self, cred):
        self.count("scan", 1)
        try:
            return self.scan_one_counted(cred)
        finally:
            self.count("scan", -1)

    def scan_one_counted(self, cred):
        host = str(cred.get("host", ""))
        target = {"id": f"{host}:{cred.get('port', 22)}", "name": host, "device_type": str(cred.get("device_type", "")), "host": host,
                  "port": int(cred.get("port") or 22), "connection_type": str(cred.get("connection_type", "ssh")),
                  "username": str(cred.get("username", "")), "verify_tls": bool(cred.get("verify_tls", 0))}
        started, now = time.time(), utc_now()
        try:
            # Zlecenia narzędzi, sieci dodatkowe i plan skanu otoczenia idą tylko do skanera; w wyniku (target) ich nie ma.
            sec = {"sec_want": str(cred.get("sec_want", "")), "sec_collect": int(cred.get("sec_collect") or 0),
                   "extra_networks": str(cred.get("extra_networks", "")),   # sieci, które urządzenie samo przeszukuje
                   "discovery_plan": cred.get("discovery_plan") if isinstance(cred.get("discovery_plan"), dict) else None,   # sąsiedzi do sprawdzenia
                   "hop": cred.get("hop") if isinstance(cred.get("hop"), dict) else None,   # urządzenie pośredniczące (hasło zaszyfrowane)
                   "snmp_version": str(cred.get("snmp_version", "")),
                   "sweep_workers": int(cred.get("sweep_workers") or 1)}   # procesy naraz przy przeszukaniu sieci dodatkowych
            proc = self.php("relay_scan.php", {"targets": [dict(target, password_enc=str(cred.get("password_enc", "")), **sec)]}, SCAN_TIMEOUT)
            results = json.loads(proc.stdout).get("results") or []
            if not results:
                raise ValueError("pusty wynik")
        except (OSError, ValueError, AttributeError, subprocess.TimeoutExpired) as exc:
            why = "przekroczono czas skanu" if isinstance(exc, subprocess.TimeoutExpired) else f"skan nie zwrócił wyniku ({exc})"
            results = [{"target": target, "status": "error", "message": f"Agent: {why}", "duration_ms": int((time.time() - started) * 1000)}]
        for res in results:
            self.queue.add({"origin": self.agent_id, "path": [self.agent_id], "collected_at": now, **res})
        return results[0].get("status") != "error"

    def scan_devices(self):
        creds = self.load_credentials()
        if not creds:
            return
        started = time.time()
        with ThreadPoolExecutor(max_workers=self.scan_workers) as pool:
            ok = sum(pool.map(self.scan_one, creds))
        log(f"Skan urządzeń: {ok} z {len(creds)} w {time.time() - started:.0f} s.")

    # --- szybkie sprawdzanie: ping i port zarządzania ---
    def health(self):
        if self.health_interval <= 0:
            return
        creds = self.credentials if self.credentials is not None else self.load_credentials()
        targets = {}
        for c in creds or []:
            host, port = str(c.get("host", "")).strip(), int(c.get("port") or 0)
            if host and not isinstance(c.get("hop"), dict):        # przez hop sprawdza tylko pełny skan
                targets[(host, port)] = str(c.get("connection_type", "ssh"))
        if not targets:
            return
        started, now = time.time(), utc_now()
        ips = {}
        for host, _ in targets:
            if host not in ips:
                try:
                    ips[host] = socket.getaddrinfo(host, None)[0][4][0]
                except (OSError, UnicodeError, IndexError):
                    ips[host] = None
        v4 = [ip for ip in set(ips.values()) if ip and ":" not in ip]
        holder = {}
        pinger = threading.Thread(target=lambda: holder.update(r=icmp_ping(v4)), daemon=True)   # ping w tle, w tym czasie porty
        pinger.start()
        tcp = tcp_check_many([(ips[h], p) for (h, p), kind in targets.items() if ips.get(h) and kind != "snmp" and p > 0])
        pinger.join()
        pings = holder.get("r")
        checks = []
        for (host, port), kind in targets.items():
            ip = ips.get(host)
            if not ip:
                checks.append({"host": host, "port": port, "resolve": False})
                continue
            state, ms = tcp.get((ip, port), (None, None)) if kind != "snmp" else (None, None)
            info = (pings or {}).get(ip)
            checks.append({"host": host, "port": port, "ping": info["rtt"] if info else None, "tcp": state, "tcp_ms": ms})
        records = [{"kind": "health", "origin": self.agent_id, "path": [self.agent_id], "collected_at": now, "ping_available": pings is not None,
                    "checks": checks[i:i + HEALTH_CHUNK]} for i in range(0, len(checks), HEALTH_CHUNK)]
        # Od razu do portalu (nie przez kolejkę): stary wynik szybkiego sprawdzenia nie jest nic wart.
        self.call("POST", "/v1/relay/ingest", {"sent_by": self.agent_id, "sent_at": utc_now(), "records": records}, timeout=300)
        down = sum(1 for c in checks if c.get("resolve") is False or (c.get("ping") is None and c.get("tcp") not in ("open", "refused")))
        log(f"Szybkie sprawdzenie: {len(checks)} urządzeń, bez odpowiedzi {down}, {time.time() - started:.1f} s"
            + ("" if pings is not None else " (bez pingu: brak surowego gniazda ICMP)") + ".")

    # --- zlecenia z portalu ---
    def run_jobs(self):
        jobs = [j for j in self.call("GET", "/v1/relay/jobs").get("jobs") or [] if isinstance(j, dict) and int(j.get("id") or 0) > 0]
        for job in jobs:
            job_id = int(job["id"])
            if self.stopping or self.queue.was_done(job_id):
                continue
            cred = self.job_credentials(job)
            if cred is None and "username" not in job:          # dane mogły zostać wpisane przed chwilą
                self.load_credentials()
                cred = self.job_credentials(job)
            if "username" in job:     # zestaw danych logowania wybrany w portalu (RCE → Credentials) zastępuje dane agenta
                cred = {"device_type": job.get("device_kind", ""), "host": job.get("ip", ""), "port": int(job.get("port") or 0),
                        "connection_type": job.get("connection", "ssh"), "username": str(job.get("username") or ""),
                        "password_enc": str(job.get("password_enc") or ""), "verify_tls": (cred or {}).get("verify_tls", 0)}
            if cred is None:
                res = {"status": "error", "message": "Brak danych dostępowych na agencie dla tego adresu i portu."}
            else:
                res = self.run_job(cred, job)
            self.queue.add({"kind": "rce_result", "origin": self.agent_id, "path": [self.agent_id], "run_id": job_id, "status": res.get("status", "error"),
                            "message": str(res.get("message", ""))[:500], "output": str(res.get("output", ""))[-200000:], "collected_at": utc_now()}, job_id)
            log(f"Zlecenie {job_id} na {job.get('ip')}: {res.get('status')}")

    def job_credentials(self, job):
        return next((c for c in self.credentials or [] if c.get("host") == job.get("ip") and int(c.get("port") or 0) == int(job.get("port") or 0)
                     and c.get("connection_type") == job.get("connection")), None)

    def run_job(self, cred, job):
        self.count("job", 1)
        try:
            return self.run_job_counted(cred, job)
        finally:
            self.count("job", -1)

    def run_job_counted(self, cred, job):
        payload = {
            "target": {k: cred.get(k, "") for k in ("device_type", "host", "port", "connection_type", "username", "password_enc", "verify_tls")},
            "script": {"connection": job.get("connection", "ssh"), "device_kind": job.get("device_kind", ""), "body": job.get("body", "")},
        }
        try:
            proc = self.php("relay_rce.php", payload, 1800)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return {"status": "error", "message": f"Nie wykonano: {type(exc).__name__}"}
        try:
            res = json.loads([ln for ln in proc.stdout.splitlines() if ln.strip()][-1])
            return res if isinstance(res, dict) else {}
        except (ValueError, IndexError):
            return {"status": "error", "message": "Brak wyniku: " + (proc.stderr[-300:] or "pusty wynik"), "output": proc.stdout}

    # --- logi urządzeń (syslog) ---
    def syslog_info(self):
        info = {"port": SYSLOG_PORT, "net": os.environ.get("SYSMON_NET", ""), "addrs": self.own_addresses()}
        if self.logs:
            info.update(error=self.logs_error, queue=self.logs.disk, received=self.logs.received, dropped=self.logs.dropped, last=self.logs.last)
        return info

    @staticmethod
    def own_addresses():
        """Adresy, na które urządzenia mogą wysyłać logi. W sieci Dockera (Docker Desktop) agent nie zna adresu swojego komputera."""
        if os.environ.get("SYSMON_NET") == "bridge":
            return []
        first, out = gateway_to_internet()[2], []
        for iface, addr in re.findall(r"^\d+:\s+(\S+)\s+inet (\S+)", run_cmd(["ip", "-4", "-o", "addr", "show", "scope", "global"]), re.M):
            if not iface.startswith(IGNORED_IFACE_PREFIXES):
                out.insert(0 if addr.split("/")[0] == first else len(out), addr)
        return out[:20]

    def listen_logs(self):
        """Nasłuch UDP i TCP. Zajęty port (np. własny rsyslog komputera) nie zatrzymuje agenta - próbuje co minutę."""
        while True:
            servers = []
            try:
                for kind, handler in ((UdpServer, SyslogUdp), (TcpServer, SyslogTcp)):
                    servers.append(kind(("0.0.0.0", SYSLOG_PORT), handler))
                    servers[-1].queue = self.logs
                    servers[-1].slots = threading.BoundedSemaphore(500)
                break
            except OSError as exc:
                for server in servers:
                    server.server_close()
                error = f"port {SYSLOG_PORT}: {exc.strerror or exc}"
                if error != self.logs_error:
                    log(f"Nie odbieram logów, {error}. Ponawiam co minutę.")
                self.logs_error = error
                time.sleep(60)
        self.logs_error = ""
        log(f"Odbieram logi urządzeń (syslog) na porcie {SYSLOG_PORT}, UDP i TCP.")
        for server in servers:
            threading.Thread(target=server.serve_forever, daemon=True).start()

    def send_logs(self):
        while True:
            last, lines = self.logs.batch()
            if not lines:
                return
            try:
                self.call("POST", "/v1/relay/ingest", {"sent_by": self.agent_id, "sent_at": int(time.time()), "syslog": lines}, timeout=120)
            except PortalError as exc:
                if exc.status not in (400, 413, 422):
                    raise
                log(f"Pomijam {len(lines)} linii logów, których portal nie przyjmuje: {exc}")
            self.logs.remove(last)

    # --- wysyłka wyników ---
    def send(self):
        """Wysyła całą kolejkę, paczka po paczce. Rekordy znikają po potwierdzeniu przez portal."""
        while True:
            last, records = self.queue.batch(1 if self.send_errors else MAX_BATCH)
            if not records:
                return
            try:
                reply = self.call("POST", "/v1/relay/ingest", {"sent_by": self.agent_id, "sent_at": utc_now(), "records": records}, timeout=900)
            except PortalError as exc:
                # Portal nie umie przyjąć tej paczki: dalej po jednym wyniku. Ten, który nie przejdzie 3 razy, odpada - nie może blokować reszty.
                if exc.status in (400, 413, 422, 500):
                    self.send_errors += 1
                    if len(records) == 1 and self.send_errors > 3:
                        log(f"Pomijam wynik, którego portal nie przyjmuje: {exc}")
                        self.queue.remove(last)
                        self.send_errors = 1
                raise
            if self.send_errors:
                self.send_errors = 0
            self.queue.remove(last)
            left = self.queue.size()
            log(f"Wysłano {len(records)} wyników (przyjęto {reply.get('accepted', '?')}), w kolejce {left}.")
            for err in (reply.get("errors") or [])[:3]:
                log(f"Portal odrzucił wynik: {err.get('message') if isinstance(err, dict) else err}")


def every(seconds, job, what, work=None, offset=0):
    """Powtarza zadanie w tle. work = agent, gdy w trakcie nie wolno przełączyć wersji skryptów.
    seconds może być funkcją (odstęp zmieniany z portalu); wtedy offset to ułamek odstępu (0-1)."""
    dynamic = callable(seconds)
    def loop():
        failed = ""
        while True:
            started = time.time()
            if work is None or work.begin():
                try:
                    job()
                    failed = ""
                except NoTunnel:
                    pass
                except Exception as exc:  # pętla nie może paść
                    if str(exc) != failed:
                        log(f"{what}: {exc}")
                    failed = str(exc)
                finally:
                    if work is not None:
                        work.end()
            # Równa siatka czasu z przesunięciem własnym dla agenta - tysiąc agentów nie rusza w tej samej sekundzie.
            sec = seconds() if dynamic else seconds
            off = offset * sec if dynamic else offset
            time.sleep(max(1.0, sec - (time.time() - off) % sec if sec >= 60 else sec - (time.time() - started)))
    threading.Thread(target=loop, daemon=True).start()


def main():
    agent = Agent()
    log(f"Skrypty w wersji {agent.version or '?'} ({agent.build}), w kolejce {agent.queue.size()}.")
    offset = int(hashlib.sha256(agent.agent_id.encode()).hexdigest(), 16) % 10000 / 10000     # ułamek odstępu skanu
    threading.Thread(target=agent.watch_updates, daemon=True).start()
    every(30, agent.run_jobs, "Zlecenia", agent)
    every(10, agent.send, "Wysyłka")
    if agent.logs:
        threading.Thread(target=agent.listen_logs, daemon=True).start()
        every(1, agent.logs.flush, "Zapis logów")
        every(3, agent.send_logs, "Wysyłka logów")
    every(lambda: agent.scan_interval, agent.discover, "Wykrywanie sieci", agent, offset)
    every(lambda: agent.scan_interval, agent.scan_devices, "Skan urządzeń", agent, offset)
    every(lambda: agent.health_interval or 60, agent.health, "Szybkie sprawdzanie", None, offset)
    while True:
        time.sleep(3600)


if __name__ == "__main__":
    main()
