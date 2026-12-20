#!/usr/bin/env python3
"""
SysMon - stała część agenta relay. Nie zmienia się przy aktualizacji skryptów.

Pilnuje trzech rzeczy:
  1. serwer SSH, przez który portal wysyła skrypty i łączy się z urządzeniami (gate.py),
  2. tunel: w trybie serwer zestawia go portal, w trybie klient - ten program (ssh do portalu, sam wznawia połączenie),
  3. skrypty: wersja z /data/code albo z obrazu; gdy nowa nie działa, wraca poprzednia.

/data/code/state.json: {"active": kompilacja, "previous": kompilacja lub "", "pending": czeka na potwierdzenie,
                        "image_build": kompilacja w obrazie, "failed": {"build", "message"}}
"""

import ipaddress
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time

from gate import BUILD_RE, CODE_DIR, IMAGE_DIR, STATE, read_json, write_json

RUN = "/run/sysmon"
SOCK = os.path.join(RUN, "api.sock")       # wejście do API portalu; istnieje, gdy tunel stoi
KEYS = "/config/ssh"                         # klucze z paczki: host_key, client_key, portal.pub, portal_host.pub
RESTART = 75                                # kod wyjścia skryptów: "uruchom przygotowaną wersję"
STOP = threading.Event()
CHILDREN = {}


def log(msg):
    print(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] {msg}", flush=True)


def env(name, default=""):
    return os.environ.get(name, "").strip() or default


def spawn(name, cmd, **kw):
    CHILDREN[name] = subprocess.Popen(cmd, **kw)
    return CHILDREN[name]


def settings():
    mode = env("SYSMON_MODE")
    if mode not in ("listen", "uplink"):
        raise SystemExit("SYSMON_MODE: listen (portal łączy się z agentem) albo uplink (agent łączy się z portalem).")
    if not re.match(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$", env("SYSMON_AGENT_ID")) or not env("SYSMON_RELAY_SECRET"):
        raise SystemExit("Brak SYSMON_AGENT_ID albo SYSMON_RELAY_SECRET w .env - pobierz paczkę agenta w portalu.")
    need = ["host_key", "portal.pub"] + (["client_key", "portal_host.pub"] if mode == "uplink" else [])
    for name in need:
        if not os.path.isfile(os.path.join(KEYS, name)):
            raise SystemExit(f"Brak pliku config/ssh/{name} - rozpakuj całą paczkę agenta.")
    nets = []
    for net in re.split(r"[,\s]+", env("SYSMON_ALLOW_NETS")):
        if net:
            try:
                nets.append(str(ipaddress.ip_network(net, strict=False)))
            except ValueError:
                raise SystemExit(f"SYSMON_ALLOW_NETS: „{net}” nie jest siecią (np. 192.168.1.0/24).")
    return mode, nets


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def start_sshd(bind, port):
    """Serwer SSH agenta: tylko klucz portalu, tylko polecenia z gate.py, jedyne przekierowanie to gniazdo API."""
    shutil.copy(os.path.join(KEYS, "host_key"), os.path.join(RUN, "host_key"))     # na Windows i macOS prawa plików z dysku są za szerokie
    os.chmod(os.path.join(RUN, "host_key"), 0o600)
    with open(os.path.join(KEYS, "portal.pub"), encoding="utf-8") as fh:
        pub = fh.read().strip()
    with open(os.path.join(RUN, "authorized_keys"), "w", encoding="utf-8") as fh:
        fh.write(f"restrict,port-forwarding {pub}\n")
    with open(os.path.join(RUN, "sshd_config"), "w", encoding="utf-8") as fh:
        fh.write(f"""ListenAddress {bind}:{port}
HostKey {RUN}/host_key
AuthorizedKeysFile {RUN}/authorized_keys
AllowUsers root
PermitRootLogin prohibit-password
ForceCommand /usr/bin/python3 -B /opt/sysmon/gate.py
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM no
# sshd stosuje to ustawienie także do gniazda API, które otwiera portal
AllowTcpForwarding remote
AllowStreamLocalForwarding remote
StreamLocalBindUnlink yes
StreamLocalBindMask 0177
X11Forwarding no
AllowAgentForwarding no
PermitTTY no
MaxAuthTries 2
MaxSessions 64
ClientAliveInterval 15
ClientAliveCountMax 3
LogLevel ERROR
PidFile none
PerSourcePenalties no
""")
    while not STOP.is_set():
        proc = spawn("sshd", ["/usr/sbin/sshd", "-D", "-e", "-f", os.path.join(RUN, "sshd_config")])
        proc.wait()
        if not STOP.is_set():
            log(f"Serwer SSH zakończył się kodem {proc.returncode} - czy port {port} jest wolny? Ponawiam za 10 s.")
        STOP.wait(10)


def keep_tunnel(sshd_port):
    """Tryb klient: ssh do portalu. W tunelu: wejście do API portalu i port, przez który portal widzi serwer SSH agenta."""
    shutil.copy(os.path.join(KEYS, "client_key"), os.path.join(RUN, "client_key"))
    os.chmod(os.path.join(RUN, "client_key"), 0o600)
    with open(os.path.join(KEYS, "portal_host.pub"), encoding="utf-8") as fh:
        pub = fh.read().strip()
    with open(os.path.join(RUN, "known_hosts"), "w", encoding="utf-8") as fh:
        fh.write(f"sysmon-portal {pub}\n")
    host, port = env("SYSMON_PORTAL_HOST"), env("SYSMON_PORTAL_PORT", "2222")
    cmd = ["ssh", "-F", "none", "-N", "-T", "-i", os.path.join(RUN, "client_key"), "-p", port, "-l", "tunnel",
           "-o", "HostKeyAlias=sysmon-portal", "-o", f"UserKnownHostsFile={RUN}/known_hosts", "-o", "StrictHostKeyChecking=yes",
           "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "ExitOnForwardFailure=yes", "-o", "LogLevel=ERROR",
           "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=3", "-o", "StreamLocalBindUnlink=yes", "-o", "StreamLocalBindMask=0177",
           "-L", f"{SOCK}:127.0.0.1:{env('SYSMON_GATE_PORT', '17683')}",
           "-R", f"127.0.0.1:{env('SYSMON_TUNNEL_PORT')}:127.0.0.1:{sshd_port}", "--", host]
    delay, last = 2, ""
    while not STOP.is_set():
        started = time.time()
        proc = spawn("tunnel", cmd, stdin=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        err = (proc.communicate()[1] or "").strip().splitlines()
        if STOP.is_set():
            return
        delay = 2 if time.time() - started > 60 else min(60, delay * 2)
        msg = err[-1] if err else "połączenie przerwane"
        if msg != last or delay == 2:
            log(f"Tunel do {host}:{port}: {msg}. Ponawiam.")
        last = msg
        STOP.wait(delay)


def tunnel_log():
    """Wpis w logu, gdy tunel wstaje albo znika."""
    up = None
    while not STOP.wait(5):
        now = alive()
        if now != up and (now or up is not None):
            log("Tunel z portalem działa." if now else "Brak tunelu z portalem - skany idą dalej, wyniki czekają w kolejce.")
        up = now


def alive():
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(3)
    try:
        s.connect(SOCK)
        return True
    except OSError:
        return False
    finally:
        s.close()


def code_path(build):
    if not BUILD_RE.match(str(build or "")):
        return None
    path = os.path.join(CODE_DIR, build)
    return path if os.path.isfile(os.path.join(path, "sysmon_relay.py")) else None


def choose():
    """(katalog skryptów, stan). Świeżo pobrana paczka (nowy obraz) ma pierwszeństwo przed starszą aktualizacją."""
    image_build = read_json(os.path.join(IMAGE_DIR, "package.json")).get("build", "")
    state = read_json(STATE)
    if state and state.get("image_build") != image_build:
        state = {"image_build": image_build}
        write_json(STATE, state)
    return code_path(state.get("active")) or IMAGE_DIR, state


def run_scripts():
    while not STOP.is_set():
        path, state = choose()
        pending = bool(state.get("pending")) and path != IMAGE_DIR
        own = read_json(os.path.join(path, "package.json"))
        write_json(os.path.join(RUN, "running.json"), {"version": own.get("version", ""), "build": own.get("build", ""), "updated": path != IMAGE_DIR})
        started = time.time()
        proc = spawn("scripts", [sys.executable, "-B", os.path.join(path, "sysmon_relay.py")], env=dict(os.environ, SYSMON_PENDING="1" if pending else "0"))
        code = proc.wait()
        if STOP.is_set():
            return
        if code == RESTART:
            log("Uruchamiam nową wersję skryptów.")
            continue
        state = read_json(STATE)
        if pending and state.get("pending") and state.get("active") == own.get("build"):
            message = state.get("reason") or f"nowa wersja zakończyła się błędem (kod {code})"
            log(f"Wersja {own.get('build')} nie działa: {message}. Wracam do poprzedniej.")
            write_json(STATE, {"image_build": state.get("image_build", ""), "active": state.get("previous", ""), "failed": {"build": own.get("build", ""), "message": message}})
            continue
        log(f"Skrypty zakończyły się kodem {code} - uruchamiam ponownie.")
        STOP.wait(2 if time.time() - started > 60 else 15)


def stop(*_):
    STOP.set()
    for proc in CHILDREN.values():
        if proc.poll() is None:
            proc.terminate()
    for proc in CHILDREN.values():
        try:
            proc.wait(5)
        except subprocess.TimeoutExpired:
            proc.kill()
    os._exit(0)


def reap():
    """Ten program jest w kontenerze procesem nr 1: sprząta osierocone procesy, ale nie rusza własnych dzieci."""
    while not STOP.wait(30):
        own = {p.pid for p in CHILDREN.values()}
        for name in os.listdir("/proc"):
            if name.isdigit() and int(name) not in own:
                try:
                    with open(f"/proc/{name}/stat", encoding="utf-8") as fh:
                        state, ppid = fh.read().rpartition(")")[2].split()[:2]
                    if state == "Z" and ppid == str(os.getpid()):
                        os.waitpid(int(name), os.WNOHANG)
                except (OSError, ValueError):
                    pass


def main():
    mode, nets = settings()
    for d in (RUN, "/run/sshd", CODE_DIR):
        os.makedirs(d, exist_ok=True)
    os.chmod(RUN, 0o700)
    if os.path.exists(SOCK):
        os.unlink(SOCK)
    write_json(os.path.join(RUN, "gate.json"), {"allow_nets": nets})
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    log(f"Agent relay „{env('SYSMON_AGENT_ID')}”, tryb {'serwer' if mode == 'listen' else 'klient'}. Dozwolone sieci: {', '.join(nets) or 'wszystkie'}")
    if mode == "listen":
        port = int(env("SYSMON_SSH_PORT", "9443"))
        log(f"Portal łączy się z tym agentem po SSH na porcie {port}.")
        threading.Thread(target=start_sshd, args=("0.0.0.0", port), daemon=True).start()
    else:
        port = free_port()
        threading.Thread(target=start_sshd, args=("127.0.0.1", port), daemon=True).start()
        threading.Thread(target=keep_tunnel, args=(port,), daemon=True).start()
    threading.Thread(target=tunnel_log, daemon=True).start()
    threading.Thread(target=reap, daemon=True).start()
    threading.Thread(target=run_scripts, daemon=True).start()
    while True:
        signal.pause()


if __name__ == "__main__":
    main()
