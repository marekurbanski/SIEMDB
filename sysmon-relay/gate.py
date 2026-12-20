#!/usr/bin/env python3
"""
SysMon - jedyne, co portal może zrobić na agencie przez SSH (ForceCommand w sshd; powłoki nie ma).

  ping                    czy wejście do API portalu działa po stronie agenta
  info                    wersja skryptów, która działa i która czeka
  put <kompilacja> <sha>  nowa wersja skryptów: ZIP na wejściu
  connect <host> <port>   przekazuje ruch do urządzenia (konsola z portalu); tylko do dozwolonych sieci

Wersje skryptów leżą w /data/code/<kompilacja>. Wybór i powrót po błędzie robi launcher.py.
"""

import hashlib
import io
import ipaddress
import json
import os
import re
import select
import shutil
import socket
import subprocess
import sys
import time
import zipfile

CODE_DIR = "/data/code"
STATE = os.path.join(CODE_DIR, "state.json")
IMAGE_DIR = "/app"
SETTINGS = "/run/sysmon/gate.json"
BUILD_RE = re.compile(r"^[0-9a-f]{12}$")
MAX_PACKAGE = 50 * 1024 * 1024
# launcher.py i gate.py celowo poza listą: tego, co pilnuje aktualizacji, aktualizacja nie zmienia.
NAME_RE = re.compile(r"^(app|agent)/[A-Za-z0-9_./-]+$|^(sysmon_relay\.py|package\.json)$")


def log(msg):
    try:
        with open("/proc/1/fd/1", "w", encoding="utf-8") as fh:
            fh.write(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] {msg}\n")
    except OSError:
        pass


def die(msg, code=1):
    print(msg, file=sys.stderr)
    sys.exit(code)


def read_json(path):
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def write_json(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = f"{path}.{os.getpid()}.tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(data, fh, ensure_ascii=False)
    os.replace(tmp, path)


def running():
    """Wersja, która teraz działa (zapisuje ją launcher.py)."""
    return read_json("/run/sysmon/running.json")


def ping():
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(5)
        try:
            s.connect("/run/sysmon/api.sock")
        except OSError as exc:
            die(f"brak wejścia do API: {exc}")


def info():
    state = read_json(STATE)
    run = running()
    print(json.dumps({"version": run.get("version", ""), "build": run.get("build", ""), "next": state.get("active", "") if state.get("pending") else "",
                      "image": read_json(os.path.join(IMAGE_DIR, "package.json")).get("image", 0), "failed": state.get("failed") or {}}))


def put(build, sha):
    if not BUILD_RE.match(build):
        die("zła nazwa wersji")
    state = read_json(STATE)
    if build == running().get("build") or (state.get("pending") and state.get("active") == build):
        print("ok: już jest")
        return
    data = sys.stdin.buffer.read(MAX_PACKAGE + 1)
    if hashlib.sha256(data).hexdigest() != sha:
        die("paczka dotarła uszkodzona")
    target, tmp = os.path.join(CODE_DIR, build), os.path.join(CODE_DIR, f"{build}.{os.getpid()}.tmp")
    try:
        unpack(data, tmp, build)
        shutil.rmtree(target, ignore_errors=True)
        os.replace(tmp, target)
    except (OSError, ValueError, zipfile.BadZipFile, SyntaxError, subprocess.SubprocessError) as exc:
        die(str(exc) or type(exc).__name__)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    current = running()
    write_json(STATE, {"active": build, "previous": current.get("build", "") if current.get("updated") else "", "pending": True,
                       "image_build": read_json(os.path.join(IMAGE_DIR, "package.json")).get("build", ""), "failed": {}})
    log(f"Portal przysłał nowe skrypty ({build}).")
    print("ok")


def unpack(data, tmp, build):
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        files = [i for i in zf.infolist() if not i.is_dir()]
        if sum(i.file_size for i in files) > MAX_PACKAGE:
            raise ValueError("paczka za duża")
        for item in files:
            if not NAME_RE.match(item.filename) or ".." in item.filename:
                raise ValueError(f"niedozwolony plik w paczce: {item.filename}")
            path = os.path.join(tmp, item.filename)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "wb") as fh:
                fh.write(zf.read(item))
            if path.endswith(".php") and subprocess.run(["php", "-l", path], capture_output=True, timeout=30).returncode != 0:
                raise ValueError(f"błąd składni w {item.filename}")
            if path.endswith(".py"):
                with open(path, encoding="utf-8") as fh:
                    compile(fh.read(), item.filename, "exec")
    if read_json(os.path.join(tmp, "package.json")).get("build") != build or not os.path.isfile(os.path.join(tmp, "sysmon_relay.py")):
        raise ValueError("paczka niekompletna")


def allowed(ip, nets):
    addr = ipaddress.ip_address(ip)
    if addr.is_loopback or addr.is_link_local or addr.is_unspecified or addr.is_multicast:
        return False             # usługi samego agenta i jego hosta nie są celem konsoli
    return not nets or any(addr in net for net in nets)


def connect(host, port):
    try:
        port = int(port)
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        nets = [ipaddress.ip_network(n, strict=False) for n in read_json(SETTINGS).get("allow_nets", [])]
    except (OSError, ValueError, OverflowError):
        die("zły adres")
    ip = infos[0][4][0]
    if not allowed(ip, nets):
        log(f"Połączenie do {ip}:{port} odrzucone - poza SYSMON_ALLOW_NETS.")
        die("adres poza dozwolonymi sieciami agenta (SYSMON_ALLOW_NETS)", 3)
    try:
        sock = socket.create_connection((ip, port), timeout=12)
    except OSError as exc:
        die(f"agent nie połączył się z {ip}:{port}: {exc}", 4)
    log(f"Połączenie z portalu do {ip}:{port}")
    sock.settimeout(None)
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    source = 0
    watch = [source, sock]
    while sock in watch:
        for fd in select.select(watch, [], [])[0]:
            data = os.read(0, 65536) if fd == source else sock.recv(65536)
            if not data:
                watch.remove(fd)
                if fd == source:
                    sock.shutdown(socket.SHUT_WR)
                continue
            if fd == source:
                sock.sendall(data)
            else:
                while data:
                    data = data[os.write(1, data):]


def main():
    args = os.environ.get("SSH_ORIGINAL_COMMAND", "").split()
    try:
        if args == ["ping"]:
            ping()
        elif args == ["info"]:
            info()
        elif len(args) == 3 and args[0] == "put":
            put(args[1], args[2])
        elif len(args) == 3 and args[0] == "connect":
            connect(args[1], args[2])
        else:
            die("nieznane polecenie", 2)
    except (BrokenPipeError, ConnectionError):
        pass


if __name__ == "__main__":
    main()
