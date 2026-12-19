#!/usr/bin/env python3
"""
SysMon - program startowy agenta relay. Wybiera wersję kodu, uruchamia ją i pilnuje aktualizacji.

Kod agenta jest w obrazie (/app) albo w /data/code/<kompilacja> - tam trafiają aktualizacje z portalu, więc nowa
wersja nie wymaga przebudowy obrazu. Gdy nowa wersja nie wstanie albo nie skontaktuje się z portalem, wraca poprzednia.

/data/code/state.json: {"active": kompilacja, "previous": kompilacja lub "", "pending": czy czeka na potwierdzenie,
                        "image_build": kompilacja w obrazie, z którą zrobiono aktualizację, "failed": {"build", "message"}}
"""

import json
import os
import re
import signal
import subprocess
import sys

IMAGE_DIR = os.environ.get("SYSMON_IMAGE_DIR", "/app")
CODE_DIR = os.environ.get("SYSMON_CODE_DIR", "/data/code")
STATE = os.path.join(CODE_DIR, "state.json")
RESTART = 75          # kod wyjścia agenta: "jest przygotowana nowa wersja, uruchom ją"
BUILD_RE = re.compile(r"^[0-9a-f]{12}$")


def log(msg):
    print(f"[start] {msg}", flush=True)


def read_json(path):
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def save_state(state):
    os.makedirs(CODE_DIR, exist_ok=True)
    tmp = STATE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(state, fh, ensure_ascii=False)
    os.replace(tmp, STATE)


def code_path(build):
    """Katalog pobranej wersji albo None, gdy jej nie ma."""
    if not BUILD_RE.match(str(build or "")):
        return None
    path = os.path.join(CODE_DIR, build)
    return path if os.path.isfile(os.path.join(path, "sysmon_relay.py")) else None


def choose():
    """Zwraca (katalog kodu, stan). Nowy obraz (świeżo pobrana paczka) ma pierwszeństwo przed starszą aktualizacją."""
    image_build = read_json(os.path.join(IMAGE_DIR, "package.json")).get("build", "")
    state = read_json(STATE)
    if state and state.get("image_build") != image_build:
        state = {"image_build": image_build}
        save_state(state)
    return code_path(state.get("active")) or IMAGE_DIR, state


def main():
    child = None

    def stop(signum, _frame):
        if child and child.poll() is None:
            child.send_signal(signum)
        else:
            sys.exit(0)

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    while True:
        path, state = choose()
        pending = bool(state.get("pending")) and path != IMAGE_DIR
        env = dict(os.environ, SYSMON_CODE_DIR=CODE_DIR, SYSMON_IMAGE_DIR=IMAGE_DIR, SYSMON_LAUNCHER="1",
                   SYSMON_PENDING="1" if pending else "0")
        child = subprocess.Popen([sys.executable, "-B", os.path.join(path, "sysmon_relay.py"), *sys.argv[1:]], env=env)
        code = child.wait()
        if code == RESTART:
            log("Uruchamiam nową wersję agenta.")
            continue
        state = read_json(STATE)
        if pending and state.get("pending") and code not in (0, -signal.SIGTERM, -signal.SIGINT):
            log(f"Nowa wersja {state.get('active')} nie działa (kod {code}) - wracam do poprzedniej.")
            message = state.get("reason") or f"nowa wersja zakończyła się błędem (kod {code})"
            save_state({"image_build": state.get("image_build", ""), "active": state.get("previous", ""),
                        "failed": {"build": state.get("active", ""), "message": message}})
            continue
        sys.exit(code if code >= 0 else 128 - code)


if __name__ == "__main__":
    main()
