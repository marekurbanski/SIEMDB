# Instalacja i uruchomienie Dockera (dołączane przez install.sh, install-sql.sh i instalatory z siem/, POSIX sh).
# SYSMON_INSTALLER: skrypt uruchamiany ponownie po dodaniu użytkownika do grupy docker.
SYSMON_INSTALLER=${SYSMON_INSTALLER:-./install.sh}
# Wynik ensure_docker: działające "docker" i "docker compose" dla bieżącego użytkownika albo czytelny błąd.

as_root() {
    if [ "$(id -u)" = 0 ]; then "$@"
    elif command -v sudo >/dev/null 2>&1; then sudo "$@"
    else echo "Potrzebne są uprawnienia administratora, a nie ma polecenia sudo. Uruchom skrypt jako root." >&2; return 1
    fi
}

os_field() { [ -r /etc/os-release ] && sed -n "s/^$1=//p" /etc/os-release | tr -d '"' | head -n 1; }

docker_manual() {
    echo "Nie udało się zainstalować Dockera automatycznie." >&2
    echo "Zainstaluj go według https://docs.docker.com/engine/install/ i uruchom ten skrypt jeszcze raz." >&2
    exit 1
}

# Oficjalny skrypt Dockera (Ubuntu, Debian, Raspberry Pi OS, Fedora, CentOS, RHEL).
docker_official() {
    file=$(mktemp) || return 1
    if command -v curl >/dev/null 2>&1; then curl -fsSL https://get.docker.com -o "$file"
    elif command -v wget >/dev/null 2>&1; then wget -qO "$file" https://get.docker.com
    elif command -v apt-get >/dev/null 2>&1; then
        as_root apt-get update -q && as_root apt-get install -y -q curl ca-certificates && curl -fsSL https://get.docker.com -o "$file"
    else false
    fi || { rm -f "$file"; return 1; }
    as_root sh "$file"; code=$?
    rm -f "$file"
    return $code
}

docker_install_linux() {
    case "$(os_field ID)" in
        ubuntu|debian|raspbian|fedora|centos|rhel) docker_official ;;
        rocky|almalinux|ol)
            as_root dnf -y install dnf-plugins-core \
                && as_root dnf config-manager --add-repo https://download.docker.com/linux/centos/docker-ce.repo \
                && as_root dnf -y install docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin ;;
        alpine) as_root apk add docker docker-cli-compose docker-cli-buildx ;;
        arch|manjaro) as_root pacman -S --noconfirm --needed docker docker-compose docker-buildx ;;
        opensuse*|sles) as_root zypper -n install docker docker-compose docker-buildx ;;
        *)
            # Pochodne Ubuntu i Debiana (np. Mint): pakiety z repozytorium systemu.
            case " $(os_field ID_LIKE) " in
                *" ubuntu "*|*" debian "*) as_root apt-get update -q && as_root apt-get install -y docker.io && docker_compose_linux ;;
                *) return 1 ;;
            esac ;;
    esac
}

# Docker jest, brakuje tylko "docker compose" (v2). Nazwa pakietu zależy od źródła Dockera.
docker_compose_linux() {
    if command -v apt-get >/dev/null 2>&1; then
        as_root apt-get update -q
        as_root apt-get install -y docker-compose-plugin docker-buildx-plugin 2>/dev/null \
            || as_root apt-get install -y docker-compose-v2 docker-buildx
    elif command -v dnf >/dev/null 2>&1; then as_root dnf -y install docker-compose-plugin docker-buildx-plugin
    elif command -v apk >/dev/null 2>&1; then as_root apk add docker-cli-compose docker-cli-buildx
    elif command -v pacman >/dev/null 2>&1; then as_root pacman -S --noconfirm --needed docker-compose docker-buildx
    elif command -v zypper >/dev/null 2>&1; then as_root zypper -n install docker-compose docker-buildx
    else return 1
    fi
}

docker_start_linux() {
    if [ -d /run/systemd/system ]; then as_root systemctl enable --now docker
    elif command -v rc-service >/dev/null 2>&1; then as_root rc-update add docker default >/dev/null 2>&1; as_root rc-service docker start
    elif command -v service >/dev/null 2>&1; then as_root service docker start
    fi >/dev/null 2>&1 || true
}

# wait_docker <sekundy> [as_root]
wait_docker() {
    left=$1; shift
    until "$@" docker info >/dev/null 2>&1; do
        left=$((left - 2)); [ "$left" -gt 0 ] || return 1
        sleep 2
    done
}

ensure_docker_linux() {
    if ! command -v docker >/dev/null 2>&1; then
        echo "Docker nie jest zainstalowany - instaluję (może zapytać o hasło administratora)..."
        docker_install_linux || docker_manual
        docker_start_linux
    fi
    if ! docker compose version >/dev/null 2>&1; then
        echo "Brakuje 'docker compose' - instaluję..."
        docker_compose_linux || docker_manual
        docker compose version >/dev/null 2>&1 || docker_manual
    fi
    docker info >/dev/null 2>&1 && return 0
    # Nie odpowiada: usługa stoi albo ten użytkownik nie ma do niej prawa.
    if ! as_root docker info >/dev/null 2>&1; then
        echo "Uruchamiam usługę Dockera..."
        docker_start_linux
        wait_docker 60 as_root || { echo "Docker jest zainstalowany, ale nie działa. Sprawdź: sudo systemctl status docker" >&2; exit 1; }
    fi
    docker info >/dev/null 2>&1 && return 0
    user=$(id -un)
    if [ "${SYSMON_IN_GROUP:-}" != 1 ] && command -v sg >/dev/null 2>&1; then
        echo "Dodaję użytkownika $user do grupy docker (daje to pełną kontrolę nad Dockerem na tym hoście)."
        getent group docker >/dev/null 2>&1 || as_root groupadd docker
        as_root usermod -aG docker "$user" || exit 1
        # Nowa grupa działa w bieżącej sesji dopiero przez sg; parametry przechodzą przez środowisko.
        export SYSMON_IN_GROUP=1 INSTALL_PORT="${port:-}" INSTALL_HTTPS_PORT="${https_port:-}" INSTALL_EMAIL="${admin_email:-}" INSTALL_NETWORK="${network:-}" INSTALL_ASK_PORTS="${ask_ports:-0}" INSTALL_SIEM="${siem_choice:-}"
        exec sg docker -c "$SYSMON_INSTALLER"
    fi
    echo "Użytkownik $user nie ma dostępu do Dockera. Uruchom skrypt przez sudo." >&2
    exit 1
}

ensure_docker_mac() {
    if ! command -v docker >/dev/null 2>&1 && [ ! -d /Applications/Docker.app ]; then
        command -v brew >/dev/null 2>&1 || {
            echo "Docker nie jest zainstalowany. Pobierz Docker Desktop: https://www.docker.com/products/docker-desktop/ i uruchom ten skrypt jeszcze raz." >&2
            exit 1
        }
        echo "Docker nie jest zainstalowany - instaluję Docker Desktop przez Homebrew..."
        brew install --cask docker-desktop || docker_manual
    fi
    if ! docker info >/dev/null 2>&1; then
        echo "Uruchamiam Docker Desktop. Za pierwszym razem zaakceptuj warunki w jego oknie - czekam do 5 minut..."
        open -a Docker || true
        wait_docker 300 env || { echo "Docker Desktop jeszcze nie działa. Gdy wystartuje, uruchom ten skrypt ponownie." >&2; exit 1; }
    fi
}

ensure_docker() {
    case "$(uname -s)" in
        Linux) ensure_docker_linux ;;
        Darwin) ensure_docker_mac ;;
        *) ;;   # Windows (Git Bash): Docker Desktop trzeba zainstalować ręcznie, need_docker to powie
    esac
    need_docker
}
