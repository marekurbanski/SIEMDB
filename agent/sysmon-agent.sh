#!/bin/sh
set -eu

if [ "${1:-}" = "--security" ] && [ -z "${SYS_MON_TOKEN:-}" ] && [ -r /etc/siemdb-agent.conf ]; then
  . /etc/siemdb-agent.conf      # adres i token zapisane przez --security-install
fi
SYS_MON_URL="${SYS_MON_URL:-https://localhost:8080/agent.php}"
SYS_MON_TOKEN="${SYS_MON_TOKEN:-demo-agent-token}"
SYS_MON_OUT_DIR="${SYS_MON_OUT_DIR:-/var/tmp/sysmon-agent}"
SYS_MON_OUT_FILE="${SYS_MON_OUT_FILE:-${SYS_MON_OUT_DIR}/sysmon-agent.xml}"
SYS_MON_SCAN_NEIGHBORS="${SYS_MON_SCAN_NEIGHBORS:-1}"
SYS_MON_NMAP="${SYS_MON_NMAP:-1}"
SYS_MON_NMAP_ARGS="${SYS_MON_NMAP_ARGS:--sV -O --host-timeout 20s --max-retries 1}"
SYS_MON_CRON_SCHEDULE="${SYS_MON_CRON_SCHEDULE:-0 3,15 * * *}"
SYS_MON_UPLOAD_TIMEOUT="${SYS_MON_UPLOAD_TIMEOUT:-15}"

mkdir -p "${SYS_MON_OUT_DIR}"
mkdir -p "$(dirname "${SYS_MON_OUT_FILE}")"

# Powłoka ESXi 6.x nie ma "command" (ani "id", "tr") - sprawdzamy narzędzia przez "type".
have() {
  type "$1" >/dev/null 2>&1
}

xml_escape() {
  sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g' -e 's/"/\&quot;/g' -e "s/'/\&apos;/g"
}

emit_text_node() {
  name="$1"
  value="${2:-}"
  printf '<%s>%s</%s>\n' "$name" "$(printf '%s' "$value" | xml_escape)" "$name"
}

hostname_value="$(hostname -f 2>/dev/null || hostname 2>/dev/null || uname -n)"
primary_ip="$(hostname -I 2>/dev/null | awk '{print $1}')"
if [ -z "$primary_ip" ] && have esxcli; then
  primary_ip="$(esxcli network ip interface ipv4 get 2>/dev/null | awk 'NR>2 && $2 != "0.0.0.0" {print $2; exit}')"
fi
if [ -z "$primary_ip" ] && have ifconfig; then
  primary_ip="$(ifconfig 2>/dev/null | awk '/inet / && $2 != "127.0.0.1" {gsub(/^addr:/, "", $2); print $2; exit}')"
fi
timestamp="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"

# Stały identyfikator agenta - po nim portal rozpoznaje host (ponowne dodanie nadpisuje stary wpis) i blokuje usuniętych agentów.
# Kolejność: zmienna SYS_MON_AGENT_ID, UUID systemu ESXi, machine-id + MAC karty (klon maszyny dostaje inny MAC),
# UUID sprzętu, a w ostateczności wylosowany identyfikator zapisany na hoście.
agent_uid="${SYS_MON_AGENT_ID:-}"
if [ -z "$agent_uid" ] && have esxcli; then
  agent_uid="$(esxcli system uuid get 2>/dev/null | awk 'NR==1 {print $1}')"
fi
if [ -z "$agent_uid" ]; then
  machine_id=""
  for id_source in /etc/machine-id /var/lib/dbus/machine-id; do
    if [ -z "$machine_id" ] && [ -r "$id_source" ]; then
      machine_id="$(awk 'NR==1 {print $1}' "$id_source" 2>/dev/null || true)"
    fi
  done
  if [ -n "$machine_id" ]; then
    uid_iface="$(ip route show default 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "dev") {print $(i + 1); exit}}' || true)"
    uid_mac=""
    if [ -n "$uid_iface" ] && [ -r "/sys/class/net/${uid_iface}/address" ]; then
      uid_mac="$(sed -e 's/://g' "/sys/class/net/${uid_iface}/address" 2>/dev/null || true)"
    fi
    agent_uid="${machine_id}${uid_mac:+-${uid_mac}}"
  fi
fi
if [ -z "$agent_uid" ] && [ -r /sys/class/dmi/id/product_uuid ]; then
  agent_uid="$(awk 'NR==1 {print $1}' /sys/class/dmi/id/product_uuid 2>/dev/null || true)"
fi
if [ -z "$agent_uid" ]; then
  uid_file="${SYS_MON_ID_FILE:-${SYS_MON_OUT_DIR}/agent-id}"
  if [ -r "$uid_file" ]; then
    agent_uid="$(awk 'NR==1 {print $1}' "$uid_file" 2>/dev/null || true)"
  fi
  if [ -z "$agent_uid" ]; then
    if [ -r /proc/sys/kernel/random/uuid ]; then
      agent_uid="$(awk 'NR==1 {print $1}' /proc/sys/kernel/random/uuid)"
    else
      agent_uid="gen-$(date '+%Y%m%d%H%M%S')-$$"
    fi
    printf '%s\n' "$agent_uid" > "$uid_file" 2>/dev/null || true
  fi
fi
out_file="${SYS_MON_OUT_FILE}"
if [ "${SYS_MON_OUTPUT:-}" = "stdout" ]; then
  # Skan przez SSH: własny plik na każdy przebieg, bo to samo urządzenie mogą skanować naraz portal i agent relay.
  out_file="${SYS_MON_OUT_DIR}/scan-$$.xml"
  trap 'rm -f "${out_file}"' EXIT
fi

if have esxcli; then
  os_name="VMware ESXi"
  os_version="$(esxcli system version get 2>/dev/null | awk -F: '/Version|Build/ {gsub(/^[ \t]+/, "", $2); printf "%s%s", sep, $2; sep=" build "}')"
else
  os_name="$(uname -s)"
  os_version="$(uname -r)"
  if [ -r /etc/os-release ]; then
    os_name="$(NAME=Linux; VERSION_ID=; . /etc/os-release; printf '%s' "${NAME:-Linux}")"
    os_version="$(NAME=Linux; VERSION_ID=; . /etc/os-release; printf '%s' "${VERSION_ID:-}")"
    # Pełniejszy numer wydania, gdy system go podaje (Ubuntu VERSION "22.04.3 LTS", Debian /etc/debian_version "12.5").
    os_version_full="$(VERSION=; . /etc/os-release; printf '%s' "${VERSION:-}" | awk '{print $1}')"
    case "$os_version_full" in
      "$os_version".[0-9]*) os_version="$os_version_full" ;;
    esac
    if [ -r /etc/debian_version ]; then
      os_version_full="$(awk 'NR==1 {print $1}' /etc/debian_version 2>/dev/null || true)"
      case "$os_version_full" in
        "$os_version".[0-9]*) os_version="$os_version_full" ;;
      esac
    fi
  fi
fi
os_codename=""
if [ -r /etc/os-release ]; then
  os_codename="$(VERSION_CODENAME=; UBUNTU_CODENAME=; . /etc/os-release; printf '%s' "${VERSION_CODENAME:-${UBUNTU_CODENAME:-}}")"
fi
kernel="$(uname -a 2>/dev/null || true)"
cpu_summary="$(lscpu 2>/dev/null | awk -F: '/Model name|CPU\(s\)/ {gsub(/^[ \t]+/, "", $2); printf "%s%s", sep, $2; sep=" / "}' || true)"
if [ -z "$cpu_summary" ] && have esxcli; then
  cpu_summary="$(esxcli hardware cpu global get 2>/dev/null | awk -F: '/CPU Packages|CPU Cores|CPU Threads/ {gsub(/^[ \t]+/, "", $2); printf "%s%s", sep, $2; sep=" / "}')"
fi
ram_mb="$(awk '/MemTotal/ {printf "%d", $2/1024}' /proc/meminfo 2>/dev/null || true)"
if [ -z "$ram_mb" ] && have esxcli; then
  ram_mb="$(esxcli hardware memory get 2>/dev/null | awk -F: '/Physical Memory/ {gsub(/[^0-9]/, "", $2); printf "%d", $2/1024/1024}')"
fi
ram_mb="${ram_mb:-0}"


# ==================== Tryb bezpieczeństwa (--security) ====================
# Co minutę z crona, tylko Linux i tylko root: wysyła do portalu stan narzędzi bezpieczeństwa i nowe linie ich logów,
# a w odpowiedzi dostaje listę narzędzi zaznaczonych przy tym hoście w portalu. Z portalu nie są wykonywane żadne polecenia:
# brane są pod uwagę tylko nazwy z SEC_TOOLS, a co się dla nich dzieje, zapisane jest niżej.
SEC_DIR="/var/lib/siemdb-agent"
SEC_CONF="/etc/siemdb-agent.conf"
SEC_SCRIPT="/usr/local/lib/siemdb/sysmon-agent.sh"
SEC_TOOLS="auth auditd aide lynis openscap mac suricata clamav usbguard falco osquery wazuh waf fail2ban"
SEC_CHUNK=600000        # najwyżej tyle bajtów linii z jednego pliku w jednej wysyłce
SEC_SCAN=64000000       # tyle bajtów pliku przegląda naraz filtr (alerty Suricaty to drobna część eve.json)

sec_service() {   # sec_service start|stop nazwa
  if have systemctl && [ -d /run/systemd/system ]; then
    if [ "$1" = "start" ]; then systemctl enable "$2"; systemctl restart "$2" || service "$2" restart
    else systemctl disable --now "$2" || service "$2" stop; fi
  elif have service; then
    if [ "$1" = "start" ]; then service "$2" restart; else service "$2" stop; fi
  fi
}

sec_running() {   # wypisuje 1 / 0
  if pgrep -f "$1" >/dev/null 2>&1; then printf 1; else printf 0; fi
}

sec_pkg_installed() {
  if have dpkg-query; then dpkg-query -W -f='${Status}' "$1" 2>/dev/null | grep -q 'ok installed'; else rpm -q "$1" >/dev/null 2>&1; fi
}

sec_install() {   # instaluje brakujące pakiety i zapamiętuje, które doszły
  sec_new=""
  for sec_pkg in "$@"; do sec_pkg_installed "$sec_pkg" || sec_new="$sec_new $sec_pkg"; done
  [ -n "$sec_new" ] || return 0
  if have apt-get; then
    apt-get update -q || true
    # shellcheck disable=SC2086
    DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends -o Dpkg::Options::=--force-confold $sec_new || return 1
  elif have dnf; then dnf install -y -q $sec_new || return 1
  elif have yum; then yum install -y -q $sec_new || return 1
  elif have zypper; then zypper --non-interactive install $sec_new || return 1
  else echo "unsupported package manager"; return 1
  fi
  for sec_pkg in $sec_new; do sec_pkg_installed "$sec_pkg" || return 1; done
  printf '%s\n' $sec_new >> "$SEC_DIR/packages"
}

sec_ours() { grep -qx "$1" "$SEC_DIR/packages" 2>/dev/null; }   # czy pakiet doinstalował ten agent

sec_fail() { printf '%s' "$1" > "$SEC_DIR/$sec_tool.detail"; return 1; }

# ---- włączanie: każda funkcja kończy się kodem 0 (gotowe), 1 (błąd) albo 2 (zadziała po restarcie hosta) ----

sec_on_auditd() {
  if have apt-get; then sec_install auditd || return 1; else sec_install audit || return 1; fi
  mkdir -p /etc/audit/rules.d
  {
    echo '# SIEMDB: polecenia zalogowanych użytkowników i serwera WWW oraz zmiany ważnych plików'
    sec_archs="b64"; [ "$(uname -m)" = "x86_64" ] && sec_archs="b64 b32"
    for sec_arch in $sec_archs; do
      echo "-a always,exit -F arch=$sec_arch -S execve -F auid>=1000 -F auid!=4294967295 -k siemdb_exec"
      for sec_user in www-data apache nginx httpd; do
        sec_uid="$(id -u "$sec_user" 2>/dev/null)" && echo "-a always,exit -F arch=$sec_arch -S execve -F uid=$sec_uid -k siemdb_web"
      done
    done
    for sec_path in /etc/passwd /etc/shadow /etc/group /etc/sudoers /etc/sudoers.d /etc/ssh/sshd_config /etc/crontab /etc/cron.d /root/.ssh /etc/ld.so.preload; do
      [ -e "$sec_path" ] && echo "-w $sec_path -p wa -k siemdb_files"
    done
  } > /etc/audit/rules.d/siemdb.rules
  chmod 640 /etc/audit/rules.d/siemdb.rules
  sec_service start auditd
  augenrules --load >/dev/null 2>&1
  auditctl -l 2>/dev/null | grep -q siemdb_ && return 0
  auditctl -s 2>/dev/null | grep -q 'enabled 2' && return 2
  sec_fail "Reguły auditd nie dały się załadować."
}
sec_off_auditd() {
  rm -f /etc/audit/rules.d/siemdb.rules
  augenrules --load >/dev/null 2>&1
  if sec_ours auditd || sec_ours audit; then sec_service stop auditd; fi
}

# Własna konfiguracja i baza, żeby nie ruszać tej, której używa administrator.
sec_aide_conf() {
  sec_dbin="database_in"
  aide --version 2>&1 | grep -qE '0\.1[0-6]([^0-9]|$)' && sec_dbin="database"
  {
    echo "$sec_dbin=file:$SEC_DIR/aide.db"
    echo "database_out=file:$SEC_DIR/aide.db.new"
    echo 'gzip_dbout=no'
    echo 'report_url=stdout'
    echo 'SIEMDB = p+u+g+ftype+sha256'
    for sec_path in /etc /boot /root/.ssh /usr/bin /usr/sbin /usr/local/bin /usr/local/sbin /usr/lib/systemd/system /bin /sbin; do
      [ -d "$sec_path" ] && [ ! -L "$sec_path" ] && echo "$sec_path SIEMDB"
    done
    printf '!/etc/%s$\n' mtab 'resolv\.conf' adjtime 'ld\.so\.cache'
    echo '!/etc/lvm/(archive|backup|cache)'
  } > "$SEC_DIR/aide.conf"
}
sec_on_aide() {
  sec_install aide || return 1
  sec_aide_conf
  rm -f /var/lib/siemdb-agent/aide.db
  sec_job_aide || sec_fail "Nie udało się utworzyć bazy AIDE."
}
sec_off_aide() { rm -f /var/lib/siemdb-agent/aide.db /var/lib/siemdb-agent/aide.conf; }

sec_on_lynis() { sec_install lynis; }

sec_on_openscap() {
  if have apt-get; then
    sec_install openscap-scanner || sec_install libopenscap8 || return 1
    case "$os_name" in *Ubuntu*) sec_install ssg-debderived || sec_install ssg-base ;; *) sec_install ssg-debian ;; esac
  else sec_install openscap-scanner scap-security-guide || return 1; fi
  [ -n "$(sec_scap_content)" ] || sec_fail "Dystrybucja nie ma profilu OpenSCAP dla tej wersji systemu."
}

sec_on_mac() {
  if [ -f /etc/selinux/config ]; then
    case "$(getenforce 2>/dev/null)" in
      Enforcing|Permissive) return 0 ;;     # działa - trybu ustawionego przez administratora nie zmieniamy
    esac
    # Wyłączony: tylko permissive (samo logowanie). Tryb enforcing mógłby odciąć dostęp do hosta.
    sed -i 's/^SELINUX=.*/SELINUX=permissive/' /etc/selinux/config
    grep -q '^SELINUX=permissive' /etc/selinux/config || return 1
    if have grubby && grep -qw 'selinux=0' /proc/cmdline; then grubby --update-kernel ALL --remove-args selinux; fi
    return 2
  fi
  if have apt-get || have zypper; then
    if [ -d /sys/kernel/security/apparmor ] && have aa-status; then return 0; fi
    sec_install apparmor apparmor-utils || return 1
    sec_ours apparmor && aa-complain /etc/apparmor.d/* >/dev/null 2>&1     # profile, które doszły teraz, tylko logują
    [ -d /sys/kernel/security/apparmor ] || return 2
    return 0
  fi
  sec_fail "Ten system nie ma SELinux ani AppArmor."
}

sec_on_suricata() {
  if have apt-get; then sec_install suricata suricata-update || sec_install suricata || return 1; else sec_install suricata || return 1; fi
  sec_if="$(ip route show default 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "dev") {print $(i + 1); exit}}')"
  sec_yaml=/etc/suricata/suricata.yaml
  if sec_ours suricata && [ -n "$sec_if" ] && [ -f "$sec_yaml" ]; then
    [ -f "$sec_yaml.siemdb-orig" ] || cp -p "$sec_yaml" "$sec_yaml.siemdb-orig"
    awk -v dev="$sec_if" '/^af-packet:/ {a=1} a && /^  - interface:/ {print "  - interface: " dev; a=0; next} {print}' "$sec_yaml.siemdb-orig" > "$sec_yaml"
    [ -f /etc/sysconfig/suricata ] && sed -i "s/-i [a-z0-9]*/-i $sec_if/" /etc/sysconfig/suricata
  fi
  suricata-update >/dev/null 2>&1 || echo "suricata-update failed"
  sec_service start suricata
}
sec_off_suricata() { if sec_ours suricata; then sec_service stop suricata; fi; }

sec_on_clamav() {
  if have apt-get; then sec_install clamav clamav-freshclam || return 1; else sec_install clamav clamav-update || sec_install clamav clamav-freshclam || return 1; fi
  ls /var/lib/clamav/*.c[vl]d >/dev/null 2>&1 || freshclam --quiet
  ls /var/lib/clamav/*.c[vl]d >/dev/null 2>&1 || sec_fail "Nie udało się pobrać bazy wirusów ClamAV."
}

# Domyślna polityka USBGuard odcina klawiaturę i dyski, dlatego usługa rusza dopiero po ustawieniu "zezwalaj na wszystko, tylko zgłaszaj".
sec_on_usbguard() {
  sec_masked=0
  if ! sec_pkg_installed usbguard && have systemctl; then systemctl mask usbguard && sec_masked=1; fi
  sec_rc2=0; sec_install usbguard || sec_rc2=1
  if [ "$sec_rc2" = 0 ] && sec_ours usbguard; then
    sec_usb=/etc/usbguard/usbguard-daemon.conf
    for sec_key in ImplicitPolicyTarget PresentDevicePolicy PresentControllerPolicy InsertedDevicePolicy; do
      sed -i "s/^$sec_key=.*/$sec_key=allow/" "$sec_usb"
      grep -q "^$sec_key=allow" "$sec_usb" || echo "$sec_key=allow" >> "$sec_usb"
    done
    sed -i 's/^InsertedDevicePolicy=.*/InsertedDevicePolicy=apply-policy/' "$sec_usb"     # tu "allow" nie jest dozwolone; bez reguł działa ImplicitPolicyTarget=allow
    : > /etc/usbguard/rules.conf; chmod 600 /etc/usbguard/rules.conf
  fi
  [ "$sec_masked" = 0 ] || systemctl unmask usbguard
  [ "$sec_rc2" = 0 ] || return 1
  sec_service start usbguard
}
sec_off_usbguard() { if sec_ours usbguard; then sec_service stop usbguard; fi; }

sec_on_falco() { sec_install falco || sec_fail "Pakietu nie ma w repozytoriach hosta. Dodaj repozytorium producenta i spróbuj ponownie."; }
sec_on_osquery() { sec_install osquery || sec_fail "Pakietu nie ma w repozytoriach hosta. Dodaj repozytorium producenta i spróbuj ponownie."; }
sec_off_falco() { if sec_ours falco; then sec_service stop falco; fi; }
sec_off_osquery() { if sec_ours osquery; then sec_service stop osqueryd; fi; }

sec_reload() {   # sec_reload usługa - przeładowanie konfiguracji bez przerywania połączeń
  if have systemctl && [ -d /run/systemd/system ]; then systemctl reload "$1" || systemctl restart "$1"
  elif have service; then service "$1" reload || service "$1" restart; fi
}

# ---- WAF: mod_security z regułami OWASP CRS, tylko wykrywanie (DetectionOnly) ----
# Trafienia reguł idą do dziennika błędów serwera WWW; agent wysyła linie "ModSecurity" do portalu, a portal do rsysloga SIEM.
# Blokowania agent nie włącza nigdy (fałszywe alarmy CRS potrafią odciąć działającą aplikację) - to decyzja administratora.
sec_waf_apache_deb() {
  sec_install libapache2-mod-security2 modsecurity-crs || return 1
  if [ ! -f /etc/modsecurity/modsecurity.conf ]; then
    cp /etc/modsecurity/modsecurity.conf-recommended /etc/modsecurity/modsecurity.conf || return 1
    sed -i 's/^SecRuleEngine .*/SecRuleEngine DetectionOnly/' /etc/modsecurity/modsecurity.conf
  fi
  a2enmod -q security2 >/dev/null 2>&1 || a2enmod security2 >/dev/null 2>&1
  if ! apache2ctl configtest >/dev/null 2>&1; then
    sec_ours libapache2-mod-security2 && a2dismod -q security2 >/dev/null 2>&1
    sec_fail "Apache nie przyjął konfiguracji mod_security - moduł został wyłączony."; return 1
  fi
  sec_reload apache2
}
sec_waf_apache_rpm() {
  sec_install mod_security mod_security_crs || sec_install mod_security || return 1
  if sec_ours mod_security && [ -f /etc/httpd/conf.d/mod_security.conf ]; then
    sed -i 's/^\([[:space:]]*\)SecRuleEngine .*/\1SecRuleEngine DetectionOnly/' /etc/httpd/conf.d/mod_security.conf
  fi
  if ! httpd -t >/dev/null 2>&1; then sec_fail "Apache nie przyjął konfiguracji mod_security."; return 1; fi
  sec_reload httpd
}
sec_waf_nginx() {
  have apt-get || { sec_fail "Dla nginx na tej dystrybucji nie ma pakietu ModSecurity w repozytoriach."; return 1; }
  sec_install libnginx-mod-http-modsecurity modsecurity-crs || { sec_fail "Dla nginx na tej dystrybucji nie ma pakietu ModSecurity w repozytoriach."; return 1; }
  [ -f /etc/modsecurity/crs/crs-setup.conf ] && ls /usr/share/modsecurity-crs/rules/*.conf >/dev/null 2>&1 || { sec_fail "Nie znaleziono reguł OWASP CRS po instalacji."; return 1; }
  mkdir -p /etc/nginx/siemdb-modsecurity
  {
    echo '# SIEMDB: ModSecurity dla nginx - tylko wykrywanie. Blokowanie: SecRuleEngine On (decyzja administratora).'
    echo 'SecRuleEngine DetectionOnly'
    echo 'SecRequestBodyAccess On'
    echo 'SecRequestBodyLimit 13107200'
    echo 'SecRequestBodyNoFilesLimit 131072'
    echo 'SecAuditEngine RelevantOnly'
    echo 'SecAuditLogRelevantStatus "^(?:5|4(?!04))"'
    echo 'SecAuditLogParts ABIJDEFHZ'
    echo 'SecAuditLog /var/log/nginx/modsec_audit.log'
    echo 'Include /etc/modsecurity/crs/crs-setup.conf'
    echo 'Include /usr/share/modsecurity-crs/rules/*.conf'
  } > /etc/nginx/siemdb-modsecurity/main.conf
  # Trafienia ModSecurity (tryb wykrywania) nginx zapisuje na poziomie info - osobny plik, żeby dziennik błędów administratora
  # został jak był (pierwsza linia przywraca go dla http, bo error_log w bloku http zastępuje ten z głównego poziomu).
  printf 'modsecurity on;\nmodsecurity_rules_file /etc/nginx/siemdb-modsecurity/main.conf;\nerror_log /var/log/nginx/error.log;\nerror_log /var/log/nginx/modsecurity.log info;\n' > /etc/nginx/conf.d/siemdb-modsecurity.conf
  if ! nginx -t >/dev/null 2>&1; then
    rm -f /etc/nginx/conf.d/siemdb-modsecurity.conf
    sec_fail "nginx nie przyjął konfiguracji ModSecurity - zmiana została cofnięta."; return 1
  fi
  sec_reload nginx
}
sec_on_waf() {
  sec_found=0
  if [ -x /usr/sbin/apache2 ]; then sec_found=1; sec_waf_apache_deb || return 1
  elif [ -x /usr/sbin/httpd ]; then sec_found=1; sec_waf_apache_rpm || return 1; fi
  if have nginx; then sec_found=1; sec_waf_nginx || return 1; fi
  [ "$sec_found" = 1 ] || sec_fail "Na tym hoście nie ma serwera Apache ani nginx."
}
sec_off_waf() {
  if sec_ours libapache2-mod-security2; then a2dismod -q security2 >/dev/null 2>&1 && sec_reload apache2; fi
  if [ -f /etc/nginx/conf.d/siemdb-modsecurity.conf ]; then rm -f /etc/nginx/conf.d/siemdb-modsecurity.conf; nginx -t >/dev/null 2>&1 && sec_reload nginx; fi
}
sec_waf_logs() {   # dzienniki błędów serwerów WWW, w których mod_security zapisuje trafienia
  for sec_path in /var/log/apache2/error.log /var/log/httpd/error_log /var/log/nginx/modsecurity.log; do
    [ -r "$sec_path" ] && printf '%s\n' "$sec_path"
  done
}

# ---- Fail2ban: tylko zgłasza (akcja "dummy"), nie blokuje adresów ----
# Blokada mogłaby odciąć skaner portalu albo administratora; włącza ją administrator, zmieniając banaction w siemdb.local.
sec_f2b_conf() {   # sec_f2b_conf 1 = z jailami serwerów WWW
  sec_backend=auto
  if [ ! -r /var/log/auth.log ] && [ ! -r /var/log/secure ] && have journalctl; then sec_backend=systemd; fi
  {
    echo '# SIEMDB: Fail2ban tylko zgłasza (banaction = dummy) - żaden adres nie jest blokowany.'
    echo '[DEFAULT]'
    echo 'banaction = dummy'
    echo 'banaction_allports = dummy'
    echo ''
    echo '[sshd]'
    echo 'enabled = true'
    echo "backend = $sec_backend"
    if [ "$1" = 1 ]; then
      if [ -d /var/log/apache2 ] || [ -d /var/log/httpd ]; then
        for sec_jail in apache-auth apache-badbots apache-noscript apache-overflows; do printf '\n[%s]\nenabled = true\n' "$sec_jail"; done
      fi
      if [ -d /var/log/nginx ]; then
        for sec_jail in nginx-http-auth nginx-botsearch; do printf '\n[%s]\nenabled = true\n' "$sec_jail"; done
      fi
    fi
  } > /etc/fail2ban/jail.d/siemdb.local
}
sec_on_fail2ban() {
  sec_install fail2ban || return 1
  sec_ours fail2ban || return 0          # Fail2ban administratora: tylko odczyt jego dziennika
  if [ ! -r /var/log/auth.log ] && [ ! -r /var/log/secure ] && have apt-get; then sec_install python3-systemd || true; fi
  mkdir -p /etc/fail2ban/jail.d
  sec_f2b_conf 1
  sec_service start fail2ban; sleep 3
  fail2ban-client ping >/dev/null 2>&1 && return 0
  sec_f2b_conf 0                         # któryś jail serwera WWW nie znalazł dziennika - zostaje sam SSH
  sec_service start fail2ban; sleep 3
  fail2ban-client ping >/dev/null 2>&1 || sec_fail "Fail2ban nie wystartował - szczegóły w /var/log/fail2ban.log na hoście."
}
# Zatrzymuje cały Fail2ban (doinstalowany przez agenta): bez pliku SIEMDB domyślny jail sshd dystrybucji blokowałby adresy naprawdę.
sec_off_fail2ban() {
  sec_ours fail2ban || return 0
  rm -f /etc/fail2ban/jail.d/siemdb.local
  fail2ban-client stop >/dev/null 2>&1
  sec_service stop fail2ban >/dev/null 2>&1
  return 0
}

# ---- okresowe sprawdzenia (w tle, z niskim priorytetem); wynik czeka w out/ na wysłanie ----

sec_scap_content() {   # plik profilu dla tej dystrybucji: debian12, ubuntu2204, rhel9...
  sec_os="$(. /etc/os-release; printf '%s' "$ID")"; sec_ver="$(. /etc/os-release; printf '%s' "${VERSION_ID:-}")"
  if [ "$sec_os" = "ubuntu" ]; then sec_ver="$(printf '%s' "$sec_ver" | sed 's/\.//')"; else sec_ver="${sec_ver%%.*}"; fi
  ls "/usr/share/xml/scap/ssg/content/ssg-$sec_os$sec_ver-ds.xml" 2>/dev/null
}

sec_job_aide() {
  [ -f "$SEC_DIR/aide.conf" ] || sec_aide_conf
  sec_pkgdb=/var/lib/dpkg/status
  [ -f "$sec_pkgdb" ] || sec_pkgdb="$(ls -t /var/lib/rpm/rpmdb.sqlite /var/lib/rpm/Packages /usr/lib/sysimage/rpm/rpmdb.sqlite 2>/dev/null | head -1)"
  if [ ! -f "$SEC_DIR/aide.db" ]; then
    nice -n 19 aide --config="$SEC_DIR/aide.conf" --init >/dev/null 2>"$SEC_DIR/aide.err"
    [ -s "$SEC_DIR/aide.db.new" ] || return 1
    mv "$SEC_DIR/aide.db.new" "$SEC_DIR/aide.db"
    printf 'result\taide\tBaza gotowa, plików: %s\n' "$(grep -c '^/' "$SEC_DIR/aide.db")" > "$SEC_DIR/out/aide"
    return 0
  fi
  nice -n 19 aide --config="$SEC_DIR/aide.conf" --update > "$SEC_DIR/aide.txt" 2>"$SEC_DIR/aide.err"
  [ -s "$SEC_DIR/aide.db.new" ] || return 1
  sed '/^Detailed information/,$d' "$SEC_DIR/aide.txt" | grep -E '^[fdlbcpsD][^:]*: /' | head -2000 > "$SEC_DIR/aide.lst"
  {
    printf 'result\taide\tZmienionych plików: %s\n' "$(awk 'END {print NR}' "$SEC_DIR/aide.lst")"
    [ -n "$sec_pkgdb" ] && [ -n "$(find "$sec_pkgdb" -newer "$SEC_DIR/aide.db" 2>/dev/null)" ] && printf 'log\taide\t#updated\n'
    awk '{print "log\taide\t" $0}' "$SEC_DIR/aide.lst"
  } > "$SEC_DIR/out/aide"
  mv "$SEC_DIR/aide.db.new" "$SEC_DIR/aide.db"
}

sec_job_lynis() {
  nice -n 19 lynis audit system --cronjob --report-file "$SEC_DIR/lynis.dat" --logfile "$SEC_DIR/lynis.log" >/dev/null 2>&1
  [ -s "$SEC_DIR/lynis.dat" ] || return 1
  {
    printf 'result\tlynis\tWynik %s/100, ostrzeżeń: %s, sugestii: %s\n' "$(sed -n 's/^hardening_index=//p' "$SEC_DIR/lynis.dat" | tail -1)" "$(grep -c '^warning\[\]=' "$SEC_DIR/lynis.dat")" "$(grep -c '^suggestion\[\]=' "$SEC_DIR/lynis.dat")"
    sed -n 's/^warning\[\]=//p' "$SEC_DIR/lynis.dat" | awk '{print "log\tlynis\t" $0}'
  } > "$SEC_DIR/out/lynis"
}

sec_job_openscap() {
  sec_ds="$(sec_scap_content)"; [ -n "$sec_ds" ] || return 1
  sec_profile="$(oscap info --profiles "$sec_ds" 2>/dev/null | cut -d: -f1 | grep -E 'profile_(standard|cis_level1_server|cis|ospp|anssi_np_nt28_average)$' | sort -r | head -1)"
  [ -n "$sec_profile" ] || return 1
  nice -n 19 oscap xccdf eval --profile "$sec_profile" "$sec_ds" > "$SEC_DIR/scap.txt" 2>/dev/null
  grep -q '^Result' "$SEC_DIR/scap.txt" || return 1
  {
    printf 'result\topenscap\t%s: spełnione %s, niespełnione %s\n' "${sec_profile##*profile_}" "$(grep -c '^Result.*pass$' "$SEC_DIR/scap.txt")" "$(grep -c '^Result.*fail$' "$SEC_DIR/scap.txt")"
    awk -F'\t' '/^Title/ {t=$NF} /^Result/ && $NF=="fail" {print "log\topenscap\t" t}' "$SEC_DIR/scap.txt" | head -500
  } > "$SEC_DIR/out/openscap"
}

sec_job_clamav() {
  set --
  for sec_path in /home /root /tmp /var/tmp /var/www /srv /opt; do [ -d "$sec_path" ] && set -- "$@" "$sec_path"; done
  nice -n 19 clamscan -r -i --no-summary --cross-fs=no --max-filesize=50M --max-scansize=100M "$@" > "$SEC_DIR/clam.txt" 2>"$SEC_DIR/clam.err"
  sec_rc2=$?
  [ "$sec_rc2" -le 1 ] || [ -s "$SEC_DIR/clam.txt" ] || return 1
  {
    printf 'result\tclamav\tZłośliwych plików: %s\n' "$(grep -c ' FOUND$' "$SEC_DIR/clam.txt")"
    grep ' FOUND$' "$SEC_DIR/clam.txt" | head -500 | awk '{print "log\tclamav\t" $0}'
  } > "$SEC_DIR/out/clamav"
}

# Pracownik w tle: wykonuje zmiany zlecone w portalu, potem sprawdzenia, na które przyszła pora. Jeden naraz.
sec_worker() {
  sec_lock worker || return 0
  for sec_tool in $SEC_TOOLS; do
    [ -f "$SEC_DIR/$sec_tool.want" ] || continue
    sec_want="$(cat "$SEC_DIR/$sec_tool.want")"
    [ "$sec_want" != "$(cat "$SEC_DIR/$sec_tool.done" 2>/dev/null)" ] || continue
    : > "$SEC_DIR/$sec_tool.detail"
    sec_rc=0
    case "$sec_want" in
      on:*)
        echo working > "$SEC_DIR/$sec_tool.state"
        if type "sec_on_$sec_tool" >/dev/null 2>&1; then "sec_on_$sec_tool" > "$SEC_DIR/$sec_tool.log" 2>&1 || sec_rc=$?; fi
        case "$sec_rc" in
          0) echo ok > "$SEC_DIR/$sec_tool.state" ;;
          2) echo restart > "$SEC_DIR/$sec_tool.state" ;;
          *) echo failed > "$SEC_DIR/$sec_tool.state"
             [ -s "$SEC_DIR/$sec_tool.detail" ] || tail -n 3 "$SEC_DIR/$sec_tool.log" | awk '{printf "%s ", $0}' | cut -c1-400 > "$SEC_DIR/$sec_tool.detail" ;;
        esac
        touch -d '2000-01-01' "$SEC_DIR/$sec_tool.last" ;;
      off:*)
        if type "sec_off_$sec_tool" >/dev/null 2>&1; then "sec_off_$sec_tool" > "$SEC_DIR/$sec_tool.log" 2>&1; fi
        echo off > "$SEC_DIR/$sec_tool.state" ;;
    esac
    printf '%s' "$sec_want" > "$SEC_DIR/$sec_tool.done"
  done
  for sec_job in aide:1 clamav:1 lynis:7 openscap:7; do
    sec_tool="${sec_job%:*}"
    [ "$(cat "$SEC_DIR/$sec_tool.state" 2>/dev/null)" = "ok" ] || continue
    if [ -f "$SEC_DIR/$sec_tool.last" ] && [ -z "$(find "$SEC_DIR/$sec_tool.last" -mmin +$(( ${sec_job#*:} * 1440 - 10 )) 2>/dev/null)" ]; then continue; fi
    touch "$SEC_DIR/$sec_tool.last"
    if "sec_job_$sec_tool"; then : > "$SEC_DIR/$sec_tool.detail"; else printf 'Ostatnie sprawdzenie nie powiodło się.' > "$SEC_DIR/$sec_tool.detail"; fi
  done
  sec_unlock worker
}

# Blokada to plik z numerem procesu; po procesie, którego już nie ma, jest przejmowana.
sec_lock() {
  sec_pid="$(sh -c 'echo $PPID')"
  if ! ( set -C; echo "$sec_pid" > "$SEC_DIR/$1.lock" ) 2>/dev/null; then
    sec_old="$(cat "$SEC_DIR/$1.lock" 2>/dev/null)"
    [ -n "$sec_old" ] && kill -0 "$sec_old" 2>/dev/null && return 1     # pusty plik = wolne (busybox: kill -0 "" się udaje)
    echo "$sec_pid" > "$SEC_DIR/$1.lock"
  fi
}
sec_unlock() { : > "$SEC_DIR/$1.lock"; }

# ---- logi: tylko to, co doszło od ostatniej udanej wysyłki ----

sec_tail() {   # sec_tail narzędzie plik [filtr grep -E]
  [ -r "$2" ] || return 0
  sec_pos="$SEC_DIR/pos/$1-$(printf '%s' "$2" | sed 's/[^A-Za-z0-9]/_/g')"
  sec_inode="$(stat -c %i "$2")"; sec_size="$(stat -c %s "$2")"
  if [ ! -f "$sec_pos" ]; then printf '%s %s\n' "$sec_inode" "$sec_size" > "$sec_pos.new"; return 0; fi     # pierwszy raz: bez historii
  read -r sec_old_inode sec_off < "$sec_pos"
  if [ "$sec_old_inode" != "$sec_inode" ]; then
    for sec_rot in "$2.1" "$2-$(date +%Y%m%d)"; do       # plik po rotacji: dokończ stary
      [ -f "$sec_rot" ] && [ "$(stat -c %i "$sec_rot")" = "$sec_old_inode" ] && tail -c +$((sec_off + 1)) "$sec_rot" | tail -c "$SEC_SCAN" | grep -aE "${3:-.}" | sec_own_mark "$1" | sec_newest | awk -v t="$1" '{print "log\t" t "\t" $0}'
    done
    sec_off=0
  fi
  [ "$sec_size" -ge "$sec_off" ] || sec_off=0
  # Limit wysyłki liczy się po filtrze. Liczony przed nim (jak dawniej) przy ruchliwym pliku dawał rosnącą zaległość:
  # eve.json Suricaty przyrasta szybciej niż jedna porcja, a alertów jest w nim niewiele.
  sec_take=$((sec_size - sec_off)); sec_cut=0
  if [ -n "${3:-}" ]; then
    if [ "$sec_take" -gt "$SEC_SCAN" ]; then sec_off=$((sec_size - SEC_SCAN)); sec_take="$SEC_SCAN"; sec_cut=1; fi     # ogromna zaległość: tylko najnowsze
  else
    if [ "$sec_take" -gt 20000000 ]; then sec_off=$((sec_size - SEC_CHUNK)); sec_take="$SEC_CHUNK"; sec_cut=1; fi
    [ "$sec_take" -le "$SEC_CHUNK" ] || sec_take="$SEC_CHUNK"
  fi
  # Niedokończona ostatnia linia poczeka do następnego razu.
  if [ "$sec_take" -gt 0 ] && [ -n "$(tail -c +$((sec_off + sec_take)) "$2" | head -c 1)" ]; then
    sec_from=$((sec_off + sec_take - 262144)); [ "$sec_from" -ge "$sec_off" ] || sec_from="$sec_off"
    sec_part="$(tail -c +$((sec_from + 1)) "$2" | head -c $((sec_off + sec_take - sec_from)) | tail -n 1 | wc -c | tr -d ' ')"
    sec_take=$((sec_take - sec_part))
  fi
  printf '%s %s\n' "$sec_inode" "$((sec_off + sec_take))" > "$sec_pos.new"
  [ "$sec_take" -gt 0 ] || return 0
  tail -c +$((sec_off + 1)) "$2" | head -c "$sec_take" | { if [ "$sec_cut" = 1 ]; then sed 1d; else cat; fi; } | grep -aE "${3:-.}" | sec_own_mark "$1" | sec_newest | awk -v t="$1" '{print "log\t" t "\t" $0}'
}

# Skan SIEMDB uruchamia polecenia (id, uname, chmod, lynis...), a auditd je zapisuje. Sesja, w której działa agent, trafia
# na listę, a wpisy z niej dostają na końcu siemdb_own=1. Nic nie znika: portal pomija tylko drobne alarmy z takich wpisów.
sec_own_session() {
  sec_ses="$(cat /proc/self/sessionid 2>/dev/null || true)"
  case "$sec_ses" in ''|4294967295|*[!0-9]*) return 0 ;; esac
  sec_boot="$(cat /proc/sys/kernel/random/boot_id 2>/dev/null || true)"
  # Numery sesji zaczynają się od nowa po restarcie systemu, więc lista z poprzedniego uruchomienia jest nieważna.
  if [ "$(head -n 1 "$SEC_DIR/sessions" 2>/dev/null || true)" != "boot $sec_boot" ]; then printf 'boot %s\n' "$sec_boot" > "$SEC_DIR/sessions"; fi
  { printf 'boot %s\n' "$sec_boot"; { sed 1d "$SEC_DIR/sessions" | { grep -vx "$sec_ses" || true; }; echo "$sec_ses"; } | tail -n 300; } > "$SEC_DIR/sessions.new" && mv -f "$SEC_DIR/sessions.new" "$SEC_DIR/sessions"
}

sec_own_mark() {   # sec_own_mark narzędzie - tylko dziennik auditd
  if [ "$1" != auditd ] || [ ! -r "$SEC_DIR/sessions" ]; then cat; return 0; fi
  awk -v list="$SEC_DIR/sessions" '
    BEGIN { while ((getline line < list) > 0) own[line] = 1 }
    {
      pid = match($0, / pid=[0-9]+/) ? substr($0, RSTART + 5, RLENGTH - 5) : ""
      if (index($0, "type=SYSCALL ")) {
        if (match($0, / ses=[0-9]+/) && (substr($0, RSTART + 5, RLENGTH - 5) in own)) { if (pid != "") pids[pid] = 1; print $0 " siemdb_own=1"; next }
        delete pids[pid]
      } else if (index($0, "type=AVC ") && pid != "" && (pid in pids)) { print $0 " siemdb_own=1"; next }
      print
    }'
}

sec_newest() {   # najnowsze linie z wejścia, razem najwyżej SEC_CHUNK bajtów; urwana pierwsza linia odpada
  tail -c $((SEC_CHUNK + 1)) > "$SEC_DIR/chunk"
  if [ "$(stat -c %s "$SEC_DIR/chunk")" -gt "$SEC_CHUNK" ]; then sed 1d "$SEC_DIR/chunk"; else cat "$SEC_DIR/chunk"; fi
}

sec_journal() {   # sec_journal narzędzie filtr argumenty journalctl...
  sec_name="$1"; sec_filter="$2"; shift 2
  sec_cur="$SEC_DIR/pos/journal-$sec_name"
  if [ ! -s "$sec_cur" ]; then
    journalctl -n 1 --show-cursor 2>/dev/null | sed -n 's/^-- cursor: //p' > "$sec_cur.new"; return 0
  fi
  journalctl --no-pager -o short-iso --show-cursor --after-cursor="$(cat "$sec_cur")" "$@" > "$SEC_DIR/chunk" 2>/dev/null
  sec_next="$(sed -n 's/^-- cursor: //p' "$SEC_DIR/chunk" | tail -1)"
  if [ -n "$sec_next" ]; then printf '%s' "$sec_next" > "$sec_cur.new"; fi
  grep -v '^-- ' "$SEC_DIR/chunk" | grep -aE "$sec_filter" | tail -n 5000 | awk -v t="$sec_name" '{print "log\t" t "\t" $0}'
}

sec_active() { case "$(cat "$SEC_DIR/$1.want" 2>/dev/null)" in off:*) return 1 ;; esac; return 0; }

sec_logs() {
  sec_own_session
  sec_auth='sshd|sudo|useradd|userdel|usermod|groupadd|passwd'
  if sec_active auth; then
    if [ -r /var/log/auth.log ]; then sec_tail auth /var/log/auth.log "$sec_auth"
    elif [ -r /var/log/secure ]; then sec_tail auth /var/log/secure "$sec_auth"
    elif have journalctl; then sec_journal auth "$sec_auth" -t sshd -t sshd-session -t sudo -t useradd -t userdel -t usermod -t groupadd -t passwd
    fi
  fi
  if sec_active auditd; then sec_tail auditd /var/log/audit/audit.log 'type=(SYSCALL|EXECVE|PATH|CWD|AVC|USER_AVC|ADD_USER|DEL_USER|ADD_GROUP|DEL_GROUP|USER_CHAUTHTOK|GRP_MGMT|USER_MGMT|ANOM_)'; fi
  if sec_active mac && [ ! -r /var/log/audit/audit.log ] && have journalctl; then sec_journal mac 'apparmor="(DENIED|ALLOWED)"|avc: +denied' -k; fi
  if sec_active suricata; then sec_tail suricata /var/log/suricata/eve.json '"event_type": ?"alert"'; fi
  if sec_active falco; then
    if [ -r /var/log/falco.log ]; then sec_tail falco /var/log/falco.log; elif have falco && have journalctl; then sec_journal falco 'Emergency|Alert|Critical|Error|Warning' -t falco; fi
  fi
  if sec_active osquery; then sec_tail osquery /var/log/osquery/osqueryd.results.log; fi
  if sec_active wazuh; then sec_tail wazuh /var/ossec/logs/alerts/alerts.json; fi
  if sec_active waf; then for sec_path in $(sec_waf_logs); do sec_tail waf "$sec_path" 'ModSecurity'; done; fi
  if sec_active fail2ban && have fail2ban-client; then
    if [ -r /var/log/fail2ban.log ]; then sec_tail fail2ban /var/log/fail2ban.log '\] (Ban|Unban) '; elif have journalctl; then sec_journal fail2ban '\] (Ban|Unban) ' -u fail2ban; fi
  fi
  if sec_active usbguard && have usbguard; then
    usbguard list-devices 2>/dev/null | sed -n 's/^[0-9]*: [a-z]* //p' | sort -u > "$SEC_DIR/usb.now"
    if [ -f "$SEC_DIR/usb" ]; then awk 'NR == FNR {seen[$0] = 1; next} !($0 in seen) {print "log\tusbguard\t" $0}' "$SEC_DIR/usb" "$SEC_DIR/usb.now"; fi
  fi
}

# Logi kontenerów wskazanych w portalu: tylko linie nowsze niż zapamiętany znacznik czasu (pierwszy raz - od teraz).
sec_containers() {
  [ -s "$SEC_DIR/containers" ] && have docker || return 0
  for sec_ct in $(cat "$SEC_DIR/containers"); do
    case "$sec_ct" in ''|*[!A-Za-z0-9_.-]*) continue ;; esac
    sec_cpos="$SEC_DIR/pos/ct-$sec_ct"
    if [ ! -s "$sec_cpos" ]; then date -u +%Y-%m-%dT%H:%M:%S.000000000Z > "$sec_cpos.new"; continue; fi
    sec_last="$(cat "$sec_cpos")"
    docker logs --timestamps --since "$sec_last" "$sec_ct" 2>&1 | awk -v l="$sec_last" '$1 > l' | tail -n 3000 > "$SEC_DIR/ctchunk"
    if [ -s "$SEC_DIR/ctchunk" ]; then
      tail -n 1 "$SEC_DIR/ctchunk" | awk '{print $1}' > "$sec_cpos.new"
      cut -c1-4000 "$SEC_DIR/ctchunk" | awk -v t="$sec_ct" '{print "ctlog\t" t "\t" $0}'
    fi
  done
  : > "$SEC_DIR/ctchunk"
}

sec_tool_line() {   # narzędzie zainstalowane(0/1) wersja działa(0/1/puste)
  printf 'tool\t%s\t%s\t%s\t%s\t%s\t%s\n' "$1" "$2" "$(printf '%s' "$3" | head -1 | cut -c1-80)" "$4" "$(cat "$SEC_DIR/$1.state" 2>/dev/null)" "$(cat "$SEC_DIR/$1.detail" 2>/dev/null | tr '\t\n' '  ')"
}

sec_status() {
  sec_tool_line auth 1 "" 1
  if have auditctl; then sec_tool_line auditd 1 "$(auditctl -v 2>/dev/null | awk '{print $NF}')" "$(sec_running '(^|/)auditd')"; else sec_tool_line auditd 0 "" ""; fi
  if have aide; then sec_tool_line aide 1 "$(aide --version 2>&1 | grep -oE '[0-9]+\.[0-9.]+' | head -1)" ""; else sec_tool_line aide 0 "" ""; fi
  if have lynis; then sec_tool_line lynis 1 "$(lynis show version 2>/dev/null)" ""; else sec_tool_line lynis 0 "" ""; fi
  if have oscap; then sec_tool_line openscap 1 "$(oscap --version 2>/dev/null | grep -oE '[0-9]+\.[0-9.]+' | head -1)" ""; else sec_tool_line openscap 0 "" ""; fi
  if have getenforce && [ -f /etc/selinux/config ]; then
    sec_mode="$(getenforce 2>/dev/null)"
    if [ "$sec_mode" = "Disabled" ]; then sec_tool_line mac 0 "SELinux: $sec_mode" 0
    else
      [ "$(cat "$SEC_DIR/mac.state" 2>/dev/null)" = "restart" ] && echo ok > "$SEC_DIR/mac.state"
      sec_tool_line mac 1 "SELinux: $sec_mode" 1
    fi
  elif [ -d /sys/kernel/security/apparmor ] && have aa-status; then sec_tool_line mac 1 "AppArmor" 1
  else sec_tool_line mac 0 "" ""; fi
  if have suricata; then sec_tool_line suricata 1 "$(suricata -V 2>/dev/null | grep -oE '[0-9]+\.[0-9.]+' | head -1)" "$(sec_running '[Ss]uricata.*-c')"; else sec_tool_line suricata 0 "" ""; fi
  if have clamscan; then sec_tool_line clamav 1 "$(clamscan --version 2>/dev/null | cut -d/ -f1)" ""; else sec_tool_line clamav 0 "" ""; fi
  if have usbguard; then sec_tool_line usbguard 1 "$(usbguard --version 2>/dev/null | awk '{print $2; exit}')" "$(sec_running usbguard-daemon)"; else sec_tool_line usbguard 0 "" ""; fi
  if have falco; then sec_tool_line falco 1 "$(falco --version 2>/dev/null | grep -oE '[0-9]+\.[0-9.]+' | head -1)" "$(sec_running '(^|/)falco')"; else sec_tool_line falco 0 "" ""; fi
  if have osqueryd || have osqueryi; then sec_tool_line osquery 1 "$(osqueryi --version 2>/dev/null | awk '{print $NF}')" "$(sec_running osqueryd)"; else sec_tool_line osquery 0 "" ""; fi
  if [ -d /var/ossec/bin ]; then sec_tool_line wazuh 1 "" "$(sec_running /var/ossec/bin)"; else sec_tool_line wazuh 0 "" ""; fi
  # WAF: w polu wersji serwer WWW i tryb reguł; portal na tej podstawie podpowiada WAF hostom z Apache albo nginx.
  sec_ws=""; sec_wm=0
  if [ -x /usr/sbin/apache2 ]; then sec_ws="Apache"; apache2ctl -M 2>/dev/null | grep -q security2 && sec_wm=1
  elif [ -x /usr/sbin/httpd ]; then sec_ws="Apache"; httpd -M 2>/dev/null | grep -q security2 && sec_wm=1; fi
  if have nginx; then sec_ws="${sec_ws:+$sec_ws, }nginx"; [ -f /etc/nginx/conf.d/siemdb-modsecurity.conf ] || nginx -T 2>/dev/null | grep -qE '^[[:space:]]*modsecurity[[:space:]]+on' && sec_wm=1; fi
  sec_wmode="$(grep -hE '^[[:space:]]*SecRuleEngine' /etc/modsecurity/modsecurity.conf /etc/httpd/conf.d/mod_security.conf /etc/nginx/siemdb-modsecurity/main.conf 2>/dev/null | awk '{print $2; exit}')"
  if [ -z "$sec_ws" ]; then sec_tool_line waf 0 "" ""
  elif [ "$sec_wm" = 1 ]; then sec_tool_line waf 1 "$sec_ws${sec_wmode:+ · $sec_wmode}" "$(sec_running '(apache2|httpd|nginx)')"
  else sec_tool_line waf 0 "$sec_ws" ""; fi
  if have fail2ban-client; then sec_tool_line fail2ban 1 "$(fail2ban-client --version 2>/dev/null | grep -oE '[0-9]+\.[0-9.]+' | head -1)" "$(sec_running fail2ban-server)"; else sec_tool_line fail2ban 0 "" ""; fi
}

sec_send() {
  sec_url="${SYS_MON_URL}?security=1"
  if have curl; then
    curl -k -sS --connect-timeout 10 --max-time 60 -X POST "$sec_url" -H 'Content-Type: text/plain; charset=UTF-8' -H "Authorization: Bearer ${SYS_MON_TOKEN}" --data-binary "@$1"
  else
    wget --no-check-certificate -q -T 60 -O - --header='Content-Type: text/plain; charset=UTF-8' --header="Authorization: Bearer ${SYS_MON_TOKEN}" --post-file="$1" "$sec_url"
  fi
}

# Stan narzędzi zmienia się rzadko, a jego zebranie kosztuje (apache2ctl -M, nginx -T, wersje programów): przy wysyłce
# co minutę jest odświeżany co 5 minut oraz od razu po każdej zmianie stanu albo zlecenia.
sec_status_cached() {
  sec_cache="$SEC_DIR/status"
  if [ -s "$sec_cache" ] && [ -n "$(find "$sec_cache" -mmin -5 2>/dev/null)" ] \
     && [ -z "$(find "$SEC_DIR" -maxdepth 1 \( -name '*.state' -o -name '*.detail' -o -name '*.want' \) -newer "$sec_cache" 2>/dev/null | head -n 1)" ]; then
    cat "$sec_cache"; return 0
  fi
  sec_status > "$sec_cache.new"; mv "$sec_cache.new" "$sec_cache"; cat "$sec_cache"
}

sec_body() {   # raport dla portalu: stan narzędzi, nowe linie logów i wyniki sprawdzeń
  for sec_pos in /var/lib/siemdb-agent/pos/*.new; do [ -f "$sec_pos" ] && : > "$sec_pos"; done     # resztki po nieudanej wysyłce
  : > "$SEC_DIR/sent"
  {
    printf 'uid\t%s\nhost\t%s\nip\t%s\n' "$agent_uid" "$hostname_value" "$primary_ip"
    sec_status_cached
    if [ "$(cat "$SEC_DIR/collect" 2>/dev/null)" = "1" ]; then sec_logs; sec_containers; fi
    for sec_name in $SEC_TOOLS; do
      if [ -s "$SEC_DIR/out/$sec_name" ]; then cat "$SEC_DIR/out/$sec_name"; echo "$sec_name" >> "$SEC_DIR/sent"; fi
    done
  } > "$SEC_DIR/body"
}

sec_commit() {   # portal ma już te linie: przesuwamy znaczniki i czyścimy wysłane wyniki
  for sec_pos in /var/lib/siemdb-agent/pos/*.new; do [ -s "$sec_pos" ] && mv "$sec_pos" "${sec_pos%.new}"; done
  if [ -s "$SEC_DIR/usb.now" ]; then mv "$SEC_DIR/usb.now" "$SEC_DIR/usb"; fi
  while read -r sec_name; do : > "$SEC_DIR/out/$sec_name"; done < "$SEC_DIR/sent"
}

sec_wants() {   # sec_wants "auditd=on:3 lynis=off:1 ..." - zapamiętuje zlecenia z portalu (tylko nazwy z SEC_TOOLS)
  sec_list="$(printf '%s' "$1" | tr ' ' '\n')"
  for sec_tool in $SEC_TOOLS; do
    sec_want="$(printf '%s\n' "$sec_list" | sed -n "s/^$sec_tool=\(o[nf]*:[0-9]*\)\$/\1/p" | head -1)"
    if [ -n "$sec_want" ]; then printf '%s' "$sec_want" > "$SEC_DIR/$sec_tool.want"; fi
  done
}

sec_main() {
  umask 077
  mkdir -p /var/lib/siemdb-agent/pos /var/lib/siemdb-agent/out
  sec_lock main || exit 0
  sec_body
  sec_reply="$(sec_send "$SEC_DIR/body" 2>&1)"
  : > "$SEC_DIR/body"
  case "$sec_reply" in
    '{"ok":true'*) ;;
    *unknown_host*) sec_unlock main; printf 'Portal nie zna jeszcze tego hosta. Uruchom najpierw zwykły skan: sh %s\n' "$0" >&2; exit 1 ;;
    *) sec_unlock main; printf '%s\n' "$sec_reply" | cut -c1-300 >&2; exit 1 ;;
  esac
  # Dopiero teraz portal na pewno ma te linie.
  sec_commit
  printf '%s' "$sec_reply" | sed -n 's/.*"collect":\([01]\).*/\1/p' > "$SEC_DIR/collect"
  sec_wants "$(printf '%s' "$sec_reply" | sed -n 's/.*"tools":"\([a-z0-9=: ]*\)".*/\1/p')"
  printf '%s' "$sec_reply" | sed -n 's/.*"containers":"\([A-Za-z0-9_. -]*\)".*/\1/p' > "$SEC_DIR/containers"
  sec_unlock main
  # Instalacja i skany trwają, więc idą w tle; ich wynik pojedzie przy następnym połączeniu.
  ( sec_worker ) </dev/null >/dev/null 2>&1 &
  printf 'SIEMDB: wysłano.\n'
}

# Skan przez SSH przynosi aktualny skrypt z portalu. Gdy na hoście jest też tryb z crona (--security-install), jego kopia
# i rytm nadążają za portalem; bez tego zostawałyby takie, jak w dniu instalacji.
sec_refresh() {
  [ -f /etc/cron.d/siemdb-security ] && [ -f "$SEC_SCRIPT" ] || return 0
  sec_self="$(agent_path)"
  [ -f "$sec_self" ] && [ "$sec_self" != "$SEC_SCRIPT" ] && have cmp || return 0
  if ! cmp -s "$sec_self" "$SEC_SCRIPT"; then
    cp "$sec_self" "$SEC_SCRIPT.new" && chmod 755 "$SEC_SCRIPT.new" && mv "$SEC_SCRIPT.new" "$SEC_SCRIPT"
  fi
  if grep -q '^\*/5 \* \* \* \* root /bin/sh ' /etc/cron.d/siemdb-security; then
    sed -i 's|^\*/5 \* \* \* \* root /bin/sh |* * * * * root /bin/sh |; s|co 5 minut|co minutę|' /etc/cron.d/siemdb-security
  fi
  return 0
}

# Skan przez SSH (portal albo agent relay): zlecenia przychodzą w SYS_MON_SEC_WANT, raport idzie na wyjście między
# znacznikami i zabiera go skaner. Instalacja zostaje w tle po zamknięciu połączenia; jej wynik pojedzie przy następnym skanie.
sec_ssh() {
  umask 077
  mkdir -p /var/lib/siemdb-agent/pos /var/lib/siemdb-agent/out
  sec_lock main || { echo "SIEMDB: inny proces agenta bezpieczeństwa właśnie działa." >&2; exit 4; }
  sec_refresh
  sec_wants "${SYS_MON_SEC_WANT:-}"
  case "${SYS_MON_SEC_COLLECT:-}" in 0|1) printf '%s' "$SYS_MON_SEC_COLLECT" > "$SEC_DIR/collect" ;; esac
  printf '%s' "${SYS_MON_SEC_CONTAINERS:-}" | tr -cd 'A-Za-z0-9_. -' > "$SEC_DIR/containers"
  sec_body
  printf '%s\n' '----SIEMDB-SECURITY----'
  cat "$SEC_DIR/body"
  printf '%s\n' '----SIEMDB-SECURITY-END----'
  : > "$SEC_DIR/body"
  sec_commit
  sec_unlock main
  ( trap '' HUP; sec_worker ) </dev/null >/dev/null 2>&1 &
}

agent_path() { case "$0" in /*) printf '%s' "$0" ;; *) printf '%s/%s' "$(pwd)" "$0" ;; esac; }

sec_install_cron() {
  for sec_value in "$SYS_MON_URL" "$SYS_MON_TOKEN"; do
    case "$sec_value" in *[!A-Za-z0-9:/._-]*) echo "Niedozwolony znak w SYS_MON_URL albo SYS_MON_TOKEN." >&2; exit 1 ;; esac
  done
  ( umask 077; printf 'SYS_MON_URL="%s"\nSYS_MON_TOKEN="%s"\n' "$SYS_MON_URL" "$SYS_MON_TOKEN" > "$SEC_CONF" )
  chmod 600 "$SEC_CONF"
  mkdir -p /usr/local/lib/siemdb /etc/cron.d
  [ "$(agent_path)" = "$SEC_SCRIPT" ] || cp "$(agent_path)" "$SEC_SCRIPT"
  chmod 755 "$SEC_SCRIPT"
  printf '# SIEMDB: dane o bezpieczeństwie hosta co minutę\nPATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n* * * * * root /bin/sh %s --security >/dev/null 2>&1\n' "$SEC_SCRIPT" > /etc/cron.d/siemdb-security
  chmod 644 /etc/cron.d/siemdb-security
  echo "Dodano /etc/cron.d/siemdb-security (co minutę)."
  if ! pgrep -x cron >/dev/null 2>&1 && ! pgrep -x crond >/dev/null 2>&1; then echo "Uwaga: na tym hoście nie działa cron." >&2; fi
}

case "${1:-}" in
  --security|--security-install|--security-ssh)
    set +e
    if have esxcli || [ "$(uname -s)" != "Linux" ]; then echo "Tryb --security działa tylko na Linuksie." >&2; exit 1; fi
    if [ "$(id -u)" != "0" ]; then echo "Tryb --security wymaga uprawnień root." >&2; exit 3; fi
    if [ "$1" = "--security-ssh" ]; then sec_ssh; exit 0; fi
    if [ "$1" = "--security-install" ]; then sec_install_cron; fi
    sec_main
    exit 0
    ;;
esac

# ==================== Jeden przebieg naraz i rytm z portalu (agent z crona) ====================
# Na hoście działa najwyżej jeden przebieg agenta; uruchomiony z crona najpierw pyta portal, czy już jego kolej
# (Ustawienia → Skanowanie urządzeń → Agenty na hostach). Bez odpowiedzi portalu (starszy portal, brak sieci) działa jak dotąd.
if [ "${SYS_MON_OUTPUT:-}" != "stdout" ]; then
  run_lock="${SYS_MON_OUT_DIR}/run.lock"
  if ! mkdir "$run_lock" 2>/dev/null; then
    old_pid="$(cat "$run_lock/pid" 2>/dev/null || true)"
    if [ -n "$old_pid" ] && kill -0 "$old_pid" 2>/dev/null; then
      printf 'SIEMDB: poprzedni przebieg agenta (PID %s) jeszcze trwa - pomijam ten.\n' "$old_pid" >&2
      exit 0
    fi
    rm -rf "$run_lock"
    mkdir "$run_lock" 2>/dev/null || true
  fi
  printf '%s\n' "$$" > "$run_lock/pid" 2>/dev/null || true
  trap 'rm -rf "$run_lock"' EXIT
  trap 'exit 130' INT TERM
  if [ "${SYS_MON_NONINTERACTIVE:-}" = "1" ] && [ "${SYS_MON_FORCE:-}" != "1" ]; then
    due_q="due=$(printf '%s' "$agent_uid" | sed 's/[^A-Za-z0-9._:-]//g')&host=$(printf '%s' "$hostname_value" | sed 's/[^A-Za-z0-9._-]//g')"
    case "$SYS_MON_URL" in
      *\?*) due_url="${SYS_MON_URL}&${due_q}" ;;
      *) due_url="${SYS_MON_URL}?${due_q}" ;;
    esac
    due_reply=""
    if have curl; then
      due_reply="$(curl -k -s --connect-timeout 10 --max-time 15 -H "Authorization: Bearer ${SYS_MON_TOKEN}" "$due_url" 2>/dev/null || true)"
    elif have wget; then
      due_reply="$(wget --no-check-certificate -q -T 15 -O - --header="Authorization: Bearer ${SYS_MON_TOKEN}" "$due_url" 2>/dev/null || true)"
    fi
    case "$due_reply" in
      *'"run":false'*)
        due_wait="$(printf '%s' "$due_reply" | sed -n 's/.*"wait":\([0-9]*\).*/\1/p')"
        printf 'SIEMDB: za wcześnie na raport (portal: następny za %s s) - pomijam. Wymuszenie: SYS_MON_FORCE=1\n' "${due_wait:-?}"
        exit 0
        ;;
    esac
  fi
fi

detect_hypervisor_type() {
  if have pveversion || [ -d /etc/pve ]; then
    printf 'proxmox'
    return
  fi
  if have esxcli || { have vmware && vmware -v 2>/dev/null | grep -qi 'esx'; }; then
    printf 'esxi'
    return
  fi
  if have virsh && virsh list --all >/dev/null 2>&1; then
    printf 'kvm'
    return
  fi
  if systemctl is-active --quiet libvirtd 2>/dev/null || systemctl is-active --quiet virtqemud 2>/dev/null; then
    printf 'kvm'
    return
  fi
  if [ -e /dev/kvm ] && lsmod 2>/dev/null | grep -Eq '^kvm(_intel|_amd)?[[:space:]]'; then
    printf 'kvm'
    return
  fi
  if have xe || systemctl is-active --quiet xend 2>/dev/null || systemctl is-active --quiet xenstored 2>/dev/null; then
    printf 'xen'
    return
  fi
  printf ''
}

normalize_host_role() {
  case "${1:-}" in
    hypervisor|virtualizer|virtualizator|virt|hv) printf 'hypervisor' ;;
    linux|host|vm|guest|server|physical) printf 'linux' ;;
    *) printf 'auto' ;;
  esac
}

hypervisor_type="${SYS_MON_HYPERVISOR_TYPE:-$(detect_hypervisor_type)}"
host_role="$(normalize_host_role "${SYS_MON_HOST_ROLE:-auto}")"
host_role_source="env"
if [ "$host_role" = "auto" ]; then
  host_role_source="auto"
  if [ -n "$hypervisor_type" ]; then
    host_role="hypervisor"
  elif [ -t 0 ] && [ -z "${SYS_MON_NONINTERACTIVE:-}" ]; then
    printf 'Czy ten host jest wirtualizatorem (Proxmox/ESXi/KVM), a nie zwyklym Linuxem? [t/N]: ' >&2
    read -r answer || answer=""
    case "$answer" in
      t|T|tak|TAK|y|Y|yes|YES)
        host_role="hypervisor"
        host_role_source="manual"
        [ -n "$hypervisor_type" ] || hypervisor_type="other"
        ;;
      *)
        host_role="linux"
        host_role_source="manual"
        ;;
    esac
  else
    host_role="linux"
  fi
fi
if [ "$host_role" = "hypervisor" ] && [ -z "$hypervisor_type" ]; then
  hypervisor_type="other"
fi

agent_script_path() {
  source_path="$0"
  if [ -x "$source_path" ] || [ -f "$source_path" ]; then
    case "$source_path" in
      /*) printf '%s' "$source_path" ;;
      *) printf '%s/%s' "$(pwd)" "$source_path" ;;
    esac
    return
  fi
  printf '%s' "$0"
}

maybe_install_cron() {
  [ -t 0 ] || return 0
  [ -z "${SYS_MON_NONINTERACTIVE:-}" ] || return 0
  have crontab || return 0

  script_path="$(agent_script_path)"
  existing="$(crontab -l 2>/dev/null || true)"
  if printf '%s\n' "$existing" | grep -Fq "$script_path"; then
    return 0
  fi

  printf 'Czy dodać sysmon-agent.sh do crontaba tego użytkownika (harmonogram: %s)? [t/N]: ' "$SYS_MON_CRON_SCHEDULE" >&2
  read -r answer || answer=""
  case "$answer" in
    t|T|tak|TAK|y|Y|yes|YES) ;;
    *) return 0 ;;
  esac

  cron_env="SYS_MON_URL=\"${SYS_MON_URL}\" SYS_MON_TOKEN=\"${SYS_MON_TOKEN}\" SYS_MON_OUT_FILE=\"${SYS_MON_OUT_FILE}\" SYS_MON_NONINTERACTIVE=1"
  if [ "$host_role" = "hypervisor" ]; then
    cron_env="${cron_env} SYS_MON_HOST_ROLE=\"hypervisor\" SYS_MON_HYPERVISOR_TYPE=\"${hypervisor_type}\""
  else
    cron_env="${cron_env} SYS_MON_HOST_ROLE=\"linux\""
  fi
  cron_line="${SYS_MON_CRON_SCHEDULE} ${cron_env} /bin/sh \"${script_path}\" >> \"${SYS_MON_OUT_DIR}/sysmon-agent.log\" 2>&1 # SysMon agent"

  tmp_cron="$(mktemp)"
  printf '%s\n' "$existing" | grep -v 'SysMon agent' > "$tmp_cron" || true
  printf '%s\n' "$cron_line" >> "$tmp_cron"
  if crontab "$tmp_cron"; then
    printf 'Dodano do crontaba: %s\n' "$cron_line" >&2
  else
    printf 'Nie udało się dodać wpisu do crontaba.\n' >&2
  fi
  rm -f "$tmp_cron"
}

first_summary_value() {
  printf '%s\n' "$1" | awk -F= -v key="$2" '
    {
      left=$1
      gsub(/^[ \t]+|[ \t]+$/, "", left)
    }
    left == key {
      value=$2
      gsub(/^[ \t"]+|[", \t]+$/, "", value)
      print value
      exit
    }'
}

vmx_value() {
  [ -r "$1" ] || return 0
  awk -F= -v key="$2" '
    {
      left=$1
      gsub(/^[ \t]+|[ \t]+$/, "", left)
    }
    left == key {
      value=$2
      gsub(/^[ \t"]+|[", \t]+$/, "", value)
      print value
      exit
    }' "$1"
}

vmx_networks() {
  [ -r "$1" ] || return 0
  awk -F= '
    {
      left=$1
      value=$2
      gsub(/^[ \t]+|[ \t]+$/, "", left)
      gsub(/^[ \t"]+|[", \t]+$/, "", value)
    }
    left ~ /^ethernet[0-9]+\.networkName$/ && value != "" {
      out = out sep value
      sep = ","
    }
    END { printf "%s", out }' "$1"
}

vmx_macs() {
  [ -r "$1" ] || return 0
  awk -F= '
    {
      left=$1
      value=$2
      gsub(/^[ \t]+|[ \t]+$/, "", left)
      gsub(/^[ \t"]+|[", \t]+$/, "", value)
    }
    left ~ /^ethernet[0-9]+\.(generatedAddress|address)$/ && value != "" {
      out = out sep value
      sep = ","
    }
    END { printf "%s", out }' "$1"
}

vmx_path_to_file() {
  case "$1" in
    \[*\]*)
      ds="$(printf '%s' "$1" | sed -n 's/^\[\([^]]*\)\].*/\1/p')"
      rel="$(printf '%s' "$1" | sed -n 's/^\[[^]]*\][ ]*//p')"
      printf '/vmfs/volumes/%s/%s' "$ds" "$rel"
      ;;
    *) printf '%s' "$1" ;;
  esac
}

vmx_disk_bytes() {
  vmx_file="$1"
  vmx_dir="${vmx_file%/*}"
  total=0
  rm -f "${SYS_MON_OUT_DIR}/.vmx_disk_bytes.$$"
  awk -F= '
    {
      left=$1
      value=$2
      gsub(/^[ \t]+|[ \t]+$/, "", left)
      gsub(/^[ \t"]+|[", \t]+$/, "", value)
    }
    left ~ /^(scsi|ide|sata|nvme)[0-9]+:[0-9]+\.fileName$/ && value ~ /\.vmdk$/ {
      print value
    }' "$vmx_file" 2>/dev/null | while read -r disk_file; do
      case "$disk_file" in
        /*) disk_path="$disk_file" ;;
        *) disk_path="$vmx_dir/$disk_file" ;;
      esac
      flat_path="${disk_path%.vmdk}-flat.vmdk"
      if [ -f "$flat_path" ]; then
        size="$(ls -ln "$flat_path" 2>/dev/null | awk '{print $5}')"
      elif [ -f "$disk_path" ]; then
        size="$(ls -ln "$disk_path" 2>/dev/null | awk '{print $5}')"
      else
        size=""
      fi
      case "$size" in
        ''|*[!0-9]*) ;;
        *) total=$((total + size)) ;;
      esac
      printf '%s\n' "$total" > "${SYS_MON_OUT_DIR}/.vmx_disk_bytes.$$"
    done
  if [ -f "${SYS_MON_OUT_DIR}/.vmx_disk_bytes.$$" ]; then
    cat "${SYS_MON_OUT_DIR}/.vmx_disk_bytes.$$"
    rm -f "${SYS_MON_OUT_DIR}/.vmx_disk_bytes.$$"
  else
    printf '0'
  fi
}

mac_to_ip() {
  lookup_mac="$(printf '%s' "$1" | awk '{print tolower($0)}')"
  [ -n "$lookup_mac" ] || return 0

  if have esxcli; then
    esxcli network ip neighbor list 2>/dev/null | awk -v mac="$lookup_mac" '
      {
        row = tolower($0)
      }
      index(row, mac) {
        for (i = 1; i <= NF; i++) {
          if ($i ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/) {
            print $i
            exit
          }
        }
      }'
    return 0
  fi

  if have arp; then
    arp -an 2>/dev/null | awk -v mac="$lookup_mac" '
      {
        row = tolower($0)
      }
      index(row, mac) {
        if (match(row, /\([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+\)/)) {
          ip = substr(row, RSTART + 1, RLENGTH - 2)
          print ip
          exit
        }
      }'
  fi
}

emit_vmx_inventory() {
  [ -d /vmfs/volumes ] || return 0
  find /vmfs/volumes -type f -name '*.vmx' 2>/dev/null | while read -r vmx_file; do
    [ -r "$vmx_file" ] || continue
    name="$(vmx_value "$vmx_file" 'displayName')"
    [ -n "$name" ] || name="$(basename "$vmx_file" .vmx)"
    guest_os="$(vmx_value "$vmx_file" 'guestOS')"
    cpu_count="$(vmx_value "$vmx_file" 'numvcpus')"
    [ -n "$cpu_count" ] || cpu_count="$(vmx_value "$vmx_file" 'cpuid.coresPerSocket')"
    memory_mb="$(vmx_value "$vmx_file" 'memSize')"
    ip_address="$(vmx_value "$vmx_file" 'guestinfo.ipAddress')"
    mac_address="$(vmx_value "$vmx_file" 'ethernet0.generatedAddress')"
    [ -n "$mac_address" ] || mac_address="$(vmx_value "$vmx_file" 'ethernet0.address')"
    network_name="$(vmx_value "$vmx_file" 'ethernet0.networkName')"
    networks="$(vmx_networks "$vmx_file")"
    macs="$(vmx_macs "$vmx_file")"
    if [ -z "$ip_address" ] && [ -n "$mac_address" ]; then
      ip_address="$(mac_to_ip "$mac_address" | head -1)"
    fi
    committed_bytes="$(vmx_disk_bytes "$vmx_file")"

    datastore=""
    rel_path="$vmx_file"
    case "$vmx_file" in
      /vmfs/volumes/*)
        without_prefix="${vmx_file#/vmfs/volumes/}"
        datastore="${without_prefix%%/*}"
        rel_path="${without_prefix#*/}"
        ;;
    esac
    vmx_display_path="[$datastore] $rel_path"

    printf '<vm source="vmx" id="" name="%s" power_state="" guest_os="%s" ip_address="%s" cpu_count="%s" memory_mb="%s" datastore="%s" vmx_path="%s" committed_bytes="%s" uncommitted_bytes="0" uptime_seconds="" mac_address="%s" network_name="%s" networks="%s" macs="%s" />\n' \
      "$(printf '%s' "$name" | xml_escape)" "$(printf '%s' "$guest_os" | xml_escape)" "$(printf '%s' "$ip_address" | xml_escape)" \
      "$(printf '%s' "$cpu_count" | xml_escape)" "$(printf '%s' "$memory_mb" | xml_escape)" "$(printf '%s' "$datastore" | xml_escape)" \
      "$(printf '%s' "$vmx_display_path" | xml_escape)" "$(printf '%s' "$committed_bytes" | xml_escape)" \
      "$(printf '%s' "$mac_address" | xml_escape)" "$(printf '%s' "$network_name" | xml_escape)" \
      "$(printf '%s' "$networks" | xml_escape)" "$(printf '%s' "$macs" | xml_escape)"
  done
}

emit_raw() {
  raw_name="$1"
  shift
  printf '<cmd name="%s">' "$(printf '%s' "$raw_name" | xml_escape)"
  "$@" 2>/dev/null | xml_escape || true
  printf '</cmd>\n'
}

# Skrócony zrzut SMBIOS hosta ESXi: wersja BIOS i płyta główna są w pierwszych sekcjach.
smbios_brief() {
  smbiosDump 2>/dev/null | head -200
}

# Wersja podana przez sam program (pierwsza niepusta linia "--version"); brak programu = brak wpisu.
emit_program() {
  program_name="$1"
  shift
  have "$1" || return 0
  program_out="$("$@" 2>&1 < /dev/null | awk 'NF {print; exit}' | cut -c1-200 || true)"
  if [ -n "$program_out" ]; then
    printf '<program name="%s">%s</program>\n' "$program_name" "$(printf '%s' "$program_out" | xml_escape)"
  fi
  return 0
}

# Kontenery Dockera (i zgodnego Podmana): lista z danymi do przypięcia do hosta - porty opublikowane, sieci (IP i MAC),
# projekt compose, obraz, stan, restarty, zużycie. Tylko odczyt; bez uprawnień do Dockera sekcja zostaje pusta.
emit_containers() {
  have docker || return 0
  ct_ids="$(docker ps -aq 2>/dev/null | head -500)"
  ct_ver="$(docker version --format '{{.Server.Version}}' 2>/dev/null | head -1)"
  [ -n "$ct_ver" ] || return 0
  printf '<containers engine="docker" version="%s">\n' "$(printf '%s' "$ct_ver" | xml_escape)"
  if [ -n "$ct_ids" ]; then
    ct_stats="$(mktemp 2>/dev/null || echo /tmp/siemdb-ct.$$)"
    docker stats --no-stream --format '{{.ID}}	{{.CPUPerc}}	{{.MemUsage}}' 2>/dev/null > "$ct_stats" || : > "$ct_stats"
    ct_tpl='{{.Id}}	{{.Name}}	{{.Config.Image}}	{{.Image}}	{{.State.Status}}	{{with index .State "Health"}}{{index . "Status"}}{{end}}	{{.RestartCount}}	{{.Created}}	{{.State.StartedAt}}	{{index .Config.Labels "com.docker.compose.project"}}	{{index .Config.Labels "com.docker.compose.service"}}	{{.HostConfig.NetworkMode}}	{{.HostConfig.RestartPolicy.Name}}	{{range $k, $v := .NetworkSettings.Networks}}{{$k}}={{$v.IPAddress}}/{{$v.MacAddress}};{{end}}	{{range $p, $b := .NetworkSettings.Ports}}{{if $b}}{{range $b}}{{.HostIp}}:{{.HostPort}}>{{$p}},{{end}}{{else}}>{{$p}},{{end}}{{end}}	{{range .Mounts}}{{.Type}}:{{.Source}}>{{.Destination}};{{end}}	{{.HostConfig.Privileged}}	{{.Config.User}}	{{.State.ExitCode}}	{{.State.OOMKilled}}	{{index .Config.Labels "org.opencontainers.image.version"}}'
    # Docker 29+ formatuje surowy JSON (typy API się zmieniły): brakujący klucz (np. Health bez healthchecka) przerwałby
    # cały wiersz, dlatego pola, których może nie być, czytamy przez index - zwraca pustą wartość zamiast błędu.
    # shellcheck disable=SC2086
    docker container inspect --format "$ct_tpl" $ct_ids 2>/dev/null | tr -d '\r' | awk -F'\t' '
      function x(s) { if (s == "<no value>") s = ""; gsub(/&/, "\\&amp;", s); gsub(/</, "\\&lt;", s); gsub(/>/, "\\&gt;", s); gsub(/"/, "\\&quot;", s); return s }
      FILENAME == ARGV[1] { cpu[$1] = $2; mem[$1] = $3; next }
      NF >= 13 {
        id = substr($1, 1, 12); name = $2; sub(/^\//, "", name)
        printf "<container id=\"%s\" name=\"%s\" image=\"%s\" image_id=\"%s\" state=\"%s\" health=\"%s\" restarts=\"%s\" created=\"%s\" started=\"%s\" project=\"%s\" service=\"%s\" network_mode=\"%s\" restart_policy=\"%s\" networks=\"%s\" ports=\"%s\" mounts=\"%s\" privileged=\"%s\" user=\"%s\" exit_code=\"%s\" oom=\"%s\" image_version=\"%s\" cpu=\"%s\" mem=\"%s\" />\n",
          x(id), x(name), x($3), x(substr($4, 1, 80)), x($5), x($6), x($7), x($8), x($9), x($10), x($11), x($12), x($13), x($14), x($15), x(substr($16, 1, 1000)), x($17), x($18), x($19), x($20), x($21), x(cpu[id]), x(mem[id])
      }' "$ct_stats" - 
    rm -f "$ct_stats"
  fi
  printf '</containers>\n'
}

emit_esxi_inventory() {
  have vim-cmd || have esxcli || [ -d /vmfs/volumes ] || return 0

  printf '<hypervisor_inventory type="esxi">\n'

  host_summary=""
  if have vim-cmd; then
    host_summary="$(vim-cmd hostsvc/hostsummary 2>/dev/null || true)"
  fi

  cpu_usage_mhz="$(first_summary_value "$host_summary" 'overallCpuUsage')"
  cpu_mhz="$(first_summary_value "$host_summary" 'cpuMhz')"
  cpu_cores="$(first_summary_value "$host_summary" 'numCpuCores')"
  memory_total_bytes="$(first_summary_value "$host_summary" 'memorySize')"
  memory_used_mb="$(first_summary_value "$host_summary" 'overallMemoryUsage')"

  cpu_total_mhz=""
  cpu_usage_percent=""
  case "$cpu_mhz:$cpu_cores:$cpu_usage_mhz" in
    *[!0-9:]*|'::'|*:|:*) ;;
    *)
      cpu_total_mhz=$((cpu_mhz * cpu_cores))
      if [ "$cpu_total_mhz" -gt 0 ]; then
        cpu_usage_percent=$((cpu_usage_mhz * 100 / cpu_total_mhz))
      fi
      ;;
  esac

  memory_total_mb=""
  memory_usage_percent=""
  case "$memory_total_bytes:$memory_used_mb" in
    *[!0-9:]*|'::'|*:|:*) ;;
    *)
      memory_total_mb=$((memory_total_bytes / 1024 / 1024))
      if [ "$memory_total_mb" -gt 0 ]; then
        memory_usage_percent=$((memory_used_mb * 100 / memory_total_mb))
      fi
      ;;
  esac

  vm_ids=""
  if have vim-cmd; then
    vm_ids="$(vim-cmd vmsvc/getallvms 2>/dev/null | awk 'NR>1 && $1 ~ /^[0-9]+$/ {print $1}' || true)"
  fi
  vm_total="$(printf '%s\n' "$vm_ids" | awk 'NF {count++} END {print count+0}')"
  if [ "$vm_total" = "0" ] && [ -d /vmfs/volumes ]; then
    vm_total="$(find /vmfs/volumes -type f -name '*.vmx' 2>/dev/null | awk 'NF {count++} END {print count+0}')"
  fi
  vm_running="0"

  printf '<summary cpu_usage_mhz="%s" cpu_total_mhz="%s" cpu_usage_percent="%s" memory_used_mb="%s" memory_total_mb="%s" memory_usage_percent="%s" vm_total="%s"' \
    "$(printf '%s' "$cpu_usage_mhz" | xml_escape)" "$(printf '%s' "$cpu_total_mhz" | xml_escape)" "$(printf '%s' "$cpu_usage_percent" | xml_escape)" \
    "$(printf '%s' "$memory_used_mb" | xml_escape)" "$(printf '%s' "$memory_total_mb" | xml_escape)" "$(printf '%s' "$memory_usage_percent" | xml_escape)" \
    "$(printf '%s' "$vm_total" | xml_escape)"
  printf ' />\n'

  printf '<datastores>\n'
  if have esxcli; then
    esxcli storage filesystem list 2>/dev/null | awk 'NR>2 && NF >= 7 {print $1 "|" $2 "|" $3 "|" $5 "|" $6 "|" $7}' | while IFS='|' read -r mount name uuid type size_bytes free_bytes; do
      used_bytes=""
      used_percent=""
      case "$size_bytes:$free_bytes" in
        *[!0-9:]*|'::'|*:|:*) ;;
        *)
          used_bytes=$((size_bytes - free_bytes))
          if [ "$size_bytes" -gt 0 ]; then
            used_percent=$((used_bytes * 100 / size_bytes))
          fi
          ;;
      esac
      printf '<datastore name="%s" uuid="%s" type="%s" mount="%s" size_bytes="%s" free_bytes="%s" used_bytes="%s" used_percent="%s" />\n' \
        "$(printf '%s' "$name" | xml_escape)" "$(printf '%s' "$uuid" | xml_escape)" "$(printf '%s' "$type" | xml_escape)" "$(printf '%s' "$mount" | xml_escape)" \
        "$(printf '%s' "$size_bytes" | xml_escape)" "$(printf '%s' "$free_bytes" | xml_escape)" "$(printf '%s' "$used_bytes" | xml_escape)" "$(printf '%s' "$used_percent" | xml_escape)"
    done
  elif [ -d /vmfs/volumes ]; then
    for ds_path in /vmfs/volumes/*; do
      [ -d "$ds_path" ] || continue
      ds_name="$(basename "$ds_path")"
      printf '<datastore name="%s" uuid="" type="VMFS" mount="%s" size_bytes="" free_bytes="" used_bytes="" used_percent="" source="vmfs" />\n' \
        "$(printf '%s' "$ds_name" | xml_escape)" "$(printf '%s' "$ds_path" | xml_escape)"
    done
  fi
  printf '</datastores>\n'

  printf '<vms>\n'
  if have vim-cmd; then
    printf '%s\n' "$vm_ids" | while read -r vmid; do
      [ -n "$vmid" ] || continue
      vm_summary="$(vim-cmd vmsvc/get.summary "$vmid" 2>/dev/null || true)"
      vm_name="$(first_summary_value "$vm_summary" 'name')"
      power_state="$(first_summary_value "$vm_summary" 'powerState')"
      guest_os="$(first_summary_value "$vm_summary" 'guestFullName')"
      ip_address="$(first_summary_value "$vm_summary" 'ipAddress')"
      cpu_count="$(first_summary_value "$vm_summary" 'numCpu')"
      memory_mb="$(first_summary_value "$vm_summary" 'memorySizeMB')"
      vm_path="$(first_summary_value "$vm_summary" 'vmPathName')"
      committed_bytes="$(first_summary_value "$vm_summary" 'committed')"
      uncommitted_bytes="$(first_summary_value "$vm_summary" 'uncommitted')"
      uptime_seconds="$(first_summary_value "$vm_summary" 'uptimeSeconds')"
      if [ -z "$ip_address" ]; then
        vm_guest="$(vim-cmd vmsvc/get.guest "$vmid" 2>/dev/null || true)"
        ip_address="$(first_summary_value "$vm_guest" 'ipAddress')"
      fi
      datastore=""
      case "$vm_path" in
        \[*\]*) datastore="$(printf '%s' "$vm_path" | sed -n 's/^\[\([^]]*\)\].*/\1/p')" ;;
      esac
      vm_vmx_file="$(vmx_path_to_file "$vm_path")"
      networks="$(vmx_networks "$vm_vmx_file")"
      macs="$(vmx_macs "$vm_vmx_file")"
      printf '<vm id="%s" name="%s" power_state="%s" guest_os="%s" ip_address="%s" cpu_count="%s" memory_mb="%s" datastore="%s" vmx_path="%s" committed_bytes="%s" uncommitted_bytes="%s" uptime_seconds="%s" networks="%s" macs="%s" />\n' \
        "$(printf '%s' "$vmid" | xml_escape)" "$(printf '%s' "$vm_name" | xml_escape)" "$(printf '%s' "$power_state" | xml_escape)" \
        "$(printf '%s' "$guest_os" | xml_escape)" "$(printf '%s' "$ip_address" | xml_escape)" "$(printf '%s' "$cpu_count" | xml_escape)" \
        "$(printf '%s' "$memory_mb" | xml_escape)" "$(printf '%s' "$datastore" | xml_escape)" "$(printf '%s' "$vm_path" | xml_escape)" \
        "$(printf '%s' "$committed_bytes" | xml_escape)" "$(printf '%s' "$uncommitted_bytes" | xml_escape)" "$(printf '%s' "$uptime_seconds" | xml_escape)" \
        "$(printf '%s' "$networks" | xml_escape)" "$(printf '%s' "$macs" | xml_escape)"
    done
  fi
  emit_vmx_inventory
  printf '</vms>\n'

  printf '<portgroups>\n'
  if have esxcli; then
    esxcli --formatter=csv network vswitch standard portgroup list 2>/dev/null | awk -F, '
      NR == 1 {
        for (i = 1; i <= NF; i++) { col[$i] = i }
        next
      }
      NF > 1 { print $(col["Name"]) "|" $(col["VirtualSwitch"]) "|" $(col["VLANID"]) "|" $(col["ActiveClients"]) }' | while IFS='|' read -r pg_name pg_switch pg_vlan pg_clients; do
      [ -n "$pg_name" ] || continue
      printf '<portgroup name="%s" vswitch="%s" vlan="%s" active_clients="%s" />\n' \
        "$(printf '%s' "$pg_name" | xml_escape)" "$(printf '%s' "$pg_switch" | xml_escape)" "$(printf '%s' "$pg_vlan" | xml_escape)" "$(printf '%s' "$pg_clients" | xml_escape)"
    done
    esxcli --formatter=csv network ip interface list 2>/dev/null | awk -F, '
      NR == 1 {
        for (i = 1; i <= NF; i++) { col[$i] = i }
        next
      }
      NF > 1 { print $(col["Name"]) "|" $(col["Portgroup"]) "|" $(col["MACAddress"]) }' | while IFS='|' read -r vmk_name vmk_pg vmk_mac; do
      [ -n "$vmk_name" ] || continue
      printf '<vmkernel name="%s" portgroup="%s" mac="%s" />\n' \
        "$(printf '%s' "$vmk_name" | xml_escape)" "$(printf '%s' "$vmk_pg" | xml_escape)" "$(printf '%s' "$vmk_mac" | xml_escape)"
    done
  fi
  printf '</portgroups>\n'

  # Surowe wyjścia komend ESXi - parsuje je portal (PHP), więc format CSV/vim-cmd nie psuje się w awk.
  printf '<esxi_raw>\n'
  if have vim-cmd; then
    emit_raw hostsummary vim-cmd hostsvc/hostsummary
    emit_raw getallvms vim-cmd vmsvc/getallvms
    printf '%s\n' "$vm_ids" | while read -r vmid; do
      [ -n "$vmid" ] || continue
      emit_raw "vm_summary:$vmid" vim-cmd vmsvc/get.summary "$vmid"
      emit_raw "vm_guest:$vmid" vim-cmd vmsvc/get.guest "$vmid"
    done
  fi
  if have esxcli; then
    emit_raw version esxcli system version get
    emit_raw platform esxcli hardware platform get
    if have smbiosDump; then
      emit_raw smbios smbios_brief
    fi
    emit_raw filesystems esxcli --formatter=csv storage filesystem list
    emit_raw vswitches esxcli --formatter=csv network vswitch standard list
    emit_raw portgroups esxcli --formatter=csv network vswitch standard portgroup list
    emit_raw nics esxcli --formatter=csv network nic list
    emit_raw vmk esxcli --formatter=csv network ip interface list
    emit_raw vmk_ipv4 esxcli --formatter=csv network ip interface ipv4 get
    emit_raw vm_networks esxcli --formatter=csv network vm list
    esxcli --formatter=csv network vm list 2>/dev/null | awk -F, 'NR > 1 && NF > 2 { print $(NF-1) }' | while read -r world_id; do
      case "$world_id" in ''|*[!0-9]*) continue ;; esac
      emit_raw "vm_ports:$world_id" esxcli --formatter=csv network vm port list -w "$world_id"
    done
  fi
  printf '</esxi_raw>\n'
  printf '</hypervisor_inventory>\n'
}


{
  printf '<?xml version="1.0" encoding="UTF-8"?>\n'
  printf '<sysmon_scan token="%s" agent_uid="%s" generated_at="%s">\n' "$(printf '%s' "$SYS_MON_TOKEN" | xml_escape)" "$(printf '%s' "$agent_uid" | xml_escape)" "$timestamp"
  printf '<host role="%s" hypervisor_type="%s" role_source="%s">\n' "$(printf '%s' "$host_role" | xml_escape)" "$(printf '%s' "$hypervisor_type" | xml_escape)" "$(printf '%s' "$host_role_source" | xml_escape)"
  emit_text_node hostname "$hostname_value"
  emit_text_node primary_ip "$primary_ip"
  emit_text_node role "$host_role"
  emit_text_node hypervisor_type "$hypervisor_type"
  emit_text_node kernel "$kernel"
  printf '</host>\n'

  printf '<os>\n'
  emit_text_node name "$os_name"
  emit_text_node version "$os_version"
  emit_text_node codename "$os_codename"
  printf '</os>\n'

  printf '<hardware>\n'
  emit_text_node cpu "$cpu_summary"
  emit_text_node memory_mb "$ram_mb"
  # Sprzęt z DMI (czytelne bez uprawnień roota): producent, model, BIOS / UEFI, płyta główna.
  for dmi_key in sys_vendor product_name product_version bios_vendor bios_version bios_date board_vendor board_name board_version; do
    if [ -r "/sys/class/dmi/id/${dmi_key}" ]; then
      emit_text_node "$dmi_key" "$(awk 'NR==1' "/sys/class/dmi/id/${dmi_key}" 2>/dev/null || true)"
    fi
  done
  printf '</hardware>\n'
  # Komponenty sprzętu (karty, kontrolery, RAM, czujniki) - surowe wyjścia parsuje portal (PHP).
  printf '<hw_raw>\n'
  if have lspci; then emit_raw lspci lspci -mm -nn; fi
  if have dmidecode; then emit_raw dmi_memory dmidecode -t memory; fi
  if have ipmitool; then emit_raw ipmi_sensor ipmitool sensor; fi
  if have esxcli; then
    emit_raw esxi_pci esxcli hardware pci list
    emit_raw esxi_ipmi esxcli --formatter=csv hardware ipmi sdr list
    emit_raw esxi_adapters esxcli --formatter=csv storage core adapter list
  fi
  printf '</hw_raw>\n'

  # Bieżące zużycie (Linux): CPU z dwóch próbek /proc/stat, RAM z /proc/meminfo, load, uptime.
  if [ -r /proc/stat ] && [ -r /proc/meminfo ]; then
    cpu_s1="$(awk '/^cpu / {idle=$5+$6; total=0; for(i=2;i<=NF;i++) total+=$i; print total, idle}' /proc/stat)"
    sleep 1
    cpu_s2="$(awk '/^cpu / {idle=$5+$6; total=0; for(i=2;i<=NF;i++) total+=$i; print total, idle}' /proc/stat)"
    usage_cpu="$(printf '%s %s\n' "$cpu_s1" "$cpu_s2" | awk '{dt=$3-$1; di=$4-$2; if (dt > 0) printf "%d", (dt-di)*100/dt}')"
    usage_mem="$(awk '/^MemTotal:/ {t=$2} /^MemAvailable:/ {a=$2} /^MemFree:/ {f=$2} /^Buffers:/ {b=$2} /^Cached:/ {c=$2} END {if (a == "") a=f+b+c; if (t > 0) printf "%d %d %d", t/1024, (t-a)/1024, (t-a)*100/t}' /proc/meminfo)"
    usage_load="$(awk '{print $1 " " $2 " " $3}' /proc/loadavg 2>/dev/null || true)"
    usage_uptime="$(awk '{printf "%d", $1}' /proc/uptime 2>/dev/null || true)"
    usage_cpus="$(grep -c '^processor' /proc/cpuinfo 2>/dev/null || true)"
    printf '<usage cpu_percent="%s" memory_total_mb="%s" memory_used_mb="%s" memory_percent="%s" load1="%s" load5="%s" load15="%s" uptime_seconds="%s" cpu_count="%s" />\n' \
      "$usage_cpu" "$(printf '%s' "$usage_mem" | awk '{print $1}')" "$(printf '%s' "$usage_mem" | awk '{print $2}')" "$(printf '%s' "$usage_mem" | awk '{print $3}')" \
      "$(printf '%s' "$usage_load" | awk '{print $1}')" "$(printf '%s' "$usage_load" | awk '{print $2}')" "$(printf '%s' "$usage_load" | awk '{print $3}')" \
      "$usage_uptime" "$usage_cpus"
  fi

  printf '<storage>\n'
  df_cmd="df -P -h"
  if df -P -h -l >/dev/null 2>&1; then
    df_cmd="df -P -h -l"
  fi
  $df_cmd 2>/dev/null | awk 'NR>1 && $1 !~ /^(tmpfs|devtmpfs)$/ {print $1 "|" $2 "|" $3 "|" $5 "|" $6}' | while IFS='|' read -r fs size used pct mount; do
    printf '<disk fs="%s" size="%s" used="%s" used_percent="%s" mount="%s" />\n' \
      "$(printf '%s' "$fs" | xml_escape)" "$(printf '%s' "$size" | xml_escape)" "$(printf '%s' "$used" | xml_escape)" "$(printf '%s' "$pct" | xml_escape)" "$(printf '%s' "$mount" | xml_escape)"
  done
  printf '</storage>\n'

  printf '<network>\n'
  printf '<interfaces>\n'
  if have ip; then
    ip -o addr show 2>/dev/null | while read -r line; do
      idx="$(printf '%s' "$line" | awk '{gsub(":", "", $1); print $1}')"
      iface="$(printf '%s' "$line" | awk '{print $2}')"
      family="$(printf '%s' "$line" | awk '{print $3}')"
      addr="$(printf '%s' "$line" | awk '{print $4}')"
      vlan=""
      case "$iface" in *.*) vlan="${iface##*.}" ;; esac
      mac="$(ip -o link show dev "$iface" 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="link/ether") {print $(i+1); exit}}')"
      printf '<interface index="%s" name="%s" family="%s" address="%s" vlan="%s" mac="%s" />\n' \
        "$(printf '%s' "$idx" | xml_escape)" "$(printf '%s' "$iface" | xml_escape)" "$(printf '%s' "$family" | xml_escape)" "$(printf '%s' "$addr" | xml_escape)" "$(printf '%s' "$vlan" | xml_escape)" "$(printf '%s' "$mac" | xml_escape)"
    done
    ip -d -o link show type vlan 2>/dev/null | while read -r line; do
      vlan_iface="$(printf '%s' "$line" | awk '{name=$2; sub(/:$/, "", name); sub(/@.*/, "", name); print name}')"
      vlan_id="$(printf '%s' "$line" | awk '{for(i=1;i<=NF;i++) if($i=="id") {print $(i+1); exit}}')"
      case "$vlan_id" in ''|*[!0-9]*) continue ;; esac
      printf '<vlan interface="%s" id="%s" mode="subinterface" />\n' "$(printf '%s' "$vlan_iface" | xml_escape)" "$vlan_id"
    done
    if have bridge; then
    bridge vlan show 2>/dev/null | awk '
      NR == 1 && $1 == "port" { next }
      NF == 0 { next }
      /^[^ \t]/ { port = $1; vid = $2; $1 = ""; $2 = ""; flags = $0 }
      /^[ \t]/ { vid = $1; $1 = ""; flags = $0 }
      { gsub(/^[ \t]+/, "", flags); print port "|" vid "|" flags }' | while IFS='|' read -r br_port br_vid br_flags; do
      case "$br_vid" in ''|*[!0-9-]*) continue ;; esac
      br_mode="tagged"
      case "$br_flags" in *ntagged*) br_mode="untagged" ;; esac
      printf '<vlan interface="%s" id="%s" mode="bridge-%s" flags="%s" />\n' \
        "$(printf '%s' "$br_port" | xml_escape)" "$(printf '%s' "$br_vid" | xml_escape)" "$br_mode" "$(printf '%s' "$br_flags" | xml_escape)"
    done
    fi
  elif have esxcli; then
    esxcli network ip interface ipv4 get 2>/dev/null | awk 'NR>2 {print NR-2 "|" $1 "|" $2}' | while IFS='|' read -r idx iface addr; do
      [ -n "$iface" ] || continue
      printf '<interface index="%s" name="%s" family="inet" address="%s" vlan="" />\n' \
        "$(printf '%s' "$idx" | xml_escape)" "$(printf '%s' "$iface" | xml_escape)" "$(printf '%s' "$addr" | xml_escape)"
    done
  elif have ifconfig; then
    ifconfig 2>/dev/null | awk '/^[^ \t]/ {iface=$1; gsub(":", "", iface)} /inet / {addr=$2; gsub(/^addr:/, "", addr); print iface "|" addr}' | while IFS='|' read -r iface addr; do
      [ -n "$iface" ] || continue
      printf '<interface index="" name="%s" family="inet" address="%s" vlan="" />\n' \
        "$(printf '%s' "$iface" | xml_escape)" "$(printf '%s' "$addr" | xml_escape)"
    done
  fi
  if [ -f /proc/net/vlan/config ]; then
    awk 'NR>2 {print $1 "|" $3}' /proc/net/vlan/config | while IFS='|' read -r iface vlanid; do
      printf '<vlan interface="%s" id="%s" mode="subinterface" />\n' "$(printf '%s' "$iface" | xml_escape)" "$(printf '%s' "$vlanid" | xml_escape)"
    done
  elif have esxcli; then
    esxcli --formatter=csv network vswitch standard portgroup list 2>/dev/null | awk -F, 'NR == 1 { for (i = 1; i <= NF; i++) col[$i] = i; next } NF > 1 { print $(col["Name"]) "|" $(col["VLANID"]) }' | while IFS='|' read -r portgroup vlanid; do
      case "$vlanid" in ''|*[!0-9]*) continue ;; esac
      printf '<vlan interface="%s" id="%s" mode="portgroup" />\n' "$(printf '%s' "$portgroup" | xml_escape)" "$(printf '%s' "$vlanid" | xml_escape)"
    done
  fi
  printf '</interfaces>\n'

  printf '<routes>\n'
  if have ip; then
    ip route show 2>/dev/null | while read -r route; do
      printf '<route>%s</route>\n' "$(printf '%s' "$route" | xml_escape)"
    done
  elif have esxcli; then
    esxcli network ip route ipv4 list 2>/dev/null | while read -r route; do
      printf '<route>%s</route>\n' "$(printf '%s' "$route" | xml_escape)"
    done
  fi
  printf '</routes>\n'

  printf '<neighbors>\n'
  if have ip; then
    ip neigh show 2>/dev/null | while read -r ipaddr rest; do
      dev="$(printf '%s' "$rest" | awk '{for(i=1;i<=NF;i++) if($i=="dev") print $(i+1)}')"
      mac="$(printf '%s' "$rest" | awk '{for(i=1;i<=NF;i++) if($i=="lladdr") print $(i+1)}')"
      state="$(printf '%s' "$rest" | awk '{print $NF}')"
      printf '<neighbor ip="%s" mac="%s" dev="%s" state="%s" />\n' "$(printf '%s' "$ipaddr" | xml_escape)" "$(printf '%s' "$mac" | xml_escape)" "$(printf '%s' "$dev" | xml_escape)" "$(printf '%s' "$state" | xml_escape)"
    done
  elif have arp; then
    arp -an 2>/dev/null | while read -r row; do
      ipaddr="$(printf '%s' "$row" | sed -n 's/.*(\([^)]*\)).*/\1/p')"
      mac="$(printf '%s' "$row" | awk '{print $4}')"
      printf '<neighbor ip="%s" mac="%s" dev="" state="arp" />\n' "$(printf '%s' "$ipaddr" | xml_escape)" "$(printf '%s' "$mac" | xml_escape)"
    done
  elif have esxcli; then
    # ESXi: sąsiedzi interfejsów VMkernel (kolumny CSV: Expiry,MacAddress,Neighbor,State,Type,Vmknic)
    esxcli --formatter=csv network ip neighbor list 2>/dev/null | awk -F, 'NR == 1 { for (i = 1; i <= NF; i++) col[$i] = i; next } NF > 2 { print $(col["Neighbor"]) "|" $(col["MacAddress"]) "|" $(col["Vmknic"]) }' | while IFS='|' read -r ipaddr mac dev; do
      [ -n "$ipaddr" ] || continue
      printf '<neighbor ip="%s" mac="%s" dev="%s" state="esxi" />\n' "$(printf '%s' "$ipaddr" | xml_escape)" "$(printf '%s' "$mac" | xml_escape)" "$(printf '%s' "$dev" | xml_escape)"
    done
  fi
  printf '</neighbors>\n'
  printf '</network>\n'

  printf '<ports>\n'
  if have ss; then
    # Proces przy porcie: z ss -p (pełne dane tylko jako root), a bez roota - właściciel gniazda (uid) i jednostka
    # systemd z cgroup, z której numer procesu daje systemctl (to działa bez uprawnień). Ścieżka: /proc/PID/exe albo cmdline.
    ss -tulpen 2>/dev/null | awk 'NR>1 {
      proc=""; pid=""; uid=""; cg="";
      for (i = 7; i <= NF; i++) {
        f = $i;
        if (f ~ /^users:\(\("/) { proc = f; sub(/^users:\(\("/, "", proc); sub(/".*/, "", proc); if (match(f, /pid=[0-9]+/)) pid = substr(f, RSTART + 4, RLENGTH - 4) }
        else if (f ~ /^uid:[0-9]+$/) uid = substr(f, 5)
        else if (f ~ /^cgroup:/ && cg == "") cg = substr(f, 8)
        else if (f ~ /^ino:/) ext = 1
      }
      print $1 "|" $5 "|" proc "|" pid "|" uid "|" cg "|" ext; ext = 0
    }' | while IFS='|' read -r proto local proc pid uid cg ext; do
      port="${local##*:}"
      addr="${local%:*}"
      if printf '%s' "$port" | grep -Eq '^[0-9]+$'; then
        proto_short="$(printf '%s' "$proto" | cut -c1-3)"
        # ss nie pokazuje uid 0 - gniazdo z informacją rozszerzoną bez uid należy do roota.
        [ -z "$uid" ] && [ "$ext" = "1" ] && uid=0
        puser=""
        if [ -n "$uid" ]; then
          if have getent; then puser="$(getent passwd "$uid" 2>/dev/null | cut -d: -f1)"; fi
          [ -z "$puser" ] && [ -r /etc/passwd ] && puser="$(awk -F: -v u="$uid" '$3 == u {print $1; exit}' /etc/passwd)"
        fi
        unit=""
        case "$cg" in */*.service|*/*.scope) unit="${cg##*/}" ;; esac
        if [ -z "$pid" ] && [ -n "$unit" ] && have systemctl; then
          pid="$(systemctl show -p MainPID "$unit" 2>/dev/null | sed -n 's/^MainPID=//p')"
          [ "$pid" = "0" ] && pid=""
        fi
        pexe=""
        pcmd=""
        if [ -n "$pid" ] && [ -d "/proc/$pid" ]; then
          pexe="$(readlink "/proc/$pid/exe" 2>/dev/null || true)"
          [ -z "$proc" ] && [ -r "/proc/$pid/comm" ] && proc="$(head -c 64 "/proc/$pid/comm" 2>/dev/null)"
          [ -r "/proc/$pid/cmdline" ] && pcmd="$(tr '\000' ' ' < "/proc/$pid/cmdline" 2>/dev/null | tr -d '\001-\037' | cut -c1-250)"
        else
          pid=""
        fi
        # Kontener, do którego należy proces (cgroup docker-<id>.scope albo /docker/<id>) - dla kontenerów w sieci hosta.
        ctr="$(printf '%s' "$cg" | grep -oE '[0-9a-f]{64}' | head -1)"
        if [ -z "$ctr" ] && [ -n "$pid" ] && [ -r "/proc/$pid/cgroup" ]; then ctr="$(grep -oE '[0-9a-f]{64}' "/proc/$pid/cgroup" 2>/dev/null | head -1)"; fi
        ctr="$(printf '%s' "$ctr" | cut -c1-12)"
        # Bez dostępu do procesu: program z definicji usługi systemd (ExecStart).
        if [ -z "$pexe" ] && [ -n "$unit" ] && have systemctl; then
          pexe="$(systemctl show -p ExecStart "$unit" 2>/dev/null | sed -n 's/^ExecStart=.*path=\([^ ;]*\).*/\1/p' | head -1)"
        fi
        service="$proc"
        [ -z "$service" ] && service="${unit%.service}"
        printf '<port protocol="%s" address="%s" number="%s" service="%s" process="%s" pid="%s" user="%s" unit="%s" exe="%s" cmd="%s" container="%s" />\n' \
          "$(printf '%s' "$proto_short" | xml_escape)" "$(printf '%s' "$addr" | xml_escape)" "$(printf '%s' "$port" | xml_escape)" "$(printf '%s' "$service" | xml_escape)" \
          "$(printf '%s' "$proc" | xml_escape)" "$(printf '%s' "$pid" | xml_escape)" "$(printf '%s' "${puser:-${uid:+uid $uid}}" | xml_escape)" "$(printf '%s' "$unit" | xml_escape)" \
          "$(printf '%s' "$pexe" | xml_escape)" "$(printf '%s' "$pcmd" | xml_escape)" "$ctr"
      fi
    done
  elif have netstat; then
    netstat -an 2>/dev/null | awk '/LISTEN|UDP/ {print $1 "|" $4}' | while IFS='|' read -r proto local; do
      port="${local##*.}"
      addr="${local%.*}"
      case "$port" in ''|*[!0-9]*) continue ;; esac
      proto_short="$(printf '%s' "$proto" | cut -c1-3)"
      printf '<port protocol="%s" address="%s" number="%s" service="" />\n' "$(printf '%s' "$proto_short" | xml_escape)" "$(printf '%s' "$addr" | xml_escape)" "$(printf '%s' "$port" | xml_escape)"
    done
  fi
  printf '</ports>\n'

  printf '<firewall>\n'
  fw=""
  if have ufw; then fw="$(ufw status 2>/dev/null || true)"; fi
  if [ -z "$fw" ] && have firewall-cmd; then fw="$(firewall-cmd --list-all 2>/dev/null || true)"; fi
  if [ -z "$fw" ] && have nft; then fw="$(nft list ruleset 2>/dev/null | head -200 || true)"; fi
  if [ -z "$fw" ] && have iptables; then fw="$(iptables -S 2>/dev/null | head -200 || true)"; fi
  emit_text_node summary "$fw"
  printf '</firewall>\n'


  printf '<local_users source="/etc/passwd">\n'
  if [ -r /etc/passwd ]; then
    while IFS=: read -r user_login _ user_uid user_gid user_gecos user_home user_shell; do
      [ -n "${user_login:-}" ] || continue
      user_active="1"
      case "${user_shell:-}" in
        ""|*/nologin|*/false) user_active="0" ;;
      esac

      user_root="0"
      if [ "$user_login" = "root" ] || [ "${user_uid:-}" = "0" ]; then
        user_root="1"
      fi

      user_technical="0"
      if [ "$user_root" = "1" ]; then
        user_technical="1"
      elif printf '%s' "${user_uid:-}" | grep -Eq '^[0-9]+$' && [ "$user_uid" -lt 1000 ]; then
        user_technical="1"
      elif printf '%s' "$user_login" | grep -Eiq '^(daemon|bin|sys|sync|games|man|lp|mail|news|uucp|proxy|www-data|apache|nginx|mysql|postgres|redis|systemd-|sshd|messagebus|nobody|backup|operator|deploy|svc|service)'; then
        user_technical="1"
      fi

      user_access_level="user"
      if [ "$user_root" = "1" ]; then
        user_access_level="admin"
      fi

      printf '<local_user login="%s" uid="%s" gid="%s" gecos="%s" home="%s" shell="%s" active="%s" is_root="%s" is_technical="%s" access_level="%s" />\n' \
        "$(printf '%s' "$user_login" | xml_escape)" "$(printf '%s' "${user_uid:-}" | xml_escape)" "$(printf '%s' "${user_gid:-}" | xml_escape)" \
        "$(printf '%s' "${user_gecos:-}" | xml_escape)" "$(printf '%s' "${user_home:-}" | xml_escape)" "$(printf '%s' "${user_shell:-}" | xml_escape)" \
        "$user_active" "$user_root" "$user_technical" "$user_access_level"
    done < /etc/passwd
  fi
  printf '</local_users>\n'

  printf '<services>\n'
  if have systemctl; then
    systemctl list-units --type=service --state=running --no-pager --no-legend 2>/dev/null | awk '{print $1}' | head -300 | while read -r svc; do
      printf '<service>%s</service>\n' "$(printf '%s' "$svc" | xml_escape)"
    done
  fi
  printf '</services>\n'

  # Lista pakietów: najpierw do pliku, żeby policzyć sumę kontrolną. Agent wysyłający raport sam (nie skan przez SSH)
  # przesyła pełną listę tylko po zmianie sumy albo raz na dobę - w pozostałych raportach samą sumę („bez zmian”).
  pkg_list="${SYS_MON_OUT_DIR}/packages-$$.txt"
  {
  if have dpkg-query; then
    dpkg-query -W -f='${Package} ${Version} ${source:Package} ${source:Version}\n' 2>/dev/null | head -6000 | while read -r pkg; do printf '%s\n' "$pkg"; done
  elif have rpm; then
    # nazwa, [epoka:]wersja-wydanie, pakiet źródłowy, moduł (RHEL 8+; "-" gdy pakiet nie należy do modułu).
    # Starszy rpm (RHEL / CentOS 7) nie zna znacznika modułu - wtedy lista bez niego.
    rpm_fmt='%{NAME} %|EPOCH?{%{EPOCH}:}:{}|%{VERSION}-%{RELEASE} %{SOURCERPM}'
    # (stary rpm zgłasza nieznany znacznik tylko komunikatem, z kodem wyjścia 0 - stąd sprawdzenie po wyniku)
    if [ -n "$(rpm -qa --qf '%|MODULARITYLABEL?{%{MODULARITYLABEL}}:{-}|\n' 2>/dev/null | head -1)" ]; then
      rpm_fmt="$rpm_fmt %|MODULARITYLABEL?{%{MODULARITYLABEL}}:{-}|"
    else
      rpm_fmt="$rpm_fmt -"
    fi
    rpm -qa --qf "$rpm_fmt\n" 2>/dev/null | head -6000 | while read -r pkg; do printf '%s\n' "$pkg"; done
  elif have apk; then
    apk info -vv 2>/dev/null | head -6000 | while read -r pkg; do printf '%s\n' "$pkg"; done
  fi
  } > "$pkg_list" 2>/dev/null
  pkg_hash=""
  if [ -s "$pkg_list" ]; then
    if have sha256sum; then
      pkg_hash="$(grep -v '^$' "$pkg_list" | LC_ALL=C sort | sha256sum 2>/dev/null | awk '{print $1}')"
    elif have openssl; then
      pkg_hash="$(grep -v '^$' "$pkg_list" | LC_ALL=C sort | openssl dgst -sha256 2>/dev/null | awk '{print $NF}')"
    fi
  fi
  pkg_state="${SYS_MON_OUT_DIR}/packages.state"
  pkg_full=1
  if [ -n "$pkg_hash" ] && [ "${SYS_MON_OUTPUT:-}" != "stdout" ] && [ -r "$pkg_state" ]; then
    state_hash="$(awk 'NR==1 {print $1}' "$pkg_state" 2>/dev/null)"
    state_time="$(awk 'NR==1 {print $2}' "$pkg_state" 2>/dev/null)"
    now_time="$(date +%s 2>/dev/null || echo 0)"
    case "$state_time" in ''|*[!0-9]*) state_time=0 ;; esac
    if [ "$state_hash" = "$pkg_hash" ] && [ $((now_time - state_time)) -lt 86400 ]; then
      pkg_full=0
    fi
  fi
  if [ "$pkg_full" = "1" ]; then
    printf '<packages hash="%s">\n' "$pkg_hash"
    while IFS= read -r pkg; do
      [ -n "$pkg" ] && printf '<package>%s</package>\n' "$(printf '%s' "$pkg" | xml_escape)"
    done < "$pkg_list"
    printf '</packages>\n'
  else
    printf '<packages hash="%s" unchanged="1" />\n' "$pkg_hash"
  fi
  rm -f "$pkg_list"

  # Wersje podane przez same programy - łapią też to, czego nie ma w pakietach (kompilacja ze źródeł, obce repozytoria).
  printf '<software>\n'
  if ! have esxcli; then
    emit_program apache apache2 -v
    emit_program apache httpd -v
    emit_program nginx nginx -v
    emit_program php php -v
    emit_program mysql mysqld --version
    emit_program mysql mariadbd --version
    emit_program postgresql psql -V
    emit_program redis redis-server --version
    emit_program mongodb mongod --version
    emit_program docker docker --version
    emit_program podman podman --version
    emit_program node node -v
    emit_program java java -version
    emit_program python python3 -V
    emit_program openssl openssl version
    emit_program openssh ssh -V
    emit_program haproxy haproxy -v
    emit_program bind named -v
    emit_program samba smbd -V
    emit_program squid squid -v
    emit_program postfix postconf -h mail_version
  fi
  printf '</software>\n'

  if [ "$host_role" != "hypervisor" ]; then
    emit_containers
  fi

  if [ "$host_role" = "hypervisor" ]; then
    emit_esxi_inventory
  fi

  printf '<nmap enabled="%s">\n' "$SYS_MON_NMAP"
  if [ "$SYS_MON_SCAN_NEIGHBORS" = "1" ] && [ "$SYS_MON_NMAP" = "1" ] && have nmap; then
    ip neigh show 2>/dev/null | awk '{print $1}' | grep -E '^[0-9]+\.' | sort -u | head -64 | while read -r host; do
      printf '<host_scan ip="%s">\n' "$(printf '%s' "$host" | xml_escape)"
      nmap $SYS_MON_NMAP_ARGS "$host" 2>/dev/null | head -250 | while read -r row; do
        printf '<line>%s</line>\n' "$(printf '%s' "$row" | xml_escape)"
      done
      printf '</host_scan>\n'
    done
  fi
  printf '</nmap>\n'

  printf '</sysmon_scan>\n'
} > "${out_file}"

if [ "${SYS_MON_OUTPUT:-}" = "stdout" ]; then
  # Tryb zdalnego skanu z portalu (SSH): wynik idzie na stdout, bez uploadu i crona.
  cat "${out_file}"
  exit 0
fi

printf 'Saved scan: %s\n' "${out_file}"

upload_reply=""
if have curl; then
  if ! upload_reply="$(curl -k -sS --connect-timeout "$SYS_MON_UPLOAD_TIMEOUT" --max-time "$SYS_MON_UPLOAD_TIMEOUT" -X POST "${SYS_MON_URL}" \
    -H 'Content-Type: application/xml; charset=UTF-8' \
    -H "Authorization: Bearer ${SYS_MON_TOKEN}" \
    --data-binary "@${out_file}")"; then
    printf '\nUpload failed. Scan XML stays here: %s\n' "${out_file}" >&2
    printf 'Set SYS_MON_URL to the SysMon portal address reachable from this host, for example: SYS_MON_URL="https://sysmon.example.com/agent.php"\n' >&2
  fi
  printf '%s\n' "$upload_reply"
elif have wget; then
  # wget przy odpowiedzi 403 kończy się błędem i nie pokazuje treści; GNU wget ma --content-on-error (busybox / ESXi nie ma tej opcji).
  wget_extra=""
  if wget --help 2>&1 | grep -q -- '--content-on-error'; then
    wget_extra="--content-on-error"
  fi
  if ! upload_reply="$(wget --no-check-certificate -q -T "$SYS_MON_UPLOAD_TIMEOUT" -O - $wget_extra --header='Content-Type: application/xml; charset=UTF-8' --header="Authorization: Bearer ${SYS_MON_TOKEN}" --post-file="${out_file}" "${SYS_MON_URL}" 2>/dev/null)"; then
    case "$upload_reply" in
      *agent_blocked*|*unauthorized*|*forbidden*) ;;
      *)
        printf '\nUpload failed. Scan XML stays here: %s\n' "${out_file}" >&2
        printf 'Set SYS_MON_URL to the SysMon portal address reachable from this host, for example: SYS_MON_URL="https://sysmon.example.com/agent.php"\n' >&2
        ;;
    esac
  fi
  printf '%s\n' "$upload_reply"
else
  printf 'No curl/wget found. Scan XML stays here: %s\n' "${out_file}" >&2
fi

# Lista pakietów: po przyjęciu pełnej listy zapamiętujemy jej sumę; gdy portal jej nie zna - następny raport wyśle całość.
case "$upload_reply" in
  *'"packages_state":"unknown"'*) rm -f "${SYS_MON_OUT_DIR}/packages.state" 2>/dev/null || true ;;
  *'"ok":true'*)
    if [ "${pkg_full:-1}" = "1" ] && [ -n "${pkg_hash:-}" ]; then
      printf '%s %s\n' "$pkg_hash" "$(date +%s 2>/dev/null || echo 0)" > "${SYS_MON_OUT_DIR}/packages.state" 2>/dev/null || true
    fi
    ;;
esac

# Portal przyjmuje dane tylko z ważnym tokenem API - bez niego nie dopisujemy się do crona i mówimy, skąd wziąć token.
case "$upload_reply" in
  *'"error":"unauthorized"'*|*'"error":"forbidden"'*)
    printf '\nSysMon rejected the token (SYS_MON_TOKEN). Create an API token with the "ingest" scope in the portal (menu: API i tokeny) and run the agent with SYS_MON_TOKEN="<token>".\n' >&2
    exit 1
    ;;
esac

# Portal odrzuca dane agenta usuniętego w panelu - wtedy nie dopisujemy się do crona i mówimy wprost, co zrobić.
case "$upload_reply" in
  *agent_blocked*)
    printf '\nSysMon: ten agent (ID %s) zostal usuniety w panelu i jest zablokowany - dane odrzucono.\n' "$agent_uid" >&2
    printf 'Usun zadanie sysmon-agent z crona na tym hoscie albo odblokuj agenta w panelu (Agenty skanujace -> Zablokowane agenty).\n' >&2
    exit 0
    ;;
esac

maybe_install_cron
