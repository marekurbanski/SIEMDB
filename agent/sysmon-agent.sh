#!/bin/sh
set -eu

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
    ss -tulpen 2>/dev/null | awk 'NR>1 {print $1 "|" $5 "|" $7}' | while IFS='|' read -r proto local service; do
      port="${local##*:}"
      addr="${local%:*}"
      if printf '%s' "$port" | grep -Eq '^[0-9]+$'; then
        proto_short="$(printf '%s' "$proto" | cut -c1-3)"
        printf '<port protocol="%s" address="%s" number="%s" service="%s" />\n' "$(printf '%s' "$proto_short" | xml_escape)" "$(printf '%s' "$addr" | xml_escape)" "$(printf '%s' "$port" | xml_escape)" "$(printf '%s' "$service" | xml_escape)"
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

  printf '<packages>\n'
  if have dpkg-query; then
    dpkg-query -W -f='${Package} ${Version} ${source:Package} ${source:Version}\n' 2>/dev/null | head -6000 | while read -r pkg; do printf '<package>%s</package>\n' "$(printf '%s' "$pkg" | xml_escape)"; done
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
    rpm -qa --qf "$rpm_fmt\n" 2>/dev/null | head -6000 | while read -r pkg; do printf '<package>%s</package>\n' "$(printf '%s' "$pkg" | xml_escape)"; done
  elif have apk; then
    apk info -vv 2>/dev/null | head -6000 | while read -r pkg; do printf '<package>%s</package>\n' "$(printf '%s' "$pkg" | xml_escape)"; done
  fi
  printf '</packages>\n'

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
