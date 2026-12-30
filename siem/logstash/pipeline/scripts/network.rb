# Logi routerów, przełączników i zapór (MikroTik, Cisco, FortiGate): rozpoznaje urządzenie i rodzaj zdarzenia.
# Urządzenie przedstawia się znacznikiem "siemdb-<numer>" (polecenia z numerem pokazuje portal) albo numerem seryjnym (FortiGate).
# Osiem nieudanych logowań z jednego adresu w 5 minut albo dwadzieścia w godzinę = próba odgadnięcia hasła (osobne zdarzenie).
# Tak samo liczone jest sondowanie IPsec (niepasujące propozycje szyfrowania) i skan portów z linii zapory
# oznaczonych przedrostkiem "siemdb-drop" (pojedyncze linie zapory nie trafiają do indeksu, tylko wynik).

require "ipaddr"

LIMIT = 8
WINDOW = 300
SLOW_LIMIT = 20
SLOW_WINDOW = 3600
SCAN_TARGETS = 15
L2TP_PAIR = 30

def register(_params)
  @fails = {}
  @scans = {}
  @l2tp = {}
  @lock = Mutex.new
end

def clock
  Time.now.to_i
end

def pick(text, regex)
  m = regex.match(text)
  m && m[1] && !m[1].empty? ? m[1] : nil
end

# [nazwa zdarzenia, użytkownik, adres] albo nil
def classify(text)
  case text
  when /%SEC_LOGIN-\d-LOGIN_FAILED/
    return ["net_login_failed", pick(text, /\[user:\s*([^\]]*?)\s*\]/i), pick(text, /\[Source:\s*([^\]\s]+)/i)]
  when /%SEC_LOGIN-\d-LOGIN_SUCCESS/
    return ["net_login", pick(text, /\[user:\s*([^\]]*?)\s*\]/i), pick(text, /\[Source:\s*([^\]\s]+)/i)]
  when /%PARSER-\d-CFGLOG_LOGGEDCMD/
    return [text =~ /command:\s*(no )?username\b/i ? "net_user_change" : "net_config_change", pick(text, /User:\s*(\S+)/i), nil]
  when /%SYS-\d-CONFIG(_I)?:/
    return ["net_config_change", pick(text, /\bby (\S+)/), pick(text, /\(([0-9a-fA-F:.]+)\)/)]
  when /%SYS-\d-(RESTART|RELOAD)/
    return ["net_reboot", nil, nil]
  # MikroTik: złe hasło wspólne IPsec albo hasło użytkownika L2TP. Sam "phase1 negotiation failed"
  # (send error, time up) i błędy ph2 to kłopoty z łączem albo konfiguracją - nie są próbą zgadnięcia hasła.
  when /\b(\d{1,3}(?:\.\d{1,3}){3}) (?:parsing packet failed, possible cause: wrong password|failed to pre-process ph1 packet|invalid pre-?shared key)/i
    return ["net_login_failed", "ipsec", $1]
  # Skaner VPN bez klucza: propozycje szyfrowania, których router nie przyjmuje.
  when /\b(\d{1,3}(?:\.\d{1,3}){3}) (?:failed to get valid proposal|no suitable proposal found)/i
    return ["net_vpn_probe", "ipsec", $1]
  # IKEv2: zła tożsamość albo nieudane uwierzytelnienie (adres bywa w tej samej linii, ale nie zawsze).
  when /\b(?:identity not found for peer|peer's ID does not match|EAP (?:authentication )?failed|got fatal error: AUTHENTICATION_FAILED)/i
    return ["net_login_failed", "ipsec", pick(text, /\b(\d{1,3}(?:\.\d{1,3}){3})\b/)]
  when /(?:\A|[,:] ?|\s)user <?([^\s<>]+)>? authentication failed/i
    return ["net_login_failed", $1, pick(text, /(?:\bfrom |\A<|[\s,:]<)(?<!user <)(\d{1,3}(?:\.\d{1,3}){3})/) ]
  # Nazwę użytkownika wpisuje atakujący (może w niej być "x from 198.51.100.9"), więc liczy się ostatni adres w linii.
  when /\blogin failure for user (.*) from (\S+)(?: via \S+)?\s*\z/
    return ["net_login_failed", $1, $2]
  when /\Auser (\S+) logged in(?: from (\S+))?/
    return ["net_login", $1, $2]
  # Udane zestawienie VPN (PPP): "jan logged in, 10.0.0.5 from 203.0.113.7".
  when /\A(\S+) logged in, \S+ from (\d{1,3}(?:\.\d{1,3}){3})\s*\z/
    return ["net_login", $1, $2]
  when /\A(system |router )?(was )?rebooted\b/
    return ["net_reboot", nil, nil]
  when /\b(address list entry|dhcp lease|lease)\b.*\b(added|removed|changed)\b/
    return nil
  when /\A(.*?)\b(added|removed|changed|moved|enabled|disabled)\b by (?:\S*:)?([^\s:@()]+)(?:@([0-9a-fA-F:.]+))?/
    what, user, ip = $1, $3, $4
    return [what =~ /\A(user|ssh user key) / ? "net_user_change" : "net_config_change", user, ip]
  end
  nil
end

def classify_fortigate(kv)
  user = kv["user"]
  ip = kv["srcip"] || pick(kv["ui"].to_s, /\(([0-9a-fA-F:.]+)\)/)
  desc = kv["logdesc"].to_s
  if desc =~ /admin login failed/i || (kv["action"] == "login" && kv["status"] == "failed")
    ["net_login_failed", user, ip]
  elsif desc =~ /admin login successful/i || (kv["action"] == "login" && kv["status"] == "success")
    ["net_login", user, ip]
  elsif kv["cfgpath"]
    [kv["cfgpath"] =~ /\Asystem\.(admin|api-user)/ ? "net_user_change" : "net_config_change", user, ip]
  elsif (kv["subtype"] == "ips" && %w[high critical].include?(kv["severity"])) || (kv["subtype"] == "virus" && kv["eventtype"].to_s =~ /infected|malware/)
    ["net_threat", user, kv["srcip"]]
  elsif kv["subtype"] == "system" && desc =~ /\b(started|restarted|rebooted|shutdown)\b/i
    ["net_reboot", nil, nil]
  end
end

def extra(event, name, message)
  copy = LogStash::Event.new(event.to_hash)
  copy.set("event_name", name)
  copy.set("message", message)
  copy.set("[@metadata][kind]", "network")
  copy
end

def purge(table, now, window)
  table.delete_if { |_, row| row[:times].empty? || row[:times].last < now - window } if table.size > 5000
end

def brute_force(event, name, device, user, ip)
  now = clock
  key = "#{device}|#{ip}"
  @lock.synchronize do
    purge(@fails, now, SLOW_WINDOW)
    row = (@fails[key] ||= { times: [], users: [], fired: 0 })
    row[:times].reject! { |t| t < now - SLOW_WINDOW }
    row[:users].clear if row[:times].empty?
    if name == "net_login_failed"
      row[:times] << now
      row[:times].shift if row[:times].size > 1000
      row[:users] |= [user.to_s] if row[:users].size < 10
      recent = row[:times].count { |t| t >= now - WINDOW }
      if recent >= LIMIT
        return nil if row[:fired] > now - WINDOW
        text = "#{recent} failed logins from #{ip || 'unknown address'} (users: #{row[:users].join(', ')})"
      elsif row[:times].size >= SLOW_LIMIT
        return nil if row[:fired] > now - SLOW_WINDOW
        text = "#{row[:times].size} failed logins within an hour from #{ip || 'unknown address'} (users: #{row[:users].join(', ')})"
      else
        return nil
      end
      row[:fired] = now
      return extra(event, "net_bruteforce", text)
    end
    count = row[:times].size
    tried = row[:times].count { |t| t >= now - WINDOW } >= LIMIT || count >= SLOW_LIMIT
    @fails.delete(key)
    tried ? extra(event, "net_bruteforce_success", "#{count} failed logins from #{ip}, then login as #{user}") : nil
  end
end

# Sondowanie IPsec: ten sam próg co logowania, osobny licznik.
def vpn_probe(event, device, ip)
  now = clock
  key = "#{device}|#{ip}|probe"
  @lock.synchronize do
    purge(@fails, now, SLOW_WINDOW)
    row = (@fails[key] ||= { times: [], users: [], fired: 0 })
    row[:times].reject! { |t| t < now - WINDOW }
    row[:times] << now
    row[:times].shift if row[:times].size > 1000
    return nil if row[:times].size < LIMIT || row[:fired] > now - WINDOW
    row[:fired] = now
    extra(event, "net_vpn_scan", "#{row[:times].size} rejected IPsec proposals from #{ip}")
  end
end

# Linia zapory MikroTika z przedrostkiem siemdb-drop: [źródło, cel "adres:port"] albo nil.
def firewall_drop(text)
  return nil unless text.start_with?("siemdb-drop")
  m = /, (\d{1,3}(?:\.\d{1,3}){3}):\d+->(\d{1,3}(?:\.\d{1,3}){3}:\d+)/.match(text)
  m ? [m[1], m[2]] : [nil, nil]
end

def port_scan(event, device, ip, target)
  now = clock
  key = "#{device}|#{ip}"
  @lock.synchronize do
    @scans.delete_if { |_, row| row[:seen] < now - WINDOW } if @scans.size > 20_000
    row = (@scans[key] ||= { targets: {}, seen: now, fired: 0 })
    row[:seen] = now
    row[:targets].delete_if { |_, t| t < now - WINDOW }
    row[:targets][target] = now if row[:targets].size < 500 || row[:targets].key?(target)
    return nil if row[:targets].size < SCAN_TARGETS || row[:fired] > now - WINDOW
    row[:fired] = now
    ports = row[:targets].keys.map { |t| t.split(":").last.to_i }.uniq.sort.first(30)
    extra(event, "net_portscan", "#{row[:targets].size} blocked connections from #{ip} in 5 minutes (ports: #{ports.join(', ')})")
  end
end

# L2TP: router podaje adres w linii "first L2TP UDP packet received from ...", a złe hasło w następnej, bez adresu.
# Adres jest dopisywany tylko wtedy, gdy w ostatnich 30 sekundach zaczynał połączenie dokładnie jeden.
def l2tp_seen(device, ip)
  now = clock
  @lock.synchronize do
    @l2tp.delete_if { |_, row| row.values.max.to_i < now - L2TP_PAIR } if @l2tp.size > 2000
    row = (@l2tp[device] ||= {})
    row.delete_if { |_, t| t < now - L2TP_PAIR }
    row[ip] = now if row.size < 50
  end
end

def l2tp_source(device)
  now = clock
  @lock.synchronize do
    live = (@l2tp[device] || {}).select { |_, t| t >= now - L2TP_PAIR }
    live.size == 1 ? live.keys.first : nil
  end
end

def filter(event)
  # Logi serwera WWW zawierają tekst od odwiedzającego (adres, przeglądarka) - nie mogą udawać logu routera.
  return [event] if event.get("program").to_s =~ /\A(apache|nginx)-/

  text = "#{event.get('tag')} #{event.get('message')}".strip.gsub(/\s+/, " ")
  found = nil
  device = nil
  if (m = /(?:\A|\s)siemdb-(\d{1,9}):?\s+(.*)\z/m.match(text))
    device = "netdev:#{m[1]}"
    topics = m.pre_match.split(" ").last
    event.set("topics", topics.split(",")) if topics && topics.include?(",")
    text = m[2]
  elsif text =~ /\bdevid="?([A-Z0-9]{8,24})"?/ && text =~ /\blogid=/
    kv = {}
    text.scan(/(\w+)=("(?:[^"\\]|\\.)*"|\S+)/) { |k, v| kv[k] = v.delete_prefix('"').delete_suffix('"') }
    device = "netserial:#{kv['devid']}"
    event.set("[host][name]", kv["devname"]) if kv["devname"]
    found = classify_fortigate(kv)
  elsif text =~ /%[A-Z][A-Z0-9_]*-(?:[A-Z0-9_]+-)?\d-[A-Z0-9_]+:/ # Cisco bez znacznika: urządzenie po nazwie albo adresie
    found = classify(text)
  elsif (dev = event.get("[@metadata][dev]").to_s) != "" # bez znacznika, ale agent relay zna adres urządzenia
    device = "netdev:#{dev}"
    topics = text[/\A[a-z0-9!-]+(,[a-z0-9!-]+)+/]
    text = text.sub(/\A[a-z0-9!-]+(,[a-z0-9!-]+)+:?\s+/, "")
  else
    return [event]
  end
  device ||= "netdev:#{event.get('[@metadata][dev]')}" if event.get("[@metadata][dev]").to_s != ""
  counted = device || event.get("[host][name]")

  if device && device.start_with?("netdev:") && found.nil?
    # Zapora loguje każdy odrzucony pakiet - do indeksu idzie tylko wykryty skan.
    src, target = firewall_drop(text)
    if text.start_with?("siemdb-drop")
      scan = src && port_scan(event, counted, src, target)
      return [] unless scan
      scan.set("event_tool", "network")
      scan.set("[host][uid]", device)
      scan.set("[source][ip]", src)
      received = event.get("received_at")
      scan.set("@timestamp", LogStash::Timestamp.new(received)) if received
      return [scan]
    end
    # Inne linie zapory (reguły NAT albo filtra z własnym logowaniem) to setki wpisów na minutę bez wartości dla wykrywania.
    return [] if topics.to_s.split(",").include?("firewall")
    l2tp_seen(counted, $1) if text =~ /first L2TP UDP packet received from (\d{1,3}(?:\.\d{1,3}){3})/
    found = classify(text)
    if found && found[0] == "net_login_failed" && found[2].nil? && "#{topics} #{text}" =~ /l2tp/i
      found[2] = l2tp_source(counted)
    end
  end

  event.set("[@metadata][kind]", "network")
  event.set("event_tool", "network")
  event.set("message", text)
  event.set("[host][uid]", device) if device
  # Zegar urządzenia bywa przestawiony, dlatego liczy się chwila odebrania.
  received = event.get("received_at")
  event.set("@timestamp", LogStash::Timestamp.new(received)) if received
  return [event] unless found

  name, user, ip = found
  event.set("event_name", name)
  event.set("[user][name]", user) if user
  valid = begin
    ip && IPAddr.new(ip)
  rescue StandardError
    nil
  end
  event.set("[source][ip]", ip) if valid
  if name == "net_vpn_probe"
    more = valid ? vpn_probe(event, counted, ip) : nil
    return more ? [event, more] : [event]
  end
  return [event] unless name == "net_login_failed" || (name == "net_login" && ip)

  more = brute_force(event, name, counted, user, ip)
  more ? [event, more] : [event]
end
