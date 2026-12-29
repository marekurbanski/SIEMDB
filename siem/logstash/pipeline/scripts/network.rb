# Logi routerów, przełączników i zapór (MikroTik, Cisco, FortiGate): rozpoznaje urządzenie i rodzaj zdarzenia.
# Urządzenie przedstawia się znacznikiem "siemdb-<numer>" (polecenia z numerem pokazuje portal) albo numerem seryjnym (FortiGate).
# Osiem nieudanych logowań z jednego adresu w 5 minut = próba odgadnięcia hasła (osobne zdarzenie).

require "ipaddr"

LIMIT = 8
WINDOW = 300

def register(_params)
  @fails = {}
  @lock = Mutex.new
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
  when /(?:\A|[,:] ?|\s)user <?([^\s<>]+)>? authentication failed/i
    return ["net_login_failed", $1, pick(text, /(?:\bfrom |\A<|[\s,:]<)(?<!user <)(\d{1,3}(?:\.\d{1,3}){3})/) ]
  # Nazwę użytkownika wpisuje atakujący (może w niej być "x from 198.51.100.9"), więc liczy się ostatni adres w linii.
  when /\blogin failure for user (.*) from (\S+)(?: via \S+)?\s*\z/
    return ["net_login_failed", $1, $2]
  when /\Auser (\S+) logged in(?: from (\S+))?/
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

def brute_force(event, name, device, user, ip)
  now = Time.now.to_i
  key = "#{device}|#{ip}"
  @lock.synchronize do
    @fails.delete_if { |_, row| row[:times].empty? || row[:times].last < now - WINDOW } if @fails.size > 5000
    row = (@fails[key] ||= { times: [], users: [], fired: 0 })
    row[:times].reject! { |t| t < now - WINDOW }
    row[:users].clear if row[:times].empty?
    if name == "net_login_failed"
      row[:times] << now
      row[:times].shift if row[:times].size > 1000
      row[:users] |= [user.to_s] if row[:users].size < 10
      return nil if row[:times].size < LIMIT || row[:fired] > now - WINDOW
      row[:fired] = now
      return extra(event, "net_bruteforce", "#{row[:times].size} failed logins from #{ip || 'unknown address'} (users: #{row[:users].join(', ')})")
    end
    count = row[:times].size
    @fails.delete(key)
    count >= LIMIT ? extra(event, "net_bruteforce_success", "#{count} failed logins from #{ip}, then login as #{user}") : nil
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
    found = classify(text)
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
    text = text.sub(/\A[a-z0-9!-]+(,[a-z0-9!-]+)+:?\s+/, "")
    found = classify(text)
  else
    return [event]
  end
  device ||= "netdev:#{event.get('[@metadata][dev]')}" if event.get("[@metadata][dev]").to_s != ""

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
  return [event] unless %w[net_login net_login_failed].include?(name) && (ip || text.include?("authentication failed"))

  more = brute_force(event, name, device || event.get("[host][name]"), user, ip)
  more ? [event, more] : [event]
end
