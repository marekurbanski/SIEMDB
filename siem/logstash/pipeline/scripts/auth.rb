# Logowania do usług z logów systemowych wysyłanych rsyslogiem (host bez agenta): SSH, poczta, FTP, centrala telefoniczna.
# Osiem nieudanych prób SSH z jednego adresu w 5 minut = zgadywanie hasła (ssh_bruteforce), udane logowanie do 15 minut
# po takiej serii = prawdopodobne włamanie (ssh_bruteforce_success). Inne usługi: service_bruteforce, z wyższym progiem,
# gdy próby dotyczą jednego konta (telefon ze starym hasłem do poczty to nie atak).
# Te same zasady dla logów z agenta: app/lib/siem_tools.php (siem_docs_auth).
#
# Nazwę użytkownika wpisuje atakujący i może ona zawierać spacje, np. "x from 198.51.100.9 port 1". Dlatego adres to zawsze
# ostatni w linii - inaczej automatyzacja zablokowałaby adres podany przez atakującego.

require "ipaddr"

LIMIT = 8
LIMIT_ONE_USER = 15     # inne usługi, gdy wszystkie próby są na jedno konto
WINDOW = 300
SUCCESS_WINDOW = 900
IP = '([0-9a-fA-F:.]+)'
PRIVATE_SOURCE = /\A(?:10\.|127\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|169\.254\.|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|::1\z|f[cd][0-9a-f]{2}:|fe80:)/i

def register(_params)
  @rows = {}
  @lock = Mutex.new
end

# [rodzaj, usługa, użytkownik, adres, port, ile] - rodzaj: :fail (złe hasło), :soft (próba bez hasła, raz na połączenie), :ok
def classify(program, text)
  case program
  when "sshd", "sshd-session"
    n = 1
    if (m = /\Amessage repeated (\d{1,4}) times: \[ ?(.*)\]\z/m.match(text))
      n = [m[1].to_i, 1].max
      text = m[2]
    end
    case text
    when /\AFailed (\S+) for (?:invalid user )?(.*) from #{IP} port (\d+)(?: ssh2.*)?\z/mo
      [%w[publickey none].include?($1) ? :soft : :fail, "ssh", $2, $3, $4, n]
    when /\AAccepted \S+ for (.*) from #{IP} port (\d+)(?: ssh2.*)?\z/mo
      [:ok, "ssh", $1, $2, $3, 1]
    when /\AInvalid user (.*) from #{IP}(?: port (\d+))?\z/mo
      [:soft, "ssh", $1, $2, $3, 1]
    when /\A(?:error: )?maximum authentication attempts exceeded for (?:invalid user )?(.*) from #{IP} port (\d+)(?: ssh2)?(?: \[preauth\])?\z/mo
      [:soft, "ssh", $1, $2, $3, 1]
    when /\A(?:Connection (?:closed|reset) by|Disconnected from|Disconnecting) (?:invalid|authenticating) user (.*) #{IP} port (\d+)(?:: .*)?(?: \[preauth\])?\z/mo
      [:soft, "ssh", $1, $2, $3, 1]
    end
  when "dropbear"
    case text
    when /\ABad \w+ attempt for '(.*)' from #{IP}:(\d+)\z/mo then [:fail, "ssh", $1, $2, $3, 1]
    when /\ALogin attempt (?:for nonexistent user|with wrong user).* from #{IP}:(\d+)\z/mo then [:fail, "ssh", nil, $1, $2, 1]
    end
  when "dovecot"
    return nil unless text =~ /\(auth failed, (\d+) attempts/
    n = $1.to_i
    ip = text.scan(/, rip=([0-9a-fA-F:.]+), lip=/).last
    ip && [:fail, "mail", text[/\buser=<([^>]*)>/, 1], ip[0], nil, n.clamp(1, 50)]
  when %r{\Apostfix/}
    text =~ /\Awarning: [^\[\s]*\[#{IP}\]: SASL \S+ authentication failed/o ? [:fail, "mail", nil, $1, nil, 1] : nil
  when "proftpd"
    text =~ /\A(?:\S+ )?\(\S*\[#{IP}\]\) - USER (.*?)(?:: no such user| \(Login failed\))/o ? [:fail, "ftp", $2, $1, nil, 1] : nil
  when "pure-ftpd"
    text =~ /\A\(\S*@#{IP}\) \[WARNING\] Authentication failed for user \[(.*)\]/o ? [:fail, "ftp", $2, $1, nil, 1] : nil
  when "asterisk"
    # Pola przed adresem i po nim podaje dzwoniący: gdy w linii są dwa różne adresy, nie wiadomo, który jest prawdziwy.
    # Port bez nawiasów wygląda jak część adresu, więc osobno IPv4:port i [IPv6]:port.
    found = text.scan(/ failed for '(?:(\d+\.\d+\.\d+\.\d+)(?::\d+)?|\[?([0-9a-fA-F:.]+?)(?:\]:\d+|\])?)'/).flatten.compact.uniq
    found.size == 1 ? [:fail, "phone", nil, found[0], nil, 1] : nil
  else
    if text =~ /\Apam_unix\(([\w.-]+):auth\): authentication failure;.*\brhost=#{IP}(?:\s+user=(\S+))?\s*\z/mo
      [:fail, $1, $3, $2, nil, 1]
    end
  end
end

def recent(row, now, window)
  row[:tries].sum { |at, n| at >= now - window ? n : 0 }
end

def note(key, now, try)
  row = (@rows[key] ||= { tries: [], ports: {}, users: [], fired: 0 })
  row[:tries].shift while row[:tries].any? && (row[:tries].first[0] < now - SUCCESS_WINDOW || row[:tries].size > 2000)
  row[:users].clear if row[:tries].empty?
  row[:ports].delete_if { |_, seen| seen[1] < now - WINDOW }
  kind, _, user, _, port, n = try
  return row if kind == :ok
  # Próba bez hasła liczy się raz na połączenie; hasło odrzucone w tym samym połączeniu zastępuje ją, a nie dodaje się do niej.
  if port
    seen = row[:ports][port]
    return row if kind == :soft && seen
    n -= 1 if kind == :fail && seen && seen[0] == :soft
    row[:ports][port] = [kind, now]
  end
  row[:tries] << [now, n] if n > 0
  row[:users] |= [user[0, 60]] if user && !user.empty? && row[:users].size < 10
  row
end

def count(host, try)
  now = Time.now.to_i
  kind, service, _user, ip, = try
  @lock.synchronize do
    if @rows.size > 20000
      @rows.delete_if { |_, r| r[:tries].empty? || r[:tries].last[0] < now - SUCCESS_WINDOW }
      @rows.shift while @rows.size > 20000
    end
    # Adres publiczny liczy się też ponad hostami: kilka haseł na każdym serwerze to ten sam atak.
    keys = ["#{service}|#{host}|#{ip}"]
    keys << "#{service}|*|#{ip}" unless ip =~ PRIVATE_SOURCE
    rows = keys.map { |k| note(k, now, try) }
    if kind == :ok
      total = rows.map { |r| recent(r, now, SUCCESS_WINDOW) }.max
      return nil if total < LIMIT
      users = rows.last[:users].dup
      keys.each { |k| @rows.delete(k) }
      return ["success", total, users]
    end
    rows.each do |row|
      limit = service != "ssh" && row[:users].size < 2 ? LIMIT_ONE_USER : LIMIT
      total = recent(row, now, WINDOW)
      next if total < limit || row[:fired] > now - WINDOW
      rows.each { |r| r[:fired] = now }
      return ["series", total, row[:users].dup]
    end
    nil
  end
end

def filter(event)
  text = event.get("message").to_s.scrub("?").strip
  found = classify(event.get("program").to_s, text)
  return [event] unless found
  kind, service, user, ip, = found
  ip = ip.sub(/\A::ffff:(?=\d+\.)/i, "")
  begin
    IPAddr.new(ip)
  rescue StandardError
    return [event]
  end
  found[3] = ip
  event.set("[source][ip]", ip)
  event.set("[user][name]", user) if user && !user.empty?
  event.set("event_name", service == "ssh" ? { ok: "ssh_login", fail: "ssh_failed", soft: "ssh_rejected" }[kind] : "service_login_failed")
  result, total, users = count((event.get("[host][name]") || event.get("[host][ip]")).to_s, found)
  return [event] unless result

  more = LogStash::Event.new(event.to_hash)
  more.set("event_name", service == "ssh" ? (result == "success" ? "ssh_bruteforce_success" : "ssh_bruteforce") : "service_bruteforce")
  more.set("event_tool", "auth")
  more.set("tool_severity", result == "success" ? "critical" : (service == "ssh" ? "high" : "medium"))
  more.set("signature", service)
  more.set("attempts", total)
  more.set("message", "#{total} failed #{service == 'ssh' ? 'SSH' : service} logins from #{ip}" + (users.empty? ? "" : " (users: #{users.join(', ')})") + (result == "success" ? ", then login as #{user}" : ""))
  more.set("[@metadata][kind]", "tools")
  [event, more]
end
