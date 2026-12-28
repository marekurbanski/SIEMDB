# Logi Apache z mod_security: próby skanowania i ataki na serwer WWW.
# web_scan   - żądanie na sam adres IP albo nieznaną nazwę (domyślna strona "catchall" z regułą SIEMDB, opis w Pomocy).
# web_attack - reguły OWASP CRS uznały żądanie za atak (suma punktów ponad próg, reguła 949110).
# Pozostałe trafienia CRS zostają zwykłymi logami. Zdarzenia trafiają do indeksu siem-tools, gdzie działa detektor.

# Logi dostępu (access.log) przychodzą z serwera jako program "apache-access" albo "nginx-access":
# web_download - serwer oddał (200/206) plik, którego nie powinien: .env, .git, .inc, kopie, klucze itp.
# web_probe    - żądanie wygląda na atak (SQL injection, XSS, wyjście z katalogu, szukanie plików i luk).
# web_login    - POST na stronę logowania. Ile takich żądań z jednego adresu to atak, liczy portal (Ustawienia - SIEM).
ACCESS_PROGRAMS = ["apache-access", "nginx-access"]
ACCESS_LINE = /\A(?:[^\s"]+:\d+ )?([0-9a-fA-F:.]+) \S+ \S+ \[[^\]]*\] "([A-Z]+) ([^ "]+)[^"]*" (\d{3}) \S+(?: "(?:[^"\\]|\\.)*" "((?:[^"\\]|\\.)*)")?/
SENSITIVE_PATH = %r{
  /\.(?:env|git|svn|hg|ssh|aws|ht|vscode|idea|claude)(?:[/._-]|\z) |
  \.(?:env|inc|sql|bak|old|orig|swp|save|log|md|pem|key|ya?ml|ini|conf|cfg|dist|dump|sh|py|patterns|phps)\z |
  \.(?:php|inc|conf)[._~-](?:bak|old|save|orig|swp|\d+)\z | ~\z |
  /(?:composer|package|package-lock|credentials|secrets?|aws-credentials)\.(?:json|lock)\z
}xi
ATTACK_REQUEST = %r{
  union(?:\s|/\*.*?\*/)+(?:all\s+)?select | information_schema | \bsleep\s*\(\s*\d | \bbenchmark\s*\( | '\s*or\s+'?1'?\s*=\s*'?1 |
  <\s*script | javascript: | \bon(?:error|load)\s*= |
  \.\./ | /etc/passwd | /proc/self | php://(?:input|filter) |
  \$\{jndi: | ;\s*(?:wget|curl|bash|cat)\s | \bcmd=(?:id|whoami|cat|ls)\b |
  wp-login\.php | xmlrpc\.php | /wp-content/plugins/ | phpmyadmin | /vendor/phpunit | /cgi-bin/ | /actuator(?:/|\z) | /_profiler | /server-status
}xi
ATTACK_AGENT = /sqlmap|nikto|nmap|masscan|nuclei|ffuf|gobuster|dirbuster|wpscan|zgrab|feroxbuster|hydra|acunetix|netsparker/i
LOGIN_PATH = %r{(?:login|signin|logowanie|wp-login|xmlrpc|/auth(?:/|\.|\z))}i
SECRET_PARAM = /([?&](?:pass[a-z_]*|pwd|token|api_?key|key|secret|sid|session[a-z_]*|auth[a-z_]*|code)=)[^&\s"]*/i

def url_decode(text)
  2.times { text = text.gsub("+", " ").gsub(/%([0-9a-fA-F]{2})/) { Regexp.last_match(1).hex.chr } }
  text.dup.force_encoding("UTF-8").scrub("?")
end

def classify_access(method, target, status, agent)
  path = url_decode(target.split("?", 2).first.to_s)
  full = url_decode(target)
  return "web_download" if (status == 200 || status == 206) && path !~ %r{\A/\.well-known/} && path =~ SENSITIVE_PATH && path !~ %r{/robots\.txt\z}
  return "web_probe" if path =~ SENSITIVE_PATH || full =~ ATTACK_REQUEST || agent.to_s =~ ATTACK_AGENT
  return "web_login" if method == "POST" && path =~ LOGIN_PATH
  nil
end

def access_event(event, text)
  m = ACCESS_LINE.match(text)
  return [event] unless m
  ip, method, target, status, agent = m.captures
  masked = text.gsub(SECRET_PARAM, '\1[hidden]')
  event.set("message", masked)
  event.set("[source][ip]", ip)
  event.set("[url][path]", target.gsub(SECRET_PARAM, '\1[hidden]')[0, 2000])
  event.set("[http][response][status_code]", status.to_i)
  name = classify_access(method, target[0, 4000], status.to_i, agent)
  return [event] unless name
  event.set("event_name", name)
  event.set("event_tool", "weblog")
  event.set("[@metadata][kind]", "tools")
  [event]
end

def filter(event)
  text = event.get("message").to_s
  return access_event(event, text.scrub("?").lstrip) if ACCESS_PROGRAMS.include?(event.get("program").to_s)
  return [event] unless text.include?("ModSecurity: ")

  name = if text.include?("SIEMDB catchall")
           "web_scan"
         elsif text.include?('[id "949110"]')
           "web_attack"
         end
  return [event] unless name

  event.set("event_name", name)
  event.set("event_tool", "modsecurity")
  event.set("[@metadata][kind]", "tools")
  if (m = /\[client ([0-9a-fA-F:.]+?)(?::\d+)?\]/.match(text))
    event.set("[source][ip]", m[1])
  end
  if (m = /\[hostname "([^"]{1,255})"\]/.match(text))
    event.set("[url][domain]", m[1])
  end
  if (m = /\[uri "([^"]{1,2000})"\]/.match(text))
    event.set("[url][path]", m[1])
  end
  [event]
end
