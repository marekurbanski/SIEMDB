# Logi Apache z mod_security: próby skanowania i ataki na serwer WWW.
# web_scan   - żądanie na sam adres IP albo nieznaną nazwę (domyślna strona "catchall" z regułą SIEMDB, opis w Pomocy).
# web_attack - reguły OWASP CRS uznały żądanie za atak (suma punktów ponad próg, reguła 949110).
# Pozostałe trafienia CRS zostają zwykłymi logami. Zdarzenia trafiają do indeksu siem-tools, gdzie działa detektor.

# Logi dostępu (access.log) przychodzą z serwera jako program "apache-access" albo "nginx-access":
# web_download - serwer oddał (200/206) plik, którego nie powinien: .env, .git, .inc, kopie, klucze itp.
# web_exploit  - żądanie niesie ładunek ataku (SQL injection, XSS, wyjście z katalogu, wykonanie poleceń, SSRF, SSTI).
# web_probe    - szukanie plików i luk: wrażliwe pliki, adresy znanych dziur, rozpoznanie API, narzędzie skanujące.
# web_login    - POST na stronę logowania albo odpowiedź 401.
# web_notfound - odpowiedź 400/403/404/405 na pozostałe żądania (zgadywanie adresów).
# web_crawl    - jeden adres pyta w minutę o bardzo wiele różnych adresów (także gdy strona na wszystko odpowiada 200).
# Ile żądań z jednego adresu to incydent, liczy portal (Ustawienia - SIEM). Pole attack_class mówi, co rozpoznano.
ACCESS_PROGRAMS = ["apache-access", "nginx-access"]
ACCESS_LINE = /\A(?:[^\s"]+:\d+ )?([0-9a-fA-F:.]+) \S+ \S+ \[[^\]]*\] "([A-Z]+) ([^ "]+)[^"]*" (\d{3}) \S+(?: "(?:[^"\\]|\\.)*" "((?:[^"\\]|\\.)*)")?/
SENSITIVE_PATH = %r{
  /\.(?:env|git(?:ignore|config|attributes|modules|-credentials)?|svn|hg|ssh|aws|kube|docker|npmrc|bash_history|ds_store|vscode|idea|claude)(?:[/._-]|\z) |
  /\.ht\w+ |
  \.(?:env|inc|sql|bak|old|orig|swp|save|log|md|pem|key|ya?ml|ini|conf|cfg|dist|dump|sh|py|patterns|phps)\z |
  \.(?:php|inc|conf|ini|ya?ml|json)[._~-](?:bak|old|save|orig|swp|\d+)\z | ~\z |
  /(?:backup|dump|database|db|www|site|web|public_html|wp-config)[._-]?[^/]{0,20}\.(?:sql\.gz|zip|tar|tar\.gz|tgz|rar|7z)\z |
  /(?:composer|package|package-lock|credentials|secrets?|aws-credentials)\.(?:json|lock)\z
}xi
# Ładunki ataku - nie zdarzają się w zwykłym ruchu, dlatego liczą się od pierwszego żądania.
EXPLOIT = {
  "sqli" => %r{union(?:\s|/\*.*?\*/)+(?:all\s+)?select | information_schema | \b(?:benchmark|extractvalue|updatexml|load_file|pg_sleep)\s*\( | \bsleep\s*\(\s*\d |
               waitfor\s+delay | into\s+(?:out|dump)file | xp_cmdshell | '\s*(?:or|and)\s+[^\s&=]{1,12}\s*=}xi,
  "xss" => %r{<\s*script | javascript: | <\s*(?:svg|img|iframe|body|details|video)\b[^>]*\bon[a-z]+\s*= | \bon(?:error|load|mouseover|focus)\s*= | document\.cookie}xi,
  "traversal" => %r{\.\./ | \.\.\\ | /etc/(?:passwd|shadow) | /proc/self | php://(?:input|filter) | (?:file|expect|gopher|dict)://|data://text}xi,
  "rce" => %r{\$\{jndi: | \(\)\s*\{\s*:;\s*\} | [?&=][^\s]*(?:/bin/(?:ba)?sh|cmd\.exe|<\?php) | [;|`]\s*(?:wget|curl|chmod|nc|bash|whoami|uname|id|cat)(?:\s|\z) |
              \bcmd=(?:id|whoami|cat|ls)\b | allow_url_include | auto_prepend_file | eval-stdin\.php | base64_decode\s*\( | shell_exec | passthru\s*\( | eyJhbGciOiJub25lI}xi,
  "ssrf" => %r{169\.254\.169\.254 | metadata\.google\.internal | <!ENTITY | <!DOCTYPE[^>]+(?:SYSTEM|PUBLIC)}xi,
  "ssti" => %r{\{\{\s*7\s*\*\s*7\s*\}\} | \$\{7\*7\} | \[\$(?:ne|gt|regex|where)\] | \$_(?:GET|POST|REQUEST)\[ | __proto__\[}xi,
}
EXPLOIT_AGENT = /\$\{jndi:|\(\)\s*\{\s*:;\s*\}/i
# Adresy, których nie ma w żadnej zwykłej aplikacji - liczą się zawsze.
EXPLOIT_PATH = %r{/(?:vendor/phpunit|boaform|HNAP1|_ignition/execute-solution|(?:c99|r57|wso|shell|cmd|webshell)\.php)}xi
# Adresy popularnych aplikacji i paneli - podejrzane dopiero wtedy, gdy serwer ich nie ma (odpowiedź 4xx).
APP_PATH = %r{/(?:wp-login\.php|wp-admin|wp-includes|wp-content|xmlrpc\.php|phpmyadmin|pma|adminer(?:\.php)?|phpinfo\.php|cgi-bin|server-status|server-info|
               solr/admin|owa/auth|ecp|autodiscover|geoserver|manager/html|telescope/requests|_profiler|_ignition|actuator|jenkins)(?:[/.?]|\z)}xi
# Rozpoznanie API: typowe adresy z list słów, gdy serwer ich nie ma.
RECON_PATH = %r{\A/(?:api/)?(?:v\d/)?(?:swagger|openapi|redoc|graphiql|graphql|api-docs|actuator|env|config|metrics|debug|console|internal)(?:[/.?]|\z)}i
MISSING = [400, 403, 404, 405, 410].freeze
ATTACK_AGENT = /sqlmap|nikto|nuclei|wpscan|acunetix|netsparker|gobuster|dirbuster|dirsearch|feroxbuster|ffuf|Fuzz Faster|wfuzz|masscan|zgrab|nessus|openvas|w3af|havij|hydra|\bnmap\b|projectdiscovery|katana|\bbbot\b|interact\.sh|oastify|BurpCollaborator|\.oast\.(?:fun|pro|live|site|online|me)/i
LOGIN_PATH = %r{(?:login|signin|logowanie|wp-login|xmlrpc|/auth(?:/|\.|\z))}i
SECRET_PARAM = /([?&](?:pass[a-z_]*|pwd|token|api_?key|key|secret|sid|session[a-z_]*|auth[a-z_]*|code)=)[^&\s"]*/i
# Pliki, o które przeglądarka pyta sama - ich brak to nie skanowanie.
HARMLESS_MISS = %r{\A/(?:favicon\.ico|robots\.txt|sitemap[\w.-]*\.xml|apple-touch-icon[\w.-]*\.png|browserconfig\.xml|ads\.txt|\.well-known/.*)\z}i
STATIC_FILE = /\.(?:css|js|mjs|map|png|jpe?g|gif|svg|webp|avif|ico|woff2?|ttf|eot|otf|mp4|webm|mp3|pdf)\z/i
PRIVATE_SOURCE = /\A(?:10\.|127\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|169\.254\.|::1\z|f[cd][0-9a-f]{2}:|fe80:)/i
# Seria: tyle różnych adresów strony od jednego klienta w tylu sekundach.
CRAWL_LIMIT = 60
CRAWL_WINDOW = 60
CRAWL_QUIET = 600

def register(_params)
  @crawl = {}
  @lock = Mutex.new
end

def url_decode(text)
  2.times { text = text.gsub("+", " ").gsub(/%([0-9a-fA-F]{2})/) { Regexp.last_match(1).hex.chr } }
  text.dup.force_encoding("UTF-8").scrub("?")
end

# [zdarzenie, rodzaj ataku] albo nil
def classify_access(method, target, status, agent)
  path = url_decode(target.split("?", 2).first.to_s)
  full = url_decode(target)
  sensitive = path =~ SENSITIVE_PATH && path !~ %r{\A/\.well-known/} && path !~ %r{/robots\.txt\z}
  return ["web_download", "secret_file"] if sensitive && (status == 200 || status == 206)
  EXPLOIT.each { |name, regex| return ["web_exploit", name] if full =~ regex }
  return ["web_exploit", "rce"] if agent.to_s =~ EXPLOIT_AGENT
  return ["web_probe", "secret_file"] if sensitive
  return ["web_probe", "scanner_tool"] if agent.to_s =~ ATTACK_AGENT
  return ["web_probe", "exploit_path"] if path =~ EXPLOIT_PATH
  if MISSING.include?(status)
    return ["web_probe", "app_path"] if path =~ APP_PATH
    return ["web_probe", "api_recon"] if path =~ RECON_PATH
  end
  return ["web_login", "login"] if (method == "POST" && path =~ LOGIN_PATH) || status == 401
  return ["web_notfound", "not_found"] if MISSING.include?(status) && path !~ HARMLESS_MISS
  nil
end

# Zlicza różne adresy strony na klienta; zwraca ich liczbę, gdy seria właśnie przekroczyła próg.
def crawl_burst(host, ip, path)
  return nil if ip =~ PRIVATE_SOURCE || path =~ STATIC_FILE
  now = Time.now.to_i
  @lock.synchronize do
    @crawl.delete_if { |_, row| row[:last] < now - CRAWL_QUIET } if @crawl.size > 5000
    row = (@crawl["#{host}|#{ip}"] ||= { paths: {}, fired: 0, last: now })
    row[:last] = now
    row[:paths].delete_if { |_, at| at < now - CRAWL_WINDOW }
    row[:paths][path[0, 200]] = now if row[:paths].size < CRAWL_LIMIT * 2
    return nil if row[:paths].size < CRAWL_LIMIT || row[:fired] > now - CRAWL_QUIET
    row[:fired] = now
    row[:paths].size
  end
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
  name, kind = classify_access(method, target[0, 4000], status.to_i, agent)
  out = [event]
  if @crawl && (count = crawl_burst(event.get("[host][name]").to_s, ip, target.split("?", 2).first.to_s))
    burst = LogStash::Event.new(event.to_hash)
    burst.set("message", "#{count} different addresses requested in #{CRAWL_WINDOW} s from #{ip}, last: #{masked[0, 500]}")
    burst.set("event_name", "web_crawl")
    burst.set("attack_class", "crawl")
    burst.set("event_tool", "weblog")
    burst.set("[@metadata][kind]", "tools")
    out << burst
  end
  return out unless name
  event.set("event_name", name)
  event.set("attack_class", kind)
  event.set("event_tool", "weblog")
  event.set("[@metadata][kind]", "tools")
  out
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
