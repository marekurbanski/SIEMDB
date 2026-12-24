# Logi Apache z mod_security: próby skanowania i ataki na serwer WWW.
# web_scan   - żądanie na sam adres IP albo nieznaną nazwę (domyślna strona "catchall" z regułą SIEMDB, opis w Pomocy).
# web_attack - reguły OWASP CRS uznały żądanie za atak (suma punktów ponad próg, reguła 949110).
# Pozostałe trafienia CRS zostają zwykłymi logami. Zdarzenia trafiają do indeksu siem-tools, gdzie działa detektor.

def filter(event)
  text = event.get("message").to_s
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
