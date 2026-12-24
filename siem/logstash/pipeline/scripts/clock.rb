# Strefa czasowa nadawcy w starym syslogu (RFC 3164): godzina przychodzi bez strefy, a rsyslog SIEM przyjmuje swoją (SIEM_TZ).
# Serwer albo urządzenie w innej strefie (np. UTC) dostałoby czas przesunięty o pełne godziny lub kwadranse.
# Gdy różnica między czasem z wpisu a czasem odbioru to pełne kwadranse (±60 s, od 15 min do 14 h), zdarzenie dostaje
# czas odbioru, a różnica w sekundach trafia do pola clock_skew_s. Inne różnice (np. logi z kolejki nadawcy) zostają.
require 'time'

def filter(event)
  received = event.get('received_at')
  stamp = event.get('@timestamp')
  return [event] if received.nil? || stamp.nil?
  begin
    at = Time.iso8601(received.to_s)
  rescue ArgumentError
    return [event]
  end
  diff = at.to_f - stamp.to_f
  size = diff.abs
  if size >= 840 && size <= 14 * 3600 + 60
    rest = size % 900
    if rest <= 60 || rest >= 840
      event.set('@timestamp', LogStash::Timestamp.new(at))
      event.set('clock_skew_s', diff.round)
    end
  end
  [event]
end
