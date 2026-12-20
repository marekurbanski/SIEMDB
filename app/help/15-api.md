# API i tokeny
<!-- grupa: Administracja | strony: api, apidocs | opis: Dostęp dla innych systemów, agentów i sond – tokeny, zakresy i synchronizacja w obie strony. -->

API pozwala innym systemom czytać i zapisywać ewidencję, pytać o wersje oprogramowania oraz wysyłać wyniki skanów. Pełna lista operacji z przykładami w curl, PHP, Pythonie, JavaScripcie i PowerShellu jest w [Dokumentacji API](index.php?page=apidocs) – tam też można każde żądanie wypróbować.

## Tokeny

`Ustawienia → API → Tokeny i dziennik` (tylko administrator):

- Każdy klient – zespół, system, agent – dostaje **własny token** z zakresami:

| Zakres | Pozwala na |
|---|---|
| `read` | odczyt ewidencji, wersji i oprogramowania |
| `write` | dodawanie i zmianę elementów |
| `ingest` | wysyłanie wyników skanów (agent) |
| `probe` | pracę sondy – token powstaje razem z sondą w „Agenty skanujące” |

- Token widać **tylko raz**, zaraz po utworzeniu. W bazie zostaje jego skrót, więc zgubionego tokenu nie da się odczytać – odwołaj go i utwórz nowy.
- Token można **odwołać** i nadać mu **termin ważności**.
- Lista pokazuje ostatnie użycie i licznik, a **dziennik** – każde żądanie, także odrzucone.

> Dawaj tylko potrzebne zakresy. Token widzi całą ewidencję (bez haseł, kluczy i kont) – nie podlega ograniczeniom użytkowników.

## Pierwsze żądanie

```
curl -H "Authorization: Bearer $TOKEN" https://adres-portalu/api.php/v1/ping
```

Odpowiedź zawiera nazwę tokenu i jego zakresy. Token zawsze podaje się w nagłówku, nigdy w adresie.

## Synchronizacja z innym systemem

- **`external_id`** – identyfikator elementu w obcym systemie. Kolejny zapis z tym samym `external_id` aktualizuje ten sam element. Jest zapisywany razem ze źródłem tokenu, więc dwa zespoły mogą używać tych samych numerów.
- **`match`** – pola (np. nazwa, adres zarządzania), po których szukać elementu, który już jest w ewidencji, np. utworzonego przez skan. Bez tego pierwsza synchronizacja dublowałaby urządzenia.
- **`updated_since`** – elementy zmienione od podanej chwili; podstawa synchronizacji przyrostowej w drugą stronę.

Przy konflikcie obowiązuje ostatni zapis, a pola uzupełniane przez skany nadpisze następny skan urządzenia.

## Czego API nie robi

- Nie udostępnia haseł, kluczy, kont na urządzeniach ani raportów agentów.
- Nie usuwa elementów – usuwanie, ze sprzątaniem powiązań, jest tylko w panelu.

## Specyfikacja OpenAPI

Na stronie dokumentacji jest plik `openapi.json` (także pod `/api.php/v1/openapi.json`). Można go wczytać do Swagger UI, Postmana albo generatora klienta w dowolnym języku.

## Agent a token

Adres `agent.php` przyjmuje raporty tylko z ważnym tokenem o zakresie `ingest` (zmienna `SYS_MON_TOKEN` agenta). Na stronie tokenów jest przełącznik, który czasowo wyłącza to wymaganie na okres przepinania starych agentów – domyślnie jest włączone. Szczegóły: [Agent na hoście](help:agent).
