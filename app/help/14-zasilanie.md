# Akcje zasilania i dziennik
<!-- grupa: Administracja | strony: power | opis: Restart, wyłączenie i włączenie z poziomu panelu – z potwierdzeniem, dziennikiem i trybem próbnym. -->

## Przyciski w nagłówku karty

Karty serwerów, wirtualizatorów, maszyn VM i urządzeń sieciowych mają w nagłówku przyciski akcji: restart, wyłączenie, a dla maszyn także włączenie. Widzi je tylko użytkownik z uprawnieniem „Akcje zasilania”.

- Każda akcja wymaga **potwierdzenia przez wpisanie nazwy** elementu.
- Akcja wykonuje się przez zapisany dostęp skanujący albo dostęp do zarządzania (SSH / API) tego elementu.

## Tryb próbny

Domyślnie akcje działają w **trybie próbnym**: panel pokazuje, co by wykonał, zapisuje wpis w dzienniku, ale **nic nie wysyła do urządzeń**. Nagłówek karty oznacza to znaczkiem „tryb próbny”.

Prawdziwe wykonywanie włącza administrator serwera wpisem `SYSMON_POWER_ENABLED=1` w pliku `.env` i poleceniem `./run.sh`.

> Zanim włączysz prawdziwe wykonywanie, sprawdź w dzienniku kilka akcji próbnych – zobaczysz dokładnie, jakie polecenie trafiłoby do urządzenia.

## Dziennik akcji

`Dziennik akcji` w menu pokazuje każdą akcję: kto, kiedy, na czym, jakie polecenie, w jakim trybie i z jakim wynikiem. Wpisy zostają także po usunięciu elementu – jako ślad audytowy. Okres przechowywania ustawia się w [Ustawieniach](help:ustawienia).

## Ograniczenia

- Akcje wykonuje portal. Urządzenia osiągalne tylko przez [sondę](help:sondy) nie obsługują akcji zasilania.
