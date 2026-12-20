# Akcje zasilania i dziennik
<!-- grupa: Administracja | strony: power | opis: Restart, wyłączenie i włączenie z poziomu panelu – z potwierdzeniem i dziennikiem. -->

## Przyciski w nagłówku karty

Karty serwerów, wirtualizatorów, maszyn VM i urządzeń sieciowych mają w nagłówku przyciski akcji: restart, wyłączenie, a dla maszyn także włączenie. Widzi je tylko użytkownik z uprawnieniem „Akcje zasilania”.

- Każda akcja wymaga **potwierdzenia przez wpisanie nazwy** elementu.
- Akcja wykonuje się przez zapisany dostęp skanujący albo dostęp do zarządzania (SSH / API) tego elementu.

## Wykonanie

Akcja wykonuje się od razu po potwierdzeniu. Dawny tryb próbny został usunięty – kto ma uprawnienie, ten naprawdę restartuje i wyłącza. Starsze wpisy próbne zostają w dzienniku jako „tryb próbny”.

## Dziennik akcji

`Dziennik akcji` w menu pokazuje każdą akcję: kto, kiedy, na czym, jakie polecenie, w jakim trybie i z jakim wynikiem. Wpisy zostają także po usunięciu elementu – jako ślad audytowy. Okres przechowywania ustawia się w [Ustawieniach](help:ustawienia).

## Ograniczenia

- Akcje wykonuje portal. Urządzenia osiągalne tylko przez [sondę](help:sondy) nie obsługują akcji zasilania.
