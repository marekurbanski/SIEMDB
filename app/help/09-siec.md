# Sieć: urządzenia, adresacja, VLAN-y, WiFi
<!-- grupa: Dane i widoki | strony: network_devices, network_device_interfaces, networks, network_zones, vlans, wifi_networks, network_links | opis: Urządzenia sieciowe i wszystko, co się z nimi wiąże – sieci IP, VLAN-y, sieci WiFi i połączenia. -->

Dane sieciowe powstają głównie ze skanów routerów, przełączników i zapór. Ręcznie dopisuje się to, czego skan nie widzi.

## Urządzenia sieciowe

Karta urządzenia ma zakładki zależne od tego, co urządzenie zgłosiło:

| Zakładka | Zawartość |
|---|---|
| Przegląd | model, system, zużycie CPU i RAM, wykresy |
| Interfejsy | porty z trybem VLAN (access / trunk), stanem łącza i ruchem |
| Routing | tablica tras oraz ręczne wpisy „dostęp między sieciami” |
| VPN i tunele | WireGuard, IPsec, tunele punkt–punkt |
| Urządzenia w sieci | hosty widziane przez urządzenie: ARP, DHCP, tablica MAC |
| WiFi | sieci, nadajniki i podłączeni klienci |
| Usługi zarządzania | włączone usługi (SSH, WWW, API…) |
| Konfiguracja | ostatni zrzut konfiguracji (bez haseł) |
| VLANy, Porty, Połączenia wykryte | powiązania z resztą ewidencji |

## Sieci (adresacja IP)

- Każdy adres IP w systemie jest linkiem do swojej sieci.
- Karta sieci ma zakładkę **Adresy w sieci** – wszystkie urządzenia z tej klasy, także hosty znane tylko z ARP.
- Sieć może być powiązana z VLAN-em, firmą i serwerownią.
- Przy sieci większej niż /24 siatka adresów pokazuje jeden blok /24 naraz. Lista bloków podaje, ile zajętych adresów jest w każdym bloku (urządzenia, serwery, maszyny VM i hosty wykryte skanem). Wybór bloku zostaje w tej samej zakładce.

## Strefy sieciowe

Strefa mówi, do czego służy sieć: LAN, DMZ, WAN, goście. Listę stref zmieniasz w `Ustawienia → Słowniki → Strefy sieciowe`. Sieć ma jedną strefę; wybierasz ją w danych sieci albo zaznaczasz wiele sieci naraz na karcie strefy. Na liście sieci możesz też zaznaczyć wiersze i wybrać w „Zmień hurtem” **Strefa sieciowa – ustaw**. Pole **Kolejność** ustala porządek stref; puste = strefa trafia na koniec listy.

Strefy urządzeń, serwerów i maszyn **portal wylicza sam** i pokazuje w nagłówku karty oraz w kolumnie listy. Element może być w kilku strefach. Trafia do strefy, gdy:

- ma adres w sieci z tej strefy,
- widzi go inne urządzenie na interfejsie z tej strefy,
- widzi go agent relay, którego sieć jest w tej strefie.

Kliknij strefy w nagłówku, żeby zobaczyć powód. Gdy nie wiadomo, przez który interfejs widać hosta, strefa przechodzi tylko z urządzenia, które samo jest w jednej strefie - inaczej router wpisałby każdego hosta do wszystkich stref.

**Strefa ręczna.** Na listach urządzeń, serwerów, wirtualizatorów, maszyn VM i wykrytych hostów zaznacz wiersze i wybierz w „Zmiany hurtowe” **Strefa sieciowa – ustaw ręcznie** (konkretna strefa albo „bez strefy”). Strefa ręczna zastępuje wyliczoną i ma znaczek ręki. **Strefa sieciowa – licz z sieci** wraca do liczenia automatycznego. Wykryty host, który jest w ewidencji, dostaje strefę z elementu. Hosty, które widać przez interfejs w sieci bez strefy, nie przejmują już stref z innych interfejsów tego samego routera.

## VLANy

- Lista VLAN-ów pokazuje w kolumnie „Urządzenia”, na czym dany VLAN występuje.
- Karta VLAN-u: zakładka **Urządzenia** (port po porcie, tryb access / tagged / native) oraz **Sieci i połączenia**.
- Karta urządzenia lub maszyny: zakładka **VLANy** z jej VLAN-ami.
- Przypisania ze skanu znikają, gdy kolejny skan ich nie potwierdzi; ręczne zostają.

## Sieci WiFi

`Sieć → Sieci WiFi` i zakładka „WiFi” urządzenia pokazują sieci (SSID) z pasmem, zabezpieczeniami, VLAN-em, nadajnikami i klientami.

- Skan dopisuje sieci sam (MikroTik, FortiGate, Cisco).
- **Haseł sieci skan nie pobiera.** Hasło można wpisać ręcznie – jest szyfrowane, a jego odkrycie wymaga uprawnienia do haseł.
- Sieć, która zniknęła z konfiguracji, jest usuwana; jeśli ma wpisane hasło, notatkę albo tag – zostaje jako wyłączona.

## Połączenia (kable)

Lista połączeń między urządzeniami: tryb access / trunk, VLAN-y, rodzaj kabla. Wpisy powstają ręcznie albo automatycznie z tego, co urządzenia widzą (adresy MAC, LLDP, CDP). Wpis ręczny ma pierwszeństwo przed automatycznym.

## Dalej

- Jak dojść z urządzenia A do B: [Ścieżki dostępu i droga między urządzeniami](help:sciezki).
- Hosty, które urządzenia widzą, ale których nie ma w ewidencji: [Wykryte hosty](help:otoczenie).
