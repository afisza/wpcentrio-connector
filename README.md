# WPCentrio Connector

Wtyczka WordPress, która łączy stronę z panelem WPCentrio.

To repozytorium zawiera gotową, zbudowaną wtyczkę. Zmian nie wprowadza się tutaj.

## Instalacja

1. Pobierz plik `site-connector-….zip` z [najnowszego wydania](https://github.com/afisza/wpcentrio-connector/releases/latest).
2. W WordPressie wybierz „Wtyczki → Dodaj wtyczkę → Wyślij wtyczkę na serwer”.

Następne wersje pojawiają się w WordPressie na ekranie „Wtyczki”.

## Bezpieczeństwo

Opis każdej wersji (`site-connector.json`) jest podpisany kluczem Ed25519. Wtyczka instaluje tylko plik, którego rozmiar i suma SHA-256 zgadzają się z podpisanym opisem.

## Wersja 0.12.0

- Nowe wersje wtyczki pojawiają się na ekranie „Wtyczki” w WordPressie i instalują się jednym kliknięciem.
- Każda nowa wersja jest podpisana. Plik, który nie zgadza się z podpisem, nie zostanie zainstalowany.
