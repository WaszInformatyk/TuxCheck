# TuxCheck 🛡️🐧

Skrypt przeprowadzający **bezpieczny (tylko do odczytu)** audyt stanu i bezpieczeństwa domowego komputera z systemem **Linux Mint / Ubuntu / Debian**. Został stworzony z myślą o osobach przesiadających się z Windowsa oraz o analizie wyników przy pomocy agentów AI (np. **OpenCode**) lub czatów LLM.

> 🇬🇧 **English documentation:** [README.md](README.md)

## Dlaczego powstał TuxCheck?

Osobom przechodzącym z Windowsa na Linuksa często brakuje prostego narzędzia dającego pewność, że komputer jest bezpieczny i sprawny. Z kolei profesjonalne skanery serwerowe zasypują użytkownika setkami linijek trudnego żargonu.

**TuxCheck** rozwiązuje ten problem:
1. Uruchamia sprawdzone narzędzia linuksowe **bez modyfikowania jakichkolwiek ustawień systemu**.
2. Dzieli wyniki na małe, przejrzyste pliki `.log` zamiast jednego gigantycznego raportu.
3. Tworzy plik `00_SUMMARY.txt` oraz instrukcję **`AGENTS.md`**, dzięki której agent AI (np. **OpenCode**) potrafi spokojnie ocenić raport, odfiltrować fałszywe alarmy i podać konkretne wskazówki krok po kroku.

## Dwa tryby skanowania

### 1. Tryb Podstawowy (`--basic`, ok. 30–60 sek.) — *zalecany profilaktycznie*
- Wersja systemu, pamięć RAM, miejsce na dysku, zaległe aktualizacje `apt`, aplikacje Flatpak i kopie zapasowe **Timeshift**
- Kondycja fizyczna dysków (**SMART**) oraz ślady awarii jądra (`pstore`)
- Nieudane usługi systemowe i błędy krytyczne z ostatnich 7 dni (`journalctl`)
- Zapora sieciowa **UFW**, otwarte porty, stan SSH oraz **AppArmor**
- Konta użytkowników, grupa `sudo`, autostart graficzny (`~/.config/autostart`), `cron`
- Audyt konfiguracji **Lynis** (`--quick`) – podsumowanie ostrzeżeń i sugestii

### 2. Tryb Pełny (`--full`, ok. 3–15 min.) — *głębsza weryfikacja*
Wszystko z trybu Podstawowego oraz dodatkowo:
- Pliki SUID/SGID, *capabilities*, pliki niezmienne (*immutable*), `lsof +L1`, moduły jądra spoza głównego drzewa
- Weryfikacja integralności plików pakietów (**debsums**)
- Skanery rootkitów (**rkhunter** i **chkrootkit**)
- Opcjonalny skan antywirusowy **ClamAV** dla katalogu `/home`

## Szybki start

> ⚠️ **Zasada bezpieczeństwa:** Nigdy nie uruchamiaj obcych skryptów komendą `curl ... | sudo bash`. Zawsze najpierw pobierz skrypt i obejrzyj jego kod.

```bash
git clone https://github.com/WaszInformatyk/TuxCheck.git
cd TuxCheck
less tuxcheck.sh          # przejrzyj kod przed uruchomieniem
sudo bash tuxcheck.sh     # tryb interaktywny (wybór języka i trybu skanu)
```

Możesz też pominąć menu:
```bash
sudo bash tuxcheck.sh --basic --lang pl
sudo bash tuxcheck.sh --full --lang pl
```

## Prywatność

Skrypt celowo **nie zbiera** historii poleceń `.bash_history`, haseł ani prywatnych kluczy SSH. Mimo to przed opublikowaniem logów publicznie (np. na forum lub w GitHub Issues) usuń z nich swoją nazwę użytkownika lub nazwę komputera.

## Jak analizować wyniki z pomocą AI?

### Opcja A: OpenCode w terminalu (najwygodniejsza)
```bash
cd ~/Pulpit/tuxcheck_RRRR-MM-DD_GG-MM-SS
opencode
```
OpenCode automatycznie wczyta `AGENTS.md` oraz `00_SUMMARY.txt`. Wystarczy wpisać:
> *"Przeanalizuj ten raport i napisz prostym językiem, czy mój komputer jest bezpieczny i co warto poprawić."*

### Opcja B: Czat AI w przeglądarce (ChatGPT, Claude, Gemini)
Wklej najpierw plik `00_SUMMARY.txt`, a następnie wybrane pliki `.log` (np. `04_network_firewall.log` lub `06_lynis_audit.log`).

## Zapraszamy do testów i rozwoju! 🚀

Projekt jest na wczesnym etapie i każda opinia się liczy:
- Przetestuj skrypt na swoim Linux Mint / Ubuntu / Debianie i zgłoś w **Issues**, jeśli coś nie zadziałało lub pojawiły się niejasne ostrzeżenia.
- Zaproponuj nowe testy, poprawki do `AGENTS.md` lub pomóż dodać wsparcie dla innych dystrybucji (Fedora, Arch).

## Licencja

Projekt udostępniony na licencji **GNU General Public License v3.0 (GPL-3.0-or-later)** – szczegóły w pliku [LICENSE](LICENSE).

