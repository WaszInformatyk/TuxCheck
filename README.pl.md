# TuxCheck 🛡️🐧

[English version (README.md)](README.md)

**TuxCheck** to zestaw skryptów audytowych działających w trybie tylko do odczytu (*read-only*) dla systemów Linux z rodziny Debian/Ubuntu/Linux Mint, które generują uporządkowane raporty gotowe do analizy przez AI.

> **Status projektu:** Projekt w fazie budowy. Na ten moment aktywny rozwój jest tymczasowo wstrzymany z powodu braku czasu — zgłoszenia funkcji, Pull Requesty oraz testy społecznościowe są obecnie zawieszone.

W repozytorium znajdują się dwa osobne narzędzia do różnych zastosowań:

| Skrypt | Wersja | Przeznaczenie | Systemy | Najważniejsze cechy |
| :--- | :--- | :--- | :--- | :--- |
| **`tuxcheck.sh`** | `0.4.0` | **Zwykli użytkownicy domowi (Desktop)** | Linux Mint / Ubuntu / Debian | Tryb szybki (~30–60s) lub pełny (~3–15m), Timeshift/SMART/UFW/AppArmor, opcjonalne `--redact`, generuje `00_AI_CONTEXT.md` |
| **`tuxcheckpro.sh`** | `0.2.1` | **Małe serwery i VPS** | Debian / Ubuntu (Bash 4.0+) | Interaktywne menu ASCII z checkboxami (12 modułów), audyt WWW/TLS/PHP/WordPress/Docker/baz danych, niskie I/O, automatyczne maskowanie sekretów, `--fail-on` pod cron/CI |

---

## Bezpieczeństwo i zasada „tylko do odczytu”

* **Audyt nie zmienia systemu:** Żaden ze skryptów nie modyfikuje plików konfiguracyjnych, reguł zapory ani działających usług.
* **Brak cichych instalacji:** Brakujące narzędzia diagnostyczne są instalowane przez `apt-get` (a baza wirusów ClamAV aktualizowana przez `freshclam`) wyłącznie po Twojej wyraźnej zgodzie. W `tuxcheck.sh` możesz dodatkowo użyć flagi `--no-install`, aby całkowicie zablokować instalację pakietów.
* **Bezpieczne przerywanie (`Ctrl+C`):** Wciśnięcie `Ctrl+C` w trakcie skanowania przerywa tylko bieżący etap, zapisuje zebrane dotąd dane i pyta, czy kontynuować kolejne etapy.
* **Sprawdź kod przed uruchomieniem:** Nigdy nie uruchamiaj w ciemno poleceń typu `curl ... | sudo bash`. Pobierz repozytorium i przejrzyj skrypty lokalnie (`less tuxcheck.sh` / `less tuxcheckpro.sh`).

---

## 1. `tuxcheck.sh` — Audyt domowego komputera

Skrypt zaprojektowany z myślą o zwykłych użytkownikach domowych (zwłaszcza osobach przesiadających się z Windowsa), które chcą w prosty sposób sprawdzić kondycję sprzętu, aktualizacje, kopie zapasowe oraz podstawowe bezpieczeństwo systemu.

### Co sprawdza
* **Tryb podstawowy (`--basic`, 6 etapów):**
  1. Informacje o systemie, RAM/swap, miejsce na dysku i inody, oczekujące aktualizacje APT/Flatpak, `unattended-upgrades` oraz migawki Timeshift
  2. Kondycja fizyczna dysków (SMART dla SATA/NVMe), błędy I/O w logach jądra oraz zapisy awarii `pstore`
  3. Usługi `systemd` z błędami, błędy krytyczne w `journalctl` (ostatnie 7 dni), zdarzenia OOM killer oraz coredumpy
  4. Stan zapory (`UFW` / `nftables` / `iptables`), porty nasłuchujące publicznie vs lokalnie, porty Dockera, programy zdalnego pulpitu, serwer SSH i AppArmor
  5. Konta użytkowników, puste hasła, konta `UID 0`, reguły `sudo` / `NOPASSWD`, klucze SSH, autostart graficzny (`~/.config/autostart`), własne jednostki/timery `systemd`, `cron` oraz `/etc/ld.so.preload`
  6. Audyt bezpieczeństwa Lynis (ostrzeżenia i sugestie)
* **Tryb pełny (`--full`, 9–10 etapów):**
  * Wszystko z trybu podstawowego oraz dodatkowo:
  * Głęboka inspekcja plików i jądra (SUID, Linux capabilities, moduły jądra OOT, `lsof +L1`)
  * Weryfikacja integralności plików pakietów (`debsums`)
  * Skanery rootkitów (`rkhunter` i `chkrootkit`)
  * Opcjonalny skan antywirusowy ClamAV katalogu `/home` (skrypt pyta przed instalacją i pobraniem bazy sygnatur ~250 MB)

### Szybki start (`tuxcheck.sh`)
```bash
git clone https://github.com/WaszInformatyk/TuxCheck.git
cd TuxCheck
less tuxcheck.sh
sudo bash tuxcheck.sh
```

### Opcje wiersza poleceń (`tuxcheck.sh`)
```text
Użycie:
  sudo bash tuxcheck.sh [OPCJE]

Opcje:
  -b, --basic           Szybki przegląd profilaktyczny (ok. 30-60 sek.)
  -f, --full            Pełny, głęboki audyt bezpieczeństwa (ok. 3-15 min.)
  -l, --lang <en|pl>    Język interfejsu i raportu (domyślnie: wykrywany automatycznie)
  -o, --output <dir>    Katalog nadrzędny dla folderu raportu (domyślnie: bieżący katalog)
      --redact          Zastępuje nazwę hosta, użytkownika, ścieżki /home i adresy IP
  -y, --yes             Przyjmuje domyślne odpowiedzi (tryb nieinteraktywny)
      --no-install      Nigdy nie instaluje brakujących pakietów
  -h, --help            Wyświetla pomoc
```

**Przykłady:**
```bash
sudo bash tuxcheck.sh --basic --lang pl
sudo bash tuxcheck.sh --full --lang pl --no-install -o ~/raporty
sudo bash tuxcheck.sh --full --lang pl --redact --yes
```

---

## 2. `tuxcheckpro.sh` — Audyt małych serwerów i VPS

Modułowy skrypt audytowy z interaktywnym menu tekstowym (checkboxy w czystym Bashu), przeznaczony dla administratorów małych serwerów i VPS opartych na Debianie lub Ubuntu.

### Czym różni się od `tuxcheck.sh`
* **12 modułów do wyboru** (domyślnie zaznaczone `01–10`; cięższe skany I/O `11–12` odznaczone):
  1. System, Jądro i RAID (`needrestart`, ryzyko OOM dla RAM/swap, progi zajętości dysków i inodów, `mdadm`/`zpool`, aktualizacje bezpieczeństwa APT)
  2. Dyski (SMART) i Sprzęt (`lsblk`, wykrywanie dysków wirtualnych, `smartctl`, `pstore`, `dmesg`)
  3. Systemd i Logi (`failed` units, `systemd-analyze security`, błędy z 48h w `journalctl`)
  4. Sieć, Zapora i BruteForce (`UFW`/`nft`/`iptables` + weryfikacja obejścia przez `DOCKER-USER`, powiązanie portów z usługami `systemd`, `sshd -T`, Fail2Ban/CrowdSec, statystyki ataków SSH)
  5. WWW (Nginx/Apache) i TLS (`nginx -t`, realny test negocjacji TLS 1.0–1.3, nagłówki bezpieczeństwa w konfiguracji i w rzeczywistej odpowiedzi HTTPS, ważność certyfikatów Certbot/SSL i gotowość odnowienia)
  6. PHP i WordPress (`php.ini` hardening, PHP-FPM, sumy kontrolne WordPressa)
  7. Docker i Kontenery (`privileged`, `docker.sock`, porty na `0.0.0.0`, testy bezpieczeństwa)
  8. Bazy danych — ekspozycja sieciowa (sprawdzenie bindowania MariaDB/MySQL/PostgreSQL/Redis)
  9. Konta, Cron i Jądro (`UID 0`, `sudo`, klucze SSH, `lsof +L1`, moduły OOT)
  10. Audyt serwera Lynis
  11. Integralność i Rootkity (`debsums`, `rkhunter`, `chkrootkit` — niski priorytet I/O)
  12. CVE i Malware WWW (`Trivy` jeśli zainstalowany ręcznie, `ClamAV` na `/var/www`)
* **Automatyczne maskowanie sekretów:** Zapisywane pliki `.txt` są filtrowane z haseł, tokenów Bearer, kluczy AWS/GitHub/GitLab/API, bloków kluczy prywatnych oraz poświadczeń w adresach URL.
* **Niskie obciążenie I/O:** Ciężkie operacje uruchamiane są przez `nice -n 19` oraz `ionice -c 3`.
* **Ranking znalezisk i wsparcie dla cron/CI:** Klasyfikuje problemy jako `CRITICAL > HIGH > MEDIUM > LOW` bezpośrednio na podstawie wyjścia narzędzi i udostępnia flagę `--fail-on <sev>` (kod wyjścia `2`).

### Szybki start (`tuxcheckpro.sh`)
```bash
sudo bash tuxcheckpro.sh
```

**Sterowanie w menu interaktywnym:**
* `Strzałki góra/dół` (lub `j`/`k`, `w`/`s`): przesuwanie kursora
* `Spacja`: zaznacz / odznacz `[X]` / `[ ]`
* `A` / `N`: zaznacz wszystko / odznacz wszystko
* `Enter`: uruchom zaznaczone moduły
* `Q`: wyjście

### Opcje wiersza poleceń (`tuxcheckpro.sh`)
```text
Użycie:
  sudo bash tuxcheckpro.sh [OPCJE]

Opcje:
  --defaults            Uruchamia domyślne 10 modułów serwerowych bez menu
  --all                 Uruchamia wszystkie 12 modułów (w tym ciężkie skany) bez menu
  -l, --lang <en|pl>    Język interfejsu oraz pliku AGENTS.md (domyślnie: auto)
  -o, --output <dir>    Katalog nadrzędny dla folderu raportu (domyślnie: bieżący katalog)
  --fail-on <sev>       Zwraca kod wyjścia 2, gdy znaleziono problem o wadze >= <sev>
                        (critical|high|medium|low) - przydatne w cron / CI
  -h, --help            Wyświetla pomoc
```

---

## Jak wykorzystać raporty z AI

Oba skrypty zapisują raporty w osobnym katalogu ze znacznikiem czasu (po uruchomieniu przez `sudo` właściciel katalogu jest automatycznie przywracany na zwykłego użytkownika z `$SUDO_USER`):

* **Pliki z `tuxcheck.sh`:** `00_SUMMARY.txt`, `00_AI_CONTEXT.md`, `AGENTS.md` oraz pliki z poszczególnych etapów (`01_*.txt` itd.).
  * **Czaty AI w przeglądarce** (ChatGPT, Claude, Gemini): wklej najpierw `00_AI_CONTEXT.md` (przed wysłaniem użyj flagi `--redact`, jeśli chcesz zamaskować nazwę hosta, użytkownika i adresy IP).
  * **Agenci AI w terminalu** (np. OpenCode): uruchom agenta w folderze z raportami i poproś o analizę audytu.
* **Pliki z `tuxcheckpro.sh`:** `00_SUMMARY.txt` (zawiera sumę SHA-256 skryptu, posortowane `ZNALEZISKA`, sekcję `POKRYCIE` oraz statusy etapów `[OK]`, `[NOTE:rc]`, `[KILLED:sig]`, `[INTERRUPTED]`), `AGENTS.md` i logi modułów (`01_*.txt` itd.).

---

## Wymagania

* Debian, Ubuntu lub Linux Mint (system oparty o `apt-get`)
* Bash `4.0+`
* Uprawnienia `root` (`sudo`) do odczytu logów systemowych, danych SMART, reguł zapory oraz konfiguracji SSH / `/etc/shadow`

---

## Licencja

Projekt jest udostępniany na licencji **GNU General Public License v3.0 lub nowszej** (`GPL-3.0-or-later`). Szczegóły w pliku [LICENSE](LICENSE).
