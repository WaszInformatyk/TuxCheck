# TuxCheck 🛡️🐧

Skrypt audytu stanu i bezpieczeństwa domowego komputera z systemem **Linux Mint / Ubuntu / Debian**. Powstał z myślą o osobach przesiadających się z Windowsa oraz o analizie wyników przy pomocy agentów AI (np. **OpenCode**) lub czatów LLM.

> 🇬🇧 **English documentation:** [README.md](README.md)

## Dlaczego powstał TuxCheck?

Osobom przechodzącym z Windowsa na Linuksa często brakuje prostego narzędzia dającego poczucie, że komputer jest bezpieczny i sprawny. Profesjonalne skanery serwerowe zasypują użytkownika setkami linijek trudnego żargonu.

**TuxCheck** rozwiązuje ten problem:

1. Uruchamia sprawdzone narzędzia linuksowe **bez zmieniania ustawień systemu**. Opcjonalna instalacja narzędzi i odświeżenie bazy ClamAV wymagają wyraźnej zgody.
2. Tworzy zwięzłe raporty nastawione na AI, zamiast jednego gigantycznego zrzutu.
3. Generuje **jeden plik do wklejenia** — `00_AI_CONTEXT.md` — z instrukcją, szybkimi faktami, automatycznymi obserwacjami, pokryciem skanu, ograniczeniami i streszczeniami etapów.
4. Zostawia surowe dowody w osobnych plikach `0X_*.raw.txt`, więc AI czyta je tylko wtedy, gdy naprawdę potrzebuje szczegółów.

## Co nowego w 0.4.0

- **`00_AI_CONTEXT.md`** — jeden plik do wklejenia w czacie AI (wiele agentów ma limit 10 plików).
- **Automatyczne obserwacje** (`UPD-001`, `DISK-001`, `BACKUP-001`, `NET-001`, …) z poziomem ważności i jasnym oznaczeniem, że to kandydaci, a nie werdykty.
- **Szybkie fakty**, **pokrycie skanu**, **wersje narzędzi** i **jawne ograniczenia** w `00_SUMMARY.txt`.
- **Filtrowanie szumu**: znane fałszywe alarmy rkhunter/chkrootkit, `lsof +L1` bez `memfd`/Chromium, grupowanie błędów `journalctl` i klasyfikacja wyników `debsums`.
- **Poprawne parsery** aktualnych narzędzi: SMART NVMe/SATA, migawki Timeshift, licznik aktualizacji bezpieczeństwa, `reboot-required`, `unattended-upgrades`, ekspozycja UFW oraz `aa-status` (bez nieistniejącego `--summary`).
- **Stabilne parsowanie**: narzędzia działają z `LC_ALL=C.UTF-8` (fallback `C`), a komunikaty interfejsu pozostają polskie lub angielskie.
- **Prywatność**: `--redact` zastępuje nazwę komputera, użytkownika, ścieżki `/home/...` i adresy IP placeholderami.
- **Automatyzacja**: `--yes` i `--no-install` do uruchomień bez interakcji (cron, CI, zdalna pomoc).

## Tryby skanowania

### 1. Tryb Podstawowy (`--basic`, ok. 30–60 sek.) — zalecany profilaktycznie

- System, RAM/swap, miejsce na dysku i i-węzły, zaległe aktualizacje `apt`, licznik aktualizacji bezpieczeństwa, stan `reboot-required`, aktualizacje Flatpak
- Stan migawek **Timeshift**, wiek ostatniej migawki i inne narzędzia backupu
- Kondycja dysków (**SMART**), błędy integralności NVMe, sektory SATA, błędy I/O jądra i `pstore`
- Nieudane usługi systemowe (z adnotacjami dla znanych nieszkodliwych) oraz zgrupowane błędy jądra/systemu
- **UFW** i analiza ekspozycji (publiczne vs lokalne nasłuchy, ryzykowne porty, NFS/rpcbind, Docker, zdalny pulpit), stan SSH i **AppArmor**
- Konta ludzkie, `lastlog`, konta UID 0, puste hasła, `sudo` NOPASSWD, `authorized_keys`, autostart GUI, `cron`, timery systemd i `/etc/ld.so.preload`
- **Lynis** (`--quick`): ostrzeżenia, sugestie i hardening index

### 2. Tryb Pełny (`--full`, ok. 3–15 min.) — głębsza weryfikacja

Wszystko z trybu Podstawowego oraz dodatkowo:

- Pliki SUID/SGID z informacją o pakiecie, *capabilities*, pliki niezmienne, przefiltrowany `lsof +L1`, moduły jądra załadowane i obecne na dysku
- Taint jądra, podstawowy hardening sysctl, mitygacje CPU, stan Secure Boot i opcje montowania
- Weryfikacja integralności pakietów (**debsums**), podzielona na zmienione binarki i pliki konfiguracyjne/dane
- **rkhunter** i **chkrootkit** z wykrywaniem zmiany systemu, wiekiem bazy i filtrowaniem znanych fałszywych alarmów
- Opcjonalny skan antywirusowy **ClamAV** dla `/home`

## Wspierane systemy

- **Linux Mint**
- **Ubuntu** i oficjalne odmiany
- **Debian**

*(Szukamy ochotników do wsparcia Fedora/RHEL i Arch przez Pull Request!)*

## Szybki start

> ⚠️ **Zasada bezpieczeństwa:** Nigdy nie uruchamiaj obcych skryptów komendą `curl ... | sudo bash`. Zawsze najpierw pobierz skrypt i obejrzyj jego kod.

```bash
git clone https://github.com/WaszInformatyk/TuxCheck.git
cd TuxCheck
less tuxcheck.sh          # przejrzyj kod przed uruchomieniem
sudo bash tuxcheck.sh     # tryb interaktywny (wybór języka i trybu skanu)
```

## Opcje linii poleceń

```text
-b, --basic           Szybki przegląd profilaktyczny (ok. 30-60 sek.)
-f, --full            Pełny audyt bezpieczeństwa (ok. 3-15 min.)
-l, --lang <en|pl>    Język interfejsu i raportu (domyślnie: autodetekcja)
-o, --output <dir>    Katalog nadrzędny dla folderu raportu
    --redact          Zastąp nazwę hosta, użytkownika, ścieżki /home i adresy IP
-y, --yes             Przyjmij domyślne odpowiedzi (bez interakcji)
    --no-install      Nigdy nie instaluj brakujących pakietów
-h, --help            Pomoc
```

Przykłady:

```bash
sudo bash tuxcheck.sh --basic --lang pl
sudo bash tuxcheck.sh --full --lang pl --redact --yes
sudo bash tuxcheck.sh --full --lang pl --no-install -o ~/raporty
```

## Pliki wynikowe

```text
00_AI_CONTEXT.md      <- wklej to do czatu AI (jeden bundle)
00_SUMMARY.txt        <- manifest, instrukcja, fakty, pokrycie
AGENTS.md             <- kontrakt analizy dla OpenCode / agentów kodujących
01..10_*.txt          <- pełne dowody dla poszczególnych etapów
0X_*.raw.txt          <- surowe logi (journal, skanery rootkitów, ClamAV)
```

## Prywatność

Skrypt celowo **nie zbiera** historii poleceń `.bash_history`, haseł z `/etc/shadow` ani prywatnych kluczy SSH. Raport nadal zawiera jednak nazwę komputera, użytkownika, ścieżki `/home` i lokalne adresy IP.

- Użyj `--redact` przed publikacją raportu lub wklejeniem go do publicznego czatu.
- Redakcja zamienia nazwę hosta na `HOST`, użytkownika na `USER`, `/home/...` na `/home/USER`, adresy IPv4 na `IP_ADDR`, a adresy IPv6 na `IPV6_ADDR` (zachowując czytelne `0.0.0.0` i `127.0.0.1`).

## Jak analizować wyniki z pomocą AI?

### Opcja A: OpenCode w terminalu (najwygodniejsza)

```bash
cd ~/Pulpit/tuxcheck_RRRR-MM-DD_GG-MM-SS
opencode
```

OpenCode automatycznie wczyta `AGENTS.md`. Wystarczy wpisać:

> *"Przeanalizuj ten raport i napisz prostym językiem, czy mój komputer jest bezpieczny i co warto poprawić."*

### Opcja B: Czat AI w przeglądarce (ChatGPT, Claude, Gemini)

1. Wklej lub załącz najpierw **`00_AI_CONTEXT.md`**.
2. Dołącz konkretny plik `0X_*.txt` tylko wtedy, gdy AI poprosi o szczegóły.
3. Plik `0X_*.raw.txt` dołączaj wyłącznie na wyraźne żądanie — to surowe dowody.

Raport oddziela **fakty** od **automatycznych obserwacji**. Obserwacje są kandydatami do weryfikacji, a nie diagnozą.

## Zapraszamy do testów i rozwoju! 🚀

- Przetestuj skrypt na swoim Linux Mint / Ubuntu / Debianie i zgłoś w **Issues** błędy lub fałszywe alarmy.
- **Dodaj język!** Wszystkie teksty interfejsu są w `load_locale_en()` / `load_locale_pl()` w `tuxcheck.sh`.
- **Dodaj wsparcie innych dystrybucji** (`dnf` / `pacman` / `rpm -Va`).

## Licencja

Projekt udostępniony na licencji **GNU General Public License v3.0 (GPL-3.0-or-later)** – szczegóły w pliku [LICENSE](LICENSE).
