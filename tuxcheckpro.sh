#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# ==============================================================================
# TuxCheckPro - Modular read-only server security & stack audit (VPS / Server)
# Target systems: Debian / Ubuntu (APT-based)
# Features: Pure-Bash ASCII checkbox TUI, secret redaction, AI-ready .txt logs
# ==============================================================================

set -u
shopt -s nullglob

if (( BASH_VERSINFO[0] < 4 )); then
  echo "Error: Bash 4.0 or newer is required." >&2
  exit 1
fi

VERSION="0.2.1"

show_help() {
  cat << 'EOF'
TuxCheckPro - Modular read-only server audit with interactive ASCII menu

Usage:
  sudo bash tuxcheckpro.sh [OPTIONS]

Options:
  --defaults            Run default 10 server modules without interactive menu
  --all                 Run all 12 modules (including heavy scans) without menu
  -l, --lang <en|pl>    Interface & AGENTS.md language (default: auto-detect)
  -o, --output <dir>    Parent directory for report folder (default: current dir)
  --fail-on <sev>       Exit 2 when any finding is at or above <sev>
                        (critical|high|medium|low) - useful in cron / CI
  -h, --help            Show this help message

Controls in interactive menu:
  Up/Down (or j/k)      Move cursor
  Space                 Toggle [X] / [ ]
  A / N                 Select all / Deselect all
  Enter                 Start selected scans
  Q                     Quit

Output:
  <out>/00_SUMMARY.txt   header + FINDINGS (severity-ranked) + COVERAGE + stage status
  <out>/01_*.txt ...      one file per module
  <out>/AGENTS.md         analysis rules for AI assistants (OpenCode, chat LLMs)

Stage status in 00_SUMMARY.txt:
  [OK]          module finished cleanly
  [NOTE:rc]     finished with a non-zero code (some checks may have been skipped)
  [KILLED:sig]  process killed by a signal (signal 9 usually means OOM) - INCOMPLETE
  [INTERRUPTED] stopped by the user (Ctrl+C)

FINDINGS severity: CRITICAL > HIGH > MEDIUM > LOW (computed from direct tool output,
not from a static checklist; cross-checked against ufw/ss/dpkg/systemctl/php-fpm -i).
EOF
}

# --- 1. CLI Arguments ---
LANG_CODE=""
PRESET_MODE=""
CUSTOM_OUT_BASE=""
FAIL_ON=""
CALLER_PWD="$(pwd)"

while [ $# -gt 0 ]; do
  case "$1" in
    --defaults)
      PRESET_MODE="defaults"
      shift
      ;;
    --all)
      PRESET_MODE="all"
      shift
      ;;
    --lang|-l)
      if [ $# -lt 2 ]; then
        echo "Error: --lang requires en or pl." >&2
        exit 1
      fi
      LANG_CODE="$2"
      shift 2
      ;;
    --output|-o)
      if [ $# -lt 2 ]; then
        echo "Error: --output requires a directory path." >&2
        exit 1
      fi
      CUSTOM_OUT_BASE="$2"
      shift 2
      ;;
    --help|-h)
      show_help
      exit 0
      ;;
    --fail-on)
      if [ $# -lt 2 ]; then
        echo "Error: --fail-on requires critical|high|medium|low." >&2
        exit 1
      fi
      case "$2" in
        critical|high|medium|low) FAIL_ON="$2" ;;
        *)
          echo "Error: --fail-on expects critical|high|medium|low (got: $2)." >&2
          exit 1
          ;;
      esac
      shift 2
      ;;
    *)
      echo "Unknown option: $1 (use --help)" >&2
      exit 1
      ;;
  esac
done

# --- 2. Colors (for terminal UI only; output .txt files remain clean) ---
if [ -t 1 ]; then
  C_RESET=$'\033[0m'
  C_BOLD=$'\033[1m'
  C_DIM=$'\033[2m'
  C_CYAN=$'\033[36m'
  C_GREEN=$'\033[32m'
  C_YELLOW=$'\033[33m'
  C_RED=$'\033[31m'
  C_REV=$'\033[7m'
else
  C_RESET="" C_BOLD="" C_DIM="" C_CYAN="" C_GREEN="" C_YELLOW="" C_RED="" C_REV=""
fi

# --- 3. Localization ---
declare -A T

load_locale_en() {
  T[err_root]="Run with root privileges: sudo bash $0"
  T[err_apt]="Error: Currently only Debian / Ubuntu (apt) servers are supported."
  T[title]="TuxCheckPro v${VERSION} - Server & VPS Audit"
  T[subtitle]="Read-only | Secret-redacted | Low-I/O | AI-ready (.txt)"
  T[menu_help]="Arrows/jk: move | Space: toggle | A: all | N: none | Enter: run | Q: quit"
  T[menu_none]="Select at least one module using Space (or Q to quit)."
  T[selected_count]="Selected modules"
  T[m01_name]="System, Kernel & RAID"
  T[m01_desc]="OS, needrestart, RAM, df/inodes, apt"
  T[m02_name]="Disks (SMART) & HW"
  T[m02_desc]="lsblk, smartctl, pstore, dmesg I/O"
  T[m03_name]="Systemd & Journal"
  T[m03_desc]="failed units, systemd-analyze sec"
  T[m04_name]="Network, FW & BruteForce"
  T[m04_desc]="UFW/DOCKER-USER, sshd, Fail2Ban/CrowdSec"
  T[m05_name]="Web (Nginx/Apache) & TLS"
  T[m05_desc]="vhosts, headers, Certbot/SSL expiry"
  T[m06_name]="PHP & WordPress Stack"
  T[m06_desc]="php.ini hardening, FPM, wp checksums"
  T[m07_name]="Docker & Containers"
  T[m07_desc]="privileged, sock, 0.0.0.0, bench"
  T[m08_name]="Databases Exposure"
  T[m08_desc]="MariaDB/MySQL/PgSQL/Redis bind check"
  T[m09_name]="Users, Cron & Kernel"
  T[m09_desc]="UID0, sudo, SSH keys, lsof+L1, OOT"
  T[m10_name]="Lynis Server Audit"
  T[m10_desc]="hardening index, warnings, tips"
  T[m11_name]="Integrity & Rootkits"
  T[m11_desc]="debsums, rkhunter, chkrootkit [I/O]"
  T[m12_name]="CVE & Web Malware"
  T[m12_desc]="Trivy (Docker/FS), ClamAV /var/www"
  T[checking_tools]="Checking diagnostic tools for selected modules..."
  T[missing_tools]="Optional missing audit packages:"
  T[prompt_install]="Install missing audit packages via apt now? [y/N]: "
  T[installing]="Installing audit tools..."
  T[trivy_note]="Note: 'trivy' is not in default apt repos (skipped unless installed manually)."
  T[starting]="Starting TuxCheckPro audit ->"
  T[ctrl_c_hint]="Ctrl+C: skip"
  T[ok_lbl]="OK"
  T[note_lbl]="NOTE"
  T[skip_lbl]="INTERRUPTED"
  T[word_lines]="lines"
  T[word_code]="code"
  T[prompt_cont]="Stage interrupted (partial output saved). Continue? [Y/n]: "
  T[stopped_early]="Audit stopped early by user."
  T[aborted_msg]="Audit cancelled by user."
  T[sum_hdr]="TUXCHECKPRO SERVER AUDIT SUMMARY"
  T[sum_date]="Date"
  T[sum_host]="Host"
  T[sum_os]="System"
  T[sum_files]="GENERATED REPORT FILES (.txt):"
  T[done_hdr]="AUDIT COMPLETE (read-only, secrets redacted)"
  T[done_dir]="Report directory"
  T[done_ai]="Run OpenCode in folder:"
  T[sum_version]="TuxCheckPro version"
  T[sum_modules]="Modules selected"
  T[sum_lang]="Language"
  T[sum_findings]="FINDINGS (automatic, severity-ranked):"
  T[sum_coverage]="COVERAGE / SKIPPED CHECKS:"
  T[sum_none]="(none)"
  T[killed_lbl]="KILLED"
}

load_locale_pl() {
  T[err_root]="Uruchom z uprawnieniami administratora: sudo bash $0"
  T[err_apt]="Błąd: Obecnie wspierane są wyłącznie serwery Debian / Ubuntu (apt)."
  T[title]="TuxCheckPro v${VERSION} - Audyt Serwerów i VPS"
  T[subtitle]="Read-only | Maskowanie sekretów | Niskie I/O | Gotowe dla AI (.txt)"
  T[menu_help]="Strzałki/jk: ruch | Spacja: zaznacz | A: wsz. | N: nic | Enter: start | Q: wyjdź"
  T[menu_none]="Zaznacz przynajmniej jeden moduł Spacją (lub Q aby wyjść)."
  T[selected_count]="Wybrano modułów"
  T[m01_name]="System, Jądro i RAID"
  T[m01_desc]="OS, needrestart, RAM, df/inody, apt"
  T[m02_name]="Dyski (SMART) i Sprzęt"
  T[m02_desc]="lsblk, smartctl, pstore, dmesg I/O"
  T[m03_name]="Systemd i Logi (Journal)"
  T[m03_desc]="błędy usług, systemd-analyze security"
  T[m04_name]="Sieć, Zapora i Fail2Ban"
  T[m04_desc]="UFW/DOCKER-USER, sshd, Fail2Ban/CrowdSec"
  T[m05_name]="WWW (Nginx/Apache) i TLS"
  T[m05_desc]="vhosty, nagłówki, ważność SSL/Certbot"
  T[m06_name]="PHP i WordPress"
  T[m06_desc]="php.ini (disable_functions), FPM, WP"
  T[m07_name]="Docker i Kontenery"
  T[m07_desc]="privileged, docker.sock, 0.0.0.0, bench"
  T[m08_name]="Bazy danych (Ekspozycja)"
  T[m08_desc]="MariaDB/MySQL/PgSQL/Redis (bind 0.0.0.0)"
  T[m09_name]="Konta, Cron i Jądro"
  T[m09_desc]="UID0, sudo, klucze SSH, lsof+L1, OOT"
  T[m10_name]="Lynis (Audyt Serwera)"
  T[m10_desc]="hardening index, ostrzeżenia, sugestie"
  T[m11_name]="Integralność i Rootkity"
  T[m11_desc]="debsums, rkhunter, chkrootkit [I/O]"
  T[m12_name]="CVE i Malware WWW"
  T[m12_desc]="Trivy (Docker/FS), ClamAV /var/www"
  T[checking_tools]="Sprawdzanie narzędzi diagnostycznych dla wybranych modułów..."
  T[missing_tools]="Opcjonalne brakujące pakiety audytowe:"
  T[prompt_install]="Doinstalować brakujące narzędzia przez apt? [t/N]: "
  T[installing]="Instaluję narzędzia audytowe..."
  T[trivy_note]="Info: 'trivy' nie ma w domyślnym apt (pominięte, jeśli nie zainstalowano ręcznie)."
  T[starting]="Rozpoczynam audyt TuxCheckPro ->"
  T[ctrl_c_hint]="Ctrl+C: pomiń"
  T[ok_lbl]="OK"
  T[note_lbl]="UWAGA"
  T[skip_lbl]="PRZERWANO"
  T[word_lines]="linii"
  T[word_code]="kod"
  T[prompt_cont]="Etap przerwany (zapisano częściowy wynik). Kontynuować? [T/n]: "
  T[stopped_early]="Audyt zatrzymany wcześniej przez użytkownika."
  T[aborted_msg]="Audyt anulowany przez użytkownika."
  T[sum_hdr]="PODSUMOWANIE AUDYTU SERWERA TUXCHECKPRO"
  T[sum_date]="Data"
  T[sum_host]="Host"
  T[sum_os]="System"
  T[sum_files]="WYGENEROWANE PLIKI RAPORTU (.txt):"
  T[done_hdr]="AUDYT ZAKOŃCZONY (read-only, sekrety zamaskowane)"
  T[done_dir]="Katalog z raportami"
  T[done_ai]="Uruchom OpenCode w katalogu:"
  T[sum_version]="Wersja TuxCheckPro"
  T[sum_modules]="Wybrano modułów"
  T[sum_lang]="Język"
  T[sum_findings]="ZNALEZISKA (automatyczne, wg wagi):"
  T[sum_coverage]="POKRYCIE / POMINIĘTE TESTY:"
  T[sum_none]="(brak)"
  T[killed_lbl]="UBITY"
}

detect_default_lang() {
  local sys_lang="${LC_ALL:-${LANG:-}}"
  if [ -z "$sys_lang" ] && [ -f /etc/default/locale ]; then
    sys_lang=$(grep -E '^LANG=' /etc/default/locale 2>/dev/null | head -n1 | cut -d= -f2- | tr -d '"' || true)
  fi
  if [[ "$sys_lang" == pl* ]]; then
    echo "pl"
  else
    echo "en"
  fi
}

if [ -z "$LANG_CODE" ]; then
  DEFAULT_LANG=$(detect_default_lang)
  if [ -z "$PRESET_MODE" ] && [ -t 0 ]; then
    echo "Select language / Wybierz język:"
    if [ "$DEFAULT_LANG" = "pl" ]; then
      read -r -p "  [1] English   [2] Polski (domyślnie 2): " lang_choice
      case "$lang_choice" in
        1) LANG_CODE="en" ;;
        *) LANG_CODE="pl" ;;
      esac
    else
      read -r -p "  [1] English (default 1)   [2] Polski: " lang_choice
      case "$lang_choice" in
        2) LANG_CODE="pl" ;;
        *) LANG_CODE="en" ;;
      esac
    fi
  else
    LANG_CODE="$DEFAULT_LANG"
  fi
fi

case "$LANG_CODE" in
  en|EN) LANG_CODE="en"; load_locale_en ;;
  pl|PL) LANG_CODE="pl"; load_locale_pl ;;
  *) echo "Unsupported language: $LANG_CODE" >&2; exit 1 ;;
esac

have() { command -v "$1" >/dev/null 2>&1; }
strip_ansi() { sed -E 's/\x1B\[[0-9;?]*[mGKHFhl]//g'; }

sanitize_secrets() {
  sed -E \
    -e 's/([Pp][Aa][Ss][Ss][Ww][Oo][Rr][Dd]|[Pp][Aa][Ss][Ss]|[Ss][Ee][Cc][Rr][Ee][Tt]|[Tt][Oo][Kk][Ee][Nn]|[Aa][Pp][Ii]_?[Kk][Ee][Yy]|[Aa][Uu][Tt][Hh]_?[Tt][Oo][Kk][Ee][Nn]|[Aa][Pp][Pp]_?[Kk][Ee][Yy]|PGPASSWORD|MYSQL_PWD|PRIVATE_KEY)[[:space:]]*([:=])[[:space:]]*[^[:space:]"'\'';]+/\1\2 [REDACTED]/g' \
    -e 's/(Authorization:[[:space:]]*Bearer[[:space:]]+)[^[:space:]]+/\1[REDACTED]/gi' \
    -e 's/AKIA[0-9A-Z]{16}/[REDACTED_AWS_KEY]/g' \
    -e 's/xox[baprs]-[A-Za-z0-9-]{10,}/[REDACTED_SLACK_TOKEN]/g' \
    -e 's/gh[pousr]_[A-Za-z0-9]{36,}/[REDACTED_GITHUB_TOKEN]/g' \
    -e 's/github_pat_[A-Za-z0-9_]{20,}/[REDACTED_GITHUB_TOKEN]/g' \
    -e 's/glpat-[A-Za-z0-9_-]{20,}/[REDACTED_GITLAB_TOKEN]/g' \
    -e 's/sk-(proj|ant|live|test)-[A-Za-z0-9_-]{20,}/[REDACTED_API_KEY]/g' \
    -e 's/(-----BEGIN [A-Z ]*PRIVATE KEY( BLOCK)?-----)[[:space:]]*[A-Za-z0-9+\/=]*/\1 [REDACTED]/g' \
    -e '/-----BEGIN [A-Z ]*PRIVATE KEY( BLOCK)?-----/,/-----END [A-Z ]*PRIVATE KEY( BLOCK)?-----/ s/^[[:space:]]*[A-Za-z0-9+\/=-]{20,}[[:space:]]*$/[REDACTED_KEY_BODY]/' \
    -e 's#([a-z][a-z0-9+.-]*://)[^:/@[:space:]]+:[^@/[:space:]]+@#\1[REDACTED]:[REDACTED]@#g'
}

run_low_prio() {
  if have ionice && have nice; then
    nice -n 19 ionice -c 3 "$@"
  elif have nice; then
    nice -n 19 "$@"
  else
    "$@"
  fi
}

# --- 4. Root & APT check ---
if [ "${EUID:-$(id -u)}" -ne 0 ]; then
  echo "${C_RED}${T[err_root]}${C_RESET}"
  exit 1
fi
if ! have apt-get; then
  echo "${C_RED}${T[err_apt]}${C_RESET}"
  exit 1
fi

REAL_USER="${SUDO_USER:-root}"
REAL_GROUP=$(id -gn "$REAL_USER" 2>/dev/null || echo "$REAL_USER")
REAL_HOME=$(getent passwd "$REAL_USER" | cut -d: -f6)
REAL_HOME="${REAL_HOME:-/root}"

# --- 5. Module definitions & Interactive ASCII Checkbox TUI ---
MOD_NAMES=(
  "${T[m01_name]}" "${T[m02_name]}" "${T[m03_name]}" "${T[m04_name]}"
  "${T[m05_name]}" "${T[m06_name]}" "${T[m07_name]}" "${T[m08_name]}"
  "${T[m09_name]}" "${T[m10_name]}" "${T[m11_name]}" "${T[m12_name]}"
)
MOD_DESCS=(
  "${T[m01_desc]}" "${T[m02_desc]}" "${T[m03_desc]}" "${T[m04_desc]}"
  "${T[m05_desc]}" "${T[m06_desc]}" "${T[m07_desc]}" "${T[m08_desc]}"
  "${T[m09_desc]}" "${T[m10_desc]}" "${T[m11_desc]}" "${T[m12_desc]}"
)
# Default selection: 1..10 enabled [X], 11..12 disabled [ ]
SEL=(1 1 1 1 1 1 1 1 1 1 0 0)

restore_cursor() {
  printf '\033[?25h'
}

OUT_DIR=""
fix_permissions() {
  if [ -n "${OUT_DIR:-}" ] && [ -d "${OUT_DIR:-}" ] && [ "${REAL_USER:-root}" != "root" ]; then
    chown -R "${REAL_USER}:${REAL_GROUP:-$REAL_USER}" "$OUT_DIR" 2>/dev/null || true
  fi
}

# Invoked indirectly by the EXIT trap below (ShellCheck cannot model that call).
# shellcheck disable=SC2317
on_exit() {
  restore_cursor
  if [ -n "${OUT_DIR:-}" ] && [ -d "${OUT_DIR:-}" ]; then
    write_summary 2>/dev/null || true
    rm -f "${STATUS_FILE:-}" "${FINDINGS_FILE:-}" "${COVERAGE_FILE:-}" 2>/dev/null || true
  fi
  fix_permissions
}
trap on_exit EXIT

show_checkbox_menu() {
  local total=${#MOD_NAMES[@]}
  local cur=0
  local menu_lines=$((total + 7))
  local i selected_cnt mark row_num key k1 k2 _
  local notice=""

  printf '\033[?25l'
  echo

  while true; do
    selected_cnt=0
    for ((i=0; i<total; i++)); do
      if [ "${SEL[i]}" -eq 1 ]; then
        selected_cnt=$((selected_cnt + 1))
      fi
    done

    printf '%s========================================================================%s\033[K\n' "$C_CYAN" "$C_RESET"
    printf '  %s%s%s\033[K\n' "$C_BOLD" "${T[title]}" "$C_RESET"
    printf '  %s%s%s\033[K\n' "$C_DIM" "${T[subtitle]}" "$C_RESET"
    printf '%s========================================================================%s\033[K\n' "$C_CYAN" "$C_RESET"

    for ((i=0; i<total; i++)); do
      row_num=$((i + 1))
      if [ "${SEL[i]}" -eq 1 ]; then
        mark="${C_GREEN}[X]${C_RESET}"
      else
        mark="${C_DIM}[ ]${C_RESET}"
      fi

      if [ "$i" -eq "$cur" ]; then
        printf ' %s>%s %s %s%02d. %-23.23s%s - %s%-36.36s%s\033[K\n' \
          "$C_CYAN" "$C_RESET" "$mark" "$C_REV" "$row_num" "${MOD_NAMES[i]}" "$C_RESET" "$C_BOLD" "${MOD_DESCS[i]}" "$C_RESET"
      else
        printf '   %s %02d. %-23.23s - %s%-36.36s%s\033[K\n' \
          "$mark" "$row_num" "${MOD_NAMES[i]}" "$C_DIM" "${MOD_DESCS[i]}" "$C_RESET"
      fi
    done

    printf '%s------------------------------------------------------------------------%s\033[K\n' "$C_DIM" "$C_RESET"
    printf ' %s%s%s\033[K\n' "$C_YELLOW" "${T[menu_help]}" "$C_RESET"
    if [ -n "$notice" ]; then
      printf ' %s%s%s\033[K\n' "$C_RED" "$notice" "$C_RESET"
    else
      printf ' %s: %s%d/%d%s\033[K\n' "${T[selected_count]}" "$C_BOLD" "$selected_cnt" "$total" "$C_RESET"
    fi

    notice=""
    IFS= read -rsn1 key || break

    if [ "$key" = $'\x1b' ]; then
      IFS= read -rsn1 -t 0.05 k1 || k1=""
      IFS= read -rsn1 -t 0.05 k2 || k2=""
      if [ "$k1" = "[" ] && [[ "$k2" =~ ^[0-9]$ ]]; then
        IFS= read -rsn1 -t 0.05 _ || true
      fi
      case "${k1}${k2}" in
        "[A"|"OA") cur=$(( (cur - 1 + total) % total )) ;;
        "[B"|"OB") cur=$(( (cur + 1) % total )) ;;
      esac
    elif [ "$key" = " " ]; then
      if [ "${SEL[cur]}" -eq 1 ]; then
        SEL[cur]=0
      else
        SEL[cur]=1
      fi
    elif [ "$key" = "" ]; then
      if [ "$selected_cnt" -eq 0 ]; then
        notice="${T[menu_none]}"
      else
        break
      fi
    elif [ "$key" = "k" ] || [ "$key" = "K" ] || [ "$key" = "w" ] || [ "$key" = "W" ]; then
      cur=$(( (cur - 1 + total) % total ))
    elif [ "$key" = "j" ] || [ "$key" = "J" ] || [ "$key" = "s" ] || [ "$key" = "S" ]; then
      cur=$(( (cur + 1) % total ))
    elif [ "$key" = "a" ] || [ "$key" = "A" ]; then
      for ((i=0; i<total; i++)); do SEL[i]=1; done
    elif [ "$key" = "n" ] || [ "$key" = "N" ]; then
      for ((i=0; i<total; i++)); do SEL[i]=0; done
    elif [ "$key" = "q" ] || [ "$key" = "Q" ]; then
      restore_cursor
      echo
      echo "${T[aborted_msg]}"
      exit 0
    fi

    printf '\033[%dA' "$menu_lines"
  done

  restore_cursor
  echo
}

if [ "$PRESET_MODE" = "all" ]; then
  SEL=(1 1 1 1 1 1 1 1 1 1 1 1)
elif [ "$PRESET_MODE" = "defaults" ] || [ ! -t 0 ]; then
  SEL=(1 1 1 1 1 1 1 1 1 1 0 0)
else
  show_checkbox_menu
fi

# --- 6. Check only tools needed by selected modules ---
NEED_PKGS=()
add_if_missing() {
  local cmd="$1" pkg="$2"
  if ! have "$cmd"; then
    NEED_PKGS+=("$pkg")
  fi
}

echo "${C_CYAN}${T[checking_tools]}${C_RESET}"
[ "${SEL[0]}" -eq 1 ] && add_if_missing "needrestart" "needrestart"
[ "${SEL[1]}" -eq 1 ] && add_if_missing "smartctl" "smartmontools"
[ "${SEL[8]}" -eq 1 ] && add_if_missing "lsof" "lsof"
[ "${SEL[9]}" -eq 1 ] && add_if_missing "lynis" "lynis"
if [ "${SEL[10]}" -eq 1 ]; then
  add_if_missing "debsums" "debsums"
  add_if_missing "rkhunter" "rkhunter"
  add_if_missing "chkrootkit" "chkrootkit"
fi
if [ "${SEL[11]}" -eq 1 ]; then
  add_if_missing "clamscan" "clamav"
  if ! have trivy; then
    echo "  ${C_DIM}${T[trivy_note]}${C_RESET}"
  fi
fi

if [ ${#NEED_PKGS[@]} -gt 0 ] && [ -t 0 ] && [ -z "$PRESET_MODE" ]; then
  echo "  ${C_YELLOW}${T[missing_tools]}${C_RESET} ${NEED_PKGS[*]}"
  read -r -p "  ${T[prompt_install]}" inst_ans
  if [[ "$inst_ans" =~ ^[tTyY]$ ]]; then
    echo "  ${T[installing]}"
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -y --no-install-recommends "${NEED_PKGS[@]}"
    if have rkhunter && [ ! -f /var/lib/rkhunter/db/rkhunter.dat ]; then
      rkhunter --propupd >/dev/null 2>&1 || true
    fi
    if have freshclam && [ "${SEL[11]}" -eq 1 ]; then
      systemctl stop clamav-freshclam >/dev/null 2>&1 || true
      freshclam || true
    fi
  fi
fi

# --- 7. Create output folder ---
TIMESTAMP=$(date +"%Y-%m-%d_%H-%M-%S")
if [ -n "$CUSTOM_OUT_BASE" ]; then
  BASE_DIR="$CUSTOM_OUT_BASE"
elif [ "$CALLER_PWD" = "/" ]; then
  BASE_DIR="$REAL_HOME"
else
  BASE_DIR="$CALLER_PWD"
fi

mkdir -p -- "$BASE_DIR"
OUT_DIR="${BASE_DIR%/}/tuxcheckpro_${TIMESTAMP}"
mkdir -p -- "$OUT_DIR"
chmod 700 -- "$OUT_DIR"

SUMMARY_FILE="${OUT_DIR}/00_SUMMARY.txt"
AGENTS_FILE="${OUT_DIR}/AGENTS.md"

# --- 7b. Findings / coverage engine (machine-computed severity) ---
STATUS_FILE="${OUT_DIR}/.status.tmp"
FINDINGS_FILE="${OUT_DIR}/.findings.tmp"
COVERAGE_FILE="${OUT_DIR}/.coverage.tmp"
(
  umask 077
  : > "$STATUS_FILE"
  : > "$FINDINGS_FILE"
  : > "$COVERAGE_FILE"
)

findings_add() {
  local sev="$1"; shift
  local rank=90
  case "$sev" in
    CRITICAL) rank=10 ;;
    HIGH)     rank=20 ;;
    MEDIUM)   rank=30 ;;
    LOW)      rank=40 ;;
  esac
  printf '%d|[%s] %s\n' "$rank" "$sev" "$*" >> "$FINDINGS_FILE"
}

coverage_note() {
  printf '%s\n' "$*" >> "$COVERAGE_FILE"
}

write_summary() {
  local tmp="${SUMMARY_FILE}.tmp"
  (
  umask 077
  {
    echo "${T[sum_hdr]}"
    echo "${T[sum_version]}: ${VERSION} | ${T[sum_date]}: $(date -Is)"
    local self
    self=$(readlink -f "$0" 2>/dev/null || echo "$0")
    echo "script_sha256: $(sha256sum "$self" 2>/dev/null | cut -d' ' -f1)  ($self)"
    echo "${T[sum_host]}: $(hostname)"
    echo "${T[sum_os]}: $(grep '^PRETTY_NAME=' /etc/os-release 2>/dev/null | cut -d= -f2- | tr -d '"')"
    echo "${T[sum_modules]}: ${TOTAL_STEPS:-0} | ${T[sum_lang]}: ${LANG_CODE}"
    echo "------------------------------------------------------------------"
    echo "${T[sum_findings]}"
    if [ -s "$FINDINGS_FILE" ]; then
      sort -u "$FINDINGS_FILE" | sort -t'|' -k1,1n | cut -d'|' -f2-
    else
      echo "  ${T[sum_none]}"
    fi
    echo "------------------------------------------------------------------"
    echo "${T[sum_coverage]}"
    if [ -s "$COVERAGE_FILE" ]; then
      sort -u "$COVERAGE_FILE" | sed 's/^/  - /'
    else
      echo "  ${T[sum_none]}"
    fi
    echo "------------------------------------------------------------------"
    echo "${T[sum_files]}"
    if [ -s "$STATUS_FILE" ]; then cat "$STATUS_FILE"; fi
  } > "$tmp" 2>/dev/null && mv "$tmp" "$SUMMARY_FILE" 2>/dev/null
  )
}

# --- 7c. Small helpers used by correlation checks ---

# Read nginx vhost files safely even with `shopt -s nullglob`.
read_nginx_fallback() {
  local files=(/etc/nginx/sites-enabled/* /etc/nginx/conf.d/*.conf)
  [ ${#files[@]} -gt 0 ] || return 0
  cat -- "${files[@]}" 2>/dev/null || true
}

# First real server_name from nginx config (used as TLS SNI probe target).
tls_probe_host() {
  local h=""
  if have nginx; then
    h=$(nginx -T 2>/dev/null | awk '/^[[:space:]]*server_name[[:space:]]/{
      for (i=2; i<=NF; i++) { gsub(/;/,"",$i); if ($i ~ /^[A-Za-z0-9.-]+$/ && $i != "_" && $i != "localhost") { print $i; exit } }
    }')
  fi
  if [ -z "$h" ]; then
    h=$(read_nginx_fallback | awk '/^[[:space:]]*server_name[[:space:]]/ && $0 !~ /^[[:space:]]*#/ {
      for (i=2; i<=NF; i++) { gsub(/;/,"",$i); if ($i ~ /^[A-Za-z0-9.-]+$/ && $i != "_" && $i != "localhost") { print $i; exit } }
    }' | head -n1)
  fi
  if [ -z "$h" ]; then
    h=$(hostname -f 2>/dev/null || hostname 2>/dev/null || echo "localhost")
  fi
  printf '%s\n' "$h"
}

# Evaluate effective PHP settings (output of `php-fpmX.Y -i`) and emit findings.
php_eval_config() {
  local out="$1" label="$2"
  printf '%s\n' "$out" | grep -qE '^allow_url_include => On'    && findings_add CRITICAL "$label: allow_url_include=On (remote file inclusion / RCE vector)"
  printf '%s\n' "$out" | grep -qE '^allow_url_fopen => On'      && findings_add MEDIUM   "$label: allow_url_fopen=On (outbound URL fetch from PHP)"
  printf '%s\n' "$out" | grep -qE '^display_errors => (On|1)'   && findings_add LOW      "$label: display_errors=On (path/stack disclosure)"
  printf '%s\n' "$out" | grep -qE '^expose_php => On'           && findings_add LOW      "$label: expose_php=On (PHP version disclosure)"
  printf '%s\n' "$out" | grep -qE '^ffi\.enable => (On|1|true)' && findings_add HIGH     "$label: ffi.enable=On (can bypass disable_functions)"
  printf '%s\n' "$out" | grep -qE '^session\.cookie_httponly => Off' && findings_add MEDIUM "$label: session.cookie_httponly=Off"
  printf '%s\n' "$out" | grep -qE '^session\.cookie_secure => Off'   && findings_add MEDIUM "$label: session.cookie_secure=Off"
  printf '%s\n' "$out" | grep -qE '^disable_functions => no value'   && findings_add MEDIUM "$label: disable_functions empty (exec/system/shell_exec available to PHP)"
  printf '%s\n' "$out" | grep -qE '^open_basedir => no value'        && findings_add LOW    "$label: open_basedir not set (no filesystem sandbox; if you enable it, add docroot symlink targets too)"
  return 0
}

# --- 8. Signal handling & step runner ---
CURRENT_CMD_PID=""
INTERRUPTED_STAGE=0
STOP_AUDIT=0
IN_RUN_STEP=0

# Invoked indirectly by the INT trap below (ShellCheck cannot model that call).
# shellcheck disable=SC2317
handle_sigint() {
  if [ "$IN_RUN_STEP" -eq 1 ] && [ -n "$CURRENT_CMD_PID" ]; then
    INTERRUPTED_STAGE=1
    if have pkill; then
      pkill -TERM -P "$CURRENT_CMD_PID" 2>/dev/null || true
    fi
    kill -TERM "$CURRENT_CMD_PID" 2>/dev/null || true
  else
    restore_cursor
    echo
    echo "${C_YELLOW}${T[aborted_msg]}${C_RESET}"
    fix_permissions
    exit 130
  fi
}
trap handle_sigint INT

TOTAL_STEPS=0
for s in "${SEL[@]}"; do
  TOTAL_STEPS=$((TOTAL_STEPS + s))
done
CURRENT_STEP=0

dispatch_module() {
  case "$1" in
    m01) mod_01_system ;;
    m02) mod_02_disks ;;
    m03) mod_03_systemd ;;
    m04) mod_04_network ;;
    m05) mod_05_web_tls ;;
    m06) mod_06_php ;;
    m07) mod_07_docker ;;
    m08) mod_08_databases ;;
    m09) mod_09_users_kernel ;;
    m10) mod_10_lynis ;;
    m11) mod_11_rootkits ;;
    m12) mod_12_heavy_cve_malware ;;
    *)
      echo "Internal error: unknown module id '$1'" >&2
      return 1
      ;;
  esac
}

run_step() {
  local filename="$1"
  local title="$2"
  local mod_id="$3"
  local logfile="${OUT_DIR}/${filename}"
  local rawfile="${OUT_DIR}/.${filename}.raw"
  local start_ts now_ts elapsed mm ss rc lines cont_ans sig

  if [ "$STOP_AUDIT" -eq 1 ]; then
    return 0
  fi

  CURRENT_STEP=$((CURRENT_STEP + 1))
  INTERRUPTED_STAGE=0
  IN_RUN_STEP=1
  start_ts=$(date +%s)

  (
    umask 077
    : > "$rawfile"
  )
  {
    echo "=================================================================="
    echo "STAGE: $title"
    echo "DATE:  $(date -Is)"
    echo "=================================================================="
    dispatch_module "$mod_id"
  } </dev/null > "$rawfile" 2>&1 &

  CURRENT_CMD_PID=$!

  while kill -0 "$CURRENT_CMD_PID" 2>/dev/null; do
    now_ts=$(date +%s)
    elapsed=$((now_ts - start_ts))
    mm=$((elapsed / 60))
    ss=$((elapsed % 60))
    printf '\r[%d/%d] %-42.42s ... %s%02d:%02d%s [%s]' \
      "$CURRENT_STEP" "$TOTAL_STEPS" "$title" "$C_CYAN" "$mm" "$ss" "$C_RESET" "${T[ctrl_c_hint]}"
    sleep 0.25 || true
  done

  wait "$CURRENT_CMD_PID" 2>/dev/null
  rc=$?
  CURRENT_CMD_PID=""
  IN_RUN_STEP=0

  (
    umask 077
    strip_ansi < "$rawfile" | sanitize_secrets > "$logfile"
  )
  rm -f "$rawfile"
  lines=$(wc -l < "$logfile" | tr -d ' ')
  elapsed=$(( $(date +%s) - start_ts ))

  printf '\r\033[K[%d/%d] %-42.42s ... ' "$CURRENT_STEP" "$TOTAL_STEPS" "$title"

  if [ "$INTERRUPTED_STAGE" -eq 1 ]; then
    printf '%s%s%s (%s: %s, %ss)\n' "$C_YELLOW" "${T[skip_lbl]}" "$C_RESET" "${T[word_lines]}" "$lines" "$elapsed"
    echo "[INTERRUPTED] ${filename} | ${title} (${lines} lines, ${elapsed}s)" >> "$STATUS_FILE"
    coverage_note "${title}: interrupted by user"
    if [ -t 0 ]; then
      read -r -p "${T[prompt_cont]}" cont_ans
      if [[ "$cont_ans" =~ ^[nN]$ ]]; then
        echo "${C_YELLOW}${T[stopped_early]}${C_RESET}"
        STOP_AUDIT=1
      fi
    fi
  elif [ "$rc" -eq 0 ]; then
    printf '%s%s%s (%s: %s, %ss)\n' "$C_GREEN" "${T[ok_lbl]}" "$C_RESET" "${T[word_lines]}" "$lines" "$elapsed"
    echo "[OK]          ${filename} | ${title} (${lines} lines, ${elapsed}s)" >> "$STATUS_FILE"
  elif [ "$rc" -ge 128 ]; then
    sig=$((rc - 128))
    printf '%s%s%s (signal %d, %s: %s)\n' "$C_RED" "${T[killed_lbl]}" "$C_RESET" "$sig" "${T[word_lines]}" "$lines"
    echo "[KILLED:${sig}]   ${filename} | ${title} (${lines} lines, ${elapsed}s)" >> "$STATUS_FILE"
    coverage_note "${title}: INCOMPLETE (process killed by signal ${sig})"
    if [ "$sig" -eq 9 ]; then
      findings_add HIGH "${title}: process killed (SIGKILL) - most likely OOM; results NOT complete"
    else
      findings_add MEDIUM "${title}: process interrupted by signal ${sig} - results incomplete"
    fi
  else
    printf '%s%s%s (%s: %s, %s: %s)\n' "$C_YELLOW" "${T[note_lbl]}" "$C_RESET" "${T[word_code]}" "$rc" "${T[word_lines]}" "$lines"
    echo "[NOTE:$rc]     ${filename} | ${title} (${lines} lines, ${elapsed}s)" >> "$STATUS_FILE"
    coverage_note "${title}: exited with code ${rc} (some checks may not have run)"
  fi
}

# --- 9. Server Audit Modules ---

mod_01_system() {
  echo "--- OS, KERNEL & UPTIME ---"
  grep -E '^(PRETTY_NAME|VERSION)=' /etc/os-release 2>/dev/null || true
  uname -a
  uptime
  echo
  echo "--- REBOOT REQUIRED / NEEDRESTART ---"
  if [ -f /var/run/reboot-required ]; then
    echo "WARNING: /var/run/reboot-required exists!"
    cat /var/run/reboot-required.pkgs 2>/dev/null || true
  else
    echo "OK: no /var/run/reboot-required."
  fi
  if have needrestart; then
    needrestart -b 2>/dev/null || true
  fi
  echo
  echo "--- MEMORY & SWAP ---"
  free -h
  local mem_kb swap_kb
  mem_kb=$(awk '/^MemTotal:/{print $2}' /proc/meminfo 2>/dev/null || true)
  swap_kb=$(awk '/^SwapTotal:/{print $2}' /proc/meminfo 2>/dev/null || true)
  echo "mem_total_mb=$(( ${mem_kb:-0} / 1024 )) swap_total_mb=$(( ${swap_kb:-0} / 1024 ))"
  if [ "${swap_kb:-0}" -eq 0 ] && [ "${mem_kb:-0}" -lt 3145728 ]; then
    echo "WARNING: no swap and less than 3 GB RAM - OOM risk for MySQL/PHP/scan tools."
    findings_add HIGH "No swap with $(( ${mem_kb:-0} / 1024 )) MB RAM - OOM risk (MySQL/PHP/ClamAV)"
  fi
  echo
  echo "--- OOM / MEMORY PRESSURE (last 7 days) ---"
  local oom
  oom=$(journalctl -k --since "-7 days" --no-pager 2>/dev/null | grep -iE 'out of memory|oom-kill|killed process' | tail -n 10 || true)
  if [ -n "$oom" ]; then
    echo "$oom"
    findings_add HIGH "OOM killer active within the last 7 days (see 01_system_resources)"
  else
    echo "OK: no OOM kills in the last 7 days."
  fi
  echo
  echo "--- DISK SPACE & INODES ---"
  df -hT -x tmpfs -x devtmpfs -x squashfs
  echo
  df -i -x tmpfs -x devtmpfs -x squashfs
  local mp pct
  while read -r pct mp; do
    [ -n "${pct:-}" ] || continue
    pct=${pct%\%}
    if [ "$pct" -ge 95 ] 2>/dev/null; then
      findings_add CRITICAL "Disk space critically low on ${mp}: ${pct}% used"
    elif [ "$pct" -ge 90 ] 2>/dev/null; then
      findings_add HIGH "Disk space low on ${mp}: ${pct}% used"
    fi
  done < <(df -P -x tmpfs -x devtmpfs -x squashfs 2>/dev/null | awk 'NR>1{print $5, $6}')
  while read -r pct mp; do
    [ -n "${pct:-}" ] || continue
    pct=${pct%\%}
    if [ "$pct" -ge 90 ] 2>/dev/null; then
      findings_add HIGH "Inode usage high on ${mp}: ${pct}% used"
    fi
  done < <(df -Pi -x tmpfs -x devtmpfs -x squashfs 2>/dev/null | awk 'NR>1 && $5 ~ /^[0-9]+%$/{print $5, $6}')
  echo
  echo "--- SOFTWARE RAID / ZFS ---"
  if [ -f /proc/mdstat ]; then
    cat /proc/mdstat
  fi
  if have zpool; then
    zpool status 2>&1 || true
  fi
  echo
  echo "--- APT UPGRADABLE PACKAGES ---"
  local upgradable sec_n up_total sec_rel
  upgradable=$(apt list --upgradable 2>/dev/null | grep -v '^Listing' || true)
  if [ -n "$upgradable" ]; then
    printf '%s\n' "$upgradable"
    sec_n=$(printf '%s\n' "$upgradable" | grep -c -- '-security' || true)
    up_total=$(printf '%s\n' "$upgradable" | wc -l | tr -d ' ')
    sec_rel=$(printf '%s\n' "$upgradable" | grep -E '^(openssl|libssl[0-9a-z]*|openssh-(server|client)|sudo|libc6)/' || true)
  else
    sec_n=0
    up_total=0
    sec_rel=""
  fi
  echo
  echo "security_updates_pending=${sec_n:-0}"
  echo "upgradable_total=${up_total:-0}"
  echo "unattended_upgrades_active=$(systemctl is-active unattended-upgrades 2>/dev/null || echo unknown) enabled=$(systemctl is-enabled unattended-upgrades 2>/dev/null || echo unknown)"
  if [ "${sec_n:-0}" -gt 0 ]; then
    findings_add MEDIUM "${sec_n} pending security update(s) from the -security pocket"
  fi
  if [ -n "$sec_rel" ]; then
    printf '%s\n' "$sec_rel"
    findings_add MEDIUM "Security-relevant package(s) upgradable outside the -security pocket (openssl/openssh/libc/sudo) - apply and restart affected services"
  fi
  return 0
}

mod_02_disks() {
  echo "--- BLOCK DEVICES ---"
  lsblk -o NAME,SIZE,TYPE,FSTYPE,MOUNTPOINTS,MODEL 2>/dev/null || lsblk -o NAME,SIZE,TYPE,FSTYPE,MOUNTPOINT,MODEL
  echo
  local vmodel
  vmodel=$(lsblk -dn -o MODEL 2>/dev/null | grep -oiE 'QEMU|VMware|VirtualBox|VBOX|Virtual' | head -n1 || true)
  if [ -n "$vmodel" ]; then
    echo "NOTE: virtual disk detected ($vmodel) - SMART attributes are not meaningful here."
    coverage_note "SMART: virtual disk ($vmodel) - health data unavailable"
  fi
  echo
  if have smartctl; then
    while IFS= read -r dev; do
      [ -n "$dev" ] || continue
      echo "=== SMART: $dev ==="
      smartctl -H -A -l error "$dev" 2>&1 || true
      echo
    done < <(lsblk -dnpo NAME,TYPE | awk '$2=="disk" {print $1}')
  else
    echo "smartctl not installed."
  fi
  echo "--- PSTORE & DMESG HARDWARE/I/O ERRORS ---"
  ls -la /sys/fs/pstore 2>&1 || true
  dmesg -T -l err,crit,alert,emerg 2>/dev/null | tail -n 80 || true
  return 0
}

mod_03_systemd() {
  echo "--- FAILED SYSTEMD UNITS ---"
  systemctl --failed --no-pager 2>&1 || true
  local funit
  while IFS= read -r funit; do
    [ -n "$funit" ] || continue
    case "$funit" in
      chkrootkit*|rkhunter*|fail2ban*|certbot*|*backup*|lynis*)
        findings_add MEDIUM "systemd unit failed: ${funit} (security/backup/monitoring coverage degraded)" ;;
      *)
        findings_add LOW "systemd unit failed: ${funit} (see 03_systemd_journal)" ;;
    esac
  done < <(systemctl --failed --no-legend --plain 2>/dev/null | awk '{print $1}')
  echo
  echo "--- SYSTEMD-ANALYZE SECURITY (services actually exposed) ---"
  if have systemd-analyze; then
    local sa_json=""
    if have jq; then
      sa_json=$(systemd-analyze security --no-pager --json=short 2>/dev/null || true)
    fi
    if [ -n "$sa_json" ]; then
      printf '%s\n' "$sa_json" \
        | jq -r '.[] | select(.name | test("^(ssh|nginx|php.*fpm|mariadb|mysql|postgresql|docker|redis)") ) | "\(.exposure) \(.name)"' 2>/dev/null \
        | sort -rn | head -n 25 || true
    else
      systemd-analyze security --no-pager 2>/dev/null \
        | grep -E '^[[:space:]]*(UNIT|ssh\.|sshd\.|nginx\.|php.*fpm|mariadb\.|mysql\.|postgresql\.|docker\.|redis)' | head -n 40 || true
      if ! have jq; then
        echo "NOTE: jq not installed - showing only exposed-service rows instead of full table."
      fi
    fi
  fi
  echo
  echo "--- JOURNAL ERRORS (last 48h, err..emerg) ---"
  journalctl --since "-48 hours" -p err..emerg --no-pager 2>&1 | tail -n 120 || true
  return 0
}

mod_04_network() {
  echo "--- FIREWALL (UFW / NFT / IPTABLES) ---"
  local fw_state="unknown"
  if have ufw; then
    ufw status verbose 2>&1 || true
    fw_state=$(ufw status 2>/dev/null | awk '/^Status:/{print tolower($2)}')
    fw_state=${fw_state:-unknown}
    echo "ufw_active=${fw_state}"
  else
    echo "ufw not installed."
    coverage_note "Firewall: ufw not installed (checked nftables below)"
  fi
  if have iptables; then
    echo
    echo "-- iptables DOCKER-USER chain (critical if Docker is used) --"
    iptables -L DOCKER-USER -n -v 2>/dev/null || echo "No DOCKER-USER chain."
  fi
  if have nft; then
    echo
    echo "-- nftables summary --"
    nft list ruleset 2>/dev/null | head -n 80 || true
  fi
  echo
  echo "--- LISTENING PORTS (ss -tulpn) ---"
  ss -tulpn 2>&1 || true
  echo
  echo "--- PORT EXPOSURE vs FIREWALL ---"
  local pub_ports
  pub_ports=$(ss -tulpnH 2>/dev/null | awk '$5 ~ /^(0\.0\.0\.0|\*|\[::\]):/ {n=split($5,a,":"); print a[n]}' | sort -un | tr '\n' ' ')
  echo "ports_bound_to_all_interfaces: ${pub_ports:-none}"
  if [ -n "$pub_ports" ]; then
    case "$fw_state" in
      active) ;;
      inactive)
        findings_add CRITICAL "Firewall inactive (ufw=inactive) while services listen on all interfaces: ${pub_ports}" ;;
      *)
        if [ "${EUID:-$(id -u)}" -eq 0 ]; then
          findings_add MEDIUM "Firewall state could not be confirmed (ufw=${fw_state}) while services listen on all interfaces: ${pub_ports} - verify manually"
        else
          coverage_note "Firewall state: not verifiable without root (ufw status needs privileges)"
        fi ;;
    esac
  fi
  echo
  echo "--- DOCKER <-> FIREWALL CORRELATION ---"
  if have docker && docker info >/dev/null 2>&1; then
    local dports duser_drop
    duser_drop=""
    if iptables -S DOCKER-USER >/dev/null 2>&1; then
      duser_drop=$(iptables -S DOCKER-USER 2>/dev/null | grep -cE -- '-j (DROP|REJECT)' || true)
    fi
    dports=$(docker ps --format '{{.Names}} -> {{.Ports}}' 2>/dev/null | grep -E '0\.0\.0\.0:|\[::\]:' || true)
    if [ -z "$duser_drop" ]; then
      echo "NOTE: DOCKER-USER chain unreadable (needs root) - bypass risk not assessed."
      coverage_note "Docker: DOCKER-USER chain unreadable without root - UFW bypass not assessed"
    elif [ -n "$dports" ]; then
      echo "$dports"
      echo "docker_user_drop_rules=${duser_drop:-0}"
      if [ "${duser_drop:-0}" -eq 0 ]; then
        findings_add CRITICAL "Docker publishes container ports on 0.0.0.0 and DOCKER-USER has no DROP rules - published ports bypass UFW"
      else
        findings_add LOW "Docker publishes container ports on 0.0.0.0 (DOCKER-USER has ${duser_drop} DROP rule(s) - verify coverage)"
      fi
    else
      echo "OK: no container publishes ports on all interfaces."
      echo "docker_user_drop_rules=${duser_drop:-0}"
      if [ "${duser_drop:-0}" -eq 0 ]; then
        findings_add MEDIUM "Docker is running and DOCKER-USER has no DROP rules - a container published later will bypass UFW"
      fi
    fi
  else
    echo "Docker not installed or daemon not reachable."
  fi
  echo
  echo "--- SERVICE OWNERSHIP OF LISTENING PORTS (will it survive reboot?) ---"
  echo "NOTE: only sockets bound to non-loopback addresses are checked (loopback-only tools are ignored)."
  local pid pname cg
  while read -r pid pname; do
    [ -n "${pid:-}" ] || continue
    cg=$(cat "/proc/$pid/cgroup" 2>/dev/null || true)
    case "$cg" in
      *".service"*)
        printf 'OK          %-22s pid=%-6s %s\n' "$pname" "$pid" "${cg##*/}" ;;
      *docker*)
        printf 'OK(docker)  %-22s pid=%-6s %s\n' "$pname" "$pid" "${cg##*/}" ;;
      "")
        printf 'UNKNOWN     %-22s pid=%-6s (cgroup unreadable)\n' "$pname" "$pid" ;;
      *)
        printf 'NOT-SYSTEMD %-22s pid=%-6s %s\n' "$pname" "$pid" "$cg"
        findings_add MEDIUM "Process $pname (pid $pid) listens on an exposed port outside systemd (cgroup: $cg) - it will not restart after reboot" ;;
    esac
  done < <(ss -tulpnH 2>/dev/null | awk '$5 !~ /^(127\.|\[::1\]|localhost)/' | sed -n 's/.*users:(("\([^"]*\)",pid=\([0-9]*\),.*/\2 \1/p' | sort -u)
  echo
  echo "--- SSH SERVER HARDENING (sshd -T) ---"
  if have sshd; then
    local sshd_t
    sshd_t=$(sshd -T 2>/dev/null || true)
    if [ -n "$sshd_t" ]; then
      printf '%s\n' "$sshd_t" | grep -E '^(port|listenaddress|permitrootlogin|passwordauthentication|pubkeyauthentication|kbdinteractiveauthentication|permitemptypasswords|maxauthtries|maxsessions|logingracetime|clientaliveinterval|clientalivecountmax|x11forwarding|allowagentforwarding|allowtcpforwarding|banner|allowusers|allowgroups)' || true
      echo "-- risk notes --"
      printf '%s\n' "$sshd_t" | awk '
        $1=="permitrootlogin" && $2=="yes"               {print "RISK: PermitRootLogin yes"}
        $1=="permitrootlogin" && $2=="prohibit-password" {print "NOTE: PermitRootLogin prohibit-password (root key login allowed)"}
        $1=="permitemptypasswords" && $2=="yes"          {print "RISK: PermitEmptyPasswords yes"}
        $1=="passwordauthentication" && $2=="yes"        {print "NOTE: PasswordAuthentication yes (key-only is stronger)"}
        $1=="x11forwarding" && $2=="yes"                 {print "NOTE: X11Forwarding yes"}
        $1=="allowagentforwarding" && $2=="yes"          {print "NOTE: AllowAgentForwarding yes"}
      '
      printf '%s\n' "$sshd_t" | grep -qE '^permitemptypasswords yes' && findings_add CRITICAL "SSH: PermitEmptyPasswords yes"
      printf '%s\n' "$sshd_t" | grep -qE '^permitrootlogin yes' && findings_add HIGH "SSH: PermitRootLogin yes (password/key root login allowed)"
      printf '%s\n' "$sshd_t" | grep -qE '^passwordauthentication yes' && findings_add LOW "SSH: PasswordAuthentication enabled (key-only preferred)"
      printf '%s\n' "$sshd_t" | grep -qE '^x11forwarding yes' && findings_add LOW "SSH: X11Forwarding enabled"
    else
      echo "sshd -T produced no output (needs root or missing config)."
      coverage_note "SSH: sshd -T unavailable (run as root for full result)"
    fi
  else
    echo "sshd not installed."
  fi
  echo
  echo "--- FAIL2BAN ---"
  if have fail2ban-client; then
    local fb_out jails j
    fb_out=$(fail2ban-client status 2>&1 || true)
    printf '%s\n' "$fb_out"
    if printf '%s\n' "$fb_out" | grep -qE 'Permission denied|Failed to access socket'; then
      echo "NOTE: fail2ban socket not accessible without root - jail details unavailable."
      coverage_note "Fail2Ban: jail list unavailable (socket needs root)"
    else
      jails=$(printf '%s\n' "$fb_out" | awk -F: '/Jail list/{print $2}' | tr ',' ' ')
      for j in $jails; do
        echo "-- Jail: $j"
        fail2ban-client status "$j" 2>/dev/null || true
      done
      if ! systemctl is-active --quiet fail2ban 2>/dev/null; then
        findings_add MEDIUM "Fail2Ban installed but service is not active"
      elif [ -z "${jails// /}" ]; then
        findings_add MEDIUM "Fail2Ban active but no jails enabled"
      fi
    fi
  else
    echo "Fail2Ban not installed."
    findings_add MEDIUM "No Fail2Ban/CrowdSec active - SSH and web brute force is not rate-limited"
  fi
  echo
  echo "--- CROWDSEC ---"
  if have cscli; then
    cscli metrics 2>/dev/null | head -n 50 || true
    cscli decisions list 2>/dev/null | head -n 30 || true
  else
    echo "CrowdSec not installed."
  fi
  echo
  echo "--- SSH AUTH FAILURES (last 7 days, aggregated by source IP) ---"
  if have journalctl; then
    local brute
    brute=$(journalctl -u ssh -u sshd --since "-7 days" --no-pager 2>/dev/null \
      | awk '/Failed password|Invalid user|maximum authentication attempts/ {for (i=1;i<=NF;i++) if ($i=="from") {c[$(i+1)]++}} END {for (ip in c) printf "%7d %s\n", c[ip], ip}' \
      | sort -rn | head -n 10)
    if [ -n "$brute" ]; then
      echo "count   source_ip"
      echo "$brute"
      local top_n top_ip
      top_n=$(printf '%s\n' "$brute" | awk 'NR==1{print $1}')
      top_ip=$(printf '%s\n' "$brute" | awk 'NR==1{print $2}')
      if [ "${top_n:-0}" -ge 50 ]; then
        findings_add HIGH "SSH brute force: ${top_n} failed attempts from ${top_ip} in 7 days"
      elif [ "${top_n:-0}" -ge 10 ]; then
        findings_add MEDIUM "SSH brute force: ${top_n} failed attempts from ${top_ip} in 7 days"
      fi
    else
      echo "No failed SSH logins in journal (or journal access denied)."
      coverage_note "SSH auth failures: journal not readable (need root or adm group)"
    fi
    echo "-- successful SSH logins (last 7 days) --"
    journalctl -u ssh -u sshd --since "-7 days" --no-pager 2>/dev/null | grep -E 'Accepted (publickey|password)' | tail -n 10 || true
  fi
  echo "-- failed login records (lastb) --"
  if have lastb; then
    lastb -n 10 2>/dev/null || echo "lastb unavailable (needs root / wtmp)."
  else
    echo "lastb not installed."
  fi
  return 0
}

mod_05_web_tls() {
  echo "--- NGINX ---"
  if have nginx; then
    nginx -v 2>&1 || true
    local ngt_out ngt_rc
    ngt_out=$(nginx -t 2>&1)
    ngt_rc=$?
    printf '%s\n' "$ngt_out"
    if [ "$ngt_rc" -ne 0 ]; then
      if printf '%s\n' "$ngt_out" | grep -qiE 'permission denied|could not open|must be run as root|only the superuser|getpwnam'; then
        echo "NOTE: nginx -t needs root - configuration validity was NOT verified."
        coverage_note "nginx config test: not verified (needs root)"
      else
        findings_add CRITICAL "nginx: configuration test FAILS - the next restart/reload will take the site down"
      fi
    fi
    echo "-- Key security directives across active nginx config --"
    nginx -T 2>/dev/null | grep -E '^[[:space:]]*(server_name|listen|ssl_protocols|ssl_ciphers|server_tokens|add_header|root|proxy_pass|autoindex)' | head -n 160 || true
    echo
    echo "-- directive source files (a server{} block can override the http{} defaults) --"
    nginx -T 2>/dev/null | grep -nE '^[[:space:]]*# configuration file|^[[:space:]]*ssl_protocols' | head -n 40 || true
  else
    echo "Nginx not installed."
  fi
  echo
  echo "--- TLS HANDSHAKE PROBE (what the server actually negotiates) ---"
  if have openssl && ss -tlnH 2>/dev/null | grep -qE ':443[[:space:]]'; then
    local tls_host p accepted_modern=0
    tls_host=$(tls_probe_host)
    echo "probe_target=127.0.0.1:443 servername=${tls_host:-unknown}"
    for p in tls1 tls1_1; do
      if echo | timeout 5 openssl s_client -connect 127.0.0.1:443 -servername "$tls_host" "-$p" -cipher 'DEFAULT@SECLEVEL=0' 2>/dev/null | grep -qE 'Cipher is [A-Z0-9]'; then
        echo "ACCEPTED (weak): $p"
        findings_add HIGH "TLS: server accepts legacy protocol $p on ${tls_host}"
      else
        echo "rejected: $p"
      fi
    done
    for p in tls1_2 tls1_3; do
      if echo | timeout 5 openssl s_client -connect 127.0.0.1:443 -servername "$tls_host" "-$p" 2>/dev/null | grep -qE 'Cipher is [A-Z0-9]'; then
        echo "ACCEPTED: $p"
        accepted_modern=$((accepted_modern + 1))
      else
        echo "rejected: $p"
      fi
    done
    [ "$accepted_modern" -eq 0 ] && findings_add MEDIUM "TLS: neither TLSv1.2 nor TLSv1.3 could be negotiated on 443 - check the certificate/vhost"
  else
    echo "No TLS listener on :443 or openssl missing - probe skipped."
    coverage_note "TLS handshake probe: skipped (no 443 listener or openssl missing)"
  fi
  echo
  echo "--- APACHE ---"
  if have apache2ctl; then
    apache2ctl -v 2>&1 || true
    apache2ctl -S 2>&1 || true
    echo "apache2_service=$(systemctl is-active apache2 2>/dev/null || echo unknown)"
    if [ "$(systemctl is-active apache2 2>/dev/null)" != "active" ]; then
      echo "NOTE: Apache configuration exists but the service is not running."
      findings_add MEDIUM "Apache: config/packages present but apache2 is not running (vhosts may still reference it; certbot authenticator may fail)"
    fi
  else
    echo "Apache not installed."
  fi
  echo
  echo "--- HTTP SECURITY HEADERS (nginx add_header) ---"
  if have nginx; then
    local hdrs h
    hdrs=$(nginx -T 2>/dev/null || read_nginx_fallback)
    if [ -n "$hdrs" ]; then
      for h in Strict-Transport-Security X-Content-Type-Options X-Frame-Options Content-Security-Policy Referrer-Policy; do
        if printf '%s\n' "$hdrs" | grep -qi "add_header[[:space:]].*${h}"; then
          echo "present : $h"
        else
          echo "MISSING : $h"
          findings_add MEDIUM "HTTP: security header ${h} is not configured in nginx"
        fi
      done
      if printf '%s\n' "$hdrs" | grep -qE '^[[:space:]]*autoindex[[:space:]]+on;'; then
        echo "risk    : autoindex on (directory listings enabled)"
        findings_add LOW "nginx: autoindex on - directory listings may expose files"
      fi
      if printf '%s\n' "$hdrs" | grep -qE '^[[:space:]]*server_tokens[[:space:]]+on;'; then
        findings_add LOW "nginx: server_tokens on - nginx version disclosure"
      fi
      echo
      echo "-- EFFECTIVE HEADERS (real HTTPS response from 127.0.0.1) --"
      echo "   config presence above is not proof: a nested location with its own"
      echo "   add_header silently drops the server-level ones. This probe shows what a client gets."
      local vname resp
      if have curl; then
        while IFS= read -r vname; do
          [ -n "$vname" ] || continue
          resp=$(curl -skI --max-time 8 --resolve "${vname}:443:127.0.0.1" "https://${vname}/" 2>/dev/null || true)
          if [ -z "$resp" ]; then
            echo "  ${vname}: no response"
            coverage_note "Effective headers: https://${vname}/ did not answer the local probe"
            continue
          fi
          echo "  ${vname}:"
          printf '%s\n' "$resp" \
            | grep -iE '^(HTTP/|strict-transport-security|content-security-policy|x-content-type-options|x-frame-options|referrer-policy|permissions-policy|server)' \
            | sed 's/\r$//; s/^/    /' || true
          for h in Strict-Transport-Security X-Content-Type-Options X-Frame-Options Referrer-Policy; do
            if ! printf '%s\n' "$resp" | grep -qi "^${h}:"; then
              findings_add MEDIUM "HTTP: ${h} missing in the effective HTTPS response of ${vname} (set in config but not sent - check nested location add_header)"
            fi
          done
        done < <(printf '%s\n' "$hdrs" \
            | awk '/^[[:space:]]*server_name[[:space:]]/ {gsub(/;/,""); for (i=2;i<=NF;i++) if ($i ~ /^[A-Za-z0-9.-]+$/ && $i != "_" && $i != "localhost") print $i}' \
            | sort -u | head -n 4)
      else
        echo "  curl not installed - effective header probe skipped"
        coverage_note "Effective headers: probe skipped (curl missing)"
      fi
    else
      echo "Could not read nginx config (needs root)."
      coverage_note "HTTP headers: nginx config unreadable (need root)"
    fi
  fi
  echo
  echo "--- SSL/TLS CERTIFICATES ---"
  if have certbot; then
    certbot certificates 2>&1 || true
  fi
  local cert
  if have openssl && [ -d /etc/letsencrypt/live ] && [ -r /etc/letsencrypt/live ]; then
    for cert in /etc/letsencrypt/live/*/cert.pem; do
      if [ -f "$cert" ]; then
        echo "-- $cert"
        openssl x509 -in "$cert" -noout -subject -dates || true
        if ! openssl x509 -in "$cert" -noout -checkend 1814400 >/dev/null 2>&1; then
          echo "WARNING: Certificate expires within 21 days (or already expired)!"
          findings_add HIGH "Certificate $(basename "$(dirname "$cert")") expires within 21 days or is already expired"
        fi
      fi
    done
  else
    echo "/etc/letsencrypt/live not readable - skipping direct certificate inspection."
    coverage_note "Let's Encrypt certs: /etc/letsencrypt/live unreadable (need root)"
  fi
  echo
  echo "--- CERTIFICATE RENEWAL READINESS ---"
  local r name auth svc dnsip local_ips
  local_ips=$(hostname -I 2>/dev/null || true)
  for r in /etc/letsencrypt/renewal/*.conf; do
    [ -f "$r" ] || continue
    name=$(basename "$r" .conf)
    auth=$(awk -F' *= *' '/^authenticator/{print $2; exit}' "$r" 2>/dev/null)
    svc=""
    case "$auth" in
      apache) svc="apache2" ;;
      nginx)  svc="nginx" ;;
    esac
    printf 'cert=%-30s authenticator=%-10s\n' "$name" "${auth:-unknown}"
    if [ -n "$svc" ] && ! systemctl is-active --quiet "$svc" 2>/dev/null; then
      findings_add HIGH "$name: certbot authenticator=${auth} but ${svc} is not running - renewal will fail"
    fi
    if [ ! -f "/etc/letsencrypt/live/${name}/cert.pem" ] && [ -r /etc/letsencrypt/live ]; then
      findings_add MEDIUM "$name: renewal config exists but no certificate file (broken renewal state)"
    fi
    dnsip=$(getent ahostsv4 "$name" 2>/dev/null | awk 'NR==1{print $1}')
    if [ -n "${dnsip:-}" ] && [ -n "${local_ips:-}" ] && ! printf '%s\n' "$local_ips" | grep -qwF "$dnsip"; then
      echo "  DNS A ($dnsip) not found on host interfaces ($local_ips)"
      findings_add HIGH "$name: DNS A record (${dnsip}) does not match local host IPs (${local_ips}) - HTTP-01 renewal may fail unless behind NAT/proxy"
    fi
  done
  if have systemctl; then
    if systemctl is-active --quiet certbot.timer 2>/dev/null; then
      echo "certbot.timer=active"
    else
      echo "certbot.timer=inactive"
      findings_add MEDIUM "certbot.timer is not active - certificates will not renew automatically"
    fi
  fi
  return 0
}

mod_06_php() {
  echo "--- PHP VERSIONS & MODULES ---"
  if have php; then
    php -v 2>&1 || true
    echo "-- Active PHP modules (CLI) --"
    php -m 2>&1 | head -n 60 || true
  else
    echo "PHP CLI not installed."
  fi
  echo
  echo "--- INSTALLED PHP PACKAGES (dpkg) ---"
  dpkg-query -W -f='${Package} ${Version}\n' 'php*' 2>/dev/null | grep -vE '^php-' | head -n 40 || echo "none"
  echo
  echo "--- EFFECTIVE PHP-FPM CONFIGURATION (what the web server really uses) ---"
  local sapi found_sapi=0 eff
  for sapi in /usr/sbin/php-fpm[0-9.]*; do
    [ -x "$sapi" ] || continue
    found_sapi=1
    echo "== $sapi =="
    eff=$("$sapi" -i 2>/dev/null | grep -E '^(allow_url_fopen|allow_url_include|display_errors|log_errors|disable_functions|open_basedir|expose_php|memory_limit|upload_max_filesize|session\.cookie_(httponly|secure|samesite)|ffi\.enable|cgi\.fix_pathinfo)' || true)
    printf '%s\n' "$eff"
    php_eval_config "$eff" "PHP-FPM ($(basename "$sapi"))"
  done
  [ "$found_sapi" -eq 0 ] && echo "No PHP-FPM binary found (no FPM SAPI installed)."
  echo
  echo "--- DROP-IN OVERRIDES (conf.d - these win over php.ini) ---"
  local f
  for f in /etc/php/*/fpm/conf.d/*.ini /etc/php/*/apache2/conf.d/*.ini; do
    [ -f "$f" ] || continue
    grep -HE '^[[:space:]]*(disable_functions|allow_url_fopen|allow_url_include|session\.cookie_|ffi\.enable|open_basedir|display_errors|expose_php)' "$f" 2>/dev/null || true
  done
  echo
  echo "--- ORPHAN / EOL PHP CONFIG DIRECTORIES ---"
  local d v
  for d in /etc/php/*/; do
    [ -d "$d" ] || continue
    v=$(basename "$d")
    if ! dpkg-query -W -f='${Status}' "php${v}-common" 2>/dev/null | grep -q 'install ok installed'; then
      echo "ORPHAN: $d (no installed php${v}-common package)"
      findings_add LOW "PHP: orphan config directory $d left over from a removed PHP version"
    fi
  done
  echo
  echo "--- PHP.INI RAW VALUES (/etc/php/*, may be overridden above) ---"
  local ini
  for ini in /etc/php/*/fpm/php.ini /etc/php/*/apache2/php.ini /etc/php/*/cli/php.ini; do
    if [ -f "$ini" ]; then
      echo "== $ini =="
      grep -E '^[[:space:]]*(expose_php|allow_url_fopen|allow_url_include|display_errors|log_errors|disable_functions|open_basedir|memory_limit|upload_max_filesize|max_execution_time|session\.cookie_httponly|session\.cookie_secure)[[:space:]]*=' "$ini" || true
    fi
  done
  echo
  echo "--- WEBROOT HEURISTICS (/var/www) ---"
  if [ -d /var/www ]; then
    local hits ww up
    hits=$(grep -rlE 'eval\(|base64_decode\(|assert\(|shell_exec\(|passthru\(|system\(' /var/www --include='*.php' 2>/dev/null | head -n 20 || true)
    if [ -n "$hits" ]; then
      echo "PHP files using eval/base64_decode/system-like calls:"
      printf '%s\n' "$hits"
      findings_add MEDIUM "Webroot: PHP files contain eval/base64_decode/system-like calls - review manually (false positives possible)"
    else
      echo "OK: no eval/base64_decode/system-like patterns in /var/www PHP files."
    fi
    ww=$(find /var/www -xdev \( -type f -perm -0002 -o -type d -perm -0002 \) 2>/dev/null | head -n 20 || true)
    if [ -n "$ww" ]; then
      echo "World-writable paths:"
      printf '%s\n' "$ww"
      findings_add MEDIUM "Webroot: world-writable files/directories under /var/www"
    fi
    up=$(find /var/www -xdev -type f -name '*.php' \( -ipath '*upload*' -o -ipath '*cache*' \) 2>/dev/null | head -n 20 || true)
    if [ -n "$up" ]; then
      echo "PHP files inside upload/cache paths (should normally not be executable):"
      printf '%s\n' "$up"
      findings_add HIGH "Webroot: PHP files present under upload/cache paths - common webshell drop location"
    fi
    local roots r sens gitdir nodirx l t
    roots=$( { nginx -T 2>/dev/null || read_nginx_fallback; } \
        | awk '/^[[:space:]]*root[[:space:]]/ {gsub(/;/,""); if ($2 != "" && $2 !~ /^\$/) print $2}' | sort -u || true)
    [ -n "$roots" ] || roots="/var/www"
    echo
    echo "Document-root exposure scan (files served or servable by the web server):"
    while IFS= read -r r; do
      [ -d "$r" ] || continue
      echo "  root: $r"
      sens=$(find "$r" -xdev -maxdepth 4 -type f \
          \( -name '.env' -o -name '*.sql' -o -name '*.csv' -o -name '*.log' \
             -o -name '*.bak' -o -name '*.old' -o -name '*.orig' -o -name '*.swp' \
             -o -name 'id_rsa' -o -name '*.pem' -o -name '*.key' \) 2>/dev/null | head -n 20 || true)
      if [ -n "$sens" ]; then
        printf '%s\n' "$sens"
        findings_add MEDIUM "Webroot: sensitive file(s) inside document root - verify they are not reachable over HTTP (add a deny rule otherwise)"
      fi
      gitdir=$(find "$r" -xdev -maxdepth 3 -type d -name '.git' 2>/dev/null | head -n 5 || true)
      if [ -n "$gitdir" ]; then
        printf '%s\n' "$gitdir"
        findings_add HIGH "Webroot: .git directory inside document root - source code/history leak"
      fi
      while IFS= read -r l; do
        [ -n "$l" ] || continue
        t=$(readlink -f "$l" 2>/dev/null || true)
        case "$t" in
          ""|"$r"/*) ;;
          *) findings_add LOW "Webroot: symlink $l -> $t points outside document root (confirm this is intentional)" ;;
        esac
      done < <(find "$r" -xdev -maxdepth 3 -type l 2>/dev/null)
      nodirx=$(find "$r" -xdev -type d ! -perm -u+x 2>/dev/null | head -n 5 || true)
      if [ -n "$nodirx" ]; then
        printf '%s\n' "$nodirx"
        findings_add LOW "Webroot: directory without execute bit under $r - broken/leftover path"
      fi
    done <<< "$roots"
  else
    echo "/var/www does not exist."
  fi
  echo
  echo "--- WORDPRESS CHECKSUMS (if wp-cli & /var/www exist) ---"
  if have wp && [ -d /var/www ]; then
    local wpconf wpdir
    while IFS= read -r wpconf; do
      wpdir=$(dirname "$wpconf")
      echo "-- WordPress: $wpdir"
      runuser -u www-data -- wp --path="$wpdir" core verify-checksums 2>&1 || true
    done < <(find /var/www -maxdepth 4 -name "wp-config.php" 2>/dev/null)
  fi
  return 0
}

mod_07_docker() {
  echo "--- DOCKER ENGINE & CONTAINERS ---"
  if ! have docker; then
    echo "Docker not installed."
    return 0
  fi
  docker info --format 'Version: {{.ServerVersion}} | Driver: {{.Driver}} | Security: {{.SecurityOptions}}' 2>&1 || true
  echo
  echo "--- RUNNING / STOPPED CONTAINERS ---"
  docker ps -a --format 'table {{.Names}}\t{{.Image}}\t{{.Status}}\t{{.Ports}}' 2>&1 || true
  echo
  echo "--- CONTAINER SECURITY FLAGS (No Env secrets dumped!) ---"
  local cid
  while IFS= read -r cid; do
    [ -n "$cid" ] || continue
    docker inspect --format '{{.Name}} | privileged={{.HostConfig.Privileged}} | net={{.HostConfig.NetworkMode}} | pid={{.HostConfig.PidMode}} | caps={{.HostConfig.CapAdd}} | mounts={{range .Mounts}}{{.Source}}:{{.Destination}} {{end}}' "$cid" 2>/dev/null || true
  done < <(docker ps -q 2>/dev/null)
  echo
  echo "--- DOCKER RISK SUMMARY ---"
  local risks found_risk=0
  risks=$(docker ps -q 2>/dev/null | while IFS= read -r cid; do
    docker inspect --format '{{.Name}}|privileged={{.HostConfig.Privileged}}|net={{.HostConfig.NetworkMode}}|{{range .Mounts}}{{.Source}};{{end}}' "$cid" 2>/dev/null
  done)
  if [ -n "$risks" ]; then
    while IFS= read -r line; do
      [ -n "$line" ] || continue
      case "$line" in
        *privileged=true*)
          echo "CRITICAL: $line"; found_risk=1
          findings_add CRITICAL "Docker: container $(printf '%s' "$line" | cut -d'|' -f1) runs privileged (full host access)" ;;
      esac
      case "$line" in
        *docker.sock*)
          echo "CRITICAL: $line"; found_risk=1
          findings_add CRITICAL "Docker: container $(printf '%s' "$line" | cut -d'|' -f1) mounts /var/run/docker.sock (host takeover)" ;;
      esac
      case "$line" in
        *net=host*)
          echo "HIGH: $line"; found_risk=1
          findings_add HIGH "Docker: container $(printf '%s' "$line" | cut -d'|' -f1) uses host networking" ;;
      esac
    done <<< "$risks"
    [ "$found_risk" -eq 0 ] && echo "OK: no privileged containers, no docker.sock mounts, no host networking."
  else
    echo "No running containers."
  fi
  echo
  if have docker-bench-security; then
    echo "--- DOCKER BENCH FOR SECURITY ---"
    docker-bench-security 2>&1 | tail -n 120 || true
  else
    coverage_note "Docker: docker-bench-security not installed (CIS benchmark not run)"
  fi
  return 0
}

mod_08_databases() {
  echo "--- DATABASE SERVICES STATUS ---"
  local svc
  for svc in mariadb mysql postgresql redis-server mongod; do
    if systemctl list-unit-files "${svc}.service" 2>/dev/null | grep -q "$svc"; then
      printf '%-15s : %s\n' "$svc" "$(systemctl is-active "$svc" 2>/dev/null || true)"
    fi
  done
  echo
  echo "--- DATABASE PORT EXPOSURE (Watch for 0.0.0.0 / ::) ---"
  ss -tulpn 2>/dev/null | grep -E ':(3306|5432|6379|27017|11211)\b' || echo "No standard DB ports listening."
  local dbpub
  dbpub=$(ss -tlnH 2>/dev/null | awk '$4 ~ /^(0\.0\.0\.0|\*|\[::\]):/ {print $4}' | grep -E ':(3306|5432|6379|27017|11211)$' | sort -u | tr '\n' ' ')
  if [ -n "$dbpub" ]; then
    findings_add CRITICAL "Database/cache port bound to all interfaces: ${dbpub}"
  fi
  echo
  echo "--- DATABASE ACCOUNTS ALLOWED FROM REMOTE HOSTS ---"
  local db_cli=""
  if have mariadb; then
    db_cli="mariadb"
  elif have mysql; then
    db_cli="mysql"
  fi
  if [ -n "$db_cli" ]; then
    local remote_users
    remote_users=$("$db_cli" -NBe "select user,host from mysql.user where host not in ('localhost','127.0.0.1','::1')" 2>/dev/null || true)
    if [ -n "$remote_users" ]; then
      printf '%s\n' "$remote_users"
      findings_add HIGH "MySQL/MariaDB has account(s) allowed from non-local hosts (see 08_databases)"
    else
      echo "OK: no MySQL/MariaDB accounts outside localhost/127.0.0.1/::1 (or query not permitted)."
    fi
    echo "-- bind-address --"
    local cnf_files=(/etc/mysql/mysql.conf.d/*.cnf /etc/mysql/mariadb.conf.d/*.cnf /etc/mysql/my.cnf)
    if [ ${#cnf_files[@]} -gt 0 ]; then
      grep -hE '^[[:space:]]*bind-address' "${cnf_files[@]}" 2>/dev/null || echo "bind-address not set explicitly (defaults apply)"
    else
      echo "bind-address not set explicitly (no local MySQL/MariaDB cnf files found)"
    fi
  else
    echo "mariadb/mysql client not installed - account check skipped."
    coverage_note "MySQL accounts: mariadb/mysql client not installed"
  fi
  return 0
}

mod_09_users_kernel() {
  echo "--- ACCOUNTS WITH SHELL & UID 0 ---"
  awk -F: '$3==0 || $7 !~ /(nologin|false|sync)$/ {print $1 " (UID=" $3 ", shell=" $7 ")"}' /etc/passwd
  echo
  echo "--- PASSWORD STATUS (P=password, NP=empty, L=locked) ---"
  passwd -Sa 2>/dev/null | awk '$2=="NP" || $1=="root"' || true
  echo
  echo "--- SUDOERS & SUDO GROUP ---"
  getent group sudo admin wheel 2>/dev/null || true
  local grp members
  for grp in docker lxd disk; do
    members=$(getent group "$grp" 2>/dev/null | awk -F: '$4!=""{print $4}')
    [ -n "$members" ] || continue
    echo "GROUP $grp: $members"
    case "$grp" in
      docker|lxd) findings_add HIGH "Users in group $grp (${members}) are effectively root (container/VM escape, no password)" ;;
      disk)       findings_add MEDIUM "Users in group disk (${members}) can read raw block devices" ;;
    esac
  done
  ls -la /etc/sudoers.d 2>&1 || true
  echo
  echo "--- SSH AUTHORIZED KEYS METADATA ---"
  local ak ktype
  for ak in /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys; do
    if [ -f "$ak" ]; then
      echo "-- $ak ($(wc -l < "$ak" | tr -d ' ') entries, mode $(stat -c '%a %U:%G' "$ak" 2>/dev/null))"
      awk '!/^[[:space:]]*(#|$)/ {print $1 " ... " $NF}' "$ak"
      ktype=$(awk '!/^[[:space:]]*(#|$)/ {print $1}' "$ak" | sort | uniq -c | tr '\n' ' ')
      echo "   key types: ${ktype:-none}"
      if awk '!/^[[:space:]]*(#|$)/ {print $1}' "$ak" | grep -qx 'ssh-rsa'; then
        findings_add LOW "SSH: $ak contains ssh-rsa (SHA-1) key - prefer ed25519"
      fi
      local dup
      dup=$(awk '!/^[[:space:]]*(#|$)/ {print $2}' "$ak" | sort | uniq -d | wc -l | tr -d ' ')
      if [ "${dup:-0}" -gt 0 ]; then
        echo "   DUPLICATE key material: ${dup} repeated key(s)"
        findings_add MEDIUM "SSH: $ak has ${dup} duplicated key(s) - same key installed twice or reused"
      fi
      local mode
      mode=$(stat -c '%a' "$ak" 2>/dev/null)
      case "${mode:-}" in
        600|400|"") ;;
        *) findings_add LOW "SSH: $ak has mode $mode (expected 600 or 400)" ;;
      esac
    fi
  done
  local sshdir
  for sshdir in /root/.ssh /home/*/.ssh; do
    [ -d "$sshdir" ] || continue
    local dmode
    dmode=$(stat -c '%a' "$sshdir" 2>/dev/null)
    if [ -n "$dmode" ] && [ "$dmode" != "700" ]; then
      echo "NOTE: $sshdir mode $dmode (expected 700)"
      findings_add LOW "SSH: $sshdir has mode $dmode (expected 700)"
    fi
  done
  echo
  echo "--- PENDING REBOOT / KERNEL ACTIVATION ---"
  if [ -f /var/run/reboot-required ]; then
    echo "REBOOT REQUIRED: $(tr '\n' ' ' < /var/run/reboot-required 2>/dev/null)"
    findings_add HIGH "Reboot pending (/var/run/reboot-required) - kernel/library security updates are not active yet"
  else
    echo "OK: no reboot-required flag."
  fi
  local krunning klatest kcount
  krunning=$(uname -r)
  klatest=$(find /boot -maxdepth 1 -name 'vmlinuz-*' -printf '%f\n' 2>/dev/null | sed 's/^vmlinuz-//' | sort -V | tail -n1)
  kcount=$(dpkg-query -W -f='${Package} ${Status}\n' 'linux-image-[0-9]*' 2>/dev/null | awk '/ installed$/{c++} END{print c+0}')
  echo "kernel_running=${krunning} kernel_newest_installed=${klatest:-unknown} kernels_installed=${kcount:-0}"
  if [ -n "${klatest:-}" ] && [ "$klatest" != "$krunning" ]; then
    findings_add MEDIUM "Running kernel ${krunning} differs from newest installed ${klatest} - reboot to activate"
  fi
  if [ "${kcount:-0}" -gt 2 ]; then
    findings_add LOW "${kcount} kernel packages installed - prune old ones to keep /boot small"
  fi
  echo
  echo "--- BACKUP & MONITORING COVERAGE ---"
  local bmon
  bmon=$( { systemctl list-timers --all --no-pager 2>/dev/null | grep -iE 'restic|borg|duplicity|rsnapshot|backup' | grep -viE 'dpkg-db-backup|man-db|apt-daily|logrotate'; \
            crontab -l 2>/dev/null | grep -iE 'restic|borg|duplicity|rsync.*(backup|snapshot)'; \
            grep -rhiE 'restic|borg|duplicity' /etc/cron.d /var/spool/cron/crontabs 2>/dev/null; } | head -n 10 || true)
  if [ -n "$bmon" ]; then
    echo "Scheduled backup jobs:"
    printf '%s\n' "$bmon"
    if [ ! -d /var/backups ] || [ -z "$(find /var/backups -maxdepth 2 -type f -mtime -2 2>/dev/null | head -n 1)" ]; then
      findings_add MEDIUM "Backup job configured but nothing in /var/backups newer than 48h - verify the job actually produces backups"
    fi
  else
    if [ -r /var/spool/cron/crontabs ]; then
      echo "No scheduled backup job found (systemd timers / cron)."
      findings_add MEDIUM "No automated backup job detected (systemd timers / cron) - data loss risk"
    else
      echo "Backup jobs could not be enumerated: cron spool is not readable by this user."
      coverage_note "Backup: cron spool unreadable (run as root) - scheduled backup jobs NOT verified"
    fi
  fi
  local mon
  mon=$(pgrep -a -f 'uptime-kuma|netdata|zabbix_agent|node_exporter|telegraf|prometheus' 2>/dev/null | head -n 5 || true)
  if [ -n "$mon" ]; then
    echo "Monitoring agents:"
    printf '%s\n' "$mon"
  else
    echo "No local monitoring agent detected."
    coverage_note "Monitoring: no local agent found (external uptime checks are not visible from the host)"
  fi
  echo
  echo "--- CRON & SYSTEMD CUSTOM UNITS ---"
  ls -la /etc/cron.d /var/spool/cron/crontabs /etc/systemd/system 2>&1 || true
  echo
  echo "--- LD.SO.PRELOAD & LSOF +L1 ---"
  if [ -s /etc/ld.so.preload ]; then cat /etc/ld.so.preload; else echo "ld.so.preload: empty/absent"; fi
  if have lsof; then lsof +L1 2>/dev/null | head -n 40 || true; fi
  echo
  echo "--- OUT-OF-TREE KERNEL MODULES ---"
  local m info
  while IFS= read -r m; do
    [ -n "$m" ] || continue
    info=$(modinfo "$m" 2>/dev/null || true)
    if ! printf '%s\n' "$info" | grep -qE '^intree:[[:space:]]*Y'; then
      echo "OOT: $m ($(printf '%s\n' "$info" | awk '/^filename:/{print $2}'))"
    fi
  done < <(lsmod | awk 'NR>1{print $1}')
  return 0
}

mod_10_lynis() {
  if ! have lynis; then
    echo "Lynis not installed."
    coverage_note "Lynis: not installed (hardening index unavailable)"
    return 0
  fi
  lynis audit system --quick --no-colors >/dev/null 2>&1 || true
  if [ -f /var/log/lynis-report.dat ]; then
    grep -E '^(hardening_index|lynis_version|os_fullname|firewall_active|malware_scanner_installed)=' /var/log/lynis-report.dat || true
    echo
    echo "--- WARNINGS ---"
    grep '^warning\[\]=' /var/log/lynis-report.dat | sed 's/^warning\[\]=/- /' || echo "None."
    echo
    echo "--- SUGGESTIONS ---"
    local kc sug
    kc=$(dpkg-query -W -f='${Package} ${Status}\n' 'linux-image-[0-9]*' 2>/dev/null | awk '/ installed$/{c++} END{print c+0}')
    sug=$(grep '^suggestion\[\]=' /var/log/lynis-report.dat 2>/dev/null | sed 's/^suggestion\[\]=/- /' || true)
    if [ "${kc:-0}" -le 3 ]; then
      sug=$(printf '%s\n' "$sug" | grep -v 'PKGS-7410' || true)
    fi
    if have debsums || have rkhunter || have chkrootkit; then
      sug=$(printf '%s\n' "$sug" | grep -v 'FINT-4350' || true)
    fi
    if [ -n "$sug" ]; then printf '%s\n' "$sug"; else echo "None."; fi
    echo
    echo "--- LYNIS VS REALITY (cross-check, trust direct tools on mismatch) ---"
    local lynis_fw real_fw lynis_av real_av
    lynis_fw=$(grep -E '^firewall_active=' /var/log/lynis-report.dat 2>/dev/null | cut -d= -f2)
    real_fw=$(ufw status 2>/dev/null | awk '/^Status:/{print tolower($2)}')
    echo "lynis_firewall_active=${lynis_fw:-unknown} ufw_status=${real_fw:-unknown}"
    if [ -n "${lynis_fw:-}" ] && [ -n "${real_fw:-}" ]; then
      local lynis_fw_norm="inactive"
      [ "$lynis_fw" = "1" ] && lynis_fw_norm="active"
      if [ "$lynis_fw_norm" != "$real_fw" ]; then
        echo "DISCREPANCY: Lynis says firewall=${lynis_fw_norm}, ufw says ${real_fw}"
        findings_add MEDIUM "Lynis reported firewall_active=${lynis_fw} but ufw status is '${real_fw}' - trust ufw/ss over Lynis"
      fi
    fi
    lynis_av=$(grep -E '^malware_scanner_installed=' /var/log/lynis-report.dat 2>/dev/null | cut -d= -f2)
    real_av="absent"; have clamscan && real_av="present"
    echo "lynis_malware_scanner=${lynis_av:-unknown} clamscan=${real_av}"
    if [ "${lynis_av:-}" = "1" ] && [ "$real_av" = "absent" ]; then
      findings_add MEDIUM "Lynis reports a malware scanner but clamscan is not installed - malware scanning is not actually available"
    fi
    echo
    echo "REALITY CHECKS:"
    echo "  ufw_status         = ${real_fw:-unknown}"
    echo "  listen_0.0.0.0     = $(ss -tulpnH 2>/dev/null | awk '$5 ~ /^(0\.0\.0\.0|\*|\[::\]):/ {n=split($5,a,":"); print a[n]}' | sort -un | tr '\n' ' ')"
    echo "  kernels_installed  = $(dpkg-query -W -f='${Package} ${Status}\n' 'linux-image-[0-9]*' 2>/dev/null | awk '/ installed$/{c++} END{print c+0}')"
    echo "  kernel_running     = $(uname -r)"
    echo "  fail2ban           = $(systemctl is-active fail2ban 2>/dev/null || echo unknown)"
    local reboot_req="no"
    [ -f /var/run/reboot-required ] && reboot_req="yes"
    echo "  reboot_required    = ${reboot_req}"
  else
    echo "Lynis report file not produced - scan may have failed."
    coverage_note "Lynis: report file missing after scan"
  fi
  return 0
}

mod_11_rootkits() {
  local iunit ires
  for iunit in chkrootkit.service rkhunter.service; do
    systemctl cat "$iunit" >/dev/null 2>&1 || continue
    ires=$(systemctl show -p Result --value "$iunit" 2>/dev/null)
    if [ -n "$ires" ] && [ "$ires" != "success" ]; then
      echo "NOTE: $iunit last result=${ires} (automation broken)"
      findings_add MEDIUM "$iunit: Result=$ires - automated integrity check is broken (a manual run does not replace it)"
      coverage_note "Integrity: $iunit failed (Result=$ires)"
    fi
  done
  echo
  echo "--- DEBSUMS (-c) ---"
  if have debsums; then
    local dsc
    dsc=$(run_low_prio debsums -c 2>&1 | grep -vE "can't open|Permission denied|No such file" | head -n 120 || true)
    if [ -n "$(printf '%s' "$dsc" | tr -d '[:space:]')" ]; then
      printf '%s\n' "$dsc"
      findings_add HIGH "debsums reports modified package files - verify against known changes (see 11_integrity_rootkits)"
    else
      echo "OK: debsums reports no modified package files."
    fi
  else
    echo "debsums not installed."
    coverage_note "File integrity: debsums not installed"
  fi
  echo
  echo "--- RKHUNTER (warnings) ---"
  if have rkhunter; then
    local rk_out
    rk_out=$(run_low_prio rkhunter --check --sk --nocolors --report-warnings-only 2>&1 || true)
    if printf '%s\n' "$rk_out" | grep -q 'must be the root user'; then
      echo "rkhunter requires root - scan skipped."
      coverage_note "Rootkit scan: rkhunter needs root (skipped)"
    else
      printf '%s\n' "$rk_out" | grep -viE '/etc/\.updated|clamav|/var/lib/clamav|mirror|has been updated' || true
      echo "NOTE: rkhunter file-property warnings for ClamAV signatures and /etc/.updated are known benign."
    fi
  else
    echo "rkhunter not installed."
    coverage_note "Rootkit scan: rkhunter not installed"
  fi
  echo
  echo "--- CHKROOTKIT (-q) ---"
  if have chkrootkit; then
    local ck_out
    ck_out=$(run_low_prio chkrootkit -q 2>&1 | head -n 80 || true)
    if printf '%s\n' "$ck_out" | grep -q 'needs root privileges'; then
      echo "chkrootkit requires root - scan skipped."
      coverage_note "Rootkit scan: chkrootkit needs root (skipped)"
    else
      printf '%s\n' "$ck_out"
      echo "NOTE: 'ifpromisc' hits are usually systemd-networkd/promisc bridges; '.gitignore' warnings come from python3-twisted - both are common false positives."
    fi
  else
    echo "chkrootkit not installed."
    coverage_note "Rootkit scan: chkrootkit not installed"
  fi
  return 0
}

mod_12_heavy_cve_malware() {
  echo "--- TRIVY (Container Images & RootFS Config/Vulns) ---"
  if have trivy; then
    if have docker && [ -n "$(docker ps -q 2>/dev/null)" ]; then
      local img
      while IFS= read -r img; do
        [ -n "$img" ] || continue
        echo "== Trivy image: $img =="
        local tout
        tout=$(run_low_prio trivy image --severity HIGH,CRITICAL --no-progress --quiet "$img" 2>&1 | head -n 80 || true)
        printf '%s\n' "$tout"
        if printf '%s\n' "$tout" | grep -v '^Total:' | grep -qE '(^|[[:space:]│|])(HIGH|CRITICAL)([[:space:]│|]|$)'; then
          findings_add HIGH "Trivy: HIGH/CRITICAL vulnerabilities in image ${img}"
        fi
      done < <(docker ps --format '{{.Image}}' 2>/dev/null | sort -u)
    else
      echo "No running containers to scan."
    fi
  else
    echo "Trivy not installed."
    coverage_note "Trivy: not installed (container image CVEs not scanned)"
  fi
  echo
  echo "--- CLAMAV / MALDET (/var/www) ---"
  if [ ! -d /var/www ]; then
    echo "/var/www does not exist."
    coverage_note "ClamAV: /var/www absent - webroot scan not applicable"
  elif ! have clamscan; then
    echo "clamscan not installed."
    coverage_note "ClamAV: not installed - webroot malware scan NOT performed"
    findings_add MEDIUM "No malware scanner on the host - /var/www was not scanned"
  else
    local mem_mb swap_mb cl_out cl_rc cl_files cl_size
    mem_mb=$(( $(awk '/^MemTotal:/{print $2}' /proc/meminfo 2>/dev/null || echo 0) / 1024 ))
    swap_mb=$(( $(awk '/^SwapTotal:/{print $2}' /proc/meminfo 2>/dev/null || echo 0) / 1024 ))
    echo "mem_total_mb=${mem_mb} swap_total_mb=${swap_mb}"
    if [ "$mem_mb" -lt 2560 ] && [ "$swap_mb" -eq 0 ]; then
      echo "SKIP: ClamAV needs roughly 1.2-2 GB RAM; this host has ${mem_mb} MB and no swap."
      coverage_note "ClamAV webroot scan: SKIPPED (insufficient memory, no swap)"
      findings_add MEDIUM "Webroot malware scan skipped: not enough RAM for ClamAV and no swap configured"
    else
      cl_out=$(run_low_prio clamscan -r -i --max-filesize=50M --max-scansize=50M /var/www 2>&1)
      cl_rc=$?
      printf '%s\n' "$cl_out"
      echo "clamscan_exit=${cl_rc}"
      case "$cl_rc" in
        0) echo "RESULT: no infected files reported by ClamAV."
           cl_files=$(printf '%s\n' "$cl_out" | awk -F': ' '/^Scanned files:/{print $2}' | tail -n1)
           cl_size=$(printf '%s\n' "$cl_out" | awk -F'Data scanned: ' '/^Data scanned:/{print $2}' | tail -n1)
           coverage_note "ClamAV: webroot scanned (${cl_files:-?} files, ${cl_size:-?}), no detections" ;;
        1) echo "RESULT: ClamAV reported infected file(s)."
           findings_add CRITICAL "ClamAV detected malware in /var/www (see 12_cve_web_malware)" ;;
        *)
           echo "RESULT: scan did not complete (exit ${cl_rc}) - treat webroot as UNVERIFIED."
           coverage_note "ClamAV webroot scan: INCOMPLETE (exit ${cl_rc})"
           findings_add HIGH "ClamAV webroot scan did not complete (exit ${cl_rc}) - webroot integrity unknown" ;;
      esac
    fi
  fi
  return 0
}

# --- 10. Generate 00_SUMMARY.txt & server-focused AGENTS.md ---
write_summary

write_agents_md() (
  umask 077
  if [ "$LANG_CODE" = "pl" ]; then
    cat << 'EOF' > "$AGENTS_FILE"
# Instrukcja analizy audytu serwera (AGENTS.md dla OpenCode)

## Kontekst
Raport pochodzi z audytu serwera/VPS (`tuxcheckpro.sh`). Sekrety i tokeny w logach są zredagowane. Odbiorcą jest administrator serwera lub zaawansowany użytkownik.

## Zasady analizy
1. Przeczytaj `00_SUMMARY.txt`. Sekcja `ZNALEZISKA` jest wyliczona przez skrypt — to punkt wyjścia, nie prawda objawiona; sekcja `POKRYCIE / POMINIĘTE TESTY` mówi, których testów NIE wykonano (wynik „brak wpisu” nie znaczy „bezpieczne”).
2. Przy sprzeczności między Lynis/raportem a danymi bezpośrednimi (`ufw status`, `ss -tulpn`, `dpkg -l`, `systemctl is-active`, `nginx -T`, `php-fpmX.Y -i`) — wierz danym bezpośrednim.
3. Statusy etapów: `[OK]`, `[NOTE:rc]`, `[KILLED:sig]` (proces ubity, np. OOM — wynik NIEKOMPLETNY), `[INTERRUPTED]`.
4. Analizuj wyniki konkretnie i technicznie (bez zbędnych wstępów), skupiając się na realnych ryzykach:
   - Ekspozycja baz danych lub portów Dockera na `0.0.0.0` z pominięciem UFW (brak reguł `DOCKER-USER`).
   - Kontenery `--privileged`, z zamontowanym `/var/run/docker.sock` lub `network_mode: host`.
   - Efektywne ustawienia PHP-FPM (`php-fpmX.Y -i`, nie sam `php.ini`): `allow_url_include`, `disable_functions`, `ffi.enable`, flagi ciasteczek sesji.
   - Realny handshake TLS (odrzucenie `tls1`/`tls1_1`) i brakujące nagłówki bezpieczeństwa.
   - Certyfikaty: data ważności, zgodność SAN z domeną, `authenticator` certbota wskazujący nieaktywną usługę (Apache/Nginx), DNS wskazujący inny host.
   - Procesy nasłuchujące poza systemd (nie wstaną po reboocie) oraz brak `reboot-required`/nowszego jądra.
   - Wygasające certyfikaty SSL (< 21 dni), wyłączony Fail2Ban/CrowdSec, logowanie roota hasłem w `sshd`.
   - Brak backupu (timery/cron) i brak monitoringu — ryzyko operacyjne, nie tylko bezpieczeństwa.
5. Zaproponuj poprawki w formie zwięzłej checklisty: **[KRYTYCZNE]**, **[WAŻNE]**, **[OPCJONALNE]** z gotowymi komendami lub fragmentami konfiguracji.
EOF
  else
    cat << 'EOF' > "$AGENTS_FILE"
# Server Audit Analysis Guide (AGENTS.md for OpenCode)

## Context
These logs come from `tuxcheckpro.sh` on a Linux server/VPS. Secrets and tokens have been redacted. The user is a sysadmin or power user.

## Analysis Rules
1. Read `00_SUMMARY.txt`. The `FINDINGS` section is computed by the script - it is a starting point, not gospel; the `COVERAGE / SKIPPED CHECKS` section lists checks that did NOT run (an absent entry is not proof of safety).
2. On any conflict between Lynis/the report and direct tools (`ufw status`, `ss -tulpn`, `dpkg -l`, `systemctl is-active`, `nginx -T`, `php-fpmX.Y -i`) - trust the direct tool.
3. Stage statuses: `[OK]`, `[NOTE:rc]`, `[KILLED:sig]` (process killed, e.g. OOM - results are INCOMPLETE), `[INTERRUPTED]`.
4. Provide concise, technical, high-signal findings focusing on real server risks:
   - Databases or Docker ports bound to `0.0.0.0` bypassing UFW (missing `DOCKER-USER` rules).
   - Privileged containers, mounted `/var/run/docker.sock`, or `network_mode: host`.
   - Effective PHP-FPM settings (`php-fpmX.Y -i`, not just `php.ini`): `allow_url_include`, `disable_functions`, `ffi.enable`, session cookie flags.
   - Real TLS handshake (rejection of `tls1`/`tls1_1`) and missing security headers.
   - Certificates: expiry, SAN/domain match, certbot `authenticator` pointing at an inactive service, DNS pointing elsewhere.
   - Processes listening outside systemd (will not survive reboot), pending `reboot-required`, newer kernel not running.
   - Expiring SSL certificates (< 21 days), inactive Fail2Ban/CrowdSec, password/root login in `sshd`.
   - Missing backups (timers/cron) and missing monitoring - operational risk, not only security.
5. Format recommendations as **[CRITICAL]**, **[IMPORTANT]**, **[OPTIONAL]** with exact commands or config snippets.
EOF
  fi
)

write_agents_md

# --- 11. Run selected modules ---
echo
echo "${C_BOLD}${T[starting]} ${OUT_DIR}${C_RESET}"
echo

[ "${SEL[0]}" -eq 1 ]  && run_step "01_system_resources.txt"   "${T[m01_name]}" m01
[ "${SEL[1]}" -eq 1 ]  && run_step "02_disks_smart.txt"       "${T[m02_name]}" m02
[ "${SEL[2]}" -eq 1 ]  && run_step "03_systemd_journal.txt"   "${T[m03_name]}" m03
[ "${SEL[3]}" -eq 1 ]  && run_step "04_network_waf.txt"       "${T[m04_name]}" m04
[ "${SEL[4]}" -eq 1 ]  && run_step "05_web_tls.txt"           "${T[m05_name]}" m05
[ "${SEL[5]}" -eq 1 ]  && run_step "06_php_stack.txt"         "${T[m06_name]}" m06
[ "${SEL[6]}" -eq 1 ]  && run_step "07_docker_security.txt"   "${T[m07_name]}" m07
[ "${SEL[7]}" -eq 1 ]  && run_step "08_databases.txt"         "${T[m08_name]}" m08
[ "${SEL[8]}" -eq 1 ]  && run_step "09_users_kernel.txt"      "${T[m09_name]}" m09
[ "${SEL[9]}" -eq 1 ]  && run_step "10_lynis_server.txt"      "${T[m10_name]}" m10
[ "${SEL[10]}" -eq 1 ] && run_step "11_integrity_rootkits.txt" "${T[m11_name]}" m11
[ "${SEL[11]}" -eq 1 ] && run_step "12_cve_web_malware.txt"   "${T[m12_name]}" m12

# Record modules the user did not select, so "no finding" is never misread as "clean".
mod_idx=0
for mod_name in "${T[m01_name]}" "${T[m02_name]}" "${T[m03_name]}" "${T[m04_name]}" "${T[m05_name]}" "${T[m06_name]}" \
                "${T[m07_name]}" "${T[m08_name]}" "${T[m09_name]}" "${T[m10_name]}" "${T[m11_name]}" "${T[m12_name]}"; do
  [ "${SEL[$mod_idx]}" -eq 0 ] && coverage_note "${mod_name}: module NOT SELECTED (not run)"
  mod_idx=$((mod_idx + 1))
done

fix_permissions
write_summary

echo
echo "${C_CYAN}======================================================================${C_RESET}"
echo "  ${C_GREEN}${C_BOLD}${T[done_hdr]}${C_RESET}"
echo "  ${T[done_dir]}: ${C_BOLD}${OUT_DIR}${C_RESET}"
if [ -s "$FINDINGS_FILE" ]; then
  echo "  ${T[sum_findings]}"
  sort -u "$FINDINGS_FILE" | sort -t'|' -k1,1n | cut -d'|' -f2- | sed 's/^/    /'
else
  echo "  ${T[sum_findings]} ${T[sum_none]}"
fi
if [ -s "$COVERAGE_FILE" ]; then
  echo "  ${T[sum_coverage]}"
  sort -u "$COVERAGE_FILE" | sed 's/^/    - /'
fi
echo "${C_CYAN}======================================================================${C_RESET}"
echo
printf '%s  cd "%s" && opencode\n' "${T[done_ai]}" "$OUT_DIR"
echo

# --- Opt-in exit code for cron / CI (--fail-on) ---
if [ -n "$FAIL_ON" ]; then
  case "$FAIL_ON" in
    critical) fail_thr=10 ;;
    high)     fail_thr=20 ;;
    medium)   fail_thr=30 ;;
    *)        fail_thr=40 ;;
  esac
  worst=$(cut -d'|' -f1 "$FINDINGS_FILE" 2>/dev/null | sort -n | head -n1)
  if [ -n "$worst" ] && [ "$worst" -le "$fail_thr" ]; then
    echo "EXIT 2: findings at or above '${FAIL_ON}' (see 00_SUMMARY.txt)"
    exit 2
  fi
  echo "EXIT 0: no findings at or above '${FAIL_ON}'"
fi
exit 0
