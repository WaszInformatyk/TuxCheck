#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# ==============================================================================
# TuxCheckPro - Modular read-only server security & stack audit (VPS / Server)
# Target systems: Debian / Ubuntu (APT-based)
# Features: Pure-Bash ASCII checkbox TUI, secret redaction, AI-ready .txt logs
# ==============================================================================

set -u
shopt -s nullglob

VERSION="0.1.0"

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
  -h, --help            Show this help message

Controls in interactive menu:
  Up/Down (or j/k)      Move cursor
  Space                 Toggle [X] / [ ]
  A / N                 Select all / Deselect all
  Enter                 Start selected scans
  Q                     Quit
EOF
}

# --- 1. CLI Arguments ---
LANG_CODE=""
PRESET_MODE=""
CUSTOM_OUT_BASE=""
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
  T[done_ai]="Run OpenCode in folder:  cd \"%s\" && opencode"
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
  T[done_ai]="Uruchom OpenCode w katalogu:  cd \"%s\" && opencode"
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
strip_ansi() { sed -r 's/\x1B\[[0-9;]*[mGKHF]//g'; }

sanitize_secrets() {
  sed -E \
    -e 's/([Pp][Aa][Ss][Ss][Ww][Oo][Rr][Dd]|[Pp][Aa][Ss][Ss]|[Ss][Ee][Cc][Rr][Ee][Tt]|[Tt][Oo][Kk][Ee][Nn]|[Aa][Pp][Ii]_?[Kk][Ee][Yy]|[Aa][Uu][Tt][Hh]_?[Tt][Oo][Kk][Ee][Nn]|PRIVATE_KEY)[[:space:]]*([:=])[[:space:]]*[^[:space:]"'\'';]+/\1\2 [REDACTED]/g' \
    -e 's/(Authorization:[[:space:]]*Bearer[[:space:]]+)[^[:space:]]+/\1[REDACTED]/gi'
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
REAL_HOME=$(getent passwd "$REAL_USER" | cut -d: -f6)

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
    chown -R "${REAL_USER}:${REAL_USER}" "$OUT_DIR" 2>/dev/null || true
  fi
}

on_exit() {
  restore_cursor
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

mkdir -p "$BASE_DIR"
OUT_DIR="${BASE_DIR%/}/tuxcheckpro_${TIMESTAMP}"
umask 077
mkdir -p "$OUT_DIR"

SUMMARY_FILE="${OUT_DIR}/00_SUMMARY.txt"
AGENTS_FILE="${OUT_DIR}/AGENTS.md"

# --- 8. Signal handling & step runner ---
CURRENT_CMD_PID=""
INTERRUPTED_STAGE=0
STOP_AUDIT=0
IN_RUN_STEP=0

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

run_step() {
  local filename="$1"
  local title="$2"
  local func="$3"
  local logfile="${OUT_DIR}/${filename}"
  local rawfile="${OUT_DIR}/.${filename}.raw"
  local start_ts now_ts elapsed mm ss rc lines cont_ans

  if [ "$STOP_AUDIT" -eq 1 ]; then
    return 0
  fi

  CURRENT_STEP=$((CURRENT_STEP + 1))
  INTERRUPTED_STAGE=0
  IN_RUN_STEP=1
  start_ts=$(date +%s)

  {
    echo "=================================================================="
    echo "STAGE: $title"
    echo "DATE:  $(date -Is)"
    echo "=================================================================="
    "$func"
  } > "$rawfile" 2>&1 &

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

  wait "$CURRENT_CMD_PID"
  rc=$?
  CURRENT_CMD_PID=""
  IN_RUN_STEP=0

  strip_ansi < "$rawfile" | sanitize_secrets > "$logfile"
  rm -f "$rawfile"
  lines=$(wc -l < "$logfile" | tr -d ' ')

  printf '\r\033[K[%d/%d] %-42.42s ... ' "$CURRENT_STEP" "$TOTAL_STEPS" "$title"

  if [ "$INTERRUPTED_STAGE" -eq 1 ]; then
    printf '%s%s%s (%s: %s)\n' "$C_YELLOW" "${T[skip_lbl]}" "$C_RESET" "${T[word_lines]}" "$lines"
    echo "[INTERRUPTED] ${filename} | ${title} (${lines} lines)" >> "$SUMMARY_FILE"
    if [ -t 0 ]; then
      read -r -p "${T[prompt_cont]}" cont_ans
      if [[ "$cont_ans" =~ ^[nN]$ ]]; then
        echo "${C_YELLOW}${T[stopped_early]}${C_RESET}"
        STOP_AUDIT=1
      fi
    fi
  elif [ "$rc" -eq 0 ]; then
    printf '%s%s%s (%s: %s)\n' "$C_GREEN" "${T[ok_lbl]}" "$C_RESET" "${T[word_lines]}" "$lines"
    echo "[OK]          ${filename} | ${title} (${lines} lines)" >> "$SUMMARY_FILE"
  else
    printf '%s%s%s (%s: %s, %s: %s)\n' "$C_YELLOW" "${T[note_lbl]}" "$C_RESET" "${T[word_code]}" "$rc" "${T[word_lines]}" "$lines"
    echo "[NOTE:$rc]     ${filename} | ${title} (${lines} lines)" >> "$SUMMARY_FILE"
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
  echo
  echo "--- DISK SPACE & INODES ---"
  df -hT -x tmpfs -x devtmpfs -x squashfs
  echo
  df -i -x tmpfs -x devtmpfs -x squashfs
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
  apt list --upgradable 2>/dev/null | grep -v '^Listing' || true
}

mod_02_disks() {
  echo "--- BLOCK DEVICES ---"
  lsblk -o NAME,SIZE,TYPE,FSTYPE,MOUNTPOINTS,MODEL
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
}

mod_03_systemd() {
  echo "--- FAILED SYSTEMD UNITS ---"
  systemctl --failed --no-pager 2>&1 || true
  echo
  echo "--- SYSTEMD-ANALYZE SECURITY (Top exposed services) ---"
  if have systemd-analyze; then
    systemd-analyze security --no-pager 2>/dev/null | head -n 45 || true
  fi
  echo
  echo "--- JOURNAL ERRORS (last 48h, err..emerg) ---"
  journalctl --since "-48 hours" -p err..emerg --no-pager 2>&1 | tail -n 120 || true
}

mod_04_network() {
  echo "--- FIREWALL (UFW / NFT / IPTABLES) ---"
  if have ufw; then
    ufw status verbose 2>&1 || true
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
  echo "--- SSH SERVER HARDENING (sshd -T) ---"
  if have sshd; then
    sshd -T 2>/dev/null | grep -E '^(port|listenaddress|permitrootlogin|passwordauthentication|pubkeyauthentication|kbdinteractiveauthentication|maxauthtries|x11forwarding|allowusers|allowgroups)' || true
  else
    echo "sshd not installed."
  fi
  echo
  echo "--- FAIL2BAN ---"
  if have fail2ban-client; then
    fail2ban-client status 2>&1 || true
    local jails j
    jails=$(fail2ban-client status 2>/dev/null | awk -F: '/Jail list/{print $2}' | tr ',' ' ')
    for j in $jails; do
      echo "-- Jail: $j"
      fail2ban-client status "$j" 2>/dev/null || true
    done
  else
    echo "Fail2Ban not installed."
  fi
  echo
  echo "--- CROWDSEC ---"
  if have cscli; then
    cscli metrics 2>/dev/null | head -n 50 || true
    cscli decisions list 2>/dev/null | head -n 30 || true
  else
    echo "CrowdSec not installed."
  fi
}

mod_05_web_tls() {
  echo "--- NGINX ---"
  if have nginx; then
    nginx -v 2>&1 || true
    nginx -t 2>&1 || true
    echo "-- Key security directives across active nginx config --"
    nginx -T 2>/dev/null | grep -E '^\s*(server_name|listen|ssl_protocols|ssl_ciphers|server_tokens|add_header|root|proxy_pass|autoindex)' | head -n 160 || true
  else
    echo "Nginx not installed."
  fi
  echo
  echo "--- APACHE ---"
  if have apache2ctl; then
    apache2ctl -v 2>&1 || true
    apache2ctl -S 2>&1 || true
    apache2ctl -M 2>&1 || true
  else
    echo "Apache not installed."
  fi
  echo
  echo "--- SSL/TLS CERTIFICATES ---"
  if have certbot; then
    certbot certificates 2>&1 || true
  fi
  if have openssl && [ -d /etc/letsencrypt/live ]; then
    local cert
    for cert in /etc/letsencrypt/live/*/cert.pem; do
      if [ -f "$cert" ]; then
        echo "-- $cert"
        openssl x509 -in "$cert" -noout -subject -dates || true
        if ! openssl x509 -in "$cert" -noout -checkend 1814400 >/dev/null 2>&1; then
          echo "WARNING: Certificate expires within 21 days (or already expired)!"
        fi
      fi
    done
  fi
}

mod_06_php() {
  echo "--- PHP VERSIONS & MODULES ---"
  if have php; then
    php -v 2>&1 || true
    echo "-- Active PHP modules --"
    php -m 2>&1 || true
  else
    echo "PHP CLI not installed."
  fi
  echo
  echo "--- PHP.INI SECURITY DIRECTIVES (/etc/php/*) ---"
  local ini
  for ini in /etc/php/*/fpm/php.ini /etc/php/*/apache2/php.ini /etc/php/*/cli/php.ini; do
    if [ -f "$ini" ]; then
      echo "== $ini =="
      grep -E '^\s*(expose_php|allow_url_fopen|allow_url_include|display_errors|log_errors|disable_functions|open_basedir|memory_limit|upload_max_filesize|max_execution_time|session\.cookie_httponly|session\.cookie_secure)\s*=' "$ini" || true
    fi
  done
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
  if have docker-bench-security; then
    echo "--- DOCKER BENCH FOR SECURITY ---"
    docker-bench-security 2>&1 | tail -n 120 || true
  fi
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
  ls -la /etc/sudoers.d 2>&1 || true
  echo
  echo "--- SSH AUTHORIZED KEYS METADATA ---"
  local ak
  for ak in /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys; do
    if [ -f "$ak" ]; then
      echo "-- $ak ($(wc -l < "$ak" | tr -d ' ') entries)"
      awk '!/^\s*(#|$)/ {print $1 " ... " $NF}' "$ak"
    fi
  done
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
    if ! echo "$info" | grep -qE '^intree:\s*Y'; then
      echo "OOT: $m ($(echo "$info" | awk '/^filename:/{print $2}'))"
    fi
  done < <(lsmod | awk 'NR>1{print $1}')
}

mod_10_lynis() {
  if ! have lynis; then
    echo "Lynis not installed."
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
    grep '^suggestion\[\]=' /var/log/lynis-report.dat | sed 's/^suggestion\[\]=/- /' || echo "None."
  fi
}

mod_11_rootkits() {
  echo "--- DEBSUMS (-c) ---"
  if have debsums; then
    run_low_prio debsums -c 2>&1 | head -n 120 || true
  else
    echo "debsums not installed."
  fi
  echo
  echo "--- RKHUNTER (warnings) ---"
  if have rkhunter; then
    run_low_prio rkhunter --check --sk --nocolors --report-warnings-only 2>&1 || true
  else
    echo "rkhunter not installed."
  fi
  echo
  echo "--- CHKROOTKIT (-q) ---"
  if have chkrootkit; then
    run_low_prio chkrootkit -q 2>&1 || true
  else
    echo "chkrootkit not installed."
  fi
}

mod_12_heavy_cve_malware() {
  echo "--- TRIVY (Container Images & RootFS Config/Vulns) ---"
  if have trivy; then
    if have docker; then
      local img
      while IFS= read -r img; do
        [ -n "$img" ] || continue
        echo "== Trivy image: $img =="
        run_low_prio trivy image --severity HIGH,CRITICAL --no-progress --quiet "$img" 2>&1 | head -n 80 || true
      done < <(docker ps --format '{{.Image}}' 2>/dev/null | sort -u)
    fi
  else
    echo "Trivy not installed."
  fi
  echo
  echo "--- CLAMAV / MALDET (/var/www) ---"
  if [ ! -d /var/www ]; then
    echo "/var/www does not exist."
  elif have clamscan; then
    run_low_prio clamscan -r -i --max-filesize=50M --max-scansize=50M /var/www 2>&1 || true
  else
    echo "clamscan not installed."
  fi
}

# --- 10. Generate 00_SUMMARY.txt & server-focused AGENTS.md ---
{
  echo "${T[sum_hdr]}"
  echo "${T[sum_date]}: $(date -Is)"
  echo "${T[sum_host]}: $(hostname)"
  echo "${T[sum_os]}: $(grep '^PRETTY_NAME=' /etc/os-release 2>/dev/null | cut -d= -f2- | tr -d '"')"
  echo "------------------------------------------------------------------"
  echo "${T[sum_files]}"
} > "$SUMMARY_FILE"

write_agents_md() {
  if [ "$LANG_CODE" = "pl" ]; then
    cat << 'EOF' > "$AGENTS_FILE"
# Instrukcja analizy audytu serwera (AGENTS.md dla OpenCode)

## Kontekst
Raport pochodzi z audytu serwera/VPS (`tuxcheckpro.sh`). Sekrety i tokeny w logach są zredagowane. Odbiorcą jest administrator serwera lub zaawansowany użytkownik.

## Zasady analizy
1. Przeczytaj `00_SUMMARY.txt`, aby zobaczyć wybrane moduły i ewentualne przerwania (`[INTERRUPTED]`).
2. Analizuj wyniki konkretnie i technicznie (bez zbędnych wstępów), skupiając się na realnych ryzykach:
   - Ekspozycja baz danych lub portów Dockera na `0.0.0.0` z pominięciem UFW (brak reguł w `DOCKER-USER`).
   - Kontenery `--privileged` lub z zamontowanym `/var/run/docker.sock`.
   - Ryzykowne ustawienia PHP (`allow_url_include=On`, `display_errors=On`, brak `disable_functions` na serwerach współdzielonych) i przestarzałe protokoły TLS w Nginx/Apache.
   - Wygasające certyfikaty SSL (< 21 dni), wyłączony Fail2Ban/CrowdSec, logowanie roota hasłem w `sshd`.
   - Wyniki `systemd-analyze security` oraz zaległe restarty jądra (`needrestart`).
3. Zaproponuj poprawki w formie zwięzłej checklisty: **[KRYTYCZNE]**, **[WAŻNE]**, **[OPCJONALNE]** z gotowymi komendami lub fragmentami konfiguracji.
EOF
  else
    cat << 'EOF' > "$AGENTS_FILE"
# Server Audit Analysis Guide (AGENTS.md for OpenCode)

## Context
These logs come from `tuxcheckpro.sh` on a Linux server/VPS. Secrets and tokens have been redacted. The user is a sysadmin or power user.

## Analysis Rules
1. Read `00_SUMMARY.txt` first to see which modules ran or were `[INTERRUPTED]`.
2. Provide concise, technical, high-signal findings focusing on real server risks:
   - Databases or Docker ports bound to `0.0.0.0` bypassing UFW (missing `DOCKER-USER` rules).
   - Privileged containers or mounted `/var/run/docker.sock`.
   - Risky PHP settings (`allow_url_include=On`, `display_errors=On`, weak `disable_functions`) and weak TLS/headers in Nginx/Apache.
   - Expiring SSL certificates (< 21 days), inactive Fail2Ban/CrowdSec, password/root login in `sshd`.
   - Exposed services in `systemd-analyze security` and pending kernel reboots (`needrestart`).
3. Format recommendations as **[CRITICAL]**, **[IMPORTANT]**, **[OPTIONAL]** with exact commands or config snippets.
EOF
  fi
}

write_agents_md

# --- 11. Run selected modules ---
echo
echo "${C_BOLD}${T[starting]} ${OUT_DIR}${C_RESET}"
echo

[ "${SEL[0]}" -eq 1 ]  && run_step "01_system_resources.txt"   "${T[m01_name]}" mod_01_system
[ "${SEL[1]}" -eq 1 ]  && run_step "02_disks_smart.txt"       "${T[m02_name]}" mod_02_disks
[ "${SEL[2]}" -eq 1 ]  && run_step "03_systemd_journal.txt"   "${T[m03_name]}" mod_03_systemd
[ "${SEL[3]}" -eq 1 ]  && run_step "04_network_waf.txt"       "${T[m04_name]}" mod_04_network
[ "${SEL[4]}" -eq 1 ]  && run_step "05_web_tls.txt"           "${T[m05_name]}" mod_05_web_tls
[ "${SEL[5]}" -eq 1 ]  && run_step "06_php_stack.txt"         "${T[m06_name]}" mod_06_php
[ "${SEL[6]}" -eq 1 ]  && run_step "07_docker_security.txt"   "${T[m07_name]}" mod_07_docker
[ "${SEL[7]}" -eq 1 ]  && run_step "08_databases.txt"         "${T[m08_name]}" mod_08_databases
[ "${SEL[8]}" -eq 1 ]  && run_step "09_users_kernel.txt"      "${T[m09_name]}" mod_09_users_kernel
[ "${SEL[9]}" -eq 1 ]  && run_step "10_lynis_server.txt"      "${T[m10_name]}" mod_10_lynis
[ "${SEL[10]}" -eq 1 ] && run_step "11_integrity_rootkits.txt" "${T[m11_name]}" mod_11_rootkits
[ "${SEL[11]}" -eq 1 ] && run_step "12_cve_web_malware.txt"   "${T[m12_name]}" mod_12_heavy_cve_malware

fix_permissions

echo
echo "${C_CYAN}======================================================================${C_RESET}"
echo "  ${C_GREEN}${C_BOLD}${T[done_hdr]}${C_RESET}"
echo "  ${T[done_dir]}: ${C_BOLD}${OUT_DIR}${C_RESET}"
echo "${C_CYAN}======================================================================${C_RESET}"
echo
printf "${T[done_ai]}\n" "$OUT_DIR"
echo
