#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# ==============================================================================
# TuxCheck - Read-only security, health & hygiene audit for home Linux desktops
# Target systems: Linux Mint / Ubuntu / Debian (APT-based)
# AI-ready: Generates structured .txt files, 00_SUMMARY.txt & AGENTS.md
# ==============================================================================

set -u
shopt -s nullglob

VERSION="0.2.0"

show_help() {
  cat << 'EOF'
TuxCheck - Read-only security & health checkup for home Linux desktops

Usage:
  sudo bash tuxcheck.sh [OPTIONS]

Options:
  -b, --basic           Run quick preventive checkup (~30-60s)
  -f, --full            Run full deep security audit (~3-15m)
  -l, --lang <en|pl>    Set interface & report language (default: auto-detect)
  -o, --output <dir>    Parent directory for report folder (default: current dir)
  -h, --help            Show this help message

Examples:
  sudo bash tuxcheck.sh
  sudo bash tuxcheck.sh --basic --lang pl
  sudo bash tuxcheck.sh --full --lang en -o ~/reports
EOF
}

# --- 1. Parse CLI arguments ---
LANG_CODE=""
MODE=""
CUSTOM_OUT_BASE=""
CALLER_PWD="$(pwd)"

while [ $# -gt 0 ]; do
  case "$1" in
    --basic|-b)
      MODE="basic"
      shift
      ;;
    --full|-f)
      MODE="full"
      shift
      ;;
    --lang|-l)
      if [ $# -lt 2 ]; then
        echo "Error: --lang requires an argument (en or pl)." >&2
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

# --- 2. Localization (Contributors: copy load_locale_en() to add a new language) ---
declare -A T

load_locale_en() {
  T[err_need_root]="This script requires root privileges (read-only access to system settings). Run: sudo bash $0"
  T[err_need_apt]="Error: Currently only Debian / Ubuntu / Linux Mint (apt) systems are supported."
  T[banner_title]="TuxCheck v${VERSION} - Linux Home Security & Health Checkup"
  T[banner_sub]="Read-only mode: no system settings will be modified. Outputs are AI-ready (.txt)."
  T[choose_mode]="Choose scan mode:"
  T[mode_1_title]="[1] Quick Preventive Checkup (~30-60 sec) - RECOMMENDED"
  T[mode_1_desc]="    (disk health SMART, updates, firewall, autostart, Timeshift, Lynis)"
  T[mode_2_title]="[2] Full Security Audit (~3-15 min)"
  T[mode_2_desc]="    (all Basic checks + debsums, rkhunter, chkrootkit, optional ClamAV)"
  T[prompt_mode]="Your choice [1/2, default 1]: "
  T[checking_tools]="--- Checking available tools ---"
  T[basic_tools_hdr]="Basic tools:"
  T[adv_tools_hdr]="Advanced tools:"
  T[status_ok]="OK"
  T[status_miss]="MISS"
  T[status_opt]="OPT"
  T[desc_smartctl]="checks physical SSD/NVMe/HDD disk health (SMART)"
  T[desc_lynis]="trusted security & hardening configuration auditor"
  T[desc_ufw]="Uncomplicated Firewall status"
  T[desc_aa]="AppArmor application confinement status"
  T[desc_lsof]="lists open files (detects deleted-but-running processes)"
  T[desc_debsums]="verifies system package checksums against tampering"
  T[desc_rkhunter]="rootkit and hidden threat scanner"
  T[desc_chkrootkit]="second independent rootkit scanner"
  T[desc_clamscan]="classic antivirus scanner (scans /home & Downloads)"
  T[missing_pkgs_msg]="Missing packages for selected mode:"
  T[prompt_install]="Install missing packages automatically via apt now? [y/N]: "
  T[installing_msg]="Updating package list and installing tools (this may take a moment)..."
  T[skipped_install]="Skipped installation. Running checks for currently installed tools."
  T[prompt_clamav]="Also run ClamAV antivirus scan on /home (slow, ~250MB DB download)? [y/N]: "
  T[installing_clamav]="Installing ClamAV and updating virus signatures..."
  T[counting_files]="Preparing ClamAV progress meter (counting files in /home)..."
  T[starting_audit]="Starting audit"
  T[step_ok_lbl]="OK"
  T[step_warn_lbl]="DONE WITH NOTES"
  T[step_interrupted]="SKIPPED / INTERRUPTED"
  T[word_lines]="lines"
  T[word_code]="code"
  T[ctrl_c_hint]="Ctrl+C: skip"
  T[prompt_continue]="Stage interrupted (partial data saved). Continue to remaining stages? [Y/n]: "
  T[stopped_early]="Audit stopped early by user. Partial reports saved."
  T[aborted_msg]="Audit aborted by user."
  T[step_1_title]="System, RAM, disk space, updates & Timeshift"
  T[step_2_title]="Physical disk health (SMART) & pstore"
  T[step_3_title]="Failed services & critical kernel logs"
  T[step_4_title]="Firewall (UFW), open ports, SSH & AppArmor"
  T[step_5_title]="Accounts, sudo, GUI autostart & cron"
  T[step_6_title]="Lynis security audit (warnings & suggestions)"
  T[step_7_title]="Deep file & kernel check (SUID, caps, OOT modules)"
  T[step_8_title]="Package integrity check (debsums)"
  T[step_9_title]="Rootkit scanners (rkhunter & chkrootkit)"
  T[step_10_title]="ClamAV antivirus scan (/home)"
  T[sum_header]="TUXCHECK AUDIT SUMMARY"
  T[sum_date]="Date"
  T[sum_mode]="Mode"
  T[sum_os]="System"
  T[sum_host]="Host"
  T[sum_files_hdr]="GENERATED REPORT FILES (.txt):"
  T[done_title]="DONE! Audit finished without modifying your system."
  T[done_dir]="Report folder"
  T[done_next]="WHAT TO DO NEXT?"
  T[done_opencode]="1. If using OpenCode in terminal:"
  T[done_opencode_prompt]="   and ask: Analyze this audit and tell me in simple terms what to improve."
  T[done_webchat]="2. If using a web AI chat (ChatGPT / Claude / Gemini):"
  T[done_webchat_hint]="   Upload/paste 00_SUMMARY.txt first, then any .txt files you want explained."
}

load_locale_pl() {
  T[err_need_root]="Ten skrypt wymaga uprawnień administratora (tylko do odczytu ustawień). Uruchom: sudo bash $0"
  T[err_need_apt]="Błąd: Obecnie wspierane są wyłącznie systemy Debian / Ubuntu / Linux Mint (apt)."
  T[banner_title]="TuxCheck v${VERSION} - Przegląd bezpieczeństwa i stanu domowego Linuksa"
  T[banner_sub]="Tryb tylko do odczytu: niczego nie zmienia w systemie. Wyniki w .txt gotowe dla AI."
  T[choose_mode]="Wybierz tryb skanowania:"
  T[mode_1_title]="[1] Szybki przegląd profilaktyczny (ok. 30-60 sek.) - ZALECANY"
  T[mode_1_desc]="    (kondycja dysków SMART, aktualizacje, zapora, autostart, Timeshift, Lynis)"
  T[mode_2_title]="[2] Pełny audyt bezpieczeństwa (ok. 3-15 min.)"
  T[mode_2_desc]="    (wszystko z trybu 1 + debsums, rkhunter, chkrootkit, opcjonalnie ClamAV)"
  T[prompt_mode]="Twój wybór [1/2, domyślnie 1]: "
  T[checking_tools]="--- Sprawdzanie dostępnych narzędzi ---"
  T[basic_tools_hdr]="Narzędzia podstawowe:"
  T[adv_tools_hdr]="Narzędzia zaawansowane:"
  T[status_ok]="OK"
  T[status_miss]="BRAK"
  T[status_opt]="OPCJ"
  T[desc_smartctl]="sprawdza kondycję fizyczną dysków SSD/NVMe/HDD (SMART)"
  T[desc_lynis]="profesjonalny audytor konfiguracji i luk bezpieczeństwa"
  T[desc_ufw]="stan zapory sieciowej (Firewall UFW)"
  T[desc_aa]="stan ochrony aplikacji AppArmor"
  T[desc_lsof]="sprawdza otwarte pliki (wykrywa ukryte usunięte procesy)"
  T[desc_debsums]="weryfikuje sumy kontrolne plików systemowych"
  T[desc_rkhunter]="skaner rootkitów i ukrytych zagrożeń"
  T[desc_chkrootkit]="drugi, niezależny skaner rootkitów"
  T[desc_clamscan]="klasyczny antywirus (skanuje /home i Pobrane)"
  T[missing_pkgs_msg]="Brakujące pakiety dla wybranego trybu:"
  T[prompt_install]="Czy zainstalować brakujące pakiety automatycznie przez apt? [t/N]: "
  T[installing_msg]="Aktualizuję listę pakietów i instaluję narzędzia (to może chwilę potrwać)..."
  T[skipped_install]="Pominięto instalację. Wykonuję testy dla dostępnych narzędzi."
  T[prompt_clamav]="Czy uruchomić też skan antywirusowy ClamAV na /home (długi skan, baza ~250MB)? [t/N]: "
  T[installing_clamav]="Instaluję ClamAV i pobieram bazę sygnatur..."
  T[counting_files]="Przygotowuję pasek postępu ClamAV (zliczam pliki w /home)..."
  T[starting_audit]="Rozpoczynam audyt"
  T[step_ok_lbl]="OK"
  T[step_warn_lbl]="ZAKOŃCZONO Z UWAGAMI"
  T[step_interrupted]="PRZERWANO / POMINIĘTO"
  T[word_lines]="linii"
  T[word_code]="kod"
  T[ctrl_c_hint]="Ctrl+C: pomiń"
  T[prompt_continue]="Przerwano etap (częściowy wynik zapisano). Kontynuować kolejne etapy? [T/n]: "
  T[stopped_early]="Audyt zatrzymany wcześniej przez użytkownika. Zapisano zebrane raporty."
  T[aborted_msg]="Audyt przerwany przez użytkownika."
  T[step_1_title]="System, RAM, miejsce na dysku, aktualizacje i Timeshift"
  T[step_2_title]="Kondycja fizyczna dysków (SMART) i pstore"
  T[step_3_title]="Usługi z błędami oraz logi krytyczne jądra"
  T[step_4_title]="Zapora (UFW), otwarte porty, SSH i AppArmor"
  T[step_5_title]="Konta, sudo, autostart graficzny i cron"
  T[step_6_title]="Audyt bezpieczeństwa Lynis (ostrzeżenia i sugestie)"
  T[step_7_title]="Głęboka inspekcja plików i jądra (SUID, caps, OOT)"
  T[step_8_title]="Integralność plików pakietów (debsums)"
  T[step_9_title]="Skanery rootkitów (rkhunter i chkrootkit)"
  T[step_10_title]="Skan antywirusowy ClamAV (/home)"
  T[sum_header]="PODSUMOWANIE AUDYTU TUXCHECK"
  T[sum_date]="Data"
  T[sum_mode]="Tryb"
  T[sum_os]="System"
  T[sum_host]="Host"
  T[sum_files_hdr]="WYGENEROWANE PLIKI RAPORTU (.txt):"
  T[done_title]="GOTOWE! Audyt zakończony bez modyfikowania systemu."
  T[done_dir]="Folder z raportami"
  T[done_next]="CO TERAZ ZROBIĆ?"
  T[done_opencode]="1. Jeśli używasz OpenCode w terminalu:"
  T[done_opencode_prompt]="   i wpisz: Przeanalizuj raport i napisz prostym językiem, co poprawić."
  T[done_webchat]="2. Jeśli używasz czatu AI w przeglądarce (ChatGPT / Claude / Gemini):"
  T[done_webchat_hint]="   Wrzuć najpierw 00_SUMMARY.txt, a potem wybrane pliki .txt do analizy."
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
  if [ -z "$MODE" ]; then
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
  *)
    echo "Unsupported language: $LANG_CODE (supported: en, pl)" >&2
    exit 1
    ;;
esac

have() { command -v "$1" >/dev/null 2>&1; }
strip_ansi() { sed -r 's/\x1B\[[0-9;]*[mGKHF]//g'; }

# --- 3. Root & OS checks ---
if [ "${EUID:-$(id -u)}" -ne 0 ]; then
  echo "${T[err_need_root]}"
  exit 1
fi

if ! have apt-get; then
  echo "${T[err_need_apt]}"
  exit 1
fi

# --- 4. Setup output directory (current working dir by default) ---
REAL_USER="${SUDO_USER:-root}"
REAL_HOME=$(getent passwd "$REAL_USER" | cut -d: -f6)
TIMESTAMP=$(date +"%Y-%m-%d_%H-%M-%S")

if [ -n "$CUSTOM_OUT_BASE" ]; then
  BASE_DIR="$CUSTOM_OUT_BASE"
elif [ "$CALLER_PWD" = "/" ]; then
  BASE_DIR="$REAL_HOME"
else
  BASE_DIR="$CALLER_PWD"
fi

mkdir -p "$BASE_DIR"
OUT_DIR="${BASE_DIR%/}/tuxcheck_${TIMESTAMP}"
umask 077
mkdir -p "$OUT_DIR"

SUMMARY_FILE="${OUT_DIR}/00_SUMMARY.txt"
AGENTS_FILE="${OUT_DIR}/AGENTS.md"

# --- 5. Signal handling for safe per-stage interruption (Ctrl+C) ---
CURRENT_CMD_PID=""
INTERRUPTED_STAGE=0
STOP_AUDIT=0
IN_RUN_STEP=0
TOTAL_CLAM_FILES=0

fix_permissions() {
  if [ -d "${OUT_DIR:-}" ] && [ "${REAL_USER:-root}" != "root" ]; then
    chown -R "${REAL_USER}:${REAL_USER}" "$OUT_DIR" 2>/dev/null || true
  fi
}

handle_sigint() {
  if [ "$IN_RUN_STEP" -eq 1 ] && [ -n "$CURRENT_CMD_PID" ]; then
    INTERRUPTED_STAGE=1
    if have pkill; then
      pkill -TERM -P "$CURRENT_CMD_PID" 2>/dev/null || true
    fi
    kill -TERM "$CURRENT_CMD_PID" 2>/dev/null || true
  else
    echo
    echo "${T[aborted_msg]}"
    fix_permissions
    exit 130
  fi
}

trap handle_sigint INT

# --- 6. Interactive mode choice if not passed via flag ---
RUN_CLAMAV="no"

if [ -z "$MODE" ]; then
  echo
  echo "======================================================================"
  echo "  ${T[banner_title]}"
  echo "======================================================================"
  echo "${T[banner_sub]}"
  echo
  echo "${T[choose_mode]}"
  echo "  ${T[mode_1_title]}"
  echo "  ${T[mode_1_desc]}"
  echo
  echo "  ${T[mode_2_title]}"
  echo "  ${T[mode_2_desc]}"
  echo
  read -r -p "${T[prompt_mode]}" mode_choice
  case "$mode_choice" in
    2) MODE="full" ;;
    *) MODE="basic" ;;
  esac
fi

# --- 7. Tool detection & optional installer ---
echo
echo "${T[checking_tools]}"

declare -A PKG_MAP=(
  ["smartctl"]="smartmontools"
  ["lynis"]="lynis"
  ["ufw"]="ufw"
  ["aa-status"]="apparmor-utils"
  ["lsof"]="lsof"
  ["debsums"]="debsums"
  ["rkhunter"]="rkhunter"
  ["chkrootkit"]="chkrootkit"
  ["clamscan"]="clamav"
)

declare -A TOOL_DESC=(
  ["smartctl"]="${T[desc_smartctl]}"
  ["lynis"]="${T[desc_lynis]}"
  ["ufw"]="${T[desc_ufw]}"
  ["aa-status"]="${T[desc_aa]}"
  ["lsof"]="${T[desc_lsof]}"
  ["debsums"]="${T[desc_debsums]}"
  ["rkhunter"]="${T[desc_rkhunter]}"
  ["chkrootkit"]="${T[desc_chkrootkit]}"
  ["clamscan"]="${T[desc_clamscan]}"
)

BASIC_TOOLS=("smartctl" "ufw" "aa-status" "lynis")
ADV_TOOLS=("lsof" "debsums" "rkhunter" "chkrootkit")
MISSING_PKGS=()

check_tool_group() {
  local cmd
  for cmd in "$@"; do
    if have "$cmd"; then
      printf "  [%-4s] %-11s - %s\n" "${T[status_ok]}" "$cmd" "${TOOL_DESC[$cmd]}"
    else
      printf "  [%-4s] %-11s - %s\n" "${T[status_miss]}" "$cmd" "${TOOL_DESC[$cmd]}"
      MISSING_PKGS+=("${PKG_MAP[$cmd]}")
    fi
  done
}

echo "${T[basic_tools_hdr]}"
check_tool_group "${BASIC_TOOLS[@]}"

if [ "$MODE" = "full" ]; then
  echo
  echo "${T[adv_tools_hdr]}"
  check_tool_group "${ADV_TOOLS[@]}"
  if have clamscan; then
    printf "  [%-4s] %-11s - %s\n" "${T[status_ok]}" "clamscan" "${TOOL_DESC[clamscan]}"
  else
    printf "  [%-4s] %-11s - %s\n" "${T[status_opt]}" "clamscan" "${TOOL_DESC[clamscan]}"
  fi
fi

if [ ${#MISSING_PKGS[@]} -gt 0 ]; then
  echo
  echo "${T[missing_pkgs_msg]} ${MISSING_PKGS[*]}"
  read -r -p "${T[prompt_install]}" inst_ans
  if [[ "$inst_ans" =~ ^[tTyY]$ ]]; then
    echo "${T[installing_msg]}"
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -y --no-install-recommends "${MISSING_PKGS[@]}"
    if have rkhunter && [ ! -f /var/lib/rkhunter/db/rkhunter.dat ]; then
      rkhunter --propupd >/dev/null 2>&1 || true
    fi
  else
    echo "${T[skipped_install]}"
  fi
fi

if [ "$MODE" = "full" ]; then
  echo
  read -r -p "${T[prompt_clamav]}" clam_ans
  if [[ "$clam_ans" =~ ^[tTyY]$ ]]; then
    RUN_CLAMAV="yes"
    if ! have clamscan; then
      echo "${T[installing_clamav]}"
      export DEBIAN_FRONTEND=noninteractive
      apt-get update -qq
      apt-get install -y --no-install-recommends clamav
      systemctl stop clamav-freshclam >/dev/null 2>&1 || true
      freshclam || true
    fi
  fi
fi

# --- 8. Runner helper with live timer, ClamAV % progress & Ctrl+C skip ---
CURRENT_STEP=0
if [ "$MODE" = "basic" ]; then
  TOTAL_STEPS=6
else
  TOTAL_STEPS=9
  if [ "$RUN_CLAMAV" = "yes" ]; then
    TOTAL_STEPS=10
  fi
fi

run_step() {
  local filename="$1"
  local title="$2"
  local func="$3"
  local progress_mode="${4:-timer}"
  local logfile="${OUT_DIR}/${filename}"
  local rawfile="${OUT_DIR}/.${filename}.raw"
  local start_ts now_ts elapsed mm ss scanned pct rc lines cont_ans

  if [ "$STOP_AUDIT" -eq 1 ]; then
    return 0
  fi

  CURRENT_STEP=$((CURRENT_STEP + 1))
  INTERRUPTED_STAGE=0
  IN_RUN_STEP=1
  start_ts=$(date +%s)

  if [ "$progress_mode" = "clamav" ] && have clamscan; then
    printf '%s\n' "${T[counting_files]}"
    TOTAL_CLAM_FILES=$(find /home -xdev -type f 2>/dev/null | wc -l | tr -d ' ')
  fi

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

    if [ "$progress_mode" = "clamav" ] && [ "${TOTAL_CLAM_FILES:-0}" -gt 0 ]; then
      scanned=$(wc -l < "$rawfile" 2>/dev/null | tr -d ' ')
      if [ "$scanned" -gt 4 ]; then
        scanned=$((scanned - 4))
      else
        scanned=0
      fi
      pct=$((scanned * 100 / TOTAL_CLAM_FILES))
      if [ "$pct" -gt 99 ]; then
        pct=99
      fi
      printf '\r[%d/%d] %-42.42s ... %3d%% (%s/%s) %02d:%02d [%s]' \
        "$CURRENT_STEP" "$TOTAL_STEPS" "$title" "$pct" "$scanned" "$TOTAL_CLAM_FILES" "$mm" "$ss" "${T[ctrl_c_hint]}"
    else
      printf '\r[%d/%d] %-50.50s ... %02d:%02d [%s]' \
        "$CURRENT_STEP" "$TOTAL_STEPS" "$title" "$mm" "$ss" "${T[ctrl_c_hint]}"
    fi
    sleep 0.25 || true
  done

  wait "$CURRENT_CMD_PID"
  rc=$?
  CURRENT_CMD_PID=""
  IN_RUN_STEP=0

  # Clean raw output (and filter ': OK$' noise for ClamAV)
  if [ "$progress_mode" = "clamav" ]; then
    grep -v ': OK$' "$rawfile" | strip_ansi > "$logfile" || true
  else
    strip_ansi < "$rawfile" > "$logfile"
  fi
  rm -f "$rawfile"

  lines=$(wc -l < "$logfile" | tr -d ' ')

  # Clear live progress line and print final status
  printf '\r\033[K[%d/%d] %-50.50s ... ' "$CURRENT_STEP" "$TOTAL_STEPS" "$title"

  if [ "$INTERRUPTED_STAGE" -eq 1 ]; then
    printf '%s (%s: %s)\n' "${T[step_interrupted]}" "${T[word_lines]}" "$lines"
    echo "[INTERRUPTED] ${filename} | ${title} (${lines} lines)" >> "$SUMMARY_FILE"
    read -r -p "${T[prompt_continue]}" cont_ans
    if [[ "$cont_ans" =~ ^[nN]$ ]]; then
      echo "${T[stopped_early]}"
      STOP_AUDIT=1
    fi
  elif [ "$rc" -eq 0 ]; then
    printf '%s (%s: %s)\n' "${T[step_ok_lbl]}" "${T[word_lines]}" "$lines"
    echo "[OK]          ${filename} | ${title} (${lines} lines)" >> "$SUMMARY_FILE"
  else
    printf '%s (%s: %s, %s: %s)\n' "${T[step_warn_lbl]}" "${T[word_code]}" "$rc" "${T[word_lines]}" "$lines"
    echo "[NOTE:$rc]     ${filename} | ${title} (${lines} lines)" >> "$SUMMARY_FILE"
  fi
}

# --- 9. Audit stage functions ---

step_system_updates() {
  echo "--- OS & KERNEL ---"
  grep -E '^(PRETTY_NAME|VERSION)=' /etc/os-release 2>/dev/null || true
  uname -a
  uptime
  echo
  echo "--- RAM & SWAP ---"
  free -h
  echo
  echo "--- DISK SPACE & INODES ---"
  df -hT -x tmpfs -x devtmpfs -x squashfs
  echo
  df -i -x tmpfs -x devtmpfs -x squashfs
  echo
  echo "--- APT UPDATES ---"
  if [ -f /var/lib/apt/periodic/update-success-stamp ]; then
    echo "Last apt cache update: $(stat -c '%y' /var/lib/apt/periodic/update-success-stamp)"
  fi
  echo "Upgradable packages (local cache):"
  apt list --upgradable 2>/dev/null | grep -v '^Listing' || true
  echo
  echo "--- UNATTENDED UPGRADES ---"
  systemctl is-enabled unattended-upgrades 2>/dev/null || echo "unattended-upgrades: disabled or not installed"
  echo
  echo "--- TIMESHIFT BACKUPS ---"
  if have timeshift; then
    timeshift --list 2>&1 || true
  else
    echo "Timeshift is not installed."
  fi
  if have flatpak; then
    echo
    echo "--- FLATPAK APPS ---"
    flatpak list --app --columns=application,version,origin 2>/dev/null || true
  fi
}

step_disks_health() {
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
    echo "smartctl not installed (package: smartmontools)."
  fi
  echo "--- PSTORE (kernel panic / oops logs) ---"
  ls -la /sys/fs/pstore 2>&1 || true
  local f
  for f in /sys/fs/pstore/*; do
    if [ -f "$f" ]; then
      echo "-- $f"
      head -n 100 "$f"
    fi
  done
}

step_system_errors() {
  echo "--- FAILED SYSTEMD UNITS ---"
  systemctl --failed --no-pager 2>&1 || true
  echo
  echo "--- CRITICAL KERNEL & SYSTEM LOGS (last 7 days, err..emerg) ---"
  journalctl --since "-7 days" -p err..emerg --no-pager 2>&1 | tail -n 120 || true
}

step_network_firewall() {
  echo "--- FIREWALL (UFW) ---"
  if have ufw; then
    ufw status verbose 2>&1 || true
  else
    echo "UFW not installed. Checking nftables/iptables:"
    nft list ruleset 2>/dev/null | head -n 60 || iptables -L -n 2>/dev/null | head -n 60 || true
  fi
  echo
  echo "--- LISTENING PORTS (ss -tulpn) ---"
  ss -tulpn 2>&1 || true
  echo
  echo "--- SSH SERVER STATUS ---"
  if systemctl is-active --quiet ssh || systemctl is-active --quiet sshd; then
    echo "NOTE: SSH server is ACTIVE."
    sshd -T 2>/dev/null | grep -E '^(port|permitrootlogin|passwordauthentication|pubkeyauthentication|x11forwarding)' || true
  else
    echo "OK: SSH server is not running (expected & safe for home desktop)."
  fi
  echo
  echo "--- APPARMOR STATUS ---"
  if have aa-status; then
    aa-status --summary 2>/dev/null || aa-status 2>/dev/null | head -n 30 || true
  else
    echo "aa-status not installed (package: apparmor-utils)."
  fi
}

step_users_autostart() {
  echo "--- ACCOUNTS WITH INTERACTIVE SHELL (no password hashes shown) ---"
  awk -F: '$7 !~ /(nologin|false|sync)$/ {print $1 " (UID=" $3 ", shell=" $7 ")"}' /etc/passwd
  echo
  echo "--- ACCOUNT PASSWORD STATUS (P=password, NP=no password, L=locked) ---"
  passwd -Sa 2>/dev/null | awk '$2=="NP" || $3=="NP" || $1=="root" || $2=="P"' || true
  echo
  echo "--- SUDO / ADMIN GROUPS ---"
  getent group sudo admin wheel 2>/dev/null || true
  echo
  echo "--- /etc/sudoers.d ---"
  ls -la /etc/sudoers.d 2>&1 || true
  echo
  echo "--- FAILED LOGINS (last 20) ---"
  lastb 2>/dev/null | head -n 20 || true
  echo
  echo "--- USER GUI AUTOSTART (~/.config/autostart) ---"
  local homedir
  local desktop_files
  for homedir in /home/*; do
    if [ -d "$homedir/.config/autostart" ]; then
      echo "Dir: $homedir/.config/autostart"
      ls -la "$homedir/.config/autostart"
      desktop_files=("$homedir/.config/autostart"/*.desktop)
      if [ ${#desktop_files[@]} -gt 0 ]; then
        grep -HE '^(Name|Exec|Hidden)=' "${desktop_files[@]}" 2>/dev/null || true
      fi
    fi
  done
  echo
  echo "--- CUSTOM SYSTEMD UNITS (/etc/systemd/system) ---"
  ls -la /etc/systemd/system 2>&1 || true
  echo
  echo "--- CRON JOBS ---"
  ls -la /etc/cron.d /var/spool/cron/crontabs 2>&1 || true
  local f
  for f in /var/spool/cron/crontabs/*; do
    if [ -f "$f" ]; then
      echo "-- $f"
      cat "$f"
    fi
  done
  echo
  echo "--- LD PRELOAD (/etc/ld.so.preload) ---"
  if [ -s /etc/ld.so.preload ]; then
    echo "WARNING: /etc/ld.so.preload exists and is not empty!"
    cat /etc/ld.so.preload
  else
    echo "OK: no /etc/ld.so.preload (or empty)."
  fi
}

step_lynis() {
  if ! have lynis; then
    echo "Lynis is not installed."
    return 0
  fi
  echo "Running Lynis (--quick)..."
  lynis audit system --quick --no-colors >/dev/null 2>&1 || true

  if [ -f /var/log/lynis-report.dat ]; then
    echo "--- LYNIS SUMMARY (from /var/log/lynis-report.dat) ---"
    grep -E '^(hardening_index|lynis_version|os_fullname|firewall_installed|firewall_active|malware_scanner_installed)=' /var/log/lynis-report.dat || true
    echo
    echo "--- WARNINGS ---"
    grep '^warning\[\]=' /var/log/lynis-report.dat | sed 's/^warning\[\]=/- /' || echo "None."
    echo
    echo "--- SUGGESTIONS ---"
    grep '^suggestion\[\]=' /var/log/lynis-report.dat | sed 's/^suggestion\[\]=/- /' || echo "None."
  else
    echo "Could not find /var/log/lynis-report.dat. Check /var/log/lynis.log."
  fi
}

step_deep_files_kernel() {
  echo "--- SUID / SGID BINARIES ---"
  find / -xdev \( -perm -4000 -o -perm -2000 \) -type f -printf '%M %u %g %p\n' 2>/dev/null | sort || true
  echo
  echo "--- FILE CAPABILITIES ---"
  if have getcap; then
    getcap -r / 2>/dev/null || true
  else
    echo "getcap not installed."
  fi
  echo
  echo "--- IMMUTABLE / APPEND-ONLY FILES (/etc /usr/local /opt) ---"
  lsattr -R /etc /usr/local /opt 2>/dev/null | awk 'NF>=2 && $1 !~ /:$/ && $1 ~ /^[-a-zA-Z]+$/ && $1 ~ /i|a/ {print}' || true
  echo
  echo "--- DELETED BUT STILL OPEN FILES (lsof +L1) ---"
  if have lsof; then
    lsof +L1 2>/dev/null || true
  else
    echo "lsof not installed."
  fi
  echo
  echo "--- OUT-OF-TREE KERNEL MODULES ---"
  local m info
  while IFS= read -r m; do
    [ -n "$m" ] || continue
    info=$(modinfo "$m" 2>/dev/null || true)
    if ! echo "$info" | grep -qE '^intree:\s*Y'; then
      echo "OOT module: $m"
      echo "$info" | grep -E '^(filename|description|signer):' || true
    fi
  done < <(lsmod | awk 'NR>1{print $1}')
}

step_debsums() {
  if ! have debsums; then
    echo "debsums is not installed."
    return 0
  fi
  echo "--- MODIFIED PACKAGE FILES (debsums -c) ---"
  echo "(Note for AI: modified configs in /etc are often normal; binaries in /usr/bin, /sbin, /lib need closer inspection)"
  debsums -c 2>&1 || true
}

step_rootkits() {
  echo "--- RKHUNTER (warnings only) ---"
  if have rkhunter; then
    rkhunter --check --sk --nocolors --report-warnings-only 2>&1 || true
  else
    echo "rkhunter is not installed."
  fi
  echo
  echo "--- CHKROOTKIT (quiet mode -q) ---"
  if have chkrootkit; then
    chkrootkit -q 2>&1 || true
  else
    echo "chkrootkit is not installed."
  fi
}

step_clamav() {
  echo "--- CLAMAV SCAN (/home, infected files & summary only) ---"
  if have clamscan; then
    if have stdbuf; then
      stdbuf -oL clamscan -r --max-filesize=100M --max-scansize=100M /home 2>&1 || true
    else
      clamscan -r --max-filesize=100M --max-scansize=100M /home 2>&1 || true
    fi
  else
    echo "clamscan is not installed."
  fi
}

# --- 10. Generate 00_SUMMARY.txt & localized AGENTS.md ---
{
  echo "${T[sum_header]}"
  echo "${T[sum_date]}:   $(date -Is)"
  echo "${T[sum_mode]}:   $MODE"
  echo "${T[sum_os]}: $(grep '^PRETTY_NAME=' /etc/os-release 2>/dev/null | cut -d= -f2- | tr -d '"')"
  echo "${T[sum_host]}:   $(hostname)"
  echo "------------------------------------------------------------------"
  echo "${T[sum_files_hdr]}"
} > "$SUMMARY_FILE"

write_agents_md() {
  if [ "$LANG_CODE" = "pl" ]; then
    cat << 'EOF' > "$AGENTS_FILE"
# Instrukcja analizy audytu bezpieczeństwa (AGENTS.md dla OpenCode)

## Kontekst użytkownika
Użytkownik korzysta z domowego komputera z systemem **Linux Mint / Debian / Ubuntu** i niedawno przeniósł się z Windowsa. Brakuje mu poczucia bezpieczeństwa znanego z programów antywirusowych i oczekuje jasnych, praktycznych wskazówek bez straszenia żargonem.

## Jak przeprowadzić analizę
1. Zacznij od przeczytania pliku `00_SUMMARY.txt`, aby poznać strukturę raportu i sprawdzić, czy któryś etap został przerwany (`[INTERRUPTED]`).
2. Przeanalizuj pliki `.txt` w tym katalogu.
3. **Zachowaj krytyczny dystans do fałszywych alarmów (false positives):**
   - `rkhunter` na Debianie/Ubuntu/Mint często ostrzega przed standardowymi skryptami powłoki (np. `lwp-request`, `egrep`, `fgrep`, `which.debianutils`) lub ukrytymi plikami konfiguracyjnymi w `/etc` – zweryfikuj kontekst przed zaalarmowaniem użytkownika.
   - `chkrootkit` potrafi zgłaszać `INFECTED` dla normalnych procesów sieciowych (np. `dhclient` / `packet_socket`).
   - `debsums -c` często wymienia zmodyfikowane pliki konfiguracyjne w `/etc/` – podejrzane są głównie nieoczekiwane zmiany binarek w `/usr/bin`, `/bin`, `/sbin`, `/lib`.
   - `lynis` bywa nastawiony na serwery – rekomendacje typowo serwerowe (np. zdalny serwer logów, banner SSH) oznacz jako zbędne na domowym desktopie.

## Oczekiwana odpowiedź (po polsku)
1. **Werdykt ogólny** – spokojna ocena (czy system i dyski są zdrowe, czy widać jakiekolwiek ślady zagrożenia).
2. **Co już jest dobrze zabezpieczone** – np. AppArmor, brak aktywnego SSH, kopie Timeshift.
3. **Priorytety do poprawy (PILNE)** – np. wyłączona zapora UFW, zaległe aktualizacje, błędy SMART dysku, brak kopii Timeshift.
4. **Propozycje ulepszeń (OPCJONALNE)** – podaj zarówno ścieżkę w menu graficznym (np. *Menu -> Zapora sieciowa*), jak i gotową komendę `sudo ...`.
5. **Krótka edukacja po przesiadce z Windowsa** – 4–5 prostych nawyków bezpieczeństwa na Linuksie.
EOF
  else
    cat << 'EOF' > "$AGENTS_FILE"
# Security Audit Analysis Guide (AGENTS.md for OpenCode)

## User Context
The user runs a **home Linux desktop (Linux Mint / Debian / Ubuntu)** and recently switched from Windows. They miss the reassurance of a Windows antivirus shield and want clear, calm, practical advice without intimidating technical jargon.

## How to Analyze
1. Start by reading `00_SUMMARY.txt` to understand the generated files and check if any stage was interrupted (`[INTERRUPTED]`).
2. Inspect the `.txt` files in this directory.
3. **Watch out for common Linux false positives:**
   - `rkhunter` on Debian/Ubuntu/Mint frequently flags standard shell script replacements (e.g., `lwp-request`, `egrep`, `fgrep`, `which.debianutils`) or hidden config files in `/etc` — verify before alarming the user.
   - `chkrootkit` can report `INFECTED` due to normal networking processes (like `dhclient` / `packet_socket`).
   - `debsums -c` often lists edited config files in `/etc/` — only unexpected changes in binaries (`/usr/bin`, `/bin`, `/sbin`, `/lib`) are concerning.
   - `lynis` assumes some server defaults — skip or mark server-only tips (like remote syslog or legal SSH banners) as unnecessary on a home laptop.

## Expected Response Structure (in English)
1. **Overall Verdict** — calm assessment of disk health and system security.
2. **What Is Already Good** — e.g., AppArmor enabled, no open SSH server, Timeshift snapshots.
3. **Urgent Fixes (PRIORITY)** — e.g., disabled UFW firewall, pending security updates, SMART disk warnings, missing backups.
4. **Optional Improvements** — provide both GUI steps (e.g., *Menu -> Firewall*) and copy-pasteable `sudo ...` terminal commands.
5. **Windows-to-Linux Security Mindset** — 4–5 simple habits for staying safe on Linux.
EOF
  fi
}

write_agents_md

# --- 11. Execute stages ---
echo
printf '%s (%s) -> %s\n' "${T[starting_audit]}" "$MODE" "$OUT_DIR"
echo

run_step "01_system_updates.txt"   "${T[step_1_title]}" step_system_updates
run_step "02_disks_smart.txt"      "${T[step_2_title]}" step_disks_health
run_step "03_system_errors.txt"    "${T[step_3_title]}" step_system_errors
run_step "04_network_firewall.txt" "${T[step_4_title]}" step_network_firewall
run_step "05_users_autostart.txt"  "${T[step_5_title]}" step_users_autostart
run_step "06_lynis_audit.txt"      "${T[step_6_title]}" step_lynis

if [ "$MODE" = "full" ]; then
  run_step "07_deep_files_kernel.txt" "${T[step_7_title]}" step_deep_files_kernel
  run_step "08_debsums_integrity.txt" "${T[step_8_title]}" step_debsums
  run_step "09_rootkit_scanners.txt"  "${T[step_9_title]}" step_rootkits
  if [ "$RUN_CLAMAV" = "yes" ]; then
    run_step "10_clamav_scan.txt"     "${T[step_10_title]}" step_clamav "clamav"
  fi
fi

fix_permissions

echo
echo "======================================================================"
echo "  ${T[done_title]}"
echo "  ${T[done_dir]}: $OUT_DIR"
echo "======================================================================"
echo
echo "${T[done_next]}"
echo "${T[done_opencode]}"
echo "   cd \"$OUT_DIR\" && opencode"
echo "${T[done_opencode_prompt]}"
echo
echo "${T[done_webchat]}"
echo "${T[done_webchat_hint]}"
echo
