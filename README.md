# TuxCheck 🛡️🐧

[Polska wersja (README.pl.md)](README.pl.md)

**TuxCheck** is a collection of read-only Bash audit scripts for Debian-based Linux systems that produce structured, AI-ready diagnostic reports.

> **Project status:** Work in progress. Active development is currently paused due to limited availability, so new features, pull requests, and community testing are on hold for now.

The repository contains two separate tools tailored to different use cases:

| Script | Version | Target Audience | Systems | Key Features |
| :--- | :--- | :--- | :--- | :--- |
| **`tuxcheck.sh`** | `0.4.0` | **Home desktop users** | Linux Mint / Ubuntu / Debian | Quick (~30–60s) or Full (~3–15m) scan, Timeshift/SMART/UFW/AppArmor checks, optional `--redact`, generates `00_AI_CONTEXT.md` |
| **`tuxcheckpro.sh`** | `0.2.1` | **Small servers & VPS** | Debian / Ubuntu (Bash 4.0+) | Interactive ASCII checkbox menu (12 modules), Web/TLS/PHP/WordPress/Docker/DB checks, low I/O, automatic secret masking, `--fail-on` for cron/CI |

---

## Safety & Read-Only Design

* **Read-only audit:** Neither script modifies system configuration files, firewall rules, or running services.
* **No silent package changes:** Missing audit tools are only installed via `apt-get` (or ClamAV virus signatures updated via `freshclam`) if you explicitly confirm when prompted. Use `--no-install` in `tuxcheck.sh` (or decline the prompt / pass `--defaults` / `--all` in `tuxcheckpro.sh`) to skip installation completely.
* **Ctrl+C handling:** Pressing `Ctrl+C` during a scan interrupts only the current stage, saves partial output, and asks whether to continue with the remaining stages.
* **Inspect before running:** Never blindly pipe remote scripts into `sudo bash`. Clone or download the repository and review the scripts locally first (`less tuxcheck.sh` / `less tuxcheckpro.sh`).

---

## 1. `tuxcheck.sh` — Home Desktop Audit

Designed for everyday Linux desktop users (especially those coming from Windows) who want a clear overview of system health, updates, backups, disk wear, and basic security.

### What it checks
* **Basic mode (`--basic`, 6 stages):**
  1. System info, RAM/swap, disk space & inodes, pending APT/Flatpak updates, `unattended-upgrades`, and Timeshift snapshots
  2. Physical disk health (SMART for SATA/NVMe), kernel media/I/O errors, and `pstore` crash records
  3. Failed `systemd` units, critical `journalctl` errors (last 7 days), OOM kills, and recent coredumps
  4. Firewall status (`UFW` / `nftables` / `iptables`), public vs. local listening ports, Docker port exposure, remote desktop services, SSH status, and AppArmor
  5. User accounts, empty passwords, `UID 0`, `sudo` / `NOPASSWD` rules, SSH keys, GUI autostart (`~/.config/autostart`), custom `systemd` units/timers, `cron`, and `/etc/ld.so.preload`
  6. Lynis security audit (warnings & suggestions)
* **Full mode (`--full`, 9–10 stages):**
  * Everything in Basic mode, plus:
  * Deep file & kernel check (SUID, Linux capabilities, out-of-tree kernel modules, `lsof +L1`)
  * Package file integrity (`debsums`)
  * Rootkit scanners (`rkhunter` & `chkrootkit`)
  * Optional ClamAV antivirus scan of `/home` (asks before installing/downloading ~250 MB signature database)

### Quick Start (`tuxcheck.sh`)
```bash
git clone https://github.com/WaszInformatyk/TuxCheck.git
cd TuxCheck
less tuxcheck.sh
sudo bash tuxcheck.sh
```

### CLI Options (`tuxcheck.sh`)
```text
Usage:
  sudo bash tuxcheck.sh [OPTIONS]

Options:
  -b, --basic           Run quick preventive checkup (~30-60s)
  -f, --full            Run full deep security audit (~3-15m)
  -l, --lang <en|pl>    Set interface & report language (default: auto-detect)
  -o, --output <dir>    Parent directory for report folder (default: current dir)
      --redact          Replace hostname, username, home paths and IP addresses
  -y, --yes             Assume default answers (non-interactive)
      --no-install      Never install missing packages
  -h, --help            Show help message
```

**Examples:**
```bash
sudo bash tuxcheck.sh --basic --lang en
sudo bash tuxcheck.sh --full --lang en --no-install -o ~/reports
sudo bash tuxcheck.sh --full --redact --yes
```

---

## 2. `tuxcheckpro.sh` — Small Server & VPS Audit

Modular read-only audit tool with a pure-Bash interactive ASCII checkbox interface, built for Debian/Ubuntu servers and VPS environments.

### Key differences from `tuxcheck.sh`
* **12 selectable modules** (modules `01–10` enabled by default; heavy I/O modules `11–12` disabled by default):
  1. System, Kernel & RAID (`needrestart`, RAM/swap OOM risk, disk/inode thresholds, `mdadm`/`zpool`, APT security updates)
  2. Disks (SMART) & HW (`lsblk`, virtual disk detection, `smartctl`, `pstore`, `dmesg`)
  3. Systemd & Journal (`failed` units, `systemd-analyze security`, 48h journal errors)
  4. Network, FW & BruteForce (`UFW`/`nft`/`iptables` + `DOCKER-USER` bypass check, socket-to-service ownership, `sshd -T`, Fail2Ban/CrowdSec, SSH brute-force summary)
  5. Web (Nginx/Apache) & TLS (`nginx -t`, live TLS 1.0–1.3 probe, HTTP security headers & effective HTTPS response check, Certbot/SSL expiry & renewal readiness)
  6. PHP & WordPress Stack (`php.ini` hardening, PHP-FPM, WordPress checksums)
  7. Docker & Containers (`privileged`, `docker.sock`, `0.0.0.0` bindings, bench checks)
  8. Databases Exposure (MariaDB/MySQL/PostgreSQL/Redis bind address checks)
  9. Users, Cron & Kernel (`UID 0`, `sudo`, SSH keys, `lsof +L1`, OOT modules)
  10. Lynis Server Audit
  11. Integrity & Rootkits (`debsums`, `rkhunter`, `chkrootkit` — low I/O priority)
  12. CVE & Web Malware (`Trivy` if manually installed, `ClamAV` on `/var/www`)
* **Built-in secret redaction:** Automatically masks passwords, Bearer tokens, AWS/GitHub/GitLab/API keys, private key blocks, and credentials in URLs across generated `.txt` files.
* **Low I/O priority:** Heavy scans run under `nice -n 19` and `ionice -c 3` when available.
* **Machine-ranked findings & CI/Cron support:** Computes `CRITICAL > HIGH > MEDIUM > LOW` findings directly from tool output and supports `--fail-on <sev>` (returns exit code `2`).

### Quick Start (`tuxcheckpro.sh`)
```bash
sudo bash tuxcheckpro.sh
```

**Interactive menu controls:**
* `Up`/`Down` (or `j`/`k`, `w`/`s`): move cursor
* `Space`: toggle `[X]` / `[ ]`
* `A` / `N`: select all / deselect all
* `Enter`: start selected modules
* `Q`: quit

### CLI Options (`tuxcheckpro.sh`)
```text
Usage:
  sudo bash tuxcheckpro.sh [OPTIONS]

Options:
  --defaults            Run default 10 server modules without interactive menu
  --all                 Run all 12 modules (including heavy scans) without menu
  -l, --lang <en|pl>    Interface & AGENTS.md language (default: auto-detect)
  -o, --output <dir>    Parent directory for report folder (default: current dir)
  --fail-on <sev>       Exit 2 when any finding is at or above <sev>
                        (critical|high|medium|low) - useful in cron / CI
  -h, --help            Show help message
```

---

## Using the Reports with AI

Both scripts create a timestamped directory (ownership is automatically restored to `$SUDO_USER` when invoked with `sudo`):

* **`tuxcheck.sh` outputs:** `00_SUMMARY.txt`, `00_AI_CONTEXT.md`, `AGENTS.md`, and stage logs (`01_*.txt` ...).
  * For **web AI chats** (ChatGPT, Claude, Gemini): paste `00_AI_CONTEXT.md` first (use `--redact` before uploading if you want hostnames, usernames, and IPs masked).
  * For **terminal AI agents** (e.g. OpenCode): run the agent inside the report folder and ask it to analyze the audit.
* **`tuxcheckpro.sh` outputs:** `00_SUMMARY.txt` (includes script SHA-256, ranked `FINDINGS`, `COVERAGE`, and stage status `[OK]`, `[NOTE:rc]`, `[KILLED:sig]`, `[INTERRUPTED]`), `AGENTS.md`, and module logs (`01_*.txt` ...).

---

## Requirements

* Debian, Ubuntu, or Linux Mint (`apt-get` based)
* Bash `4.0+`
* `root` privileges (`sudo`) for read-only access to system logs, SMART data, firewall rules, and `/etc/shadow` / SSH configuration

---

## License

This project is licensed under the **GNU General Public License v3.0 or later** (`GPL-3.0-or-later`). See [LICENSE](LICENSE) for details.

