# TuxCheck 🛡️🐧

A security, health, and hygiene checkup script for **home Linux desktops** (Linux Mint, Ubuntu, Debian), designed for people coming from Windows and for analysis with **AI agents** (such as OpenCode) or web LLMs.

> 🇵🇱 **Polska wersja dokumentacji:** [README.pl.md](README.pl.md)

## Why TuxCheck?

Newcomers switching from Windows often miss an "antivirus shield" that reassures them their system is healthy. Enterprise Linux tools are built for servers and overwhelm desktop users with noisy jargon.

**TuxCheck** bridges this gap:

1. Runs proven Linux diagnostic and security tools **without changing system settings**. Optional tool installation and ClamAV signature refresh happen only after explicit consent.
2. Produces compact, AI-oriented reports instead of one giant dump.
3. Generates a **single paste-ready file** — `00_AI_CONTEXT.md` — with instructions, quick facts, automatic observations, coverage, limitations, and stage digests.
4. Keeps raw evidence in separate `0X_*.raw.txt` files, so the AI only reads them when needed.

## What is new in 0.4.0

- **`00_AI_CONTEXT.md`** — one file to paste into a web chat (many agents limit uploads to 10 files).
- **Automatic observations** (`UPD-001`, `DISK-001`, `BACKUP-001`, `NET-001`, …) with severity, clearly marked as candidates, not verdicts.
- **Quick facts**, **scan coverage**, **tool versions**, and **explicit limitations** in `00_SUMMARY.txt`.
- **Noise filtering**: rkhunter/chkrootkit known false positives, `lsof +L1` memfd/Chromium noise, grouped `journalctl` errors, and classified `debsums` results.
- **Correct parsers** for current tools: NVMe/SATA SMART, Timeshift snapshots, security-update counts, `reboot-required`, `unattended-upgrades`, UFW exposure, and `aa-status` (without the invalid `--summary` flag).
- **Stable parsing**: tools run under `LC_ALL=C.UTF-8` (fallback `C`), while UI messages stay in English or Polish.
- **Privacy**: `--redact` replaces hostname, username, `/home/...` paths, and IP addresses with placeholders.
- **Automation**: `--yes` and `--no-install` for non-interactive runs (cron, CI, remote support).

## Scan Modes

### 1. Basic Mode (`--basic`, ~30–60 seconds) — recommended for routine checkups

- OS, RAM/swap, disk space and inodes, pending `apt` updates, security-update count, reboot-required state, Flatpak updates
- **Timeshift** snapshot status, last snapshot age, and other backup tools
- Physical disk health (**SMART** via `smartctl`), NVMe media errors, SATA reallocated/pending sectors, kernel I/O errors, and `pstore`
- Failed systemd units (with annotations for known harmless services) and grouped kernel/system errors
- **UFW** status and exposure analysis (public vs loopback listeners, risky ports, NFS/rpcbind, Docker, remote desktop), SSH status, and **AppArmor**
- Human accounts, `lastlog`, UID 0, empty passwords, `sudo` NOPASSWD, SSH `authorized_keys`, GUI autostart, `cron`, systemd timers, and `/etc/ld.so.preload`
- **Lynis** (`--quick`) warnings, suggestions, and hardening index

### 2. Full Mode (`--full`, ~3–15 minutes) — deeper security verification

Everything in Basic mode, plus:

- SUID/SGID files with package ownership, file capabilities, immutable files, filtered `lsof +L1`, loaded and on-disk out-of-tree kernel modules
- Kernel taint, basic sysctl hardening, CPU mitigations, Secure Boot state, and mount options
- **debsums** integrity verification, split into modified binaries vs configuration/data files
- **rkhunter** and **chkrootkit**, with OS-upgrade detection, baseline age, and known false-positive filtering
- Optional **ClamAV** antivirus scan on `/home`

## Supported Systems

- **Linux Mint**
- **Ubuntu** and official flavors
- **Debian**

*(Looking for volunteers to help add Fedora/RHEL and Arch support via Pull Requests!)*

## Quick Start

> ⚠️ **Security rule:** Never pipe remote scripts directly into `sudo bash` (`curl ... | sudo bash`). Always download and inspect scripts first.

```bash
git clone https://github.com/WaszInformatyk/TuxCheck.git
cd TuxCheck
less tuxcheck.sh          # inspect the code
sudo bash tuxcheck.sh     # interactive mode (choose EN/PL and Basic/Full)
```

## Command-line options

```text
-b, --basic           Quick preventive checkup (~30-60s)
-f, --full            Full deep security audit (~3-15m)
-l, --lang <en|pl>    Interface and report language (default: auto-detect)
-o, --output <dir>    Parent directory for the report folder
    --redact          Replace hostname, username, /home paths and IPs
-y, --yes             Assume default answers (non-interactive)
    --no-install      Never install missing packages
-h, --help            Show help
```

Examples:

```bash
sudo bash tuxcheck.sh --basic --lang en
sudo bash tuxcheck.sh --full --lang pl --redact --yes
sudo bash tuxcheck.sh --full --lang en --no-install -o ~/reports
```

## Output files

```text
00_AI_CONTEXT.md      <- paste this into an AI chat (single bundle)
00_SUMMARY.txt        <- manifest, instructions, facts, coverage
AGENTS.md             <- analysis contract for OpenCode / coding agents
01..10_*.txt          <- full evidence per stage
0X_*.raw.txt          <- raw logs (journal, rootkit scanners, ClamAV)
```

## Privacy by Design

TuxCheck intentionally **does not** collect `.bash_history`, `/etc/shadow` password hashes, or private SSH keys. Reports still contain your hostname, username, home paths, and local IP addresses.

- Use `--redact` before publishing a report or pasting it into a public chat.
- Redaction replaces the hostname with `HOST`, the username with `USER`, `/home/...` with `/home/USER`, IPv4 addresses with `IP_ADDR`, and IPv6 addresses with `IPV6_ADDR` (while keeping `0.0.0.0` and `127.0.0.1` readable).

## Analyzing Results with AI

### Option A: OpenCode (recommended)

```bash
cd ~/Desktop/tuxcheck_YYYY-MM-DD_HH-MM-SS
opencode
```

OpenCode automatically reads `AGENTS.md`. Ask:

> *"Analyze this audit report and tell me in simple terms if my computer is safe and what I should improve."*

### Option B: Web Chat AI (ChatGPT, Claude, Gemini, etc.)

1. Paste or upload **`00_AI_CONTEXT.md`** first.
2. Add a specific `0X_*.txt` file only if the AI asks for details.
3. Attach `0X_*.raw.txt` only when the AI explicitly requests raw evidence.

The report separates **facts** from **automatic observations**. The observations are candidates for verification, not a diagnosis.

## Call for Testers & Contributors 🚀

- **Test it** on different Linux Mint / Ubuntu / Debian versions and report bugs or false positives in **Issues**.
- **Add your language!** All UI strings live in `load_locale_en()` / `load_locale_pl()` in `tuxcheck.sh`.
- **Port to other distros** (`dnf` / `pacman` / `rpm -Va`).

## License

Licensed under the **GNU General Public License v3.0 (GPL-3.0-or-later)** — see [LICENSE](LICENSE).
