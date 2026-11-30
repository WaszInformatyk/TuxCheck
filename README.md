# TuxCheck 🛡️🐧

A **read-only** security, health, and hygiene checkup script for **home Linux desktops** (especially Linux Mint, Ubuntu, and Debian users coming from Windows) — producing clean, privacy-friendly `.log` files ready for **AI agents** (such as OpenCode) or chat LLMs.

> 🇵🇱 **Polska wersja dokumentacji:** [README.pl.md](README.pl.md)

## Why TuxCheck?

Newcomers switching from Windows often miss having an "antivirus shield" that reassures them their system is healthy and safe. Enterprise Linux security tools are usually built for production servers and overwhelm desktop users with noisy jargon.

**TuxCheck** bridges this gap:
1. Runs proven Linux diagnostic & security tools in **strictly read-only mode** (zero configuration changes).
2. Splits results into small, readable `.log` files instead of one huge dump.
3. Generates `00_SUMMARY.txt` and an **`AGENTS.md`** guide inside the report folder so an AI assistant (like **OpenCode**) explains findings calmly, filters out common false positives, and suggests practical improvements.

## Scan Modes

### 1. Basic Mode (`--basic`, ~30–60 seconds) — *Recommended for routine checkups*
- OS info, RAM/swap, disk space & inodes, pending `apt` updates, Flatpak apps, and **Timeshift** snapshot status
- Physical disk health (**SMART** via `smartctl`) and `pstore` crash traces
- Failed systemd services and recent critical kernel logs (`journalctl`)
- **UFW** firewall status, listening ports (`ss`), SSH status, and **AppArmor**
- Accounts with shell access, `sudo` groups, GUI `~/.config/autostart` entries, `cron`, `/etc/ld.so.preload`
- **Lynis** (`--quick`) warnings and hardening suggestions

### 2. Full Mode (`--full`, ~3–15 minutes) — *Deeper security verification*
Everything in Basic mode, plus:
- SUID/SGID binaries, file capabilities, immutable files, `lsof +L1`, and out-of-tree kernel modules
- **debsums** package checksum verification
- **rkhunter** and **chkrootkit** rootkit scans
- Optional **ClamAV** antivirus scan on `/home`

## Supported Systems

- **Linux Mint**
- **Ubuntu** & official flavors
- **Debian**

*(Looking for volunteers to help add Fedora/RHEL and Arch support via Pull Requests!)*

## Quick Start

> ⚠️ **Security rule:** Never pipe remote scripts directly into `sudo bash` (`curl ... | sudo bash`). Always download and inspect scripts first.

```bash
git clone https://github.com/WaszInformatyk/TuxCheck.git
cd TuxCheck
less tuxcheck.sh          # inspect the code
sudo bash tuxcheck.sh     # interactive mode (choose EN/PL & Basic/Full)
```

Non-interactive flags:
```bash
sudo bash tuxcheck.sh --basic --lang en
sudo bash tuxcheck.sh --full --lang pl
```

## Privacy by Design

TuxCheck intentionally **does not** collect `.bash_history`, `/etc/shadow` password hashes, or private SSH keys. Still, please review files and redact personal usernames or hostnames before posting logs publicly (e.g., on forums or GitHub Issues).

## Analyzing Results with AI

### Option A: OpenCode (Recommended)
```bash
cd ~/Desktop/tuxcheck_YYYY-MM-DD_HH-MM-SS
opencode
```
OpenCode automatically reads `AGENTS.md` and `00_SUMMARY.txt`. Simply ask:
> *"Analyze this audit report and tell me in simple terms if my computer is safe and what I should improve."*

### Option B: Web Chat AI (ChatGPT, Claude, Gemini, etc.)
Paste `00_SUMMARY.txt` first, then paste specific `.log` files you want explained.

## Call for Testers & Contributors 🚀

This project is actively looking for community feedback and contributions:
- **Test it** on different Linux Mint / Ubuntu / Debian versions and report bugs or false positives in **Issues**.
- **Add your language!** All UI strings live cleanly inside `load_locale_en()` / `load_locale_pl()` in `tuxcheck.sh` — translating them into German, French, Spanish, Ukrainian, etc. is super easy via Pull Request!
- **Port to other distros** (`dnf` / `pacman` / `rpm -Va`).

## License

Licensed under the **GNU General Public License v3.0 (GPL-3.0-or-later)** — see [LICENSE](LICENSE).

