# Mcaster1StatsMan - Streaming Server Statistics Manager

[![License: GPL v2+](https://img.shields.io/badge/License-GPL_v2+-blue.svg)](LICENSE)
[![Version](https://img.shields.io/badge/version-0.6.0--beta-brightgreen.svg)](https://github.com/davestj/Mcaster1StatsMan/releases)
[![Last Commit](https://img.shields.io/github/last-commit/davestj/Mcaster1StatsMan)](https://github.com/davestj/Mcaster1StatsMan/commits)
[![Language: Rust](https://img.shields.io/badge/language-Rust-b7410e.svg)](https://www.rust-lang.org/)
[![Desktop: Tauri 2](https://img.shields.io/badge/desktop-Tauri_2-24C8DB.svg)](https://tauri.app/)
[![Database: MariaDB](https://img.shields.io/badge/database-MariaDB-003545.svg)](https://mariadb.org/)
[![Config: TOML](https://img.shields.io/badge/config-TOML-yellow.svg)](config/statsman.example.toml)

### Platforms
[![macOS](https://img.shields.io/badge/macOS-12%2B_Apple_Silicon-000000.svg)](#-macos-installers)
[![FreeBSD](https://img.shields.io/badge/FreeBSD-15.1_(headless)-AB2B28.svg)](#freebsd)
[![Linux](https://img.shields.io/badge/Linux-planned-lightgrey.svg)](#-roadmap)
[![Windows](https://img.shields.io/badge/Windows-planned-lightgrey.svg)](#-roadmap)

### Server Support
[![Mcaster1DNAS](https://img.shields.io/badge/server-Mcaster1DNAS-16325c.svg)](https://github.com/davestj/mcaster1dnas)
[![Icecast2](https://img.shields.io/badge/server-Icecast2-orange.svg)](https://icecast.org/)
[![SHOUTcast v2](https://img.shields.io/badge/server-SHOUTcast_v2-red.svg)](#-supported-servers)
[![Steamcast](https://img.shields.io/badge/server-Steamcast-teal.svg)](#-supported-servers)

---

## 📊 Overview

**Mcaster1StatsMan** collects statistics from your streaming servers, stores them in MariaDB, and
shows them live. Use it as a desktop app, as a background service with an HTTPS web interface, or
both. It replaces CastIt and ScastD, and is part of the Mcaster1 family.

> **Beta:** made for internal use on trusted networks. Read the open points in [SPOI.md](SPOI.md)
> before opening it to the internet.

### 🎯 Key Features

- 📡 **Multi-Server, Multi-Mount** - Watch any number of servers at once, each on its own schedule
- 🖥️ **Desktop or Daemon** - A native window with a tray icon, or a background service; they hand over to each other
- 🔒 **HTTPS Web Interface** - The same screens in any browser, with live updates; start and stop it any time
- 🔑 **Staff and Strong Logins** - Administrator and staff roles, passkeys, YubiKeys, authenticator apps and passwordless accounts
- 📈 **History and Charts** - From the last 6 hours to a year, with automatic summaries
- 🎶 **Song History** - What played on every mount, when, for how long, and to how many listeners
- 👥 **Listener Sessions** - IP address, player, referer and connection time, searchable by IP range
- 🚫 **Bans and Reserved Slots** - Ban an IP or a whole /24 range and kick connected listeners
- 🔔 **Alerts** - Notifications when a server goes down, comes back or restarts
- 🌐 **Website Templates** - Publish stats pages to your sites over SFTP or SCP
- 💾 **Scheduled Backups** - Compressed database backups, sent anywhere over SSH
- ⚡ **Lightweight** - Under 1% of one CPU core in our tests

---

## 🌳 Project Lineage

```
ScastD (oddsock, dstjohn)  →  background stats daemon for SHOUTcast
CastIt (MFC, Windows)      →  desktop stats app
    ↓
Mcaster1StatsMan           →  both in one, rewritten from scratch in Rust
```

---

## 🚀 Quick Start

### Prerequisites

- **Rust** - current stable toolchain ([rustup.rs](https://rustup.rs/), or `brew install rustup`)
- **MariaDB** - with its client tools, which backups need ([download](https://mariadb.org/download/))
- **OpenSSH** - `sftp`, `scp` and `ssh`, for uploads and ban files

### Installation

```bash
# 1. Clone the repository
git clone https://github.com/davestj/Mcaster1StatsMan.git
cd Mcaster1StatsMan

# 2. Build and install the command (to ~/.cargo/bin)
cargo install --path crates/statsmand

# 3. Create the config file, encryption key and database
statsmand init

# 4. Add a server
statsmand server add "My DNAS" https://dnas.example.com:9443 --admin-user admin

# 5. Start
statsmand run
```

Open **https://localhost:8943** and log in as **admin** with password **changeme**. StatsMan then asks
for your email and a new password; nothing else works until you set them. The browser warns about
the self-signed certificate.

### Running in the Background

```bash
statsmand service install      # start now and at every login (macOS, Linux)
statsmand service uninstall
```

### Everyday Commands

```bash
statsmand status               # collector and server state
statsmand stop                 # pause collecting
statsmand start                # resume
statsmand help                 # everything else
```

---

## 🖥️ Desktop App

```bash
cargo install tauri-cli --locked
cd crates/statsman-app
cargo tauri build --bundles app
```

- **Same screens, no login** - shown in their own window
- **Tray icon** - listener count, start/stop collecting, quit. Closing the window keeps it running
- **Works with the service** - if the background service is running, the app shows what it collects.
  Otherwise the app collects, uploads and serves the web interface itself

The app and the command share one config file. The app logs to `app.log` next to it.

---

## FreeBSD

Built and tested on FreeBSD 15.1 (amd64) as a headless daemon; the desktop app is not built there.

```sh
pkg install rust mariadb105-server mariadb105-client
cargo build --release -p statsmand
```

- MariaDB **10.5 or newer** is required (the migrations use `INET6` columns). MySQL 8 cannot run them.
- Run `statsmand` as an unprivileged user with an explicit `--config` path.

## 🍎 macOS Installers

```bash
scripts/build-macos.sh                  # signed and notarized PKG and DMG in installer/
scripts/build-macos.sh --no-notarize    # signed only
```

This needs Apple Developer ID certificates and a `notarytool` keychain profile; see the top of the
script. Both contain the app and `statsmand`. The PKG also links `statsmand` into `/usr/local/bin`.

---

## 🔑 Web Interface and Staff

The web interface has the same screens as the desktop app. Start, stop and configure it under
**Settings**, from the tray icon, or with `statsmand web start`, `stop` and `status`. Changes take
effect at once, without interrupting collecting.

### 👥 Staff

Add people on the **Staff** screen. They get a temporary password and choose their own at first login.

| Role | Can do |
|---|---|
| **Administrator** | Everything |
| **Staff** | See everything, including listener IPs, and manage bans and reserved slots |

Lost a phone or key? An administrator can use **Reset login**, also from the desktop app, or run
`statsmand user set <name>`.

### 🔐 Sign-in Methods

Everyone manages their own under their name at the top right of the web page:

- **Passkeys and security keys** - YubiKey and other FIDO2 keys, 1Password, LastPass, phones,
  Touch ID and Windows Hello
- **Passwordless** - with at least one passkey, the password can be turned off completely
- **Authenticator app** - Google Authenticator, Microsoft Authenticator and others, as a second step
  after the password

Browsers tie passkeys to a host name and, except on `localhost`, require a trusted certificate. For
use from other computers, add the host name and your own certificate in Settings. They do not work on
bare IP addresses.

---

## 📡 Supported Servers

Add servers with **Add server** on the Overview screen, or with `statsmand server add --type`.

| Server | Type | Stats | Listener IPs, kick | Ban | Reserve a slot |
|---|---|---|---|---|---|
| **Mcaster1DNAS** | `dnas` | ✅ | ✅ admin login | ✅ ban file | Needs DNAS support |
| **Icecast2** | `icecast2` | ✅ more with login | ✅ admin login | ✅ ban file | ❌ |
| **SHOUTcast v2** | `shoutcast2` | ✅ | ✅ admin login | ✅ | ✅ |
| **Steamcast** | `steamcast` | ✅ | ❌ | ❌ | ❌ |

Mcaster1DNAS is tested against live servers. The others are built from their documentation and
source code, and tested against simulated servers only. Reports from real ones are welcome.

**Disable** pauses a server and keeps its history. **Delete** removes the server and everything
collected from it for good (`statsmand server delete "My DNAS" --delete-history`).

### 🚫 Bans and Reserved Slots

Use the **Bans** screen, the buttons in the listener list, or:

```bash
statsmand rule ban 192.0.2.7 --note "stream ripper"
statsmand rule ban 192.0.2.0/24
statsmand rule reserve 198.51.100.1 --server "My SHOUTcast"
statsmand rule list
```

Mcaster1DNAS and Icecast2 block the addresses listed in a file on their own machine:

1. Set the file in the server's config. For Mcaster1DNAS: `ban-file: /path/banned_ips.txt`
2. Tell StatsMan where it is, with **Edit** on the Overview screen or:

```bash
statsmand server set-ban-file "My DNAS" myhost:/path/banned_ips.txt
```

StatsMan updates it over SFTP and only changes the lines between its own markers. Without a ban
file, banned listeners are kicked each time they are seen, but can reconnect.

---

## 🌐 Website Templates

StatsMan fills in a template and sends it to your website on a schedule. It uses the system's
`sftp` or `scp`, so keys and host aliases from `~/.ssh/config` work and no passwords are stored.
Connect to a new host once with `ssh` first; unknown hosts are refused.

Add pages and backups on the **Uploads** screen, or:

```bash
statsmand template list
statsmand template preview page.html > test.html
statsmand upload add-page "My site" myhost:/var/www/example.com/html/stats.html
statsmand upload run "My site"          # send now and see the result
```

| Template | Contents |
|---|---|
| `page.html` | Stats page with chart, stations, songs and connected listeners |
| `full.html` | Every field, session and event |
| `widget.html` | Small now-playing box for an iframe |
| `snippet.html` | Bare table to include in your own page, for example from PHP |
| `stats.json` | Everything, for your own scripts |

> `page.html`, `full.html` and `stats.json` contain listener IP addresses.

### 🏷️ Template Tags

Run `statsmand template customize page.html` and edit the copy. Templates use Jinja syntax.

| Tag | Meaning |
|---|---|
| `{{ totals.listeners }}`, `totals.mounts`, `totals.servers_up`, `totals.servers` | Totals |
| `{{ updated\|date("%H:%M") }}` | When the page was made |
| `{% for m in mounts %} ... {% endfor %}` | Every live mount |
| `m.name`, `m.mount`, `m.server`, `m.description`, `m.genre`, `m.public` | About the mount |
| `m.title`, `m.started`, `m.songs` (each has `title`, `started`) | Now playing and the last 10 songs |
| `m.listeners`, `m.peak`, `m.max_listeners`, `m.bitrate`, `m.codec`, `m.listen_url` | Numbers and link |
| `servers` (`name`, `up`, `listeners`, `mounts`, `uptime`) | Per server |
| `hours` (`start`, `listeners`, `percent`) | The last 24 hours |
| `listeners`, `sessions` (`ip`, `user_agent`, `referer`, `mount`, `connected`, `duration`, ...) | Connected now, and the newest 500 sessions |
| `idle_mounts`, `events` | Mounts not streaming, and the log |
| `m.raw.source_ip`, `m.raw["icy2-version"]`, `s.raw.location` | Any original server field |
| `{{ m.listeners\|number }}`, `{{ l.duration\|duration }}` | `12,345` and `2h 5m` |

`statsmand template preview stats.json` prints everything a template can use.

---

## 💾 Backups and History

```bash
statsmand upload add-backup nightly myhost:/home/me/backups
gunzip -c mcaster1_statsman-fri.sql.gz | mariadb mcaster1_statsman     # restore; replaces data
```

One file per weekday is kept. Backups contain listener IPs, so web folders are refused. Store
`statsman.key` separately: without it, saved admin passwords must be entered again.

| Data | Kept for |
|---|---|
| Individual samples | 14 days (`raw_days` in the `settings` table) |
| 5-minute summaries | 90 days (`five_minute_days`) |
| Hourly and daily summaries, songs, listener sessions, events | Forever |

---

## ⚙️ Configuration

Open **Settings** in the app or web page to change the web interface, database connection, history
limits, SSH config and web logins. Settings are checked before they are saved, and some need a
restart, which the dialog offers.

The config file only holds the database connection and web address, and can also be edited by hand.
Servers and everything else are stored in MariaDB. On macOS it is in `~/Library/Application Support/com.Mcaster1.StatsMan/`.

```toml
[database]
host = "localhost"
port = 3306
user = "statsman"
password = "change-me"
name = "mcaster1_statsman"

[web]
listen = "127.0.0.1:8943"          # this computer only; "0.0.0.0:8943" allows remote access
names = ["stats.example.com"]      # extra names for the self-signed certificate
# cert = "/path/fullchain.pem"     # or use your own certificate; set both
# key = "/path/privkey.pem"
```

All settings: [config/statsman.example.toml](config/statsman.example.toml)

---

## 🛠️ Development

### Project Layout

| Folder | Contents |
|---|---|
| `crates/statsman-core` | Polling, parsing, storage, bans, templates, uploads |
| `crates/statsman-web` | HTTPS API, login and web page (`ui/`), with its icons as SVG files in `ui/icons/` |
| `crates/statsmand` | Command line, daemon and service setup |
| `crates/statsman-app` | Desktop app (Tauri) |
| `migrations` | Database schema. Never edit an applied file; add a new one |

### Coming from Autotools

| Autotools | Rust |
|---|---|
| `configure.ac`, `Makefile.am` | `Cargo.toml` |
| `./configure && make` | `cargo build` (`--release` for optimized) |
| `make check` | `cargo test` |
| `-Wall` | `cargo clippy` |

### Tests

```bash
cargo test
STATSMAN_TEST_SOCKET=/path/to/throwaway.sock cargo test     # includes end-to-end tests
```

End-to-end tests create `statsman_test_*` databases, so use a throwaway MariaDB without a root
password. They also start a private SSH server on this computer.

### Versions

Every build with changes gets a new version:

```bash
scripts/version-bump.sh minor     # new features; use patch for fixes
```

### Contributing

1. Fork the repository and create a feature branch
2. Run `cargo fmt`, `cargo clippy --all-targets` and `cargo test`
3. Open a pull request

---

## 🔒 Security

- **Audited** - [SPOI.md](SPOI.md) has the results of the SAST and DAST audit, what was fixed, and what is open
- **Sensitive changes** ask for your password, code or passkey again after 10 minutes
- **Uploads** can only write web files, and never hidden files or folders
- **Listener IPs** are deleted after a year; change it in Settings
- **Backups are encrypted** with your passphrase, in the [age](https://age-encryption.org) format. To restore: `statsmand backup open FILE | mariadb DATABASE`
- **Never commit** `statsman.toml`, `statsman.key`, certificates or database dumps. `.gitignore`
  covers them
- **Use a dedicated MariaDB account** rather than root outside development

---

## 📜 License

Mcaster1StatsMan is licensed under the **GNU General Public License**, version 2 or (at your option)
any later version - see [LICENSE](LICENSE). It comes with no warranty.

**Copyright (C) 2026 David St John / MediaCast1**

---

## 🙏 Acknowledgments

- **oddsock** - co-author of the original ScastD
- **[Tauri](https://tauri.app/)**, **[Tokio](https://tokio.rs/)**, **[Axum](https://github.com/tokio-rs/axum)**,
  **[SQLx](https://github.com/launchbadge/sqlx)** and **[MiniJinja](https://github.com/mitsuhiko/minijinja)** -
  the Rust projects this is built on

---

## 🔗 Links

- **Website:** [https://mcaster1.com](https://mcaster1.com)
- **GitHub:** [https://github.com/davestj/Mcaster1StatsMan](https://github.com/davestj/Mcaster1StatsMan)
- **Issues:** [https://github.com/davestj/Mcaster1StatsMan/issues](https://github.com/davestj/Mcaster1StatsMan/issues)
- **Mcaster1DNAS:** [https://github.com/davestj/mcaster1dnas](https://github.com/davestj/mcaster1dnas)

---

## 📧 Contact

- **Maintainer:** Saint John (David St John)
- **Website:** [https://mcaster1.com](https://mcaster1.com)

---

## 🌟 Roadmap

### Current Version (0.6.0-beta)
✅ Mcaster1DNAS, Icecast2, SHOUTcast v2 and Steamcast stats  
✅ MariaDB storage with automatic summaries and cleanup  
✅ HTTPS web interface with live updates, start and stop  
✅ Staff roles, passkeys, security keys, authenticator apps, passwordless login  
✅ Desktop app with tray icon and alerts  
✅ Mcaster1 look with light and dark mode, and an icon for each server type  
✅ Settings dialog, and adding, editing and deleting servers  
✅ Background service on macOS  
✅ Listener sessions, IP bans and kicks  
✅ Website templates and backups over SFTP and SCP  
✅ Signed macOS PKG and DMG build  
✅ SAST and DAST security audit  

### Upcoming
- [ ] **Linux installer** - and testing of the systemd service
- [ ] **Windows installer** - and running as a Windows service
- [ ] **Reserved slots on Mcaster1DNAS** - needs a server change

---

<div align="center">

**Made with ❤️ by the MediaCast1 Team**

**GNU GPL v2+ Licensed** | **Free and Open Source Forever**

[⬆ Back to Top](#mcaster1statsman---streaming-server-statistics-manager)

</div>
