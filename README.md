# Mcaster1StatsMan

Collects stats from Mcaster1DNAS, Icecast2, SHOUTcast v2 and Steamcast servers into MariaDB. Successor to CastIt and scastd.

## Use

```bash
cargo build --release              # result: target/release/statsmand
statsmand init                     # create config, key and database
statsmand test dnas.example.com:9443
statsmand server add "My DNAS" https://dnas.example.com:9443
statsmand server set-admin "My DNAS" admin   # needed for listener IPs
statsmand user set dave            # login for the web page
statsmand run                      # collect and serve until Ctrl-C
statsmand stop / start / status    # from another terminal
```

Then open <https://localhost:8943>. The browser warns about the self-signed certificate.

`statsmand help` lists everything. On macOS the config is in
`~/Library/Application Support/com.Mcaster1.StatsMan/`. Back up `statsman.key` from
that folder: without it, saved admin passwords must be entered again.

## Desktop app

```bash
cargo install tauri-cli --locked          # once
cd crates/statsman-app && cargo tauri build --bundles app
open ../../target/release/bundle/macos/   # drag Mcaster1StatsMan to Applications
```

It shows the same screens without a login, the listener count in the menu bar, and alerts when
a server or upload fails. Closing the window keeps it running; quit from the menu bar icon.

If the background service is running, the app only displays what it collects. Otherwise the app
collects, sends uploads and serves the web page itself. They share one config file, and only
one of them collects at a time. The app logs to `app.log` next to the config file.

### Installers for macOS

`scripts/build-macos.sh` makes a signed and notarized PKG and DMG in `installer/`. It needs
Apple Developer ID certificates and a `notarytool` keychain profile; see the top of the script.
Both contain the app and the `statsmand` command. The PKG also puts `statsmand` in
`/usr/local/bin`. They are for Apple silicon Macs with macOS 12 or later.

## Run in the background

```bash
cargo install --path crates/statsmand   # copies it to ~/.cargo/bin; run again to update
~/.cargo/bin/statsmand service install  # starts now and at every login
~/.cargo/bin/statsmand service uninstall
```

## Remote access

The web page only answers on this computer by default. To open it up, add this to
`statsman.toml` and restart. `config/statsman.example.toml` shows every setting.

```toml
[web]
listen = "0.0.0.0:8943"
names = ["stats.example.com"]   # or set cert and key to use a real certificate
```

## Servers

Add servers with **Add server** on the Overview screen, in the web page or the desktop app, or:

```bash
statsmand server add "My Icecast" http://host:8000 --type icecast2 --admin-user admin
```

Types: `dnas` (default), `icecast2`, `shoutcast2` (admin user is `admin`), `steamcast`.

| | Stats | Listener IPs, kick | Ban | Reserve a slot |
|---|---|---|---|---|
| Mcaster1DNAS | yes | admin login | ban file | not supported by DNAS yet |
| Icecast2 | yes, more with login | admin login | ban file | no |
| SHOUTcast v2 | yes | admin login | yes | yes |
| Steamcast | yes | no | no | no |

## Bans and reserved slots

Use the **Bans** screen, the buttons in the listener list, or `statsmand rule ban 192.0.2.7`.
Ranges are written `192.0.2.0/24`.

DNAS and Icecast2 block addresses listed in a file on their own machine:

1. Set it in the server's config, for DNAS `ban-file: /path/banned_ips.txt` under `paths`.
2. Tell StatsMan: `statsmand server set-ban-file "My DNAS" myhost:/path/banned_ips.txt`
   (or Edit on the Overview screen). It is updated over SFTP, like uploads.

StatsMan only changes the lines between its own markers. Without a ban file, banned listeners
are still kicked each time they are seen, but can reconnect.

## Web pages

StatsMan can fill in a template and send it to your website on a schedule. It uses the
system's `sftp` or `scp`, so host aliases and keys from `~/.ssh/config` work. Connect to a
new host once with `ssh` first: unknown hosts are refused.

```bash
statsmand template list
statsmand template preview page.html > test.html
statsmand upload add-page "My site" myhost:/var/www/example.com/html/stats.html
statsmand upload run "My site"       # send now and see the result
statsmand upload list
```

To change a page, run `statsmand template customize page.html` and edit the copy. Templates
use Jinja syntax:

| Tag | Meaning |
|---|---|
| `{{ totals.listeners }}`, `totals.mounts`, `totals.servers_up`, `totals.servers` | totals |
| `{{ updated\|date("%H:%M") }}` | when the page was made |
| `{% for m in mounts %} ... {% endfor %}` | every live mount |
| `m.name`, `m.mount`, `m.server`, `m.description`, `m.genre` | about the mount |
| `m.title`, `m.started`, `m.songs` (each has `title`, `started`) | now playing and the last 10 songs |
| `m.listeners`, `m.peak`, `m.max_listeners`, `m.bitrate`, `m.codec`, `m.listen_url` | numbers and link |
| `servers` (`name`, `up`, `listeners`, `mounts`, `uptime`) | per server |
| `hours` (`start`, `listeners`, `percent`) | the last 24 hours |
| `{{ m.listeners\|number }}` | 12345 as 12,345 |
| `listeners`, `sessions` (`ip`, `user_agent`, `referer`, `username`, `mount`, `server`, `client_id`, `lag`, `connected`, `last_seen`, `disconnected`, `duration`) | connected now, and the newest 500 sessions |
| `idle_mounts`, `events` (`time`, `server`, `kind`, `message`) | mounts not streaming, and the log |
| `m.raw.source_ip`, `m.raw["icy2-version"]`, `s.raw.location` | every original DNAS field |
| `{{ l.duration\|duration }}` | 7500 as 2h 5m |

Templates get everything except passwords. `statsmand template preview stats.json` prints all of
it, which is the quickest way to see what is there. Security notes for later are in `SPOI.md`.

## Backups

```bash
statsmand upload add-backup nightly myhost:/home/me/backups   # or a folder on this computer
gunzip -c mcaster1_statsman-fri.sql.gz | mariadb mcaster1_statsman   # restore, replaces data
```

One file per weekday is kept. Backups contain listener IPs, so web folders are refused. Copy
`statsman.key` somewhere safe separately: backups do not include it.

## History

Individual samples are kept 14 days and 5-minute summaries 90 days (`raw_days` and
`five_minute_days` in the `settings` table). Hourly and daily summaries, songs, listener
sessions and events are never deleted. Days are UTC.

## Coming from autotools

| autotools | Rust |
|---|---|
| `configure.ac`, `Makefile.am` | `Cargo.toml` |
| `./configure && make` | `cargo build` (`--release` for optimized) |
| `make check` | `cargo test` |
| `-Wall` | `cargo clippy` |
| installing libraries with brew | `cargo add <name>` |

## Layout

- `crates/statsman-core`: polling, parsing, storage; shared by everything below
- `crates/statsman-web`: HTTPS API, login and web page (`ui/`)
- `crates/statsman-app`: desktop app (Tauri)
- `crates/statsmand`: command line, collector process and service setup
- `migrations`: database schema. Never edit an applied file; add a new one.

## Test

`cargo test` skips the end-to-end tests unless `STATSMAN_TEST_SOCKET` names the socket of a
throwaway MariaDB. They create `statsman_test_*` databases there, so do not use a real one.
