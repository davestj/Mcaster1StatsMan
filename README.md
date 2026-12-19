# Mcaster1StatsMan

Collects stats from Mcaster1DNAS servers into MariaDB. Successor to CastIt and scastd.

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

- `crates/statsman-core`: polling, parsing, storage; shared with the future desktop app
- `crates/statsman-web`: HTTPS API, login and web page (`ui/`)
- `crates/statsmand`: command line, collector process and service setup
- `migrations`: database schema. Never edit an applied file; add a new one.

## Test

`cargo test` skips the end-to-end tests unless `STATSMAN_TEST_SOCKET` names the socket of a
throwaway MariaDB. They create `statsman_test_*` databases there, so do not use a real one.
