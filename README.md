# Mcaster1StatsMan

Collects stats from Mcaster1DNAS servers into MariaDB. Successor to CastIt and scastd.

## Use

```bash
cargo build --release              # result: target/release/statsmand
statsmand init                     # create config, key and database
statsmand test dnas.example.com:9443
statsmand server add "My DNAS" https://dnas.example.com:9443
statsmand server set-admin "My DNAS" admin   # needed for listener IPs
statsmand run                      # collect until Ctrl-C
statsmand stop / start / status    # from another terminal
```

`statsmand help` lists everything. On macOS the config is in
`~/Library/Application Support/com.Mcaster1.StatsMan/`. Back up `statsman.key` from
that folder: without it, saved admin passwords must be entered again.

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
- `crates/statsmand`: command line and collector process
- `migrations`: database schema. Never edit an applied file; add a new one.

## Test

`cargo test` skips the end-to-end tests unless `STATSMAN_TEST_SOCKET` names the socket of a
throwaway MariaDB. They create `statsman_test_*` databases there, so do not use a real one.
