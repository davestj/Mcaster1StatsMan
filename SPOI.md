# Security points of interest (SPOI)

Known items to review in the SAST/DAST audit before StatsMan leaves beta. Nothing here is a
task until then. Add new ones as they come up.

| # | Item | Where |
|---|---|---|
| 1 | Listener IPs, user agents and user names are stored unencrypted and kept forever | `listener_sessions` table |
| 2 | Development uses the MariaDB root account with no password | `statsman.toml` |
| 3 | Pages and JSON made from templates include listener IPs; anyone who can open the uploaded file sees them | `crates/statsman-core/templates/` |
| 4 | Backups are compressed but not encrypted, and include listener IPs and web password hashes | `backup.rs` |
| 5 | The key that decrypts DNAS admin passwords is a plain file next to the config (owner-only) | `statsman.key` |
| 6 | The web interface uses a self-signed certificate unless one is configured | `tls.rs` |
| 7 | The desktop app has no login: whoever uses this computer account has full access | `crates/statsman-app/` |
| 8 | Admin logins can be used with plain `http://` servers; there is only a warning | `statsmand server` |
| 9 | Web sessions last 24 hours, with no roles: every web user can change everything | `auth.rs` |
| 10 | Custom templates are trusted: an uploaded page can contain any script | `report.rs` |
| 11 | The SHOUTcast v2 password is sent in the request address (`pass=`), its documented method, so it can end up in that server's logs | `dnas.rs` |
| 12 | Every web user can add servers, uploads and ban file paths, which StatsMan writes to with your ssh keys | `api.rs`, `settings.rs` |
| 13 | Every web user can change all settings, including remote access and other web logins | `settings.rs` |
