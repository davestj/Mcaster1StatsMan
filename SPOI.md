# Security points of interest (SPOI)

Result of the SAST and DAST audit of 2026-12-18, and what is still open. Found something new?
Please open an issue, without details if it could be abused.

## How it was tested

| Kind | With | Result |
|---|---|---|
| Code (SAST) | Semgrep: Rust, JavaScript, OWASP Top 10, secrets and audit rules; Clippy; manual review | Findings below |
| Secrets | Gitleaks, all commits and files | None |
| Libraries | OSV-Scanner with the RustSec database | No known vulnerabilities; 4 libraries marked unmaintained |
| TLS | testssl.sh | Only TLS 1.2 and 1.3; none of the tested attacks work |
| Running server (DAST) | Nuclei, Nmap and own attack scripts, against a private copy | Findings below |
| Hostile streaming server | Own script: nested, huge, misleading and malformed answers | Findings below |

Tried without success: getting in without a login, staff using administrator functions, SQL
injection, cross-site requests, guessing passwords from spoofed addresses, XML entities, reusing a
session after logout, replaying an authenticator code, and a security key without its PIN or touch.

## Fixed in 0.5.0

| Severity | Finding | Fix |
|---|---|---|
| High | About 240 unfinished connections stopped the web interface and collecting, without a login | Limits per address and in total, time limits for requests |
| High | Administrators could overwrite any file of the account StatsMan runs under, through uploads and ban files | Only web files and ban files, never hidden ones; checked again when sending |
| Medium | A hostile streaming server could fill memory and the database with invented mounts | Limits on size, mounts and listeners |
| Medium | Settings, staff and sign-in methods could be changed from an unlocked browser or with a stolen cookie | These need a password, code or passkey from the last 10 minutes |
| Medium | A hand-edited settings file could offer the default login to the network | Only this computer can connect until the default password is changed |
| Medium | Connections to a database on another computer could be unencrypted | TLS is required |
| Low | Passkey login told strangers whether a user has a passkey | Everyone gets the same kind of answer |
| Low | Song titles could contain terminal control codes | Removed |
| Low | The size limit for requests did not apply to the API | Applies to everything |
| Low | Login limits counted each IPv6 address separately | Counted per network |
| Low | Backups were readable by others for a moment while being sent | Private from the start |
| Low | Desktop app: pages from outside could have been loaded into its windows, and no content rules applied | Outside links open in the browser; same rules as on the web |
| Low | Nothing pointed out an unencrypted admin password for `http://` servers in the web form | Warning shown |

Every fix has an automated test, except the desktop window rules, the database TLS rule and the
warning.

Left out on purpose: HSTS, which scanners suggest. It would apply to every port of the host name,
including `localhost`, and could lock people out of other sites there. `X-Frame-Options` is covered
by the stricter `frame-ancestors` rule.

## Open

Accepted for now, or waiting for a decision.

| # | Item | Where |
|---|---|---|
| 1 | Listener IPs, user agents and user names are stored unencrypted, for 365 days unless changed in Settings | `listener_sessions` table |
| 2 | The default settings use the MariaDB root account without a password, which suits development only | `config.rs` |
| 3 | Pages and JSON made from templates include listener IPs; anyone who can open the uploaded file sees them | `crates/statsman-core/templates/` |
| 4 | Backups are encrypted since 0.6.0 (age format, passphrase), but only as strong as the passphrase; its copy for automatic backups is sealed with the key file | `backup.rs` |
| 5 | The key that decrypts DNAS admin passwords is a plain file next to the config (owner-only) | `statsman.key` |
| 6 | The web interface uses a self-signed certificate unless one is configured | `tls.rs` |
| 7 | The desktop app and `statsmand` need no login: whoever uses this computer account has full access and can reset web logins | by design |
| 8 | Custom templates are trusted: an uploaded page can contain any script | `report.rs` |
| 9 | The SHOUTcast v2 password is sent in the request address (`pass=`), its documented method, so it can end up in that server's logs | `dnas.rs` |
| 10 | Administrators can make StatsMan write web files with your ssh keys, and contact any address it can reach | by design |
| 11 | Email addresses are checked for form only; nothing is sent to confirm them | `staff.rs` |
| 12 | `chrono`, and on Linux `zvariant` and `zbus_names`, are no longer maintained; no known vulnerabilities | `Cargo.lock` |
| 13 | Database TLS is required for other computers, but the certificate is not checked | `db.rs` |
