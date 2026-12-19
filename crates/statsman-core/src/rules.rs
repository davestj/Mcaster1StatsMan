//! Bans and reserved slots: keeps servers in line with the stored rules and
//! kicks listeners who are banned.

use crate::crypto::Vault;
use crate::db::{self, Server, ServerType};
use crate::dnas::Client;
use crate::publish::Publisher;
use anyhow::{Context, Result, bail, ensure};
use chrono::{DateTime, Utc};
use sqlx::{FromRow, MySqlPool};
use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};
use tracing::{info, warn};

const CHECK: Duration = Duration::from_secs(5);
const RETRY: Duration = Duration::from_secs(60);
const BEGIN: &str = "# StatsMan begin: do not edit between these lines";
const END: &str = "# StatsMan end";

#[derive(Debug, Clone, FromRow)]
pub struct Rule {
    pub id: u32,
    pub kind: String,
    pub address: String,
    pub server_id: Option<u32>,
    pub note: String,
    pub created_at: DateTime<Utc>,
}

/// One address, or a.b.c.0/24: the largest range every server type can ban.
pub fn normalize_address(text: &str) -> Result<String> {
    let text = text.trim();
    let wrong = || format!("{text:?} is not an IP address or a range like 192.0.2.0/24");
    if let Some((address, bits)) = text.split_once('/') {
        let address: Ipv4Addr = address.parse().with_context(wrong)?;
        let [a, b, c, _] = address.octets();
        return match bits {
            "32" => Ok(address.to_string()),
            "24" => Ok(format!("{a}.{b}.{c}.0/24")),
            _ => bail!("only /24 ranges are possible; add several for a larger range"),
        };
    }
    let address: IpAddr = text.parse().with_context(wrong)?;
    ensure!(!address.is_unspecified(), wrong());
    Ok(address.to_canonical().to_string())
}

fn matches(address: &str, ip: Ipv6Addr) -> bool {
    let ip = IpAddr::V6(ip).to_canonical();
    match (address.strip_suffix(".0/24"), ip) {
        (Some(start), IpAddr::V4(v4)) => {
            v4.to_string().rsplit_once('.').is_some_and(|(s, _)| s == start)
        }
        (Some(_), _) => false,
        (None, _) => address.parse() == Ok(ip),
    }
}

/// Replaces our part of a ban file and leaves everything else as it is.
fn merge(existing: &str, bans: &BTreeSet<String>, server_type: ServerType) -> String {
    let mut lines = Vec::new();
    let mut ours = false;
    for line in existing.lines() {
        match line.trim() {
            BEGIN => ours = true,
            END => ours = false,
            _ if !ours => lines.push(line.to_string()),
            _ => {}
        }
    }
    if !bans.is_empty() {
        lines.push(BEGIN.into());
        for ban in bans {
            match ban.strip_suffix(".0/24") {
                // Icecast2 has no wildcards, so list every address.
                Some(start) if server_type == ServerType::Icecast2 => {
                    lines.extend((0..256).map(|n| format!("{start}.{n}")));
                }
                Some(start) => lines.push(format!("{start}.*")),
                None => lines.push(ban.clone()),
            }
        }
        lines.push(END.into());
    }
    lines.iter().map(|l| format!("{l}\n")).collect()
}

/// Why a rule can't (fully) work on a server, if so.
pub fn limitation(server: &Server, kind: &str) -> Option<&'static str> {
    match (server.server_type, kind) {
        (ServerType::Steamcast, _) => Some("Steamcast has no remote bans or reserved slots"),
        (_, _) if server.admin_user.is_none() => Some("needs the admin login"),
        (ServerType::Shoutcast2, _) => None,
        (_, "reserve") => Some("this server software cannot reserve slots yet"),
        (_, _) if server.ban_file.is_none() => {
            Some("no ban file set: listeners are kicked when seen, but can reconnect")
        }
        _ => None,
    }
}

pub async fn list(db: &MySqlPool) -> sqlx::Result<Vec<Rule>> {
    sqlx::query_as(
        "SELECT id, kind, address, server_id, note, created_at FROM ip_rules ORDER BY id DESC",
    )
    .fetch_all(db)
    .await
}

pub async fn add(
    db: &MySqlPool,
    kind: &str,
    address: &str,
    server_id: Option<u32>,
    note: &str,
) -> Result<u32> {
    ensure!(matches!(kind, "ban" | "reserve"), "unknown rule type");
    let address = normalize_address(address)?;
    ensure!(kind == "ban" || !address.contains('/'), "reserve single addresses, not ranges");
    // Also catches banning and reserving the same address on one server.
    let same = list(db).await?.into_iter().find(|r| {
        r.address == address
            && (r.server_id == server_id || r.server_id.is_none() || server_id.is_none())
    });
    if let Some(rule) = same {
        bail!("there already is a {} rule for {address}", rule.kind);
    }
    let note: String = note.trim().chars().take(255).collect();
    let done =
        sqlx::query("INSERT INTO ip_rules (kind, address, server_id, note) VALUES (?, ?, ?, ?)")
            .bind(kind)
            .bind(address)
            .bind(server_id)
            .bind(note)
            .execute(db)
            .await?;
    Ok(done.last_insert_id() as u32)
}

pub async fn remove(db: &MySqlPool, id: u32) -> Result<()> {
    let done = sqlx::query("DELETE FROM ip_rules WHERE id = ?").bind(id).execute(db).await?;
    ensure!(done.rows_affected() == 1, "no rule number {id}");
    Ok(())
}

pub struct Enforcer {
    pub db: MySqlPool,
    pub vault: Vault,
    pub client: Client,
    pub publisher: Publisher,
    /// When each session was last kicked, and when each server last failed.
    kicked: HashMap<u64, Instant>,
    failed: HashMap<u32, Instant>,
}

impl Enforcer {
    pub fn new(db: MySqlPool, vault: Vault, client: Client, publisher: Publisher) -> Self {
        Self { db, vault, client, publisher, kicked: HashMap::new(), failed: HashMap::new() }
    }

    pub async fn run(mut self, shutdown: impl Future<Output = ()>) -> Result<()> {
        let work = async {
            loop {
                tokio::time::sleep(CHECK).await;
                if let Err(e) = self.check().await {
                    tracing::debug!("cannot check bans, will retry: {e:#}");
                }
            }
        };
        tokio::select! {
            () = work => {}
            () = shutdown => {}
        }
        Ok(())
    }

    pub async fn check(&mut self) -> Result<()> {
        let rules = list(&self.db).await?;
        self.kicked.retain(|_, at| at.elapsed() < RETRY);
        for server in db::enabled_servers(&self.db).await? {
            let wanted = |kind: &str| -> BTreeSet<String> {
                rules
                    .iter()
                    .filter(|r| r.kind == kind && r.server_id.is_none_or(|id| id == server.id))
                    .map(|r| r.address.clone())
                    .collect()
            };
            let bans = wanted("ban");
            if self.failed.get(&server.id).is_none_or(|at| at.elapsed() >= RETRY) {
                let mut result = Ok(());
                for (kind, wanted) in [("ban", &bans), ("reserve", &wanted("reserve"))] {
                    if result.is_ok() && limitation(&server, kind).is_none() {
                        result = self.apply(&server, kind, wanted).await;
                    }
                }
                self.report(&server, result).await?;
            }
            if !bans.is_empty() {
                self.kick_banned(&server, &bans).await?;
            }
        }
        Ok(())
    }

    fn login(&self, server: &Server) -> Result<(String, String)> {
        server.login(&self.vault)?.context("needs the admin login")
    }

    /// Tells the server what changed since last time.
    async fn apply(&self, server: &Server, kind: &str, wanted: &BTreeSet<String>) -> Result<()> {
        let applied: Vec<String> = sqlx::query_scalar(
            "SELECT address FROM ip_rules_applied WHERE server_id = ? AND kind = ?",
        )
        .bind(server.id)
        .bind(kind)
        .fetch_all(&self.db)
        .await?;
        let applied: BTreeSet<String> = applied.into_iter().collect();
        if *wanted == applied {
            return Ok(());
        }
        let shoutcast = server.server_type == ServerType::Shoutcast2;
        if !shoutcast {
            let target = server.ban_file.as_deref().context("no ban file set")?;
            crate::publish::check_ban_file(target)?;
            let existing = self.publisher.fetch_text(target).await?;
            let text = merge(&existing.unwrap_or_default(), wanted, server.server_type);
            self.publisher.send_text(target, &text).await?;
        }
        let changes = wanted.difference(&applied).map(|a| (a, true));
        for (address, add) in changes.chain(applied.difference(wanted).map(|a| (a, false))) {
            if shoutcast {
                self.tell_shoutcast(server, kind, address, add).await?;
            }
            sqlx::query(if add {
                "INSERT INTO ip_rules_applied (server_id, kind, address) VALUES (?, ?, ?)"
            } else {
                "DELETE FROM ip_rules_applied WHERE server_id = ? AND kind = ? AND address = ?"
            })
            .bind(server.id)
            .bind(kind)
            .bind(address)
            .execute(&self.db)
            .await?;
        }
        info!(server = server.name, "{kind} list updated, {} entries", wanted.len());
        Ok(())
    }

    async fn tell_shoutcast(
        &self,
        server: &Server,
        kind: &str,
        address: &str,
        add: bool,
    ) -> Result<()> {
        let login = self.login(server)?;
        let mounts: Vec<String> =
            sqlx::query_scalar("SELECT mount FROM mounts WHERE server_id = ?")
                .bind(server.id)
                .fetch_all(&self.db)
                .await?;
        ensure!(!mounts.is_empty(), "no streams seen yet");
        let (ip, mask) = match address.strip_suffix("/24") {
            Some(ip) => (ip, "0"),
            None => (address, "255"),
        };
        // Lists can be kept per stream, so tell each one.
        for mount in &mounts {
            let parameters: &[(&str, &str)] = match (kind, add) {
                ("ban", true) => &[("mode", "bandst"), ("bandst", ip), ("banmsk", mask)],
                ("ban", false) => &[("mode", "unbandst"), ("bandst", ip), ("banmsk", mask)],
                (_, true) => &[("mode", "ripdst"), ("ripdst", ip)],
                (_, false) => &[("mode", "unripdst"), ("ripdst", ip)],
            };
            self.client.shoutcast_command(&server.base_url, mount, &login, parameters).await?;
        }
        Ok(())
    }

    async fn report(&mut self, server: &Server, result: Result<()>) -> Result<()> {
        let error = result.err().map(|e| format!("{e:#}").chars().take(500).collect::<String>());
        match &error {
            Some(_) => self.failed.insert(server.id, Instant::now()),
            None => self.failed.remove(&server.id),
        };
        let changed = sqlx::query(
            "UPDATE servers SET rules_error = ? WHERE id = ? AND NOT (rules_error <=> ?)",
        )
        .bind(&error)
        .bind(server.id)
        .bind(&error)
        .execute(&self.db)
        .await?;
        if let (Some(error), 1..) = (error, changed.rows_affected()) {
            warn!(server = server.name, "cannot update bans: {error}");
            self.event(server.id, "ban_error", &error).await?;
        }
        Ok(())
    }

    async fn kick_banned(&mut self, server: &Server, bans: &BTreeSet<String>) -> Result<()> {
        if server.server_type == ServerType::Steamcast {
            return Ok(());
        }
        let online: Vec<(u64, u64, String, String)> = sqlx::query_as(
            "SELECT l.id, l.client_id, CAST(l.ip AS CHAR), m.mount
             FROM listener_sessions l JOIN mounts m ON m.id = l.mount_id
             WHERE m.server_id = ? AND l.disconnected_at IS NULL
               AND l.last_seen > UTC_TIMESTAMP() - INTERVAL ? SECOND",
        )
        .bind(server.id)
        .bind(2 * server.poll_interval_s + 30)
        .fetch_all(&self.db)
        .await?;
        for (session, client_id, ip, mount) in online {
            let Ok(address) = ip.parse::<Ipv6Addr>() else { continue };
            if self.kicked.contains_key(&session) || !bans.iter().any(|b| matches(b, address)) {
                continue;
            }
            self.kicked.insert(session, Instant::now());
            let ip = crate::report::plain_ip(ip);
            let login = self.login(server)?;
            let kick = self.client.kick(server, &mount, client_id, &login).await;
            match kick {
                Ok(()) => self.event(server.id, "kicked", &format!("{ip} from {mount}")).await?,
                Err(e) => warn!(server = server.name, "cannot kick {ip}: {e:#}"),
            }
        }
        Ok(())
    }

    async fn event(&self, server_id: u32, kind: &str, message: &str) -> sqlx::Result<()> {
        sqlx::query(
            "INSERT INTO events (server_id, ts, kind, message) VALUES (?, UTC_TIMESTAMP(3), ?, ?)",
        )
        .bind(server_id)
        .bind(kind)
        .bind(message)
        .execute(&self.db)
        .await
        .map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses() {
        let ok = |s| normalize_address(s).unwrap();
        assert_eq!(ok(" 192.0.2.7 "), "192.0.2.7");
        assert_eq!(ok("192.0.2.7/24"), "192.0.2.0/24");
        assert_eq!(ok("::ffff:192.0.2.7"), "192.0.2.7");
        assert_eq!(ok("2001:DB8::1"), "2001:db8::1");
        for bad in ["", "x", "192.0.2.0/16", "0.0.0.0", "::", "1.2.3.4\n5.6.7.8", "::1/24", "*"] {
            assert!(normalize_address(bad).is_err(), "{bad}");
        }
        let ip = |s: &str| s.parse::<Ipv6Addr>().unwrap();
        assert!(matches("192.0.2.0/24", ip("::ffff:192.0.2.255")));
        assert!(!matches("192.0.2.0/24", ip("::ffff:192.0.20.1")));
        assert!(matches("192.0.2.7", ip("::ffff:192.0.2.7")));
        assert!(matches("2001:db8::1", ip("2001:db8::1")));
        assert!(!matches("192.0.2.0/24", ip("2001:db8::1")));
    }

    #[test]
    fn ban_file_keeps_other_entries() {
        let bans: BTreeSet<String> = ["192.0.2.0/24", "198.51.100.1"].map(String::from).into();
        let first = merge("# mine\n10.0.0.1\n", &bans, ServerType::Dnas);
        assert_eq!(first, format!("# mine\n10.0.0.1\n{BEGIN}\n192.0.2.*\n198.51.100.1\n{END}\n"));
        assert_eq!(merge(&first, &bans, ServerType::Dnas), first, "repeating changes nothing");
        assert_eq!(merge(&first, &BTreeSet::new(), ServerType::Dnas), "# mine\n10.0.0.1\n");
        let icecast = merge("", &bans, ServerType::Icecast2);
        assert_eq!(icecast.lines().count(), 256 + 1 + 2);
        assert!(icecast.contains("\n192.0.2.255\n") && !icecast.contains('*'));
    }
}
