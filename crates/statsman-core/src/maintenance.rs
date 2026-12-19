//! Summarizes samples into 5-minute, hourly and daily rows, then deletes
//! detail that is old enough. Safe to interrupt and to run again.

use crate::db::setting;
use anyhow::Result;
use chrono::{DateTime, Utc};
use sqlx::{AssertSqlSafe, MySqlPool};

/// How long detail is kept unless changed in the settings.
pub const RAW_DAYS: i64 = 14;
pub const FIVE_MINUTE_DAYS: i64 = 90;
pub const LISTENER_DAYS: i64 = 365;

pub const LEVELS: [i64; 3] = [300, 3600, 86400];

/// Wait this long after a bucket ends, so polls still being saved get counted.
/// Must exceed the longest possible poll (see collector::AUDIENCE_TIMEOUT).
const GRACE_S: i64 = 120;

const FROM_RAW: [&str; 2] = [
    "INSERT INTO mount_rollups
       (mount_id, bucket_s, start, samples, listeners_sum, listeners_max, listener_conns,
        bytes_read, bytes_sent)
     SELECT mount_id, ?, FROM_UNIXTIME(FLOOR(UNIX_TIMESTAMP(ts) / ?) * ?) AS b, COUNT(listeners),
        COALESCE(SUM(listeners), 0), MAX(listeners), SUM(listener_conns_delta),
        SUM(bytes_read_delta), SUM(bytes_sent_delta)
     FROM mount_samples WHERE ts >= FROM_UNIXTIME(?) AND ts < FROM_UNIXTIME(?)
     GROUP BY mount_id, b",
    "INSERT INTO server_rollups
       (server_id, bucket_s, start, polls, polls_up, samples, listeners_sum, listeners_max,
        listener_conns, bytes_read, bytes_sent)
     SELECT server_id, ?, FROM_UNIXTIME(FLOOR(UNIX_TIMESTAMP(ts) / ?) * ?) AS b, COUNT(*),
        SUM(up), COUNT(listeners), COALESCE(SUM(listeners), 0), MAX(listeners),
        SUM(listener_conns_delta), SUM(kbytes_read_delta) * 1024, SUM(kbytes_sent_delta) * 1024
     FROM server_samples WHERE ts >= FROM_UNIXTIME(?) AND ts < FROM_UNIXTIME(?)
     GROUP BY server_id, b",
];

const FROM_FINER: [&str; 2] = [
    "INSERT INTO mount_rollups
       (mount_id, bucket_s, start, samples, listeners_sum, listeners_max, listener_conns,
        bytes_read, bytes_sent)
     SELECT mount_id, ?, FROM_UNIXTIME(FLOOR(UNIX_TIMESTAMP(start) / ?) * ?) AS b, SUM(samples),
        SUM(listeners_sum), MAX(listeners_max), SUM(listener_conns), SUM(bytes_read),
        SUM(bytes_sent)
     FROM mount_rollups WHERE start >= FROM_UNIXTIME(?) AND start < FROM_UNIXTIME(?)
       AND bucket_s = ?
     GROUP BY mount_id, b",
    "INSERT INTO server_rollups
       (server_id, bucket_s, start, polls, polls_up, samples, listeners_sum, listeners_max,
        listener_conns, bytes_read, bytes_sent)
     SELECT server_id, ?, FROM_UNIXTIME(FLOOR(UNIX_TIMESTAMP(start) / ?) * ?) AS b, SUM(polls),
        SUM(polls_up), SUM(samples), SUM(listeners_sum), MAX(listeners_max),
        SUM(listener_conns), SUM(bytes_read), SUM(bytes_sent)
     FROM server_rollups WHERE start >= FROM_UNIXTIME(?) AND start < FROM_UNIXTIME(?)
       AND bucket_s = ?
     GROUP BY server_id, b",
];

pub async fn run(db: &MySqlPool, now: DateTime<Utc>) -> Result<()> {
    let now = now.timestamp();
    forget_listeners(db, now).await?;
    let mut finer: Option<i64> = None;
    let mut done_until = now - GRACE_S;
    for size in LEVELS {
        match rollup(db, size, finer, done_until).await? {
            Some(until) => done_until = until,
            None => return Ok(()), // no samples yet
        }
        if size == LEVELS[0] {
            // Only detail that has been summarized may go.
            let raw_days = setting(db, "raw_days").await?.unwrap_or(RAW_DAYS).max(1);
            let before = (now - raw_days * 86400).min(done_until);
            prune(db, "mount_samples WHERE ts < FROM_UNIXTIME(?)", before).await?;
            prune(db, "server_samples WHERE ts < FROM_UNIXTIME(?)", before).await?;
        }
        if size == LEVELS[1] {
            let days = setting(db, "five_minute_days").await?.unwrap_or(FIVE_MINUTE_DAYS).max(1);
            let before = (now - days * 86400).min(done_until);
            for table in ["mount_rollups", "server_rollups"] {
                let what = format!("{table} WHERE bucket_s = 300 AND start < FROM_UNIXTIME(?)");
                prune(db, &what, before).await?;
            }
        }
        finer = Some(size);
    }
    prune(db, "web_sessions WHERE expires_at < FROM_UNIXTIME(?)", now).await
}

/// Deletes old listener sessions, and the log entries that name an address.
/// People still connected stay, however long ago they came.
async fn forget_listeners(db: &MySqlPool, now: i64) -> Result<()> {
    let days = setting(db, "listener_days").await?.unwrap_or(LISTENER_DAYS).max(1);
    let before = now - days * 86400;
    let old = "listener_sessions WHERE connected_at < FROM_UNIXTIME(?)
                 AND disconnected_at IS NOT NULL";
    prune(db, old, before).await?;
    prune(db, "events WHERE ts < FROM_UNIXTIME(?) AND kind = 'kicked'", before).await
}

/// Fills in every finished bucket of one size. Returns how far it got.
async fn rollup(
    db: &MySqlPool,
    size: i64,
    finer: Option<i64>,
    source_until: i64,
) -> Result<Option<i64>> {
    let key = format!("rollup_{size}_until");
    let from = match setting(db, &key).await? {
        Some(t) => t,
        None => {
            let first: Option<DateTime<Utc>> =
                sqlx::query_scalar("SELECT MIN(ts) FROM server_samples").fetch_one(db).await?;
            match first {
                Some(t) => t.timestamp().div_euclid(size) * size,
                None => return Ok(None),
            }
        }
    };
    let until = source_until.div_euclid(size) * size;
    if until <= from {
        return Ok(Some(from));
    }
    let mut tx = db.begin().await?;
    for sql in if finer.is_some() { FROM_FINER } else { FROM_RAW } {
        let mut q = sqlx::query(sql).bind(size).bind(size).bind(size).bind(from).bind(until);
        if let Some(finer) = finer {
            q = q.bind(finer);
        }
        q.execute(&mut *tx).await?;
    }
    sqlx::query("REPLACE INTO settings (name, value) VALUES (?, ?)")
        .bind(&key)
        .bind(until.to_string())
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(Some(until))
}

/// Deletes in small batches so collecting is never blocked for long.
/// `what` is always a literal from this file.
async fn prune(db: &MySqlPool, what: &str, before: i64) -> Result<()> {
    loop {
        let sql = format!("DELETE FROM {what} LIMIT 5000");
        let gone = sqlx::query(AssertSqlSafe(sql)).bind(before).execute(db).await?;
        if gone.rows_affected() < 5000 {
            return Ok(());
        }
    }
}
