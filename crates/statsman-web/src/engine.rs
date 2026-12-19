//! Everything that runs in the background, for both the daemon and the app.

use crate::{App, webserver};
use anyhow::Result;
use sqlx::MySqlPool;
use statsman_core::collector::{Collector, Lock};
use statsman_core::db;
use statsman_core::dnas::Client;
use statsman_core::rules::Enforcer;
use std::time::Duration;

/// Why the engine ended without an error.
#[derive(Debug, PartialEq)]
pub enum End {
    Stopped,
    /// Settings changed; start again to use them.
    Restart,
}

/// Collector, uploads, bans and web server together; if one fails, all end.
pub async fn run(
    app: App,
    lock: Lock,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<End> {
    let db = app.db.clone();
    let restarts = db::restart_count(&db).await?;
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let signal = tokio::spawn(async move {
        let end = tokio::select! {
            () = shutdown => End::Stopped,
            () = restart_requested(&db, restarts) => End::Restart,
        };
        stop.send_replace(true);
        end
    });
    let wait = move || {
        let mut stopped = stopped.clone();
        async move {
            let _ = stopped.wait_for(|stop| *stop).await;
        }
    };
    let collector = Collector {
        db: app.db.clone(),
        vault: app.vault.clone(),
        client: Client::new()?,
        updates: app.updates.clone(),
    };
    let publisher = app.publisher.clone();
    let enforcer =
        Enforcer::new(app.db.clone(), app.vault.clone(), Client::new()?, publisher.clone());
    let result = tokio::try_join!(
        collector.run_with(lock, wait()),
        publisher.run(wait()),
        enforcer.run(wait()),
        webserver::run(app, wait()),
    );
    if result.is_err() {
        signal.abort();
    }
    result?;
    Ok(signal.await?)
}

/// Completes once somebody asked for a restart after we started.
async fn restart_requested(db: &MySqlPool, before: i64) {
    loop {
        tokio::time::sleep(Duration::from_secs(2)).await;
        if db::restart_count(db).await.is_ok_and(|now| now != before) {
            return;
        }
    }
}
