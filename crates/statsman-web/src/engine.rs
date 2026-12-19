//! Everything that runs in the background, for both the daemon and the app.

use crate::App;
use anyhow::Result;
use statsman_core::collector::{Collector, Lock};
use statsman_core::config::Web;
use statsman_core::dnas::Client;
use statsman_core::rules::Enforcer;

/// Collector, uploads, bans and web server together; if one fails, all end.
/// Taking the lock first means the web port is free as well.
pub async fn run(
    app: App,
    web: &Web,
    lock: Lock,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<()> {
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let signal = tokio::spawn(async move {
        shutdown.await;
        stop.send_replace(true);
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
    let data_dir = publisher.data_dir.clone();
    let result = if web.enabled {
        tokio::try_join!(
            collector.run_with(lock, wait()),
            publisher.run(wait()),
            enforcer.run(wait()),
            crate::serve(web, &data_dir, app, wait()),
        )
        .map(|_| ())
    } else {
        tokio::try_join!(
            collector.run_with(lock, wait()),
            publisher.run(wait()),
            enforcer.run(wait())
        )
        .map(|_| ())
    };
    signal.abort();
    result
}
