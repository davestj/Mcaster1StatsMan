//! statsmand: the StatsMan collector, web server and command line.

mod service;
mod upload;

use anyhow::{Context, Result, ensure};
use clap::{Args, Parser, Subcommand};
use statsman_core::collector::{Collector, Lock, Outcome, State};
use statsman_core::config::{Config, Web};
use statsman_core::crypto::Vault;
use statsman_core::db;
use statsman_core::dnas::{Client, normalize_url};
use statsman_core::publish::Publisher;
use std::io::{IsTerminal, Write};
use std::path::PathBuf;

#[derive(Parser)]
#[command(version, about = "Mcaster1StatsMan stats collector")]
struct Cli {
    /// Config file (default: your user config folder)
    #[arg(long, global = true)]
    config: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create the config file and database, or update the tables
    Init,
    /// Fetch a server's stats and print them without saving anything
    Test { url: String },
    /// Manage the stored server list
    #[command(subcommand)]
    Server(ServerCommand),
    /// Manage who can log in to the web page
    #[command(subcommand)]
    User(UserCommand),
    /// Send pages and database backups on a schedule
    #[command(subcommand)]
    Upload(upload::UploadCommand),
    /// Work with page templates
    #[command(subcommand)]
    Template(upload::TemplateCommand),
    /// Run in the background and start at login
    #[command(subcommand)]
    Service(service::Command),
    /// Collect stats and serve the web page until stopped with Ctrl-C
    Run,
    /// Poll every enabled server once and exit
    Once,
    /// Resume collecting (takes effect in a running collector within seconds)
    Start,
    /// Pause collecting without ending the collector process
    Stop,
    /// Show the state of the collector and every server
    Status,
}

#[derive(Subcommand)]
enum ServerCommand {
    /// Add a Mcaster1DNAS server
    Add {
        name: String,
        url: String,
        /// Seconds between polls
        #[arg(long, default_value_t = 30)]
        interval: u32,
        #[command(flatten)]
        admin: Admin,
    },
    /// Set the admin login used to collect listener IPs
    SetAdmin { server: String, user: String },
    /// Turn polling on for one server
    Enable { server: String },
    /// Turn polling off for one server, keeping its history
    Disable { server: String },
}

#[derive(Subcommand)]
enum UserCommand {
    /// Create a web user, or change their password
    Set { name: String },
    /// Delete a web user
    Remove { name: String },
}

#[derive(Args)]
struct Admin {
    /// Admin user, needed for listener IPs; asks for the password
    #[arg(long)]
    admin_user: Option<String>,
}

/// Asks for the password, or reads one line when input is piped in.
/// Never a command-line option: those show up in `ps` and shell history.
fn read_password(prompt: &str) -> Result<String> {
    let password = if std::io::stdin().is_terminal() {
        rpassword::prompt_password(format!("{prompt}: "))?
    } else {
        let mut line = String::new();
        std::io::stdin().read_line(&mut line)?;
        line.trim_end_matches(['\r', '\n']).to_string()
    };
    ensure!(!password.is_empty(), "no password given");
    Ok(password)
}

fn warn_if_plain_http(url: &str) {
    if url.starts_with("http://") {
        eprintln!(
            "warning: {url} is not encrypted; the admin password will cross the network in the clear"
        );
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    match run_command().await {
        // The reader went away, as in `statsmand status | head`. Not an error.
        Err(e) if is_broken_pipe(&e) => Ok(()),
        result => result,
    }
}

fn is_broken_pipe(e: &anyhow::Error) -> bool {
    e.downcast_ref::<std::io::Error>().is_some_and(|e| e.kind() == std::io::ErrorKind::BrokenPipe)
}

async fn run_command() -> Result<()> {
    // Two TLS backends may be compiled in, so rustls must be told which to use.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info,sqlx=warn".into()),
        )
        .with_writer(std::io::stderr)
        .with_ansi(std::io::stderr().is_terminal())
        .init();
    let cli = Cli::parse();
    if let Command::Test { url } = &cli.command {
        return test(&normalize_url(url)?).await;
    }

    let path = match cli.config {
        Some(path) => path,
        None => Config::default_path()?,
    };
    if matches!(cli.command, Command::Init) && !path.exists() {
        Config::default().create(&path)?;
        println!("created {}", path.display());
    }
    if let Command::Service(command) = &cli.command {
        return service::handle(command, &path);
    }
    let config = Config::load(&path)?;
    let vault = Vault::open(&path.with_extension("key"))?;
    if matches!(cli.command, Command::Init) {
        db::setup(&config.database).await?;
        println!("database {} is ready", config.database.name);
        return Ok(());
    }
    let pool = db::connect(&config.database).await?;
    let updates = tokio::sync::watch::Sender::default();
    let publisher = Publisher {
        db: pool.clone(),
        config: config.clone(),
        data_dir: std::path::absolute(path.parent().context("config file has no folder")?)?,
        updates: updates.clone(),
    };

    match cli.command {
        Command::Init | Command::Test { .. } | Command::Service(_) => unreachable!("handled above"),
        Command::Server(command) => server(&pool, &vault, command).await?,
        Command::Run => {
            let app = statsman_web::App {
                db: pool,
                vault,
                publisher,
                updates,
                logins: Default::default(),
            };
            run(app, &config.web).await?;
        }
        Command::Once => {
            once(Collector { db: pool, vault, client: Client::new()?, updates }).await?;
        }
        Command::Upload(command) => upload::upload(&publisher, command).await?,
        Command::Template(command) => upload::template(&publisher, command).await?,
        Command::User(UserCommand::Set { name }) => {
            let password = read_password("New password")?;
            if std::io::stdin().is_terminal() {
                ensure!(password == read_password("Again")?, "the passwords differ");
            }
            statsman_web::auth::set_user(&pool, &name, &password).await?;
            println!("saved user {name}");
        }
        Command::User(UserCommand::Remove { name }) => {
            statsman_web::auth::remove_user(&pool, &name).await?;
            println!("removed user {name}");
        }
        Command::Start => {
            db::set_collector_running(&pool, true).await?;
            println!("collecting is on (needs `statsmand run` to be active)");
        }
        Command::Stop => {
            db::set_collector_running(&pool, false).await?;
            println!("collecting is off");
        }
        Command::Status => status(&pool).await?,
    }
    Ok(())
}

/// Collector, uploads and web server together; if one fails, all end.
async fn run(app: statsman_web::App, web: &Web) -> Result<()> {
    let signal = shutdown_signal()?;
    let (stop, stopped) = tokio::sync::watch::channel(false);
    tokio::spawn(async move {
        signal.await;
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
    let data_dir = publisher.data_dir.clone();
    if web.enabled {
        tokio::try_join!(
            collector.run(wait()),
            publisher.run(wait()),
            statsman_web::serve(web, &data_dir, app, wait()),
        )?;
    } else {
        tokio::try_join!(collector.run(wait()), publisher.run(wait()))?;
    }
    Ok(())
}

/// Completes on Ctrl-C, and on Unix also on SIGTERM (launchd, systemd).
fn shutdown_signal() -> Result<impl Future<Output = ()>> {
    #[cfg(unix)]
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    Ok(async move {
        #[cfg(unix)]
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
        #[cfg(not(unix))]
        let _ = tokio::signal::ctrl_c().await;
    })
}

async fn test(url: &str) -> Result<()> {
    let (s, elapsed) = Client::new()?.status(url).await?;
    let mut out = std::io::stdout().lock();
    writeln!(out, "{url}  {}  answered in {} ms", s.build, elapsed.as_millis())?;
    writeln!(
        out,
        "listeners {}  sources {}  connections {}",
        s.listeners.unwrap_or(0),
        s.sources.unwrap_or(0),
        s.connections.unwrap_or(0)
    )?;
    for m in &s.mounts {
        writeln!(
            out,
            "{} {:40} {:>5} listeners {:>5} kbps  {}",
            if m.live { "live" } else { "idle" },
            m.info.mount,
            m.listeners.unwrap_or(0),
            m.info.bitrate_kbps.map_or("-".into(), |b| b.to_string()),
            m.title
        )?;
    }
    Ok(())
}

async fn server(pool: &sqlx::MySqlPool, vault: &Vault, command: ServerCommand) -> Result<()> {
    match command {
        ServerCommand::Add { name, url, interval, admin } => {
            let url = normalize_url(&url)?;
            let password = match &admin.admin_user {
                Some(_) => {
                    warn_if_plain_http(&url);
                    Some(read_password("Admin password")?)
                }
                None => None,
            };
            let login = admin.admin_user.as_deref().zip(password.as_deref());
            let id = db::add_server(pool, vault, &name, &url, interval, login).await?;
            println!("added server {id}: {name} ({url})");
        }
        ServerCommand::SetAdmin { server, user } => {
            let server = db::find_server(pool, &server).await?;
            warn_if_plain_http(&server.base_url);
            db::set_admin(pool, vault, &server, &user, &read_password("Admin password")?).await?;
            println!("admin login saved for {}", server.name);
        }
        ServerCommand::Enable { server } => set_enabled(pool, &server, true).await?,
        ServerCommand::Disable { server } => set_enabled(pool, &server, false).await?,
    }
    Ok(())
}

async fn set_enabled(pool: &sqlx::MySqlPool, name: &str, enabled: bool) -> Result<()> {
    let server = db::find_server(pool, name).await?;
    db::set_enabled(pool, server.id, enabled).await?;
    println!("{} is {}", server.name, if enabled { "enabled" } else { "disabled" });
    Ok(())
}

async fn once(collector: Collector) -> Result<()> {
    let lock = Lock::acquire(&collector.db).await?;
    let mut down = 0;
    for server in db::enabled_servers(&collector.db).await? {
        let mut state = State::load(&collector.db, server.id).await?;
        let outcome = collector
            .poll(&server, &mut state)
            .await
            .with_context(|| format!("cannot save stats for {}", server.name))?;
        match outcome {
            Outcome::Up { listeners, live_mounts, sessions } => println!(
                "{}: saved, {listeners} listeners, {live_mounts} live mounts, {sessions} sessions",
                server.name
            ),
            Outcome::Down(error) => {
                println!("{}: DOWN, {error}", server.name);
                down += 1;
            }
        }
    }
    lock.release().await;
    ensure!(down == 0, "{down} server(s) down");
    Ok(())
}

async fn status(pool: &sqlx::MySqlPool) -> Result<()> {
    let on = db::collector_running(pool).await?;
    let servers = db::server_statuses(pool).await?;
    let mut out = std::io::stdout().lock();
    writeln!(out, "collecting: {}", if on { "on" } else { "off" })?;
    for s in servers {
        let state = match (&s.last_error, s.last_ok_at) {
            _ if !s.enabled => "disabled".to_string(),
            (Some(error), _) => format!("DOWN: {error}"),
            (None, Some(at)) => format!("ok at {} UTC", at.format("%Y-%m-%d %H:%M:%S")),
            (None, None) => "not polled yet".to_string(),
        };
        writeln!(
            out,
            "{:>3} {} ({}) every {}s, {} listeners, {} live mounts, listener IPs {}: {state}",
            s.id,
            s.name,
            s.base_url,
            s.poll_interval_s,
            s.listeners.unwrap_or(0),
            s.live_mounts,
            if s.admin_user.is_some() { "on" } else { "off (no admin login)" },
        )?;
    }
    Ok(())
}
