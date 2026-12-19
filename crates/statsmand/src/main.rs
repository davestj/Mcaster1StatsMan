//! statsmand: the StatsMan collector, web server and command line.

mod service;
mod upload;

use anyhow::{Context, Result, ensure};
use clap::{Args, Parser, Subcommand};
use statsman_core::collector::{Collector, Lock, Outcome, State};
use statsman_core::config::Config;
use statsman_core::crypto::Vault;
use statsman_core::db::{self, NewServer, ServerType};
use statsman_core::dnas::{Client, normalize_url};
use statsman_core::publish::Publisher;
use statsman_core::{backup, rules};
use statsman_web::engine::{self, End};
use statsman_web::staff::{self, NewPerson};
use statsman_web::webserver;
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
    /// Fetch a Mcaster1DNAS server's stats and print them without saving anything
    Test { url: String },
    /// Manage the stored server list
    #[command(subcommand)]
    Server(ServerCommand),
    /// Ban listeners or reserve slots by IP address
    #[command(subcommand)]
    Rule(RuleCommand),
    /// Manage who can log in to the web page
    #[command(subcommand)]
    User(UserCommand),
    /// Send pages and database backups on a schedule
    #[command(subcommand)]
    Upload(upload::UploadCommand),
    /// Set the backup passphrase, or open a backup
    #[command(subcommand)]
    Backup(BackupCommand),
    /// Work with page templates
    #[command(subcommand)]
    Template(upload::TemplateCommand),
    /// Start, stop or check the web interface
    #[command(subcommand)]
    Web(WebCommand),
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
enum RuleCommand {
    /// Ban an address or a range like 192.0.2.0/24
    Ban(RuleArgs),
    /// Keep a slot for an address when a stream is full
    Reserve(RuleArgs),
    List,
    /// Remove a rule by its number
    Remove {
        id: u32,
    },
}

#[derive(Args)]
struct RuleArgs {
    address: String,
    /// Only on this server (default: all)
    #[arg(long)]
    server: Option<String>,
    #[arg(long, default_value = "")]
    note: String,
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum Type {
    Dnas,
    Icecast2,
    Shoutcast2,
    Steamcast,
}

#[derive(Subcommand)]
enum ServerCommand {
    /// Add a server
    Add {
        name: String,
        url: String,
        #[arg(long = "type", value_enum, default_value_t = Type::Dnas)]
        server_type: Type,
        /// Seconds between polls
        #[arg(long, default_value_t = 30)]
        interval: u32,
        #[command(flatten)]
        admin: Admin,
    },
    /// Set the admin login used to collect listener IPs
    SetAdmin { server: String, user: String },
    /// Set where the server reads banned addresses (DNAS and Icecast2):
    /// host:/path/file, or /path/file on this computer. "" turns it off
    SetBanFile { server: String, target: String },
    /// Delete a server and everything collected from it
    Delete {
        server: String,
        /// Confirm that its history may be deleted for good
        #[arg(long)]
        delete_history: bool,
    },
    /// Turn polling on for one server
    Enable { server: String },
    /// Turn polling off for one server, keeping its history
    Disable { server: String },
}

#[derive(Subcommand)]
enum UserCommand {
    /// Add someone, or give them a new password and remove their other
    /// sign-in methods
    Set {
        name: String,
        #[arg(long)]
        email: Option<String>,
        /// admin or staff (for someone new; default: admin)
        #[arg(long)]
        role: Option<String>,
    },
    List,
    /// Delete someone
    Remove {
        name: String,
    },
}

#[derive(Subcommand)]
enum BackupCommand {
    /// Choose the passphrase that new backups are encrypted with
    Passphrase,
    /// Print a backup as SQL, to restore it:
    /// statsmand backup open FILE | mariadb DATABASE
    Open { file: PathBuf },
}

#[derive(Subcommand)]
enum WebCommand {
    /// Turn the web interface on, without restarting StatsMan
    Start,
    /// Turn it off; collecting goes on
    Stop,
    Status,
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
    // Needs no settings: the computer that made the backup may be gone.
    if let Command::Backup(BackupCommand::Open { file }) = &cli.command {
        let from =
            std::fs::File::open(file).with_context(|| format!("cannot read {}", file.display()))?;
        return backup::open(from, &read_password("Backup passphrase")?, std::io::stdout().lock());
    }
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
    let pool = db::open(&config.database).await?;
    let updates = tokio::sync::watch::Sender::default();
    let publisher = Publisher {
        db: pool.clone(),
        config: config.clone(),
        vault: vault.clone(),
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
                config_path: path.clone(),
                logins: Default::default(),
                pending: Default::default(),
            };
            let lock = Lock::acquire(&app.db).await?;
            if engine::run(app, lock, shutdown_signal()?).await? == End::Restart {
                return restart();
            }
        }
        Command::Once => {
            once(Collector { db: pool, vault, client: Client::new()?, updates }).await?;
        }
        Command::Rule(command) => rule(&pool, command).await?,
        Command::Upload(command) => upload::upload(&publisher, command).await?,
        Command::Backup(BackupCommand::Open { .. }) => unreachable!("handled above"),
        Command::Backup(BackupCommand::Passphrase) => {
            let passphrase = read_password("New backup passphrase")?;
            if std::io::stdin().is_terminal() {
                ensure!(passphrase == read_password("Again")?, "the passphrases differ");
            }
            backup::set_passphrase(&pool, &vault, &passphrase).await?;
            println!("saved; write it down: without it, no backup can be opened");
        }
        Command::Template(command) => upload::template(&publisher, command).await?,
        Command::User(command) => user(&pool, command).await?,
        Command::Web(command) => web(&pool, &path, command).await?,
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

/// Starts this program again with the same arguments, to use new settings.
fn restart() -> Result<()> {
    let mut again = std::process::Command::new(std::env::current_exe()?);
    again.args(std::env::args_os().skip(1));
    tracing::info!("restarting with new settings");
    #[cfg(unix)]
    return Err(std::os::unix::process::CommandExt::exec(&mut again).into());
    #[cfg(not(unix))]
    {
        again.spawn()?;
        Ok(())
    }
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
    let (s, elapsed) = Client::new()?.status(ServerType::Dnas, url, None).await?;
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
        ServerCommand::Add { name, url, server_type, interval, admin } => {
            let url = normalize_url(&url)?;
            let password = match &admin.admin_user {
                Some(_) => {
                    warn_if_plain_http(&url);
                    Some(read_password("Admin password")?)
                }
                None => None,
            };
            let login = admin.admin_user.as_deref().zip(password.as_deref());
            let server_type = match server_type {
                Type::Dnas => ServerType::Dnas,
                Type::Icecast2 => ServerType::Icecast2,
                Type::Shoutcast2 => ServerType::Shoutcast2,
                Type::Steamcast => ServerType::Steamcast,
            };
            let new = NewServer {
                name: &name,
                server_type,
                base_url: &url,
                interval_s: interval,
                admin: login,
            };
            let id = db::add_server(pool, vault, new).await?;
            println!("added server {id}: {name} ({url})");
        }
        ServerCommand::SetAdmin { server, user } => {
            let server = db::find_server(pool, &server).await?;
            warn_if_plain_http(&server.base_url);
            db::set_admin(pool, vault, &server, &user, &read_password("Admin password")?).await?;
            println!("admin login saved for {}", server.name);
        }
        ServerCommand::SetBanFile { server, target } => {
            let server = db::find_server(pool, &server).await?;
            db::set_ban_file(pool, &server, &target).await?;
            println!("ban file saved for {}", server.name);
        }
        ServerCommand::Delete { server, delete_history } => {
            let server = db::find_server(pool, &server).await?;
            ensure!(
                delete_history,
                "this deletes all history of {} for good; add --delete-history if you are sure",
                server.name
            );
            db::delete_server(pool, server.id).await?;
            println!("deleted {}", server.name);
        }
        ServerCommand::Enable { server } => set_enabled(pool, &server, true).await?,
        ServerCommand::Disable { server } => set_enabled(pool, &server, false).await?,
    }
    Ok(())
}

async fn user(pool: &sqlx::MySqlPool, command: UserCommand) -> Result<()> {
    match command {
        UserCommand::Set { name, email, role } => {
            let known = staff::find(pool, &name).await.ok();
            let password = read_password("New password")?;
            if std::io::stdin().is_terminal() {
                ensure!(password == read_password("Again")?, "the passwords differ");
            }
            if let Some(person) = known {
                ensure!(
                    email.is_none() && role.is_none(),
                    "{name} already exists; change the email or role on the Staff screen"
                );
                staff::reset_login(pool, person.id, &password, false).await?;
                println!("new password saved for {name}");
            } else {
                let new = NewPerson {
                    username: &name,
                    email: email.as_deref(),
                    role: role.as_deref().unwrap_or("admin"),
                    password: &password,
                    temporary: false,
                };
                staff::create(pool, new).await?;
                println!("added {name}");
            }
        }
        UserCommand::List => {
            for p in staff::people(pool).await? {
                let state = match (p.active, p.must_change) {
                    (false, _) => "disabled",
                    (_, true) => "must choose a password",
                    _ => "active",
                };
                println!(
                    "{:20} {:6} {:30} {state}, {} passkeys{}",
                    p.username,
                    p.role,
                    p.email.as_deref().unwrap_or("no email"),
                    p.passkeys,
                    if p.has_totp { ", authenticator app" } else { "" }
                );
            }
        }
        UserCommand::Remove { name } => {
            staff::delete(pool, staff::find(pool, &name).await?.id).await?;
            println!("removed {name}");
        }
    }
    Ok(())
}

async fn web(pool: &sqlx::MySqlPool, path: &std::path::Path, command: WebCommand) -> Result<()> {
    match command {
        WebCommand::Start => {
            webserver::switch(path, true)?;
            println!("the web interface is on while `statsmand run` or the app is active");
        }
        WebCommand::Stop => {
            webserver::switch(path, false)?;
            println!("the web interface is off");
        }
        WebCommand::Status => {
            let s = webserver::look(pool, path).await?;
            let who = if s.remote { "any computer" } else { "this computer only" };
            println!("{}  {}  ({who})", s.state, s.url);
            if s.default_password {
                println!(
                    "log in as {} with password {} and change it",
                    staff::DEFAULT_USER,
                    staff::DEFAULT_PASSWORD
                );
            }
        }
    }
    Ok(())
}

async fn rule(pool: &sqlx::MySqlPool, command: RuleCommand) -> Result<()> {
    let (kind, rule) = match command {
        RuleCommand::Ban(rule) => ("ban", rule),
        RuleCommand::Reserve(rule) => ("reserve", rule),
        RuleCommand::List => {
            for r in rules::list(pool).await? {
                let server = r.server_id.map_or("all servers".into(), |id| format!("server {id}"));
                println!("{:>4} {:7} {:18} {server}  {}", r.id, r.kind, r.address, r.note);
            }
            return Ok(());
        }
        RuleCommand::Remove { id } => {
            rules::remove(pool, id).await?;
            println!("removed rule {id}");
            return Ok(());
        }
    };
    let server = match rule.server {
        Some(name) => Some(db::find_server(pool, &name).await?.id),
        None => None,
    };
    let id = rules::add(pool, kind, &rule.address, server, &rule.note).await?;
    println!("added rule {id}; servers are updated while `statsmand run` or the app is active");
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

#[cfg(test)]
mod tests {
    #[test]
    fn version_file_matches_cargo() {
        let file = include_str!("../../../VERSION.txt").trim();
        assert_eq!(file, env!("CARGO_PKG_VERSION"), "change VERSION.txt and Cargo.toml together");
    }
}
