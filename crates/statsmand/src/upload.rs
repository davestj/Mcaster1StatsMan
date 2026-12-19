//! The `upload` and `template` commands.

use anyhow::{Context, Result, ensure};
use clap::{Subcommand, ValueEnum};
use statsman_core::db;
use statsman_core::publish::{self, NewUpload, Publisher};
use statsman_core::report::BUILT_IN;
use std::io::Write;

#[derive(Subcommand)]
pub enum UploadCommand {
    /// Keep a web page up to date from a template
    AddPage {
        name: String,
        /// host:/path/file.html, or /path/file.html on this computer.
        /// The host can be an alias from ~/.ssh/config
        target: String,
        #[arg(long, default_value = "page.html")]
        template: String,
        /// Only show this server
        #[arg(long)]
        server: Option<String>,
        /// Seconds between uploads
        #[arg(long, default_value_t = 300)]
        every: u32,
        #[arg(long, value_enum, default_value_t = Method::Sftp)]
        method: Method,
    },
    /// Back up the database; keeps one file per weekday
    AddBackup {
        name: String,
        /// host:/folder, or /folder on this computer. Never a web folder
        target: String,
        /// Hours between backups
        #[arg(long, default_value_t = 24)]
        every_hours: u32,
        #[arg(long, value_enum, default_value_t = Method::Sftp)]
        method: Method,
    },
    /// Show all uploads and how they are doing
    List,
    /// Send one now and report the result
    Run {
        name: String,
    },
    Enable {
        name: String,
    },
    Disable {
        name: String,
    },
    /// Forget an upload; files already sent are left alone
    Remove {
        name: String,
    },
}

#[derive(Clone, Copy, ValueEnum)]
pub enum Method {
    Sftp,
    Scp,
}

impl Method {
    fn name(self) -> &'static str {
        match self {
            Self::Sftp => "sftp",
            Self::Scp => "scp",
        }
    }
}

#[derive(Subcommand)]
pub enum TemplateCommand {
    /// Show available templates
    List,
    /// Copy a built-in template to your template folder so you can change it
    Customize { name: String },
    /// Print the finished page using current stats
    Preview {
        name: String,
        #[arg(long)]
        server: Option<String>,
    },
}

async fn server_id(pool: &sqlx::MySqlPool, name: Option<String>) -> Result<Option<u32>> {
    Ok(match name {
        Some(name) => Some(db::find_server(pool, &name).await?.id),
        None => None,
    })
}

pub async fn upload(publisher: &Publisher, command: UploadCommand) -> Result<()> {
    let pool = &publisher.db;
    let templates = publisher.templates();
    match command {
        UploadCommand::AddPage { name, target, template, server, every, method } => {
            let new = NewUpload {
                name: &name,
                template: Some(&template),
                server_id: server_id(pool, server).await?,
                method: method.name(),
                target: &target,
                interval_s: every,
            };
            publish::add(pool, &templates, new).await?;
            println!("added {name}. Try it with: statsmand upload run \"{name}\"");
        }
        UploadCommand::AddBackup { name, target, every_hours, method } => {
            let new = NewUpload {
                name: &name,
                template: None,
                server_id: None,
                method: method.name(),
                target: &target,
                interval_s: every_hours.saturating_mul(3600),
            };
            publish::add(pool, &templates, new).await?;
            println!("added {name}. Try it with: statsmand upload run \"{name}\"");
        }
        UploadCommand::List => {
            for u in publish::list(pool).await? {
                let state = match (&u.last_error, u.last_ok_at) {
                    _ if !u.enabled => "disabled".to_string(),
                    (Some(error), _) => format!("FAILED: {error}"),
                    (None, Some(at)) => format!("ok at {} UTC", at.format("%Y-%m-%d %H:%M:%S")),
                    (None, None) => "not sent yet".to_string(),
                };
                let what = u.template.as_deref().unwrap_or("database backup");
                println!("{} ({what}) to {} every {}s: {state}", u.name, u.target(), u.interval_s);
            }
        }
        UploadCommand::Run { name } => {
            let u = publish::find(pool, &name).await?;
            let size = publisher.send(&u).await?;
            println!("sent {name} to {} ({size} bytes)", u.target());
        }
        UploadCommand::Enable { name } => {
            publish::set_enabled(pool, publish::find(pool, &name).await?.id, true).await?;
            println!("{name} is enabled");
        }
        UploadCommand::Disable { name } => {
            publish::set_enabled(pool, publish::find(pool, &name).await?.id, false).await?;
            println!("{name} is disabled");
        }
        UploadCommand::Remove { name } => {
            publish::remove(pool, publish::find(pool, &name).await?.id).await?;
            println!("removed {name}");
        }
    }
    Ok(())
}

pub async fn template(publisher: &Publisher, command: TemplateCommand) -> Result<()> {
    let templates = publisher.templates();
    match command {
        TemplateCommand::List => {
            for (name, purpose, own) in templates.list() {
                println!("{name:16} {purpose}{}", if own { " (your version)" } else { "" });
            }
            println!("your templates go in {}", templates.dir().display());
        }
        TemplateCommand::Customize { name } => {
            let (.., text) = BUILT_IN
                .iter()
                .find(|(n, ..)| *n == name)
                .with_context(|| format!("no built-in template called {name}"))?;
            let file = templates.dir().join(&name);
            ensure!(!file.exists(), "you already have {}", file.display());
            std::fs::create_dir_all(templates.dir())?;
            std::fs::write(&file, text)?;
            println!("edit {}", file.display());
        }
        TemplateCommand::Preview { name, server } => {
            let server = server_id(&publisher.db, server).await?;
            let text = publisher.render(&name, server).await?;
            std::io::stdout().lock().write_all(text.as_bytes())?;
        }
    }
    Ok(())
}
