//! Mcaster1StatsMan desktop app: the StatsMan screens in their own window,
//! with a tray icon and alerts. Closing the window leaves it running.
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod backend;

use axum::body::Body;
use axum::http::{Request, Response, StatusCode, header};
use backend::{Backend, Display, Site, Summary};
use statsman_core::config::{Config, write_private_new};
use statsman_core::db;
use statsman_web::webserver;
use std::time::Duration;
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{TrayIcon, TrayIconBuilder};
use tauri::webview::NewWindowResponse;
use tauri::{AppHandle, Manager, RunEvent, WebviewUrl, WebviewWindowBuilder, WindowEvent, Wry};
use tauri_plugin_notification::NotificationExt;
use tower::ServiceExt;

/// Pages come straight from memory through this address; no network involved.
const SCHEME: &str = "statsman";

#[derive(Clone)]
struct Tray {
    app: AppHandle,
    icon: TrayIcon<Wry>,
    status: MenuItem<Wry>,
    toggle: MenuItem<Wry>,
    web: MenuItem<Wry>,
    web_open: MenuItem<Wry>,
}

impl Display for Tray {
    fn summary(&self, s: Summary) {
        let text = format!("{} listeners, {} of {} servers up", s.listeners, s.up, s.servers);
        let toggle = if s.collecting { "Stop collecting" } else { "Start collecting" };
        let _ = self.status.set_text(&text);
        let _ = self.toggle.set_text(toggle);
        let on = s.web == "on";
        let web = if on { "Stop web interface" } else { "Start web interface" };
        let _ = self.web.set_text(web);
        let _ = self.web_open.set_enabled(on);
        let _ = self.icon.set_tooltip(Some(format!("StatsMan: {text}")));
        let _ = self.icon.set_title(Some(s.listeners.to_string()));
    }

    fn restart(&self) {
        tracing::info!("restarting with new settings");
        self.app.request_restart();
    }

    fn alert(&self, title: &str, body: &str) {
        tracing::info!("alert: {title}: {body}");
        if let Err(e) = self.app.notification().builder().title(title).body(body).show() {
            tracing::warn!("cannot show alert: {e}");
        }
    }
}

fn show_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}

fn page_url(path: &str) -> tauri::Url {
    // Windows has no custom schemes for web views, so Tauri maps them to http.
    let base = if cfg!(windows) { "http://statsman.localhost" } else { "statsman://localhost" };
    format!("{base}{path}").parse().expect("fixed address")
}

async fn answer(site: Site, request: Request<Vec<u8>>) -> Response<Vec<u8>> {
    let text = match site {
        Site::Ready(router) => {
            let Ok(response) = router.oneshot(request.map(Body::from)).await;
            let (head, body) = response.into_parts();
            match axum::body::to_bytes(body, usize::MAX).await {
                Ok(bytes) => return Response::from_parts(head, bytes.to_vec()),
                Err(e) => e.to_string(),
            }
        }
        Site::Waiting(text) => text,
    };
    let text = text.replace('&', "&amp;").replace('<', "&lt;");
    let page = format!(
        "<!doctype html><meta charset=utf-8><meta http-equiv=refresh content=2>\
         <style>body{{font:15px/1.6 -apple-system,'Segoe UI',Roboto,sans-serif;margin:0;min-height:100vh;\
         display:grid;place-items:center;background:linear-gradient(135deg,#0f172a,#1e3a5f,#0c1a2e)}}\
         div{{width:min(560px,90vw);box-sizing:border-box;background:#fff;color:#1f2937;padding:28px;\
         border-top:4px solid #0ea5e9;border-radius:16px;white-space:pre-wrap;overflow-wrap:break-word}}\
         h2{{margin:0 0 8px;font-weight:800;color:#0369a1}}</style><div><h2>Mcaster1StatsMan</h2>{text}</div>"
    );
    let mut response = Response::new(page.into_bytes());
    *response.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
    response
        .headers_mut()
        .insert(header::CONTENT_TYPE, header::HeaderValue::from_static("text/html; charset=utf-8"));
    response
}

/// Starts or stops the web interface, or opens it in the browser.
fn web_menu(backend: &Backend, open_page: bool) {
    let Some(app) = backend.app.lock().unwrap().clone() else { return };
    tauri::async_runtime::spawn(async move {
        let result = async {
            let now = webserver::look(&app.db, &app.config_path).await?;
            if open_page {
                return open_in_browser(&now.url);
            }
            webserver::switch(&app.config_path, now.state != "on")
        };
        if let Err(e) = result.await {
            tracing::warn!("web interface: {e:#}");
        }
    });
}

fn is_ours(url: &tauri::Url) -> bool {
    let ours = page_url("/");
    url.scheme() == ours.scheme() && url.host_str() == ours.host_str()
}

/// The app's windows can use StatsMan without a login, so no other page may
/// ever be loaded into them. Web links open in the browser instead.
fn stay_inside(url: &tauri::Url) -> bool {
    if is_ours(url) {
        return true;
    }
    if matches!(url.scheme(), "http" | "https")
        && let Err(e) = open_in_browser(url.as_str())
    {
        tracing::warn!("cannot open the browser: {e:#}");
    }
    false
}

fn open_in_browser(url: &str) -> anyhow::Result<()> {
    Ok(open::that_detached(url)?)
}

fn toggle_collecting(backend: &Backend) {
    let Some(app) = backend.app.lock().unwrap().clone() else { return };
    tauri::async_runtime::spawn(async move {
        let result = async {
            let running = db::collector_running(&app.db).await?;
            db::set_collector_running(&app.db, !running).await
        };
        if let Err(e) = result.await {
            tracing::warn!("cannot change collecting: {e}");
        }
    });
}

fn open_log(path: &std::path::Path) {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| "info,sqlx=warn".into());
    let log = tracing_subscriber::fmt().with_env_filter(filter);
    // Start afresh, readable only by this account.
    let _ = std::fs::remove_file(path);
    let file = write_private_new(path, b"")
        .and_then(|()| Ok(std::fs::OpenOptions::new().append(true).open(path)?));
    match file {
        Ok(file) => log.with_ansi(false).with_writer(std::sync::Mutex::new(file)).init(),
        Err(_) => log.with_writer(std::io::stderr).init(),
    }
}

fn main() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let config = std::env::var_os("STATSMAN_CONFIG")
        .map(Into::into)
        .or_else(|| Config::default_path().ok())
        .expect("no home directory");

    let backend = Backend::new();
    let (quit, quitting) = tokio::sync::watch::channel(false);
    let (pages, menu_backend) = (backend.clone(), backend.clone());

    tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _, _| show_window(app)))
        .plugin(tauri_plugin_notification::init())
        .register_asynchronous_uri_scheme_protocol(SCHEME, move |_, request, responder| {
            let site = pages.site.lock().unwrap().clone();
            tauri::async_runtime::spawn(async move {
                responder.respond(answer(site, request).await);
            });
        })
        .setup(move |app| {
            // Not earlier: a second copy has quit by now and must not touch the log.
            open_log(&config.with_file_name("app.log"));
            let handle = app.handle().clone();
            let opener = handle.clone();
            WebviewWindowBuilder::new(app, "main", WebviewUrl::CustomProtocol(page_url("/")))
                .title("Mcaster1StatsMan")
                .inner_size(1280.0, 860.0)
                .min_inner_size(420.0, 400.0)
                .on_navigation(stay_inside)
                .on_new_window(move |url, _| {
                    // Web addresses belong in the browser.
                    if !is_ours(&url) {
                        stay_inside(&url);
                        return NewWindowResponse::Deny;
                    }
                    // Page previews open in a second window.
                    let label = "preview";
                    if let Some(old) = opener.get_webview_window(label) {
                        let _ = old.navigate(url);
                        let _ = old.set_focus();
                    } else if let Err(e) =
                        WebviewWindowBuilder::new(&opener, label, WebviewUrl::CustomProtocol(url))
                            .title("Preview")
                            .on_navigation(stay_inside)
                            .inner_size(1000.0, 760.0)
                            .build()
                    {
                        tracing::warn!("cannot open preview: {e}");
                    }
                    NewWindowResponse::Deny
                })
                .build()?;

            let status = MenuItem::with_id(app, "status", "Starting…", false, None::<&str>)?;
            let toggle = MenuItem::with_id(app, "toggle", "Stop collecting", true, None::<&str>)?;
            let web = MenuItem::with_id(app, "web", "Start web interface", true, None::<&str>)?;
            let web_open =
                MenuItem::with_id(app, "web_open", "Open web page", false, None::<&str>)?;
            let menu = Menu::with_items(
                app,
                &[
                    &status,
                    &PredefinedMenuItem::separator(app)?,
                    &MenuItem::with_id(app, "open", "Open StatsMan", true, None::<&str>)?,
                    &toggle,
                    &PredefinedMenuItem::separator(app)?,
                    &web_open,
                    &web,
                    &PredefinedMenuItem::separator(app)?,
                    &MenuItem::with_id(app, "quit", "Quit StatsMan", true, None::<&str>)?,
                ],
            )?;
            let icon = TrayIconBuilder::with_id("main")
                .icon_templated(tauri::image::Image::from_bytes(include_bytes!(
                    "../icons/tray.png"
                ))?)
                .tooltip("StatsMan")
                .menu(&menu)
                .on_menu_event(move |app, event| match event.id().as_ref() {
                    "open" => show_window(app),
                    "toggle" => toggle_collecting(&menu_backend),
                    "web" => web_menu(&menu_backend, false),
                    "web_open" => web_menu(&menu_backend, true),
                    "quit" => app.exit(0),
                    _ => {}
                })
                .build(app)?;
            let tray = Tray { app: handle, icon, status, toggle, web, web_open };
            let work = tauri::async_runtime::spawn(backend.run(config, tray, quitting));
            app.manage(std::sync::Mutex::new(Some(work)));
            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event
                && window.label() == "main"
            {
                api.prevent_close();
                let _ = window.hide();
            }
        })
        .build(tauri::generate_context!())
        .expect("cannot start the app")
        .run(move |app, event| match event {
            #[cfg(target_os = "macos")]
            RunEvent::Reopen { .. } => show_window(app),
            RunEvent::Exit => {
                // Give the collector a moment to finish what it is saving.
                quit.send_replace(true);
                let work = app
                    .state::<std::sync::Mutex<Option<tauri::async_runtime::JoinHandle<()>>>>()
                    .lock()
                    .unwrap()
                    .take();
                if let Some(work) = work {
                    tauri::async_runtime::block_on(async {
                        let _ = tokio::time::timeout(Duration::from_secs(4), work).await;
                    });
                }
            }
            _ => {}
        });
}
