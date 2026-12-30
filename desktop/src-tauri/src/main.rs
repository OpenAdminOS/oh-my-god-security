#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
mod jobs;
mod patches;
mod reports;
#[cfg(windows)]
mod windows_job;
use jobs::{Job, Jobs};
use omgs::platform::escape_controls as clean;
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    fs,
    path::{Path, PathBuf},
};
use tauri::Manager;
type Result<T> = std::result::Result<T, String>;
fn err(e: impl std::fmt::Display) -> String {
    clean(&e.to_string())
}
fn directory(p: &Path) -> Result<PathBuf> {
    if !p.is_absolute() || !p.is_dir() {
        return Err("Choose an existing folder using its full path.".into());
    }
    let path = p.canonicalize().map_err(err)?;
    if path.parent().is_none() || clean(&path.to_string_lossy()) != path.to_string_lossy() {
        return Err("Choose a named folder without control characters.".into());
    }
    Ok(path)
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Request {
    action: String,
    run: PathBuf,
    target: PathBuf,
    folder: PathBuf,
    ids: Vec<String>,
    sha256s: Vec<String>,
    confirmed: bool,
    title: String,
    body: String,
    origin: String,
    branch: String,
    base: String,
    tip: String,
}
fn dispatch(job: &Job, mut r: Request) -> Result<Value> {
    if r.action == "list_runs" {
        return reports::list();
    }
    r.run = directory(&r.run)?;
    if r.action == "load_run" && r.target.as_os_str().is_empty() {
        if let Some(path) = omgs::runmeta::read_optional(&r.run)?
            .and_then(|m| m.get("target")?.as_str().map(PathBuf::from))
        {
            if let Ok(dir) = directory(&path) {
                if !dir.starts_with(&r.run) && !r.run.starts_with(&dir) && dir.join(".git").exists()
                {
                    r.target = dir;
                }
            }
        }
    }
    if !r.target.as_os_str().is_empty() {
        r.target = directory(&r.target)?;
        if r.target.starts_with(&r.run) || r.run.starts_with(&r.target) {
            return Err("Keep the report outside the checkout.".into());
        }
    }
    match r.action.as_str() {
        "load_run" => {
            job.exclude(&r.target);
            reports::load(job, &r)
        }
        "draft_base" => patches::draft_base(job, &r),
        "handoff_prompt" => reports::prompt(&r).map(Value::String),
        "apply_patch" | "open_pull_request" | "export_patch" | "preview_patch" => {
            patches::execute(job, &r)
        }
        _ => Err("Unknown action.".into()),
    }
}
#[tauri::command]
async fn request(app: tauri::AppHandle, input: Request) -> Result<Value> {
    tauri::async_runtime::spawn_blocking(move || {
        app.state::<Jobs>().run(app.clone(), input).map_err(err)
    })
    .await
    .map_err(err)?
}
#[tauri::command]
async fn stop_job(app: tauri::AppHandle) -> Result<()> {
    tauri::async_runtime::spawn_blocking(move || app.state::<Jobs>().stop())
        .await
        .map_err(err)?
}
fn main() {
    let builder = tauri::Builder::default();
    #[cfg(target_os = "macos")]
    let builder = builder
        .menu(|app| {
            use tauri::menu::{Menu, MenuItem};
            let menu = Menu::default(app)?;
            // Tauri's default application submenu ends in a native terminate:
            // action, which skips the preventable ExitRequested event.
            let items = menu.items()?;
            let application = items[0].as_submenu_unchecked();
            application.remove_at(application.items()?.len() - 1)?;
            application.append(&MenuItem::with_id(
                app,
                "quit-omgs",
                "Quit OMGS",
                true,
                Some("Cmd+Q"),
            )?)?;
            Ok(menu)
        })
        .on_menu_event(|app, event| {
            if event.id() == "quit-omgs" {
                app.exit(0);
            }
        });
    #[cfg(unix)]
    let builder = builder.setup(|app| {
        // The self-pipe wakes a normal thread without blocking signals in Git.
        // Keep listening if ExitRequested prevents an unconfirmed shutdown.
        let mut signals =
            signal_hook::iterator::Signals::new([libc::SIGTERM, libc::SIGINT, libc::SIGHUP])?;
        let handle = app.handle().clone();
        std::thread::spawn(move || {
            for _ in signals.forever() {
                handle.exit(0);
            }
        });
        Ok(())
    });
    builder
        .manage(Jobs::default())
        .plugin(tauri_plugin_dialog::init())
        .invoke_handler(tauri::generate_handler![request, stop_job])
        .on_window_event(|window, event| {
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                if window.state::<Jobs>().stop().is_err() {
                    api.prevent_close();
                }
            }
        })
        .build(tauri::generate_context!())
        .expect("Cannot open OMGS")
        .run(|app, event| {
            // Dock and system termination bypass ExitRequested on macOS.
            // stop() waits for the worker's rollback with a bounded timeout.
            if let tauri::RunEvent::Exit = event {
                let _ = app.state::<Jobs>().stop();
            } else if let tauri::RunEvent::ExitRequested { api, .. } = event {
                if app.state::<Jobs>().stop().is_err() {
                    api.prevent_exit();
                }
            }
        })
}
