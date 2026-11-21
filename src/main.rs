#![windows_subsystem = "windows"]

//! Native window for Ultimia Sniff. The proxy + web-UI backend runs on its
//! own tokio runtime in a background thread serving 127.0.0.1:<ui port>,
//! and the webview loads that URL so the address is never shown. A second
//! launch focuses the existing window instead of opening another
//! (single-instance), which keeps relaunches idempotent.
//!
//! --headless (or --no-ui / empty ui address) skips the window and runs the
//! backend only — the web UI still serves for a manual browser.

use std::sync::Arc;
use std::time::Duration;
use tauri::Manager;
use ultimia_sniff::{self, state::Shared};

/// --console: re-attach to the parent console so eprintln diagnostics are
/// visible when running headless from a terminal. GUI launches never show a
/// CMD window (windows_subsystem = "windows" above).
#[cfg(windows)]
fn attach_parent_console(args: &[String]) {
    if !ultimia_sniff::has_flag(args, "--console") {
        return;
    }
    extern "system" {
        fn AttachConsole(process: u32) -> i32;
    }
    const ATTACH_PARENT_PROCESS: u32 = 0xFFFF_FFFF;
    unsafe {
        AttachConsole(ATTACH_PARENT_PROCESS);
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    #[cfg(windows)]
    attach_parent_console(&args);
    if ultimia_sniff::has_flag(&args, "--help") || ultimia_sniff::has_flag(&args, "-h") {
        ultimia_sniff::print_help();
        return;
    }
    let Some((cfg, config_path)) = ultimia_sniff::cli_config(&args) else {
        return;
    };

    let headless = ultimia_sniff::has_flag(&args, "--headless") || cfg.ui.trim().is_empty();
    let shared = Shared::new(cfg.clone(), config_path.display().to_string());
    shared.redir_next.store(0, std::sync::atomic::Ordering::Relaxed);

    if headless {
        let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
        rt.block_on(async move {
            ultimia_sniff::run(shared, cfg.open_browser).await;
        });
        return;
    }

    // Windowed mode: backend thread first, window once the UI port answers.
    let port = ultimia_sniff::ui_port(&cfg.ui).unwrap_or(8378);
    {
        let sh = Arc::clone(&shared);
        std::thread::spawn(move || {
            let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
            rt.block_on(ultimia_sniff::run(sh, false));
        });
    }
    // Wait for the UI listener (covers "port already served by another
    // instance" too — the webview just loads whatever answers).
    for _ in 0..50 {
        if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let url = format!("http://127.0.0.1:{port}/");

    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            if let Some(win) = app.get_webview_window("main") {
                let _ = win.unminimize();
                let _ = win.show();
                let _ = win.set_focus();
                // A bare ShowWindow(SW_RESTORE) restores the frame but can leave
                // the WebView2 content black after a minimize; the authentic
                // SC_RESTORE command goes through the webview host and resumes
                // painting. SetForegroundWindow then raises it over other apps.
                #[cfg(windows)]
                if let Ok(hwnd) = win.hwnd() {
                    extern "system" {
                        fn PostMessageW(hwnd: isize, msg: u32, wparam: usize, lparam: isize) -> i32;
                        fn SetForegroundWindow(hwnd: isize) -> i32;
                    }
                    unsafe {
                        PostMessageW(hwnd.0 as isize, 0x0112 /* WM_SYSCOMMAND */, 0xF120 /* SC_RESTORE */, 0);
                        SetForegroundWindow(hwnd.0 as isize);
                    }
                }
            }
        }))
        .setup(move |app| {
            tauri::WebviewWindowBuilder::new(
                app,
                "main",
                tauri::WebviewUrl::External(url.parse()?),
            )
            .title("ULTIMIA SNIFF")
            .inner_size(1360.0, 860.0)
            .min_inner_size(960.0, 600.0)
            .build()?;
            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("error while running Ultimia Sniff");
}
