//! Ultimia Sniff — SoulWorker packet-recon MITM proxy + dashboard.
//! Rust port of sniff_proxy.py: forwards traffic untouched, logs every packet
//! decrypted (11-byte cleartext header; modes 0/1/3 = plain/XOR/AES-128-CTR),
//! optionally rewrites connect targets so ALL game traffic is captured.
//!
//! The library side runs the proxy + web UI on its own tokio runtime; the
//! binary in main.rs wraps it in a native Tauri window (or runs headless).

pub mod config;
pub mod crypto;
pub mod opcodes;
pub mod pcapcap;
pub mod proto;
pub mod proxy;
pub mod rewrite;
pub mod state;
pub mod tables;
pub mod ui;

use config::Config;
use state::Shared;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

pub fn arg_value(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

pub fn has_flag(args: &[String], name: &str) -> bool {
    args.iter().any(|a| a == name)
}

pub fn open_browser(url: &str) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let _ = std::process::Command::new("cmd")
            .args(["/c", "start", "", url])
            .creation_flags(0x0800_0000)
            .spawn();
    }
    #[cfg(not(windows))]
    {
        let _ = std::process::Command::new("xdg-open").arg(url).spawn();
    }
}

/// Load sniff.json (or --config PATH) and apply CLI overrides.
/// Returns None after printing --help.
pub fn cli_config(args: &[String]) -> Option<(Config, PathBuf)> {
    let config_path = arg_value(args, "--config")
        .map(PathBuf::from)
        .unwrap_or_else(config::default_config_path);
    let mut cfg = Config::load(&config_path);

    // CLI overrides (this run only — not written back unless saved via UI).
    if let Some(v) = arg_value(args, "--listen") { cfg.listen = v; }
    if let Some(v) = arg_value(args, "--target") { cfg.target = v; }
    if let Some(v) = arg_value(args, "--out") { cfg.out = v; }
    if let Some(v) = arg_value(args, "--ui") { cfg.ui = v; }
    if let Some(v) = arg_value(args, "--redirect-ip") { cfg.redirect_ip = v; }
    if let Some(v) = arg_value(args, "--redirect-base") {
        if let Ok(p) = v.parse() { cfg.redirect_base = p; }
    }
    if has_flag(args, "--redirect") { cfg.redirect = true; }
    if has_flag(args, "--no-redirect") { cfg.redirect = false; }
    if has_flag(args, "--no-ui") { cfg.ui = String::new(); }
    if has_flag(args, "--no-browser") { cfg.open_browser = false; }

    Some((cfg, config_path))
}

pub fn print_help() {
    println!("ultimia-sniff — SoulWorker packet-recon proxy\n\
              \n\
              Flags: --config PATH  --listen ip:port  --target host:port\n\
              \x20       --out file.jsonl  --ui ip:port ('' disables)\n\
              \x20       --redirect / --no-redirect  --redirect-ip IP\n\
              \x20       --redirect-base PORT  --no-browser  --no-ui\n\
              \x20       --headless  (no window; still serves the web UI)\n\
              \x20       --console   (re-attach parent console for logs)\n\
              \n\
              Settings also editable live in the UI (SETTINGS tab).");
}

/// Port the web UI listens on (for the Tauri window URL). None if disabled
/// or unparseable.
pub fn ui_port(ui_addr: &str) -> Option<u16> {
    ui_addr
        .rsplit(':')
        .next()
        .and_then(|p| p.trim().parse().ok())
}

/// Run the whole backend: capture file, web UI, UI rebind
/// supervisor, and the /api/restart watcher. Never returns.
pub async fn run(shared: Arc<Shared>, open_ui_browser: bool) {
    let cfg = shared.config.read().unwrap().clone();

    // Capture file (append).
    if !cfg.out.trim().is_empty() {
        match std::fs::OpenOptions::new().create(true).append(true).open(&cfg.out) {
            Ok(f) => *shared.out.lock().unwrap() = Some(std::io::BufWriter::new(f)),
            Err(e) => eprintln!("[!] cannot open capture file {}: {e}", cfg.out),
        }
    }

    // Proxy is manual-only: it starts via the UI/API START button, never on
    // app launch. Same for pcap — both are opt-in capture sessions.
    eprintln!("[*] proxy idle — use the UI START PROXY / PCAP buttons");

    // Web UI (tracked so /api/ui/restart can rebind it).
    let ui_addr = cfg.ui.trim().to_string();
    if !ui_addr.is_empty() {
        let sh = Arc::clone(&shared);
        let ui_listen = ui_addr.clone();
        let h = tokio::spawn(async move {
            if let Err(e) = ui::serve(sh, ui_listen).await {
                eprintln!("[!] UI server stopped: {e}");
            }
        });
        *shared.ui_task.lock().unwrap() = Some(h);
        if open_ui_browser {
            open_browser(&format!("http://{ui_addr}"));
        }
    }

    if cfg.redirect {
        eprintln!("[*] redirect ON — rewritten targets point at {}:{}+", cfg.redirect_ip, cfg.redirect_base);
    }

    // UI rebind supervisor: /api/ui/restart bumps ui_restart; we abort the
    // current listener and serve on the (possibly new) configured address.
    {
        let sh = Arc::clone(&shared);
        tokio::spawn(async move {
            let mut seen = sh.ui_restart.load(std::sync::atomic::Ordering::Relaxed);
            loop {
                tokio::time::sleep(Duration::from_millis(300)).await;
                let n = sh.ui_restart.load(std::sync::atomic::Ordering::Relaxed);
                if n == seen {
                    continue;
                }
                seen = n;
                if let Some(h) = sh.ui_task.lock().unwrap().take() {
                    h.abort();
                }
                let addr = sh.config.read().unwrap().ui.trim().to_string();
                if addr.is_empty() {
                    eprintln!("[*] UI disabled by config");
                    continue;
                }
                let sh2 = Arc::clone(&sh);
                let a2 = addr.clone();
                let h = tokio::spawn(async move {
                    if let Err(e) = ui::serve(sh2, a2).await {
                        eprintln!("[!] UI server stopped: {e}");
                    }
                });
                *sh.ui_task.lock().unwrap() = Some(h);
                eprintln!("[*] UI rebound → http://{addr}");
            }
        });
    }

    // Watch for /api/restart (full process re-exec with saved config).
    loop {
        tokio::time::sleep(Duration::from_millis(400)).await;
        if shared.restart.load(std::sync::atomic::Ordering::Relaxed) != 0 {
            eprintln!("[*] restart requested — re-launching");
            if let Ok(exe) = std::env::current_exe() {
                let _ = std::process::Command::new(exe)
                    .arg("--config")
                    .arg(&shared.config_path)
                    .spawn();
            }
            std::process::exit(0);
        }
    }
}
