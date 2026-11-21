//! Built-in web UI: packet feed (SSE), settings (sniff.json), credits.
//! Hand-rolled HTTP/1.1 on tokio — no web framework needed for this size.

use crate::config::Config;
use crate::state::Shared;
use serde_json::json;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const INDEX_HTML: &str = include_str!("index.html");
const HERO_JPG: &[u8] = include_bytes!("../assets/img/hero.jpg");
const ICON_PNG: &[u8] = include_bytes!("../assets/img/icon.png");
const FONT_CHAKRA: &[u8] = include_bytes!("../assets/fonts/chakra-petch-700.woff2");
const FONT_RAJDHANI_600: &[u8] = include_bytes!("../assets/fonts/rajdhani-600.woff2");
const FONT_RAJDHANI_700: &[u8] = include_bytes!("../assets/fonts/rajdhani-700.woff2");
const FONT_TEKO: &[u8] = include_bytes!("../assets/fonts/teko-700.woff2");

pub async fn serve(shared: Arc<Shared>, ui_addr: String) -> Result<(), String> {
    let listener = TcpListener::bind(ui_addr.as_str())
        .await
        .map_err(|e| format!("UI bind {ui_addr}: {e}"))?;
    eprintln!("[*] UI: http://{ui_addr}");
    loop {
        match listener.accept().await {
            Ok((mut sock, _)) => {
                let sh = Arc::clone(&shared);
                tokio::spawn(async move { handle_client(&mut sock, sh).await });
            }
            Err(e) => {
                eprintln!("[!] UI accept: {e}");
            }
        }
    }
}

/// Resolve a (possibly relative) capture path against the config file's dir.
pub(crate) fn resolve_out(config_path: &str, out: &str) -> std::path::PathBuf {
    let p = std::path::Path::new(out);
    if p.is_absolute() {
        return p.to_path_buf();
    }
    let base = std::path::Path::new(config_path)
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    base.join(p)
}

fn respond_head(status: &str, ctype: &str, len: usize) -> Vec<u8> {
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {len}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n"
    )
    .into_bytes()
}

async fn handle_client(sock: &mut tokio::net::TcpStream, shared: Arc<Shared>) {
    let mut buf = Vec::with_capacity(8192);
    let mut tmp = [0u8; 8192];
    // Read headers (cap 64 KiB).
    let header_end = loop {
        if let Some(p) = find_subslice(&buf, b"\r\n\r\n") {
            break p + 4;
        }
        if buf.len() > 65536 {
            return;
        }
        match sock.read(&mut tmp).await {
            Ok(0) | Err(_) => return,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut lines = head.lines();
    let req = lines.next().unwrap_or("");
    let mut parts = req.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("/");
    let path = target.split('?').next().unwrap_or("/");
    let query = target.split_once('?').map(|(_, q)| q).unwrap_or("");

    // Content-Length for POST bodies.
    let mut content_len = 0usize;
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse().unwrap_or(0);
            }
        }
    }
    let mut body = buf[header_end..].to_vec();
    while body.len() < content_len {
        match sock.read(&mut tmp).await {
            Ok(0) | Err(_) => return,
            Ok(n) => body.extend_from_slice(&tmp[..n]),
        }
    }
    body.truncate(content_len);

    match (method, path) {
        ("GET", "/") => send_bytes(sock, &respond_head("200 OK", "text/html; charset=utf-8", INDEX_HTML.len()), INDEX_HTML.as_bytes()).await,
        ("GET", "/assets/img/hero.jpg") => send_bytes(sock, &respond_head("200 OK", "image/jpeg", HERO_JPG.len()), HERO_JPG).await,
        ("GET", "/assets/img/icon.png") => send_bytes(sock, &respond_head("200 OK", "image/png", ICON_PNG.len()), ICON_PNG).await,
        ("GET", "/assets/fonts/chakra-petch-700.woff2") => send_bytes(sock, &respond_head("200 OK", "font/woff2", FONT_CHAKRA.len()), FONT_CHAKRA).await,
        ("GET", "/assets/fonts/rajdhani-600.woff2") => send_bytes(sock, &respond_head("200 OK", "font/woff2", FONT_RAJDHANI_600.len()), FONT_RAJDHANI_600).await,
        ("GET", "/assets/fonts/rajdhani-700.woff2") => send_bytes(sock, &respond_head("200 OK", "font/woff2", FONT_RAJDHANI_700.len()), FONT_RAJDHANI_700).await,
        ("GET", "/assets/fonts/teko-700.woff2") => send_bytes(sock, &respond_head("200 OK", "font/woff2", FONT_TEKO.len()), FONT_TEKO).await,
        ("GET", "/api/state") => {
            let mut v = shared.state_json();
            v["config_path"] = json!(shared.config_path);
            send_json(sock, &v).await;
        }
        ("GET", "/api/recent") => {
            let recent: Vec<_> = shared.recent.lock().unwrap().iter().map(|r| r.to_json()).collect();
            send_json(sock, &json!(recent)).await;
        }
        ("GET", "/api/stream") => sse(sock, shared).await,
        ("GET", "/api/clear") => {
            shared.recent.lock().unwrap().clear();
            shared.packets.store(0, std::sync::atomic::Ordering::Relaxed);
            send_bytes(sock, &respond_head("200 OK", "text/plain", 2), b"ok").await;
        }
        ("GET", "/api/export") => {
            // Capture file on disk wins; fall back to the in-memory ring so
            // EXPORT still works when no file is configured.
            let cfg = shared.config.read().unwrap().clone();
            let full = resolve_out(&shared.config_path, cfg.out.trim());
            let text = std::fs::read_to_string(&full).ok().filter(|s| !s.is_empty()).unwrap_or_else(|| {
                let mut t = String::new();
                for r in shared.recent.lock().unwrap().iter() {
                    t.push_str(&r.to_json().to_string());
                    t.push('\n');
                }
                t
            });
            let rows: Vec<serde_json::Value> =
                text.lines().filter_map(|l| serde_json::from_str(l).ok()).collect();
            let session = full.file_stem().map(|s| s.to_string_lossy().into_owned())
                .filter(|s| !s.is_empty()).unwrap_or_else(|| "capture".into());
            let stamp = utc_stamp();
            let fmt = query.split('&').find_map(|kv| kv.strip_prefix("format=")).unwrap_or("jsonl");
            let (ctype, ext, bytes, attach) = match fmt {
                "csv" => ("text/csv; charset=utf-8", "csv", rows_to_csv(&rows).into_bytes(), true),
                "txt" => ("text/plain; charset=utf-8", "txt", rows_to_txt(&rows, &session, &stamp).into_bytes(), true),
                "html" => ("text/html; charset=utf-8", "html", rows_to_report(&rows, &session, &stamp).into_bytes(), false),
                _ => ("application/x-ndjson", "jsonl", text.into_bytes(), true),
            };
            let fname = format!("ultimia-sniff_{session}_{}.{ext}", utc_fname());
            let disp = if attach {
                format!("Content-Disposition: attachment; filename=\"{fname}\"\r\n")
            } else {
                String::new()
            };
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: {ctype}\r\n{disp}X-Packet-Count: {}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
                rows.len(), bytes.len()
            )
            .into_bytes();
            send_bytes(sock, &head, &bytes).await;
        }
        ("POST", "/api/write-file") => {
            // path=<urlencoded absolute path>; body = file bytes. Called after
            // the native save dialog picks a destination.
            let path = query
                .split('&')
                .find_map(|kv| kv.strip_prefix("path="))
                .map(percent_decode)
                .unwrap_or_default();
            if path.is_empty() {
                send_json(sock, &json!({"ok": false, "error": "missing path"})).await;
            } else if body.len() > 256 * 1024 * 1024 {
                send_json(sock, &json!({"ok": false, "error": "file too large"})).await;
            } else {
                // Bare filenames resolve into the capture file's folder so a
                // browser prompt can just say "name.jsonl"; then absolutize
                // so OPEN FILE / explorer always get a full path.
                let path = {
                    let p = std::path::PathBuf::from(&path);
                    let p = if p.is_absolute() {
                        p
                    } else {
                        let cfg = shared.config.read().unwrap().clone();
                        let cap = resolve_out(&shared.config_path, cfg.out.trim());
                        cap.parent()
                            .map(|d| d.join(&p))
                            .unwrap_or(p)
                    };
                    std::env::current_dir()
                        .ok()
                        .map(|d| d.join(&p))
                        .unwrap_or(p)
                        .components()
                        .collect::<std::path::PathBuf>()
                };
                let path = path.display().to_string();
                match std::fs::write(&path, &body) {
                    Ok(()) => {
                        *shared.last_export.lock().unwrap() = Some(path.clone());
                        send_json(sock, &json!({"ok": true, "path": path})).await
                    }
                    Err(e) => send_json(sock, &json!({"ok": false, "error": e.to_string()})).await,
                }
            }
        }
        ("POST", "/api/open-capture") => {
            // OPEN FILE leads to the last EXPORT when there is one, else the
            // raw capture file.
            let last = shared.last_export.lock().unwrap().clone();
            let full = match last {
                Some(p) if std::path::Path::new(&p).exists() => {
                    std::path::PathBuf::from(p)
                }
                _ => {
                    let cfg = shared.config.read().unwrap().clone();
                    resolve_out(&shared.config_path, cfg.out.trim())
                }
            };
            // Explorer /select needs an absolute path — a relative one drops
            // it on This PC. current_dir join avoids the \\?\ verbatim prefix
            // canonicalize adds, which explorer also rejects.
            let full = std::env::current_dir()
                .ok()
                .map(|d| d.join(&full))
                .unwrap_or(full)
                .components()
                .collect::<std::path::PathBuf>();
            #[cfg(windows)]
            {
                use std::os::windows::process::CommandExt;
                // /select, needs an existing file; otherwise open its folder.
                let arg = if full.exists() {
                    format!("/select,{}", full.display())
                } else {
                    full.parent()
                        .map(|p| p.display().to_string())
                        .unwrap_or_else(|| ".".into())
                };
                let _ = std::process::Command::new("explorer")
                    .arg(arg)
                    .creation_flags(0x0800_0000)
                    .spawn();
            }
            send_json(sock, &json!({"ok": true})).await;
        }
        ("POST", "/api/proxy/start") => {
            match crate::proxy::start_proxy(&shared) {
                Ok(()) => send_json(sock, &json!({"ok": true, "note": "proxy started"})).await,
                Err(e) => send_json(sock, &json!({"ok": false, "error": e})).await,
            }
        }
        ("POST", "/api/proxy/stop") => {
            shared.stop_proxy();
            send_json(sock, &json!({"ok": true, "note": "proxy stopped"})).await;
        }
        ("POST", "/api/pcap/start") => {
            match crate::pcapcap::start(&shared) {
                Ok(dev) => {
                    shared.pcap_running.store(true, std::sync::atomic::Ordering::Relaxed);
                    *shared.pcap_device.write().unwrap() = dev;
                    send_json(sock, &json!({"ok": true, "note": "pcap started"})).await;
                }
                Err(e) => send_json(sock, &json!({"ok": false, "error": e})).await,
            }
        }
        ("POST", "/api/pcap/stop") => {
            crate::pcapcap::stop();
            shared.pcap_running.store(false, std::sync::atomic::Ordering::Relaxed);
            *shared.pcap_device.write().unwrap() = String::new();
            send_json(sock, &json!({"ok": true, "note": "pcap stopped"})).await;
        }
        ("POST", "/api/ui/restart") => {
            // The supervisor task in main does the actual rebind — spawning
            // ui::serve from inside its own request handler would recurse.
            shared.ui_restart.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            send_json(sock, &json!({"ok": true, "note": "restarting UI…"})).await;
        }
        ("GET", "/api/config") => {
            let cfg = shared.config.read().unwrap().clone();
            send_json(sock, &json!({"config": cfg, "path": shared.config_path})).await;
        }
        ("POST", "/api/config") => {
            match serde_json::from_slice::<Config>(&body) {
                Ok(cfg) => {
                    if let Err(e) = validate(&cfg) {
                        send_json(sock, &json!({"ok": false, "error": e})).await;
                        return;
                    }
                    if let Err(e) = cfg.save(std::path::Path::new(&shared.config_path)) {
                        send_json(sock, &json!({"ok": false, "error": format!("save failed: {e}")})).await;
                        return;
                    }
                    *shared.config.write().unwrap() = cfg.clone();
                    // Live-apply everything that doesn't need a rebind.
                    shared
                        .redirect_enabled
                        .store(cfg.redirect, std::sync::atomic::Ordering::Relaxed);
                    *shared.redir_ip.write().unwrap() = cfg.redirect_ip.clone();
                    *shared.redir_base.write().unwrap() = cfg.redirect_base;
                    // Reopen the capture file (empty path = memory only).
                    *shared.out.lock().unwrap() = if cfg.out.trim().is_empty() {
                        None
                    } else {
                        std::fs::OpenOptions::new()
                            .create(true)
                            .append(true)
                            .open(&cfg.out)
                            .ok()
                            .map(std::io::BufWriter::new)
                    };
                    send_json(sock, &json!({
                        "ok": true,
                        "note": "saved — redirect/capture applied live; STOP+START proxy or RESTART for listen/target/UI changes"
                    })).await;
                }
                Err(e) => send_json(sock, &json!({"ok": false, "error": format!("bad JSON: {e}")})).await,
            }
        }
        ("POST", "/api/restart") => {
            shared.restart.store(1, std::sync::atomic::Ordering::Relaxed);
            send_json(sock, &json!({"ok": true, "note": "restarting…"})).await;
        }
        _ => {
            send_bytes(sock, &respond_head("404 Not Found", "text/plain", 9), b"not found").await;
        }
    }
}

/// Flat packet field as a string (numbers stringified, null/missing = empty).
fn field_str(v: &serde_json::Value, k: &str) -> String {
    match v.get(k) {
        Some(serde_json::Value::String(s)) => s.clone(),
        Some(serde_json::Value::Null) | None => String::new(),
        Some(x) => x.to_string(),
    }
}

/// Pure keep-alive / movement noise dropped from readable exports.
fn is_noise(modname: &str, subname: &str) -> bool {
    matches!((modname, subname), ("System", "Ping") | ("System", "KeepAlive")) || modname == "Move"
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
        .replace('"', "&quot;").replace('\'', "&#39;")
}

/// CSV (one row per packet) for Excel. Every field is hex, a number, a
/// direction enum, or a trusted opcode-table name — none can begin with
/// =,+,-,@ — so no formula-injection guard is needed; quoting handles
/// commas/quotes/newlines.
fn rows_to_csv(rows: &[serde_json::Value]) -> String {
    const COLS: [&str; 12] = ["t", "dir", "seq", "mode", "key", "size", "mod", "sub", "modname", "subname", "body_len", "body_hex"];
    let mut out = String::from(COLS.join(","));
    out.push('\n');
    let esc = |v: &str| -> String {
        if v.contains([',', '"', '\n', '\r']) {
            format!("\"{}\"", v.replace('"', "\"\""))
        } else {
            v.to_string()
        }
    };
    for v in rows {
        let row: Vec<String> = COLS.iter().map(|k| esc(&field_str(v, k))).collect();
        out.push_str(&row.join(","));
        out.push('\n');
    }
    out
}

/// Readable plain-text log, noise filtered, one line per packet.
fn rows_to_txt(rows: &[serde_json::Value], session: &str, stamp: &str) -> String {
    let shown: Vec<&serde_json::Value> = rows.iter()
        .filter(|v| !is_noise(&field_str(v, "modname"), &field_str(v, "subname")))
        .collect();
    let mut out = format!(
        "# Ultimia Sniff capture — {session}\n# exported {stamp} — {} packets total, {} shown (Ping/KeepAlive/Move filtered)\n# time dir module/sub seq mode size len body_hex\n",
        rows.len(), shown.len()
    );
    for v in shown {
        out.push_str(&format!(
            "{} {} {}/{} seq={} mode={} size={} len={} {}\n",
            field_str(v, "t"), field_str(v, "dir"), field_str(v, "modname"), field_str(v, "subname"),
            field_str(v, "seq"), field_str(v, "mode"), field_str(v, "size"), field_str(v, "body_len"), field_str(v, "body_hex")
        ));
    }
    out
}

/// Print-ready HTML report (light theme for clean PDF). Noise filtered; table
/// capped for print sanity — CSV/JSONL carry the complete capture. Every field
/// is HTML-escaped because the frontend injects this via innerHTML.
fn rows_to_report(rows: &[serde_json::Value], session: &str, stamp: &str) -> String {
    const REPORT_CAP: usize = 2000;
    let shown: Vec<&serde_json::Value> = rows.iter()
        .filter(|v| !is_noise(&field_str(v, "modname"), &field_str(v, "subname")))
        .collect();
    let c2s = shown.iter().filter(|v| field_str(v, "dir") == "C->S").count();
    let s2c = shown.len().saturating_sub(c2s);
    let mut h = String::from(
        "<style>\
        .rpt{font-family:'Segoe UI',Arial,sans-serif;color:#1a1a1a;background:#fff;padding:24px;max-width:1100px;margin:0 auto;-webkit-print-color-adjust:exact;print-color-adjust:exact}\
        .rpt h1{font-size:20px;margin:0 0 6px}\
        .rpt .meta{font-size:12px;color:#444;margin-bottom:3px}\
        .rpt .note{font-size:11px;color:#8a6d00;background:#fff8e1;border:1px solid #ffe08a;padding:6px 8px;border-radius:4px;margin:10px 0}\
        .rpt table{border-collapse:collapse;width:100%;font-size:11px;margin-top:10px;background:#fff;border:1px solid #ccc;border-radius:0;overflow:visible;box-shadow:none}\
        .rpt th,.rpt td{border:1px solid #ccc;padding:3px 6px;text-align:left;vertical-align:top;background:#fff;color:#1a1a1a;font-size:11px}\
        .rpt th{background:#f0f0f0;color:#111;font-weight:700;text-transform:uppercase;letter-spacing:1px;font-family:'Chakra Petch','Segoe UI',Arial,sans-serif;font-size:10px;position:static}\
        .rpt tbody tr:hover td{background:#fff}\
        .rpt tbody tr:nth-child(even) td{background:#e9e9e9}\
        .rpt td.hex{font-family:'Consolas','Courier New',monospace;word-break:break-all;color:#333}\
        </style>",
    );
    h.push_str(&format!(
        "<div class='rpt'><h1>Ultimia Sniff — Capture Report</h1>\
        <div class='meta'>Session: <b>{}</b> &nbsp;•&nbsp; Exported: {}</div>\
        <div class='meta'>{} packets captured • {} shown (Ping/KeepAlive/Move filtered) • C→S {} • S→C {}</div>\
        <div class='note'>Local capture — may contain auth/session material. Keep private; do not share or commit.</div>",
        html_escape(session), html_escape(stamp), rows.len(), shown.len(), c2s, s2c
    ));
    if shown.len() > REPORT_CAP {
        h.push_str(&format!(
            "<div class='meta'>Showing first {REPORT_CAP} of {} shown packets — export CSV/JSONL for the complete capture.</div>",
            shown.len()
        ));
    }
    h.push_str("<table><thead><tr><th>#</th><th>time</th><th>dir</th><th>module/sub</th><th>seq</th><th>mode</th><th>size</th><th>len</th><th>payload (decrypted hex)</th></tr></thead><tbody>");
    for (i, v) in shown.iter().take(REPORT_CAP).enumerate() {
        h.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}/{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td class='hex'>{}</td></tr>",
            i + 1,
            html_escape(&field_str(v, "t")), html_escape(&field_str(v, "dir")),
            html_escape(&field_str(v, "modname")), html_escape(&field_str(v, "subname")),
            html_escape(&field_str(v, "seq")), html_escape(&field_str(v, "mode")),
            html_escape(&field_str(v, "size")), html_escape(&field_str(v, "body_len")),
            html_escape(&field_str(v, "body_hex"))
        ));
    }
    h.push_str("</tbody></table></div>");
    h
}

/// UTC calendar parts from the system clock (no chrono dependency).
fn utc_parts() -> (i64, u32, u32, u32, u32, u32) {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0) as i64;
    let (days, rem) = (secs.div_euclid(86400), secs.rem_euclid(86400));
    let (h, mi, s) = ((rem / 3600) as u32, ((rem % 3600) / 60) as u32, (rem % 60) as u32);
    // Howard Hinnant's civil_from_days.
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    let y = if m <= 2 { y + 1 } else { y };
    (y, m, d, h, mi, s)
}

fn utc_stamp() -> String {
    let (y, m, d, h, mi, s) = utc_parts();
    format!("{y:04}-{m:02}-{d:02} {h:02}:{mi:02}:{s:02} UTC")
}

fn utc_fname() -> String {
    let (y, m, d, h, mi, _) = utc_parts();
    format!("{y:04}-{m:02}-{d:02}_{h:02}{mi:02}")
}

fn validate(cfg: &Config) -> Result<(), String> {
    if !cfg.listen.trim().is_empty() {
        cfg.listen.trim().parse::<std::net::SocketAddr>().map_err(|_| "listen must be ip:port".to_string())?;
    }
    if !cfg.ui.trim().is_empty() {
        cfg.ui.trim().parse::<std::net::SocketAddr>().map_err(|_| "ui must be ip:port".to_string())?;
    }
    if !cfg.target.trim().is_empty() {
        Config::split_host_port(&cfg.target, "target")?;
    }
    if !cfg.redirect_ip.trim().is_empty() {
        cfg.redirect_ip.trim().parse::<std::net::IpAddr>().map_err(|_| "redirect_ip must be an IP".to_string())?;
    }
    if cfg.redirect_base == 0 {
        return Err("redirect_base must be > 0".into());
    }
    Ok(())
}

async fn send_bytes(sock: &mut tokio::net::TcpStream, head: &[u8], body: &[u8]) {
    let _ = sock.write_all(head).await;
    let _ = sock.write_all(body).await;
    let _ = sock.shutdown().await;
}

async fn send_json(sock: &mut tokio::net::TcpStream, v: &serde_json::Value) {
    let body = v.to_string();
    let head = respond_head("200 OK", "application/json", body.len());
    send_bytes(sock, &head, body.as_bytes()).await;
}

async fn sse(sock: &mut tokio::net::TcpStream, shared: Arc<Shared>) {
    let mut rx = shared.tx.subscribe();
    let head = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n";
    if sock.write_all(head).await.is_err() {
        return;
    }
    let _ = sock.flush().await;
    loop {
        match tokio::time::timeout(Duration::from_secs(15), rx.recv()).await {
            Ok(Ok(line)) => {
                if sock.write_all(format!("data: {line}\n\n").as_bytes()).await.is_err() {
                    return;
                }
            }
            Ok(Err(tokio::sync::broadcast::error::RecvError::Lagged(_))) => continue,
            Ok(Err(_)) => return,
            Err(_) => {
                if sock.write_all(b": keepalive\n\n").await.is_err() {
                    return;
                }
            }
        }
        let _ = sock.flush().await;
    }
}

/// Minimal percent-decoder for query values (UTF-8 pass-through).
fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(if bytes[i] == b'+' { b' ' } else { bytes[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn find_subslice(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sample() -> Vec<serde_json::Value> {
        vec![
            json!({"t":1794622607.55,"dir":"C->S","seq":681,"mode":3,"key":169,"size":34,"mod":1,"sub":6,"modname":"System","subname":"Ping","body_len":23,"body_hex":"01060076"}),
            json!({"t":1794622608.0,"dir":"S->C","seq":1,"mode":0,"key":0,"size":40,"mod":32,"sub":1,"modname":"Post","subname":"SendList","body_len":30,"body_hex":"aabbcc"}),
            json!({"t":1794622609.0,"dir":"C->S","seq":2,"mode":1,"key":5,"size":20,"mod":9,"sub":2,"modname":"Move","subname":"Run","body_len":10,"body_hex":"ff00"}),
        ]
    }

    #[test]
    fn csv_has_header_and_quotes_special_chars() {
        let rows = vec![json!({"modname":"A,B","subname":"x\"y","body_hex":"00"})];
        let csv = rows_to_csv(&rows);
        assert!(csv.starts_with("t,dir,seq,mode,key,size,mod,sub,modname,subname,body_len,body_hex\n"));
        assert!(csv.contains("\"A,B\""));
        assert!(csv.contains("\"x\"\"y\""));
    }

    #[test]
    fn csv_null_field_is_empty_not_literal_null() {
        let rows = vec![json!({"mod":serde_json::Value::Null,"subname":"Ping"})];
        let line = rows_to_csv(&rows).lines().nth(1).unwrap().to_string();
        assert_eq!(line.split(',').nth(6).unwrap(), "");
    }

    #[test]
    fn txt_filters_noise_and_counts() {
        let txt = rows_to_txt(&sample(), "sess", "2026-11-15 00:00:00 UTC");
        assert!(txt.contains("Post/SendList"));
        assert!(!txt.contains("System/Ping"));
        assert!(!txt.contains("Move/Run"));
        assert!(txt.contains("3 packets total, 1 shown"));
    }

    #[test]
    fn report_escapes_html() {
        let rows = vec![json!({"modname":"<script>","subname":"x&y","dir":"C->S","body_hex":"<b>","t":1.0,"seq":1,"mode":0,"size":1,"body_len":1})];
        let h = rows_to_report(&rows, "sess<1>", "stamp");
        assert!(!h.contains("<script>"));
        assert!(h.contains("&lt;script&gt;"));
        assert!(h.contains("x&amp;y"));
        assert!(h.contains("sess&lt;1&gt;"));
    }

    #[test]
    fn report_caps_rows_for_print() {
        let rows: Vec<_> = (0..2500).map(|i| json!({"modname":"Post","subname":"Send","dir":"C->S","t":i,"seq":i,"mode":0,"size":1,"body_len":1,"body_hex":"00"})).collect();
        let h = rows_to_report(&rows, "s", "stamp");
        assert!(h.contains("Showing first 2000 of 2500"));
        assert_eq!(h.matches("<tr><td>").count(), 2000);
    }

    #[test]
    fn report_rows_stay_visible_in_print() {
        let h = rows_to_report(&sample(), "s", "stamp");
        // Backgrounds must survive Save-as-PDF, and rows need a visible stripe
        // plus borders that print even when background graphics are off.
        assert!(h.contains("print-color-adjust:exact"));
        assert!(h.contains("tbody tr:nth-child(even) td{background:#e9e9e9}"));
        assert!(h.contains("border:1px solid #ccc"));
        // Compact report header: uppercase Chakra Petch, dark text on light bg
        // (set explicitly so the host's dark-gradient/orange th cannot leak in).
        assert!(h.contains("text-transform:uppercase;letter-spacing:1px;font-family:'Chakra Petch'"));
        assert!(h.contains(".rpt th{background:#f0f0f0;color:#111"));
        // The report is injected into the themed app page: the host's dark
        // table background must not leak through transparent cells.
        assert!(h.contains("margin-top:10px;background:#fff"));
        assert!(h.contains("vertical-align:top;background:#fff"));
    }

    #[test]
    fn utc_stamp_is_well_formed() {
        let s = utc_stamp();
        assert_eq!(s.len(), 23);
        assert!(s.ends_with(" UTC"));
        assert_eq!(s.as_bytes()[4], b'-');
        assert_eq!(s.as_bytes()[13], b':');
        assert_eq!(utc_fname().len(), 15); // YYYY-MM-DD_HHMM
    }

    #[test]
    fn noise_predicate_matches_only_keepalive_and_move() {
        assert!(is_noise("System", "Ping"));
        assert!(is_noise("System", "KeepAlive"));
        assert!(is_noise("Move", "Run"));
        assert!(!is_noise("Post", "SendList"));
        assert!(!is_noise("System", "Pong"));
    }
}
