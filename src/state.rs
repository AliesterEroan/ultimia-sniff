//! Shared runtime state: counters, packet ring buffer, SSE broadcast,
//! redirect table, capture-file writer.

use crate::config::Config;
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tokio::sync::broadcast;

pub const RECENT_CAP: usize = 2000;

#[derive(Debug, Clone)]
pub struct PacketRec {
    pub t: f64,
    pub dir: &'static str, // "C->S" | "S->C"
    pub seq: u32,
    pub mode: u8,
    pub key: u8,
    pub size: u16,
    pub mod_: Option<u8>,
    pub sub: Option<u8>,
    pub modname: String,
    pub subname: String,
    pub body_hex: String,
    pub body_len: usize,
    pub redirect: Vec<String>,
}

impl PacketRec {
    pub fn to_json(&self) -> Value {
        let mut v = json!({
            "t": self.t,
            "dir": self.dir,
            "seq": self.seq,
            "mode": self.mode,
            "key": self.key,
            "size": self.size,
            "mod": self.mod_,
            "sub": self.sub,
            "modname": self.modname,
            "subname": self.subname,
            "body_hex": self.body_hex,
            "body_len": self.body_len,
        });
        if !self.redirect.is_empty() {
            v["redirect"] = json!(self.redirect);
        }
        v
    }
}

pub struct Shared {
    pub sessions: AtomicU64,
    pub packets: AtomicU64,
    pub redirects: AtomicU64,
    pub errors: AtomicU64,
    pub started: Instant,
    pub listen: std::sync::RwLock<String>,
    pub target: std::sync::RwLock<String>,
    pub recent: Mutex<VecDeque<PacketRec>>,
    /// SSE broadcast: one JSON object per packet line.
    pub tx: broadcast::Sender<String>,
    pub out: Mutex<Option<std::io::BufWriter<std::fs::File>>>,
    /// (host,port) -> local redirect listener port.
    pub redir: Mutex<HashMap<(String, u16), u16>>,
    pub redir_next: AtomicU64,
    pub redir_ip: std::sync::RwLock<String>,
    pub redir_base: std::sync::RwLock<u16>,
    pub redirect_enabled: std::sync::atomic::AtomicBool,
    /// Set by /api/restart — main loop watches and re-execs.
    pub restart: AtomicU64,
    /// Effective config (what the UI edits) + where it persists.
    pub config: std::sync::RwLock<Config>,
    pub config_path: String,
    /// Proxy accept-loop + every session/redirect task spawned from it.
    /// Aborting all of them = full proxy stop.
    pub proxy_tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
    pub proxy_running: AtomicBool,
    /// Passive npcap capture (official traffic, no redirect).
    pub pcap_running: AtomicBool,
    /// Device name the pcap capture opened on (empty when off).
    pub pcap_device: std::sync::RwLock<String>,
    /// The web-UI server task (independent of the proxy).
    pub ui_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
    /// Bumped by /api/ui/restart; the supervisor task in main rebinds the UI.
    pub ui_restart: AtomicU64,
    /// Per-module packet counts for the Overview "top modules" panel.
    pub module_counts: Mutex<HashMap<u8, u64>>,
    /// Last file written by /api/write-file (EXPORT); OPEN FILE prefers it.
    pub last_export: Mutex<Option<String>>,
}

impl Shared {
    pub fn new(config: Config, config_path: String) -> Arc<Self> {
        let (tx, _) = broadcast::channel(512);
        Arc::new(Self {
            sessions: AtomicU64::new(0),
            packets: AtomicU64::new(0),
            redirects: AtomicU64::new(0),
            errors: AtomicU64::new(0),
            started: Instant::now(),
            listen: std::sync::RwLock::new(String::new()),
            target: std::sync::RwLock::new(String::new()),
            recent: Mutex::new(VecDeque::with_capacity(RECENT_CAP)),
            tx,
            out: Mutex::new(None),
            redir: Mutex::new(HashMap::new()),
            redir_next: AtomicU64::new(0),
            redir_ip: std::sync::RwLock::new(config.redirect_ip.clone()),
            redir_base: std::sync::RwLock::new(config.redirect_base),
            redirect_enabled: std::sync::atomic::AtomicBool::new(config.redirect),
            restart: AtomicU64::new(0),
            config: std::sync::RwLock::new(config),
            config_path,
            proxy_tasks: Mutex::new(Vec::new()),
            proxy_running: AtomicBool::new(false),
            pcap_running: AtomicBool::new(false),
            pcap_device: std::sync::RwLock::new(String::new()),
            ui_task: Mutex::new(None),
            ui_restart: AtomicU64::new(0),
            module_counts: Mutex::new(HashMap::new()),
            last_export: Mutex::new(None),
        })
    }

    pub fn uptime(&self) -> String {
        let s = self.started.elapsed().as_secs();
        format!("{:02}:{:02}:{:02}", s / 3600, (s % 3600) / 60, s % 60)
    }

    /// Size of the configured capture file on disk (0 when memory-only).
    pub fn capture_bytes(&self) -> u64 {
        let out = self.config.read().unwrap().out.trim().to_string();
        if out.is_empty() {
            return 0;
        }
        let full = crate::ui::resolve_out(&self.config_path, &out);
        std::fs::metadata(full).map(|m| m.len()).unwrap_or(0)
    }

    /// Track a proxy-related task; finished handles are pruned on each call.
    pub fn track(&self, h: tokio::task::JoinHandle<()>) {
        let mut t = self.proxy_tasks.lock().unwrap();
        t.retain(|j| !j.is_finished());
        t.push(h);
    }

    /// Abort the proxy accept loop + every live session/redirect forwarder.
    pub fn stop_proxy(&self) {
        self.proxy_running.store(false, Ordering::Relaxed);
        for j in self.proxy_tasks.lock().unwrap().drain(..) {
            j.abort();
        }
        self.redir.lock().unwrap().clear();
    }

    pub fn state_json(&self) -> Value {
        json!({
            "listen": self.listen.read().unwrap().clone(),
            "target": self.target.read().unwrap().clone(),
            "sessions": self.sessions.load(Ordering::Relaxed),
            "packets": self.packets.load(Ordering::Relaxed),
            "redirects": self.redirects.load(Ordering::Relaxed),
            "errors": self.errors.load(Ordering::Relaxed),
            "uptime": self.uptime(),
            "proxy_running": self.proxy_running.load(Ordering::Relaxed),
            "pcap_running": self.pcap_running.load(Ordering::Relaxed),
            "pcap_device": self.pcap_device.read().unwrap().clone(),
            "pcap_c2s": crate::pcapcap::SEG_C2S.load(Ordering::Relaxed),
            "pcap_s2c": crate::pcapcap::SEG_S2C.load(Ordering::Relaxed),
            "pcap_frm_c2s": crate::pcapcap::FRM_C2S.load(Ordering::Relaxed),
            "pcap_frm_s2c": crate::pcapcap::FRM_S2C.load(Ordering::Relaxed),
            "capture_bytes": self.capture_bytes(),
            "top_modules": self.top_modules(6),
        })
    }

    /// Top modules by packet count: [{"mod": n, "name": "...", "count": n}].
    pub fn top_modules(&self, n: usize) -> Vec<Value> {
        let mut v: Vec<(u8, u64)> = self
            .module_counts
            .lock()
            .unwrap()
            .iter()
            .map(|(&k, &c)| (k, c))
            .collect();
        v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        v.truncate(n);
        v.into_iter()
            .map(|(m, c)| json!({"mod": m, "name": crate::opcodes::group_name(Some(m)), "count": c}))
            .collect()
    }

    pub fn log_packet(&self, rec: PacketRec) {
        self.packets.fetch_add(1, Ordering::Relaxed);
        if let Some(m) = rec.mod_ {
            *self.module_counts.lock().unwrap().entry(m).or_insert(0) += 1;
        }
        let line = rec.to_json().to_string();
        let _ = self.tx.send(line.clone());
        if let Ok(mut recent) = self.recent.lock() {
            if recent.len() >= RECENT_CAP {
                recent.pop_front();
            }
            recent.push_back(rec);
        }
        if let Ok(mut out) = self.out.lock() {
            if let Some(f) = out.as_mut() {
                let _ = writeln!(f, "{line}");
                let _ = f.flush();
            }
        }
    }
}
