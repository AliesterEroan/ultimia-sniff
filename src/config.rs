//! sniff.json — persisted settings edited from the UI's SETTINGS tab.
//! CLI flags override file values for this run only (they are not written back
//! unless the user saves settings in the UI).

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const DEFAULT_CONFIG_NAME: &str = "sniff.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    /// Local address the game client connects to, e.g. "127.0.0.1:15001".
    /// Empty = proxy listener disabled (UI only).
    pub listen: String,
    /// Real server "host:port". Empty = proxy disabled.
    pub target: String,
    /// Web UI listen address, e.g. "127.0.0.1:8378". Empty = UI disabled.
    pub ui: String,
    /// Rewrite server-list/enter-server targets through local forwarders so
    /// every game-port connection is captured too.
    pub redirect: bool,
    /// IP written into rewritten packets (must be reachable by the client).
    pub redirect_ip: String,
    /// First local port for redirect listeners.
    pub redirect_base: u16,
    /// Append captures here as JSONL. Empty = memory only.
    pub out: String,
    /// Open the UI in the default browser on start.
    pub open_browser: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            listen: "127.0.0.1:15001".into(),
            target: String::new(),
            ui: "127.0.0.1:8378".into(),
            redirect: true,
            redirect_ip: "127.0.0.1".into(),
            redirect_base: 16000,
            out: String::new(),
            open_browser: true,
        }
    }
}

impl Config {
    /// Load `path`, falling back to defaults. Missing/invalid file = defaults.
    pub fn load(path: &Path) -> Self {
        match std::fs::read_to_string(path) {
            Ok(text) => serde_json::from_str(&text).unwrap_or_else(|e| {
                eprintln!("[!] {path:?}: invalid JSON ({e}) — using defaults");
                Self::default()
            }),
            Err(_) => Self::default(),
        }
    }

    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        let text = serde_json::to_string_pretty(self).expect("config serializes");
        std::fs::write(path, text)
    }

    /// Split "host:port"; returns (host, port) or an error string.
    pub fn split_host_port(value: &str, what: &str) -> Result<(String, u16), String> {
        let v = value.trim();
        let (h, p) = v.rsplit_once(':').ok_or_else(|| format!("{what} needs host:port"))?;
        if h.is_empty() {
            return Err(format!("{what} needs a host"));
        }
        let port: u16 = p.trim().parse().map_err(|_| format!("{what} port is not a number"))?;
        if port == 0 {
            return Err(format!("{what} port must be 1-65535"));
        }
        Ok((h.to_string(), port))
    }
}

/// Resolve the config path: --config arg, else sniff.json next to the exe,
/// else ./sniff.json.
pub fn default_config_path() -> PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let p = dir.join(DEFAULT_CONFIG_NAME);
            if p.exists() {
                return p;
            }
        }
    }
    PathBuf::from(DEFAULT_CONFIG_NAME)
}
