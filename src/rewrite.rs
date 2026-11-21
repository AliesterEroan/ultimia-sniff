//! S->C payload rewriting: repoint connect-target fields (server lists,
//! enter-server, character-select, world-enter, go-back-lobby) at local
//! redirect listeners so every subsequent game connection is captured.
//! Ported from sniff_proxy.py `plan_sites` / `rewrite_payload`.

use crate::state::Shared;
use std::sync::Arc;

fn rd_str8(b: &[u8], off: usize) -> Option<(Vec<u8>, usize)> {
    if off + 2 > b.len() {
        return None;
    }
    let n = u16::from_le_bytes([b[off], b[off + 1]]) as usize;
    if off + 2 + n > b.len() {
        return None;
    }
    Some((b[off + 2..off + 2 + n].to_vec(), off + 2 + n))
}

fn wr_str8(s: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(2 + s.len());
    v.extend_from_slice(&(s.len() as u16).to_le_bytes());
    v.extend_from_slice(s);
    v
}

fn rd_u16(b: &[u8], off: usize) -> Option<u16> {
    if off + 2 > b.len() {
        return None;
    }
    Some(u16::from_le_bytes([b[off], b[off + 1]]))
}

struct Site {
    host_off: usize,   // offset of the str8 host field
    host: Vec<u8>,
    port: u16,
    port_off: usize,   // offset of the u16 port field
}

fn plan_sites(main: u8, sub: u8, payload: &[u8]) -> Vec<Site> {
    let mut sites = Vec::new();
    let push = |sites: &mut Vec<Site>, host_off: usize, host: Vec<u8>, port: Option<u16>, port_off: usize| {
        if let Some(port) = port {
            sites.push(Site { host_off, host, port, port_off });
        }
    };
    match (main, sub) {
        // ENTER_SERVER: str8 ip, u16 port
        (2, 0x11) => {
            if let Some((host, next)) = rd_str8(payload, 0) {
                push(&mut sites, 0, host, rd_u16(payload, next), next);
            }
        }
        // SERVER_LIST: u8, i8 count, rows of [u16 port, str8 name, str8 host, u32, u32, u8]
        (2, 4) => {
            if payload.len() >= 2 {
                let mut off = 2usize;
                for _ in 0..payload[1].min(127) {
                    if off + 4 > payload.len() {
                        break;
                    }
                    let port = rd_u16(payload, off + 2);
                    let Some((_, n1)) = rd_str8(payload, off + 4) else { break };
                    let Some((host, n2)) = rd_str8(payload, n1) else { break };
                    push(&mut sites, n1, host, port, off + 2);
                    off = n2 + 9; // +u32 load,+u32 flags,+u8
                }
            }
        }
        // SELECT_CHARACTER_RES / WORLD_ENTER_RES: 5xu32+2xu64 then str8,u16
        (3, 0x14) | (4, 0x02) => {
            if let Some((host, next)) = rd_str8(payload, 36) {
                push(&mut sites, 36, host, rd_u16(payload, next), next);
            }
        }
        // GOBACK_LOBBY: u32,u32,str8,u16,...
        (3, 0x60) => {
            if let Some((host, next)) = rd_str8(payload, 8) {
                push(&mut sites, 8, host, rd_u16(payload, next), next);
            }
        }
        _ => {}
    }
    sites
}

/// Rewrite connect targets in `payload`; returns (new_payload, notes).
pub async fn rewrite_payload(
    shared: &Arc<Shared>,
    main: u8,
    sub: u8,
    payload: &[u8],
) -> (Option<Vec<u8>>, Vec<String>) {
    let sites = plan_sites(main, sub, payload);
    if sites.is_empty() {
        return (None, vec![]);
    }
    let redir_ip = shared.redir_ip.read().unwrap().clone();
    // Resolve local ports for every distinct real target first.
    let mut targets: HashMap<(String, u16), u16> = HashMap::new();
    for s in &sites {
        let Ok(host) = std::str::from_utf8(&s.host) else { continue };
        if host == redir_ip {
            continue;
        }
        let key = (host.to_string(), s.port);
        if !targets.contains_key(&key) {
            let lp = crate::proxy::ensure_redirect(Arc::clone(shared), host, s.port).await;
            targets.insert(key, lp);
        }
    }
    if targets.is_empty() {
        return (None, vec![]);
    }
    let mut edits: Vec<(usize, usize, Vec<u8>)> = Vec::new();
    let mut notes = Vec::new();
    for s in &sites {
        let Ok(host) = std::str::from_utf8(&s.host) else { continue };
        let Some(&lp) = targets.get(&(host.to_string(), s.port)) else { continue };
        notes.push(format!("{host}:{}->{redir_ip}:{lp}", s.port));
        edits.push((s.port_off, s.port_off + 2, lp.to_le_bytes().to_vec()));
        edits.push((s.host_off, s.host_off + 2 + s.host.len(), wr_str8(redir_ip.as_bytes())));
    }
    if edits.is_empty() {
        return (None, vec![]);
    }
    let mut out = payload.to_vec();
    edits.sort_by(|a, b| b.0.cmp(&a.0));
    for (a, b, new) in edits {
        out.splice(a..b, new);
    }
    (Some(out), notes)
}

use std::collections::HashMap;
