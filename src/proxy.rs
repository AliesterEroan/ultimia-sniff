//! TCP proxy core: accept loop, bidirectional pumps, redirect forwarders.
//! Port of sniff_proxy.py `handle` / `pump` / `ensure_redirect`.

use crate::crypto::{self, Header as CHeader};
use crate::proto::{self, Step};
use crate::rewrite;
use crate::state::{PacketRec, Shared};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::net::{TcpListener, TcpStream};

/// Start the proxy listener from the current config. Returns an error string
/// on bad/missing settings or bind failure (bind failure surfaces async — the
/// task logs it; callers should also watch /api/state).
pub fn start_proxy(shared: &Arc<Shared>) -> Result<(), String> {
    if shared.proxy_running.load(std::sync::atomic::Ordering::Relaxed) {
        return Err("proxy already running".into());
    }
    let cfg = shared.config.read().unwrap().clone();
    let listen = cfg.listen.trim().to_string();
    let target = cfg.target.trim().to_string();
    if listen.is_empty() || target.is_empty() {
        return Err("listen and target must both be set".into());
    }
    let (host, port) = crate::config::Config::split_host_port(&target, "target")?;
    let sh = Arc::clone(shared);
    let h = tokio::spawn(async move {
        let r = bind_listen(&sh, &listen, (host, port)).await;
        // bind_listen only returns on bind failure — mark stopped.
        sh.proxy_running.store(false, std::sync::atomic::Ordering::Relaxed);
        if let Err(e) = r {
            eprintln!("[!] proxy failed: {e}");
        }
    });
    shared.track(h);
    shared.proxy_running.store(true, std::sync::atomic::Ordering::Relaxed);
    Ok(())
}

pub async fn bind_listen(shared: &Arc<Shared>, listen: &str, target: (String, u16)) -> Result<(), String> {
    let addr: SocketAddr = listen.parse().map_err(|_| format!("bad listen address {listen}"))?;
    let listener = TcpListener::bind(addr).await.map_err(|e| format!("bind {listen}: {e}"))?;
    *shared.listen.write().unwrap() = listen.to_string();
    *shared.target.write().unwrap() = format!("{}:{}", target.0, target.1);
    eprintln!("[*] sniff proxy {} -> {}:{}", listen, target.0, target.1);
    loop {
        match listener.accept().await {
            Ok((client, peer)) => {
                let sh = Arc::clone(shared);
                let t = target.clone();
                let rewrite = shared
                    .redirect_enabled
                    .load(std::sync::atomic::Ordering::Relaxed);
                spawn_session(client, t, sh, rewrite, peer.to_string());
            }
            Err(e) => {
                eprintln!("[!] accept: {e}");
                shared.errors.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        }
    }
}

/// Spawn (once) a local forwarder for a real host:port discovered in a
/// rewritten packet. Returns the local port the client should dial.
pub async fn ensure_redirect(shared: Arc<Shared>, host: &str, port: u16) -> u16 {
    {
        let map = shared.redir.lock().unwrap();
        if let Some(&lp) = map.get(&(host.to_string(), port)) {
            return lp;
        }
    }
    let redir_ip = shared.redir_ip.read().unwrap().clone();
    let redir_base = *shared.redir_base.read().unwrap();
    let lp = redir_base + shared.redir_next.fetch_add(1, std::sync::atomic::Ordering::Relaxed) as u16;
    {
        let mut map = shared.redir.lock().unwrap();
        map.insert((host.to_string(), port), lp);
    }
    shared.redirects.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    eprintln!("[redir] {host}:{port} -> {redir_ip}:{lp}");

    let ip: SocketAddr = format!("{redir_ip}:{lp}")
        .parse()
        .expect("redirect_ip:port parses");
    match TcpListener::bind(ip).await {
        Ok(listener) => {
            let sh = Arc::clone(&shared);
            let sh_listen = Arc::clone(&sh);
            let target = (host.to_string(), port);
            let h = tokio::spawn(async move {
                loop {
                    match listener.accept().await {
                        Ok((client, _)) => {
                            let sh2 = Arc::clone(&sh_listen);
                            let t = target.clone();
                            spawn_session(client, t, sh2, true, "redirect".to_string());
                        }
                        Err(_) => break,
                    }
                }
            });
            sh.track(h);
        }
        Err(e) => {
            eprintln!("[!] redirect bind {ip}: {e}");
            shared.errors.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }
    lp
}

/// Spawn a proxied session. The future is boxed as `Send` to break the
/// type-level recursion handle → pump → rewrite → ensure_redirect → handle,
/// which otherwise makes rustc unable to prove the chain is `Send`.
fn spawn_session(
    client: TcpStream,
    target: (String, u16),
    shared: Arc<Shared>,
    rewrite: bool,
    peer: String,
) {
    let fut: std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> =
        Box::pin(handle(client, target, Arc::clone(&shared), rewrite, peer));
    shared.track(tokio::spawn(fut));
}

async fn handle(client: TcpStream, target: (String, u16), shared: Arc<Shared>, rewrite_sc: bool, peer: String) {
    // Upstream connects to far servers are lossy — retry a few times before
    // giving up so a single dropped SYN doesn't kill the game session.
    let mut server = None;
    for attempt in 0..4u32 {
        match TcpStream::connect((target.0.as_str(), target.1)).await {
            Ok(s) => {
                server = Some(s);
                break;
            }
            Err(e) => {
                eprintln!("[!] upstream {}:{} attempt {}: {e}", target.0, target.1, attempt + 1);
                if attempt < 3 {
                    tokio::time::sleep(std::time::Duration::from_millis(400)).await;
                }
            }
        }
    }
    let Some(server) = server else {
        shared.errors.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        return;
    };
    shared.sessions.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    eprintln!("[+] session {peer} -> {}:{}", target.0, target.1);
    let (cr, cw) = tokio::io::split(client);
    let (sr, sw) = tokio::io::split(server);
    let (a, b) = tokio::join!(
        pump(cr, sw, "C->S", false, shared.clone(), RawTap::new(&peer, "c2s")),
        pump(sr, cw, "S->C", rewrite_sc, shared.clone(), RawTap::new(&peer, "s2c")),
    );
    let _ = (a, b);
    shared.sessions.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
}

fn to_ch(h: &proto::Header) -> CHeader {
    CHeader { flag: h.flag, key: h.key, size: h.size, seq: h.seq }
}

fn hex_head(body: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let n = body.len().min(256);
    let mut s = String::with_capacity(n * 2);
    for &b in &body[..n] {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 15) as usize] as char);
    }
    s
}

/// Rebuild a wire frame around `new_body` (plaintext main|sub|pad|filler|payload),
/// re-encrypting with the header's mode/key/seq and the NEW size (the AES nonce
/// covers size).
fn rebuild_frame(h: &proto::Header, new_body: &[u8]) -> Vec<u8> {
    let size = (proto::HDR + new_body.len()) as u16;
    let nh = proto::Header { size, ..*h };
    let ch = CHeader { size, ..to_ch(&nh) };
    let mut enc = new_body.to_vec();
    crypto::apply(nh.mode, &ch, &mut enc);
    let mut out = Vec::with_capacity(proto::HDR + enc.len());
    out.extend_from_slice(&nh.to_bytes());
    out.extend_from_slice(&enc);
    out
}

/// First-bytes tap: dumps up to `cap` bytes per direction to a per-session
/// file so unparseable protocols can be diagnosed after the fact.
struct RawTap {
    file: Option<std::fs::File>,
    remaining: usize,
}

impl RawTap {
    fn new(peer: &str, dir: &str) -> Self {
        let dir_name = peer.replace([':', '.'], "_");
        let path = format!("captures/raw_{dir_name}_{dir}.bin");
        let file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .ok();
        if file.is_some() {
            eprintln!("[tap] {path}");
        }
        Self { file, remaining: 4096 }
    }
    fn write(&mut self, bytes: &[u8]) {
        if self.remaining == 0 {
            return;
        }
        let n = bytes.len().min(self.remaining);
        if let Some(f) = self.file.as_mut() {
            use std::io::Write;
            let _ = f.write_all(&bytes[..n]);
        }
        self.remaining -= n;
    }
}

async fn pump(
    mut reader: ReadHalf<TcpStream>,
    mut writer: WriteHalf<TcpStream>,
    dir: &'static str,
    rewrite: bool,
    shared: Arc<Shared>,
    mut tap: RawTap,
) {
    let mut buf: Vec<u8> = Vec::with_capacity(1 << 16);
    let mut tmp = [0u8; 65536];
    loop {
        // Stall guard: if bytes are buffered but no complete frame arrives
        // within 3s (foreign protocol / bogus size field), forward the raw
        // bytes and resync instead of blackholing the stream.
        let read_res = if buf.is_empty() {
            reader.read(&mut tmp).await
        } else {
            match tokio::time::timeout(std::time::Duration::from_secs(3), reader.read(&mut tmp)).await {
                Ok(r) => r,
                Err(_) => {
                    eprintln!("[!] pump stall — flushing {} raw bytes", buf.len());
                    let _ = writer.write_all(&buf).await;
                    let _ = writer.flush().await;
                    buf.clear();
                    continue;
                }
            }
        };
        match read_res {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                tap.write(&tmp[..n]);
                buf.extend_from_slice(&tmp[..n]);
            }
        }
        loop {
            match proto::step(&mut buf) {
                Step::NeedMore => break,
                Step::Resync { flush } => {
                    if flush > 0 && !buf.is_empty() {
                        let _ = writer.write_all(&buf[..flush.min(buf.len())]).await;
                        let _ = writer.flush().await;
                        buf.drain(..flush.min(buf.len()));
                    } else {
                        break;
                    }
                }
                Step::Frame(h, frame, _body_len) => {
                    // Decrypt a copy for logging / rewrite decisions.
                    let mut body = frame[proto::HDR..].to_vec();
                    crypto::apply(h.mode, &to_ch(&h), &mut body);

                    let mut emit: Option<Vec<u8>> = None;
                    let mut notes: Vec<String> = Vec::new();
                    let mut logged_body = body.clone();

                    if rewrite && body.len() >= 3 {
                        let pad = body[2] as usize;
                        if pad <= 7 && body.len() >= 3 + pad {
                            let payload = &body[3 + pad..];
                            let (mod_, sub) = (body[0], body[1]);
                            let (new_payload, n) =
                                rewrite::rewrite_payload(&shared, mod_, sub, payload).await;
                            notes = n;
                            if let Some(np) = new_payload {
                                let mut nb = body[..3 + pad].to_vec();
                                nb.extend_from_slice(&np);
                                emit = Some(rebuild_frame(&h, &nb));
                                logged_body = nb;
                            }
                        }
                    }

                    let out = if rewrite { emit.unwrap_or(frame) } else { frame };
                    if writer.write_all(&out).await.is_err() {
                        return;
                    }
                    let _ = writer.flush().await;

                    let (mod_, sub) = if logged_body.len() >= 2 {
                        (Some(logged_body[0]), Some(logged_body[1]))
                    } else {
                        (None, None)
                    };
                    let t = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map(|d| d.as_secs_f64())
                        .unwrap_or(0.0);
                    shared.log_packet(PacketRec {
                        t,
                        dir,
                        seq: h.seq,
                        mode: h.mode,
                        key: h.key,
                        size: h.size,
                        mod_,
                        sub,
                        modname: proto::mod_name(mod_),
                        subname: proto::sub_name(mod_, sub).to_string(),
                        body_hex: hex_head(&logged_body),
                        body_len: logged_body.len(),
                        redirect: notes,
                    });
                }
            }
        }
    }
}
