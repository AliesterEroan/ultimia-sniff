//! Passive packet capture via npcap's wpcap.dll (through the `pcap` crate) —
//! observes official game traffic on the wire without redirecting anything.
//! TCP payloads are reassembled per flow and fed through the same
//! proto::step decode path the proxy uses, so captured official sessions
//! land in the same FEED.

use crate::crypto::{self, Header as CHeader};
use crate::proto::{self, Step};
use crate::state::{PacketRec, Shared};
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

/// Game ports we capture: 10000 = login/gate, 10200 = game session
/// (observed live: client connects to <server>:10200 in-game).
const GAME_PORTS: [u16; 2] = [10000, 10200];

static PCAP_RUNNING: AtomicBool = AtomicBool::new(false);
static PCAP_STOP: AtomicBool = AtomicBool::new(false);
// Diagnostics: raw segments seen vs frames decoded, per direction.
pub static SEG_C2S: AtomicU64 = AtomicU64::new(0);
pub static SEG_S2C: AtomicU64 = AtomicU64::new(0);
pub static FRM_C2S: AtomicU64 = AtomicU64::new(0);
pub static FRM_S2C: AtomicU64 = AtomicU64::new(0);

pub fn is_running() -> bool {
    PCAP_RUNNING.load(Ordering::Relaxed)
}

pub fn stop() {
    PCAP_STOP.store(true, Ordering::Relaxed);
}

// ---- packet decode --------------------------------------------------------

fn be16(b: &[u8], off: usize) -> u16 {
    u16::from_be_bytes([b[off], b[off + 1]])
}
fn be32(b: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

type ConnKey = (Ipv4Addr, u16, Ipv4Addr, u16);

/// One TCP payload segment with its flow endpoints.
struct Seg {
    c2s: bool,
    key: ConnKey, // (client_ip, client_port, server_ip, server_port)
    seq: u32,
    payload: Vec<u8>,
}

/// Parse Ethernet/IPv4/TCP out of one captured frame. Returns the payload
/// segment when it belongs to a game port.
fn parse_frame(frame: &[u8], local_ip: Ipv4Addr) -> Option<Seg> {
    if frame.len() < 14 {
        return None;
    }
    let mut off = 12usize;
    let mut etype = be16(frame, off);
    off += 2;
    // One VLAN tag hop.
    if etype == 0x8100 && frame.len() >= off + 4 {
        etype = be16(frame, off + 2);
        off += 4;
    }
    if etype != 0x0800 {
        return None;
    }
    let ip = &frame[off..];
    if ip.len() < 20 || (ip[0] >> 4) != 4 {
        return None;
    }
    let ihl = (ip[0] & 0x0F) as usize * 4;
    if ip.len() < ihl || ip[9] != 6 {
        return None;
    }
    let src = Ipv4Addr::from(be32(ip, 12).to_be_bytes());
    let dst = Ipv4Addr::from(be32(ip, 16).to_be_bytes());
    let tcp = &ip[ihl..];
    if tcp.len() < 20 {
        return None;
    }
    let sport = be16(tcp, 0);
    let dport = be16(tcp, 2);
    if !GAME_PORTS.contains(&sport) && !GAME_PORTS.contains(&dport) {
        return None;
    }
    let seq = be32(tcp, 4);
    let doff = ((tcp[12] >> 4) as usize) * 4;
    if doff < 20 || tcp.len() < doff {
        return None;
    }
    let payload = tcp[doff..].to_vec();
    if payload.is_empty() {
        return None;
    }
    let c2s = src == local_ip;
    let key = if c2s {
        (src, sport, dst, dport)
    } else {
        (dst, dport, src, sport)
    };
    Some(Seg { c2s, key, seq, payload })
}

// ---- stream reassembly + decode -------------------------------------------

#[derive(Default)]
struct DirBuf {
    next_seq: Option<u32>,
    buf: Vec<u8>,
}

struct Flows {
    map: HashMap<(ConnKey, bool), DirBuf>,
    /// Raw S->C payload dump for reverse-engineering the server header
    /// format — opened lazily on the first server segment of a session.
    raw_s2c: Option<std::io::BufWriter<std::fs::File>>,
}

impl Flows {
    fn new() -> Self {
        Self { map: HashMap::new(), raw_s2c: None }
    }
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

/// Feed reassembled bytes through the frame decoder — same emit path as
/// proxy::pump minus the network write.
fn drain_frames(shared: &Shared, dir: &'static str, st: &mut DirBuf) {
    loop {
        match proto::step(&mut st.buf) {
            Step::NeedMore => break,
            Step::Resync { flush } => {
                if flush > 0 && flush <= st.buf.len() {
                    st.buf.drain(..flush);
                } else {
                    break;
                }
            }
            Step::Frame(h, frame, _body_len) => {
                if dir == "C->S" { FRM_C2S.fetch_add(1, Ordering::Relaxed); }
                else { FRM_S2C.fetch_add(1, Ordering::Relaxed); }
                let mut body = frame[proto::HDR..].to_vec();
                crypto::apply(h.mode, &to_ch(&h), &mut body);
                let (mod_, sub) = if body.len() >= 2 {
                    (Some(body[0]), Some(body[1]))
                } else {
                    (None, None)
                };
                let t = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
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
                    body_hex: hex_head(&body),
                    body_len: body.len(),
                    redirect: Vec::new(),
                });
            }
        }
    }
}

/// Append one payload segment to its direction's reassembly buffer,
/// deduplicating retransmits via seq tracking.
fn feed_seg(flows: &mut Flows, shared: &Shared, seg: Seg) {
    let dir = seg.c2s;
    let dir_name: &'static str = if seg.c2s { "C->S" } else { "S->C" };
    if seg.c2s { SEG_C2S.fetch_add(1, Ordering::Relaxed); }
    else { SEG_S2C.fetch_add(1, Ordering::Relaxed); }
    let st = flows.map.entry((seg.key, dir)).or_default();
    let seg_len = seg.payload.len() as u32;

    let mut data = &seg.payload[..];
    match st.next_seq {
        None => {
            st.next_seq = Some(seg.seq);
            st.buf.extend_from_slice(data);
        }
        Some(next) => {
            let diff = seg.seq.wrapping_sub(next) as i32;
            if diff < 0 {
                // Retransmit/overlap — keep only the tail we haven't seen.
                let skip = ((-diff) as usize).min(data.len());
                data = &data[skip..];
            }
            // diff > 0 = capture gap (started mid-stream or dropped packets):
            // append anyway; proto::step resyncs on the next valid header.
            st.buf.extend_from_slice(data);
        }
    }
    st.next_seq = Some(seg.seq.wrapping_add(seg_len));
    // Raw S->C archive: the 11-byte decoder only understands client frames,
    // so server bytes are kept aside for header-format analysis. Writes the
    // same deduplicated tail `data` that feeds reassembly.
    if !seg.c2s {
        use std::io::Write;
        if flows.raw_s2c.is_none() {
            let ts = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let _ = std::fs::create_dir_all("captures");
            let path = format!("captures/raw_s2c_{ts}.bin");
            match std::fs::File::create(&path) {
                Ok(f) => {
                    eprintln!("[pcap] raw S->C dump -> {path}");
                    flows.raw_s2c = Some(std::io::BufWriter::new(f));
                }
                Err(e) => eprintln!("[pcap] cannot open {path}: {e}"),
            }
        }
        if let Some(w) = flows.raw_s2c.as_mut() {
            let _ = w.write_all(data);
            let _ = w.flush();
        }
    }
    drain_frames(shared, dir_name, st);
}

// ---- capture loop ----------------------------------------------------------

/// Skip pseudo/VPN/virtual adapters that see no real traffic.
fn skip_device(label: &str) -> bool {
    const SKIP: [&str; 12] = [
        "loopback",
        "wan miniport",
        "bluetooth",
        "tap-",
        "tun",
        "vpn",
        "virtual",
        "hyper-v",
        "vethernet",
        "docker",
        "wsl",
        "npcap loopback",
    ];
    SKIP.iter().any(|s| label.contains(s))
}

/// Pick the best capture device: prefer names/descriptions that look like a
/// physical NIC (Ethernet/Wi-Fi), fall back to first non-skipped device.
fn pick_device() -> Result<(String, String), String> {
    let devs = pcap::Device::list().map_err(|e| format!("device list failed: {e}"))?;
    let mut fallback: Option<(String, String)> = None;
    for d in &devs {
        let desc = d.desc.as_deref().unwrap_or("");
        let label = format!("{} {}", d.name, desc).to_lowercase();
        if skip_device(&label) {
            continue;
        }
        let entry = (d.name.clone(), format!("{desc} ({})", d.name));
        if desc.to_lowercase().contains("ethernet")
            || desc.to_lowercase().contains("wi-fi")
            || desc.to_lowercase().contains("wi fi")
            || desc.to_lowercase().contains("realtek")
            || desc.to_lowercase().contains("intel")
        {
            return Ok(entry);
        }
        if fallback.is_none() {
            fallback = Some(entry);
        }
    }
    fallback.ok_or_else(|| "no usable npcap device — check adapter is up".into())
}

pub fn start(shared: &Arc<Shared>) -> Result<String, String> {
    if PCAP_RUNNING.load(Ordering::Relaxed) {
        return Err("pcap already running".into());
    }
    let (dev_name, dev_label) = pick_device()?;

    // This machine's IPv4 — the game client side of every flow.
    let local_ip = std::net::UdpSocket::bind("0.0.0.0:0")
        .and_then(|s| {
            s.connect("8.8.8.8:80")?;
            s.local_addr()
        })
        .map(|a| a.ip())
        .ok()
        .and_then(|ip| match ip {
            std::net::IpAddr::V4(v4) => Some(v4),
            _ => None,
        })
        .unwrap_or(Ipv4Addr::LOCALHOST);

    let sh = Arc::clone(shared);
    PCAP_STOP.store(false, Ordering::Relaxed);
    PCAP_RUNNING.store(true, Ordering::Relaxed);
    SEG_C2S.store(0, Ordering::Relaxed);
    SEG_S2C.store(0, Ordering::Relaxed);
    FRM_C2S.store(0, Ordering::Relaxed);
    FRM_S2C.store(0, Ordering::Relaxed);
    // The device opens inside the capture thread; report the result back so an
    // open failure (Npcap stopped, adapter busy, no permission) reaches the UI
    // instead of dying silently after start() already returned Ok.
    let (open_tx, open_rx) = std::sync::mpsc::channel::<Result<(), String>>();
    std::thread::spawn(move || {
        let mut cap = match pcap::Capture::from_device(dev_name.as_str())
            .and_then(|b| {
                b.snaplen(262_144)
                    .promisc(false)
                    .timeout(200) // ms — stop flag polled ~5x/sec
                    .open()
            }) {
            Ok(c) => {
                let _ = open_tx.send(Ok(()));
                c
            }
            Err(e) => {
                eprintln!("[!] pcap open failed on {dev_name}: {e}");
                let _ = open_tx.send(Err(format!("cannot open {dev_name}: {e}")));
                PCAP_RUNNING.store(false, Ordering::Relaxed);
                return;
            }
        };
        let mut flows = Flows::new();
        let mut seen: std::collections::HashSet<ConnKey> = std::collections::HashSet::new();
        loop {
            if PCAP_STOP.load(Ordering::Relaxed) {
                break;
            }
            match cap.next_packet() {
                Ok(pkt) => {
                    if let Some(seg) = parse_frame(pkt.data, local_ip) {
                        if seen.insert(seg.key) {
                            sh.sessions.fetch_add(1, Ordering::Relaxed);
                            eprintln!("[pcap] flow #{}", seen.len());
                        }
                        feed_seg(&mut flows, &sh, seg);
                    }
                }
                Err(pcap::Error::TimeoutExpired) => continue,
                Err(e) => {
                    eprintln!("[!] pcap_next error: {e} — stopping capture");
                    break;
                }
            }
        }
        drop(cap);
        PCAP_RUNNING.store(false, Ordering::Relaxed);
    });
    match open_rx.recv_timeout(std::time::Duration::from_secs(5)) {
        Ok(Ok(())) => Ok(dev_label),
        Ok(Err(e)) => {
            PCAP_RUNNING.store(false, Ordering::Relaxed);
            Err(format!("{e} — is Npcap installed and Ultimia Sniff running as administrator?"))
        }
        Err(_) => {
            PCAP_STOP.store(true, Ordering::Relaxed);
            PCAP_RUNNING.store(false, Ordering::Relaxed);
            Err("pcap device open timed out — check Npcap service and adapter".into())
        }
    }
}
