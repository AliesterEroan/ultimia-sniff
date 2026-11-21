//! Lenient frame splitter for the 11-byte cleartext header protocol.
//! Mirrors sniff_proxy.py: bad headers trigger resync (keep the last 11
//! bytes as a possible header start) instead of killing the session — a
//! sniffer must survive stream garbage that a server would reject.

pub const HDR: usize = 11;
pub const MAX_FRAME: usize = 1 << 20;
pub const MAGIC: u16 = 0x0033;

#[derive(Debug, Clone, Copy)]
pub struct Header {
    pub magic: u16,
    pub size: u16,
    pub flag: u8,
    pub key: u8,
    pub mode: u8,
    pub seq: u32,
}

impl Header {
    pub fn parse(b: &[u8]) -> Option<Self> {
        if b.len() < HDR {
            return None;
        }
        Some(Self {
            magic: u16::from_le_bytes([b[0], b[1]]),
            size: u16::from_le_bytes([b[2], b[3]]),
            flag: b[4],
            key: b[5],
            mode: b[6],
            seq: u32::from_le_bytes([b[7], b[8], b[9], b[10]]),
        })
    }

    pub fn valid(&self) -> bool {
        self.magic == MAGIC && self.size as usize >= HDR && (self.size as usize) <= MAX_FRAME
    }

    pub fn to_bytes(&self) -> [u8; HDR] {
        let mut b = [0u8; HDR];
        b[0..2].copy_from_slice(&self.magic.to_le_bytes());
        b[2..4].copy_from_slice(&self.size.to_le_bytes());
        b[4] = self.flag;
        b[5] = self.key;
        b[6] = self.mode;
        b[7..11].copy_from_slice(&self.seq.to_le_bytes());
        b
    }
}

pub enum Step {
    /// Need more bytes.
    NeedMore,
    /// Header looked wrong; `flush` bytes at the front are safe to forward
    /// raw (rewrite mode) — the tail stays buffered as a possible header.
    Resync { flush: usize },
    /// One complete frame: (header, frame bytes incl. header, encrypted body).
    Frame(Header, Vec<u8>, usize),
}

/// Pull the next frame decision out of `buf` (which is drained on Frame/Resync).
pub fn step(buf: &mut Vec<u8>) -> Step {
    if buf.len() < HDR {
        return Step::NeedMore;
    }
    let h = match Header::parse(buf) {
        Some(h) if h.valid() => h,
        _ => {
            // Resync: everything except the last HDR bytes is safe to flush;
            // the tail stays buffered as a possible header start. The caller
            // drains `flush` bytes itself (it may forward them first).
            let keep = HDR.min(buf.len());
            return Step::Resync { flush: buf.len() - keep };
        }
    };
    let need = h.size as usize;
    if buf.len() < need {
        return Step::NeedMore;
    }
    let frame: Vec<u8> = buf.drain(..need).collect();
    Step::Frame(h, frame.clone(), need - HDR)
}

pub fn mod_name(m: Option<u8>) -> String {
    crate::opcodes::group_name(m).to_string()
}

/// Sub-opcode name within a module ("" when unknown).
pub fn sub_name(m: Option<u8>, s: Option<u8>) -> &'static str {
    crate::opcodes::sub_name(m, s)
}
