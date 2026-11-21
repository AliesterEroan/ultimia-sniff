//! Decode a raw captured stream (e.g. captures/raw_s2c_*.bin) into packets.
//! Usage: decode_raw <file.bin> [--jsonl out.jsonl]
//! Prints one line per frame: seq mode key size mod sub modname subname body_hex

use ultimia_sniff::{crypto, proto};
use std::io::Write;

fn to_ch(h: &proto::Header) -> crypto::Header {
    crypto::Header { flag: h.flag, key: h.key, size: h.size, seq: h.seq }
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 15) as usize] as char);
    }
    s
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        eprintln!("usage: decode_raw <file.bin> [out.jsonl]");
        std::process::exit(2);
    }
    let data = std::fs::read(&args[1]).expect("read input");
    let mut out: Option<Box<dyn Write>> = args.get(2).map(|p| {
        Box::new(std::io::BufWriter::new(std::fs::File::create(p).expect("create out"))) as Box<dyn Write>
    });

    let mut buf = data;
    let mut n = 0usize;
    let mut resyncs = 0usize;
    loop {
        match proto::step(&mut buf) {
            proto::Step::NeedMore => break,
            proto::Step::Resync { flush } => {
                resyncs += 1;
                if flush > 0 {
                    buf.drain(..flush.min(buf.len()));
                } else {
                    break;
                }
            }
            proto::Step::Frame(h, frame, _blen) => {
                let mut body = frame[proto::HDR..].to_vec();
                crypto::apply(h.mode, &to_ch(&h), &mut body);
                let (m, s) = if body.len() >= 2 { (Some(body[0]), Some(body[1])) } else { (None, None) };
                let line = format!(
                    "seq={} mode={} key={} size={} mod={} sub={} {} {} {}",
                    h.seq, h.mode, h.key, h.size,
                    m.map(|v| v.to_string()).unwrap_or_else(|| "?".into()),
                    s.map(|v| v.to_string()).unwrap_or_else(|| "?".into()),
                    proto::mod_name(m), proto::sub_name(m, s), hex(&body)
                );
                println!("{line}");
                if let Some(w) = out.as_mut() {
                    let _ = writeln!(w, "{line}");
                }
                n += 1;
            }
        }
    }
    eprintln!("decoded {n} frames, {resyncs} resyncs, {} bytes left", buf.len());
}
