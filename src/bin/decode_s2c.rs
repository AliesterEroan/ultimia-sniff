//! Scan-decode a raw S->C capture (captures/raw_s2c_*.bin). The live splitter
//! resyncs lose the stream when inter-frame gaps appear, so this walks every
//! 0x0033 magic offset, validates the 11-byte header, decrypts the body and
//! keeps frames whose decrypted (mod, sub) look sane.
//! Usage: decode_s2c <file.bin> [out.txt]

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
        eprintln!("usage: decode_s2c <file.bin> [out.txt]");
        std::process::exit(2);
    }
    let data = std::fs::read(&args[1]).expect("read input");
    let mut out: Option<Box<dyn Write>> = args.get(2).map(|p| {
        Box::new(std::io::BufWriter::new(std::fs::File::create(p).expect("create out")))
            as Box<dyn Write>
    });

    let mut frames = 0usize;
    let mut rejected = 0usize;
    let mut i = 0usize;
    while i + proto::HDR <= data.len() {
        // Find the next magic.
        if data[i..i + 2] != [0x33, 0x00] {
            i += 1;
            continue;
        }
        let h = match proto::Header::parse(&data[i..]) {
            Some(h) if h.valid() => h,
            _ => {
                i += 1;
                continue;
            }
        };
        let end = i + h.size as usize;
        if end > data.len() {
            break;
        }
        let mut body = data[i + proto::HDR..end].to_vec();
        crypto::apply(h.mode, &to_ch(&h), &mut body);
        // Sanity: decrypted body starts with plausible mod/sub bytes.
        let ok = body.len() >= 2
            && body[0] < 0x60
            && !(body[0] == 0 && body[1] == 0)
            && body[1] < 0xA0;
        if ok {
            frames += 1;
            let (m, s) = (body[0], body[1]);
            let line = format!(
                "off={i} seq={} mode={} key={} size={} mod={} sub={} {} {} {}",
                h.seq,
                h.mode,
                h.key,
                h.size,
                m,
                s,
                proto::mod_name(Some(m)),
                proto::sub_name(Some(m), Some(s)),
                hex(&body)
            );
            println!("{line}");
            if let Some(w) = out.as_mut() {
                let _ = writeln!(w, "{line}");
            }
            i = end;
        } else {
            rejected += 1;
            i += 2;
        }
    }
    eprintln!("decoded {frames} frames ({rejected} candidates rejected)");
}
