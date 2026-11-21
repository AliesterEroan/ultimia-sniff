//! Body ciphers for modes 1 (XOR) and 3 (AES-128-CTR).
//! Ported verbatim from `Ultimia/server/server/src/wire/crypto.rs` — the tables
//! and nonce layout are generated from SoulWorker64.dll 2.3.34.7 and verified
//! against the client's own routines (golden vectors in the server repo).

use crate::tables::{AES_KEYS, XOR_TABLE};
use aes::Aes128;
use ctr::cipher::{KeyIvInit, StreamCipher};

type Aes128Ctr32Be = ctr::Ctr32BE<Aes128>;

const NONCE_TAG: [u8; 4] = *b"SWPK";

#[derive(Debug, Clone, Copy)]
pub struct Header {
    pub flag: u8,
    pub key: u8,
    pub size: u16,
    pub seq: u32,
}

/// Apply (or remove — symmetric) the body cipher for `mode`.
pub fn apply(mode: u8, header: &Header, body: &mut [u8]) {
    match mode {
        0 => {}
        1 => xor_in_place(header.key, body),
        3 => aes_ctr_in_place(header, body),
        _ => {}
    }
}

pub fn xor_in_place(key: u8, body: &mut [u8]) {
    let row = &XOR_TABLE[usize::from(key & 0x0F)];
    for chunk in body.chunks_mut(16) {
        for (b, k) in chunk.iter_mut().zip(row) {
            *b ^= k;
        }
    }
}

/// Counter block the client derives from the cleartext header.
pub fn aes_nonce(header: &Header) -> [u8; 16] {
    let mut n = [0u8; 16];
    n[0..4].copy_from_slice(&header.seq.to_le_bytes());
    n[4] = header.flag;
    n[5] = header.key;
    n[6..8].copy_from_slice(&header.size.to_le_bytes());
    n[8..12].copy_from_slice(&NONCE_TAG);
    n
}

pub fn aes_ctr_in_place(header: &Header, body: &mut [u8]) {
    let key = &AES_KEYS[usize::from(header.key & 0x0F)];
    let nonce = aes_nonce(header);
    let mut cipher = Aes128Ctr32Be::new(key.into(), (&nonce).into());
    cipher.apply_keystream(body);
}
