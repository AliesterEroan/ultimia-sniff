# Ultimia Sniff — Packet Capture & Export Guide

How recorded SoulWorker packets are stored, where they land, and how to get
them into usable formats (JSONL / CSV / Excel / text). Written for whoever
runs the next capture session — follow this and no packet data is lost.

## The three capture paths

| Path | Trigger | What it writes | Directions covered |
|---|---|---|---|
| **PCAP** | `START PCAP` in UI | `captures/raw_s2c_<unixts>.bin` — **raw server→client bytes only** | S→C raw stream (needs `decode_raw`, see below) |
| **PCAP decoded** | same session | in-memory ring buffer → `/api/recent`, `/api/export` | C→S decoded packets **only while running** |
| **Proxy MITM** | `START PROXY` | `captures/raw_<ip>_<port>_c2s.bin` + `_s2c.bin` | both directions, raw |
| **`--out` file** | CLI flag or `out` in sniff.json | **every decoded packet, both directions, appended live** | C→S fully; S→C only frames that match the 11-byte header |

## Golden rule — never lose a session again

**Always run with `--out` (or set `out` in `sniff.json`) before capturing.**

```bash
# from E:\Projects\Gaming\Ultimia-sniff
cargo run --release -- --out captures/session_YYYY-MM-DD.jsonl --no-browser
```

or edit `sniff.json` → `"out": "captures/my_session.jsonl"` and start the UI
as usual. Every decoded packet is flushed to the file **as it arrives** —
closing the app mid-session loses nothing already written.

Without `--out`, C→S packets exist only in RAM: they show in the UI packet
list and `/api/recent`, and can be pulled via `GET /api/export`
(content-type `application/x-ndjson`) — but only while the process lives.
This is exactly how the 2026-11-15 mail/shop/achievement payloads were lost.

## Output formats

### JSONL (native — use this)

One JSON object per packet, appended live:

```json
{"body_hex":"01060076...","body_len":23,"dir":"C->S","key":169,"mod":1,"mode":3,"modname":"System","seq":681,"size":34,"sub":6,"subname":"Ping","t":1794622607.55}
```

Fields: `t` unix timestamp, `dir` direction, `seq` stream seq, `mode`/`key`
cipher selectors, `size` wire frame size, `mod`/`sub` opcode bytes,
`modname`/`subname` decoded names, `body_hex` **full decrypted body**,
`body_len` body length in bytes.

### CSV / Excel

JSONL converts trivially — every row is flat already:

```python
import json, csv
with open('session.jsonl', encoding='utf-8') as f, open('session.csv', 'w', newline='', encoding='utf-8') as o:
    w = csv.DictWriter(o, fieldnames=['t','dir','seq','mode','key','size','mod','sub','modname','subname','body_len','body_hex'])
    w.writeheader()
    for line in f:
        w.writerow(json.loads(line))
```

Open the CSV in Excel directly. `body_hex` is the payload to decode —
layout is `mod u8 | sub u8 | pad u8 | pad bytes | payload`.

### Plain text / PDF

For readable logs, filter first (drop Ping/KeepAlive/Move noise):

```python
import json
SKIP = {('System','Ping'), ('System','KeepAlive'), ('Move',)}
for line in open('session.jsonl', encoding='utf-8'):
    p = json.loads(line)
    if (p['modname'], p['subname']) in SKIP: continue
    print(f"{p['t']:.3f} {p['dir']} {p['modname']}/{p['subname']} len={p['body_len']} {p['body_hex']}")
```

Pipe to a `.txt`, or feed the filtered list into any report/PDF tool.

## Decoding the raw S→C bin

`captures/raw_s2c_*.bin` is a raw TCP byte stream. A decoder exists:

```bash
cargo build --bin decode_raw
./target/debug/decode_raw.exe captures/raw_s2c_1794697453.bin out.txt
```

**Known gap:** the official server uses a second frame format
(`00*6 | mode u8 | seq u32`, no length field) interleaved with the standard
11-byte `0x0033` header. `decode_raw` handles the standard frames; alt-format
frames currently resync-skip. C→S traffic is unaffected — it always uses the
standard header and decodes cleanly.

## Capture session checklist

1. `sniff.json` → set `"out": "captures/<name>.jsonl"` (or launch with `--out`)
2. UI → `START PCAP`, play the target feature ~10–30 s
3. `STOP PCAP` (flushes raw dump), quit game
4. JSONL is already complete on disk — no export step needed
5. Name files `captures/<feature>_<date>.jsonl` (e.g. `mail_2026-11-16.jsonl`)

## Existing captures

| File | Contents |
|---|---|
| `official_housing.jsonl` | C→S requests: League suite, MyRoom, Shop Buy/Repurchaser, Maze, Post×1, Chat — 2026-11-14 |
| `official_session_2026-11-14_0332.jsonl` | duplicate of above session |
| `raw_s2c_1794697453.bin` | 745 KB raw S→C, 2026-11-15 (mail/housing/shop session — C→S lost, see above) |
| `c2s_worksheet.txt` | deduped C→S opcode+hex listing generated from official_housing.jsonl |
