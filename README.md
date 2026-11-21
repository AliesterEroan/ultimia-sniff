# Ultimia Sniff

<div align="center">
  <img src="assets/img/icon.png" alt="Ultimia Sniff Icon" width="128">
</div>

**Packet recon tool for SoulWorker — live capture, opcode decoding, filtering, export. Built for mapping the 2.3.34.7 wire protocol.**

> Part of the **[Ultimia](https://github.com/AliesterEroan) suite**: [ultimia-launcher](https://github.com/AliesterEroan/ultimia-launcher) · [ultimiadash](https://github.com/AliesterEroan/ultimiadash) · [ultimia-server](https://github.com/AliesterEroan/ultimia-server) — four apps for running SoulWorker locally.

---

## 📜 Table of Contents

- [✨ Features](#-features)
- [🚀 Installation](#-installation)
- [📖 Usage](#-usage)
- [⚙️ Settings](#-settings)
- [🏗️ Architecture](#-architecture)
- [🛠️ Technologies Used](#-technologies-used)
- [⚠️ Limitations](#-limitations)
- [🔒 Privacy](#-privacy)
- [📜 License](#-license)
- [📧 Contact](#-contact)

---

## ✨ Features

### Capture
- **Passive PCAP capture** — watches game traffic at the network card via Npcap (run as administrator). Nothing is redirected, injected or modified — the game talks to the official servers directly. This is the mode for official-server recon; the physical NIC is auto-selected (VPN/virtual adapters are skipped).
- **Live packet feed** — every packet streams to the UI over SSE the moment it is decoded, from either capture mode.
- **Optional TCP proxy** — listens on a configurable address and forwards to a server you control (emulator/custom), capturing everything in between.
- **JSONL capture file** — optionally appends every packet to disk for offline analysis.

### Analysis
- **Opcode decoding** — packet names decoded via a generated opcode table (`gen_opcodes.py` → `opcodes.rs`).
- **Filters & pause** — filter by name/sub-opcode/hex; pause the feed without stopping capture.
- **Packet detail decoding** — inspect individual packets with decoded fields.
- **Statistics & multi-format export** — traffic stats plus CSV / TXT / JSONL export and a print-ready HTML report (Save as PDF from the browser) for offline review.

### Interface
- Dark "Ultimia" theme, hero banner, branded boot/loading screen, settings + credits pages, branded icon in the title.
- **Help & field guide** — in-app HELP page covering both capture modes, every setting, the client IP rule, and troubleshooting (PCAP errors, no packets, decode gaps).
- **Appearance picker** — Settings → **Appearance** offers two preview cards: **Ember** (warm amber on toasted brown) and **Midnight** (cool slate on near-black, matching the Ultimia Launcher). Each card paints its own palette, so you see the look before choosing; a click applies it instantly with no SAVE. Colour-only — layout and fonts unchanged; the choice persists separately from `sniff.json`.

---

## 🚀 Installation

### Prerequisites
- Windows 10/11
- Rust toolchain
- A SoulWorker client (for live captures)
- [Npcap](https://npcap.com/) + running as administrator — only for passive PCAP capture; the proxy mode needs neither

### Steps
1. `cd Ultimia-sniff && cargo build --release` → `target/release/ultimia-sniff.exe`
2. Run it — the UI opens on `127.0.0.1:8378` (configurable).

---

## 📖 Usage

### Watch traffic (UI only)
- Open the UI — feed, stats, and filters work without any capture running.

### Passive capture (official servers)
1. Install Npcap and run Ultimia Sniff **as administrator**.
2. Press **PCAP OFF** (it flips to PCAP ON) **before** launching the game — the capture auto-selects the physical NIC.
3. Play normally; the game connects to the official servers directly and both directions decode live.

> Start PCAP before the client connects: joining mid-session decodes C→S but not S→C (the crypto stream state needs the connection start). The PCAP counters chip shows segments seen vs frames decoded — segments climbing while frames stay 0 means a decode/resync problem on that direction.

### Capture via proxy (emulator / custom server)
1. Settings → set **LISTEN ADDRESS** to `0.0.0.0:15010` (or your LAN IP) and **TARGET SERVER** (`host:port` of the real server to forward to).
2. **START PROXY**.
3. Point the client at your **LAN IP** (`192.168.x.x:15010`) via the launch hand-off — Ultimia Launcher private/custom server field, `--ip` args on Steam, or `ULTIMIA_GBL_RELAY` for global slots.
4. Traffic flows client → sniffer → real server; everything is logged live.

> **Client rule (verified in swemu source):** the 2.3.34.7 client only accepts server IPs starting `192.168` or `172.30.` — `127.0.0.1` and other values are silently rewritten to `192.168.1.1`. Always hand the client your machine's LAN IP, and set **REDIRECT IP** to that same LAN IP so rewritten `SERVER_LIST` hosts stay valid. If your LAN IP changes (DHCP), update both fields.

### Export
One **EXPORT** button plus a format picker in the toolbar — no manual conversion:
- **CSV (Excel)** — spreadsheet-ready columns, opens directly in Excel.
- **TXT (log)** — readable plain-text log; Ping/KeepAlive/Move noise filtered out.
- **PDF (report)** — opens a styled, print-ready report in-app; click **PRINT / SAVE AS PDF** and use the browser's print dialog to save a PDF. No extra dependency.
- **JSONL (raw)** — the exact captured records, one JSON object per line.

Behaviour:
- The on-disk capture file (Settings → **CAPTURE FILE**) is the source when set; otherwise the in-memory ring is used.
- Downloads are named `ultimia-sniff_<session>_<UTC timestamp>.<ext>` so exports never overwrite each other.
- Exporting with nothing captured shows a clear "nothing to export" message instead of an empty file.
- The PDF report caps at 2000 rows for printability; use CSV/JSONL for the complete capture.

---

## ⚙️ Settings

- **LISTEN ADDRESS** — where the client connects (empty = proxy off, UI only). Use `0.0.0.0:port` or the LAN IP — never `127.0.0.1` for the client-facing side (client rejects it).
- **TARGET SERVER** — the real `host:port` to forward to.
- **CAPTURE FILE (.jsonl)** — append every packet to disk; empty = memory only.
- **REDIRECT IP / BASE PORT** — rewrite support: IP/port written into rewritten packets. REDIRECT IP must be a `192.168.x.x`/`172.30.x.x` address the client accepts (your LAN IP).
- **UI ADDRESS** — where the web UI binds (default `127.0.0.1:8378`).
- **Open this UI in the browser on start** — checkbox; launches the default browser at the UI address when the sniffer starts.

**SAVE SETTINGS** applies redirect + capture changes live; listen / target / UI address changes need a proxy STOP+START or **RESTART TO APPLY**. Settings persist to `sniff.json`.

---

## 🏗️ Architecture

```
Ultimia-sniff/
├── src/index.html     # entire web UI (embedded via include_str!)
├── src/ui.rs          # HTTP server: UI, JSON API, SSE feed, static assets
├── src/pcapcap.rs     # passive NIC capture (npcap): TCP reassembly, device pick
├── src/proxy.rs       # TCP proxy: client ↔ sniffer ↔ target
├── src/proto.rs       # packet framing
├── src/crypto.rs      # wire crypto (header mode/key → decrypted body)
├── src/rewrite.rs     # packet rewrite rules (redirect IP/port)
├── src/opcodes.rs     # generated opcode → name table
├── src/config.rs      # sniff.json settings
└── gen_opcodes.py     # regenerates opcodes.rs from protocol data
```

### Data Flow
1. Frames arrive from either source: passive PCAP (NIC, TCP reassembled per direction) or the proxy (client ↔ target).
2. Each frame is parsed, decrypted, named via the opcode table, pushed to SSE subscribers, optionally appended to JSONL.
3. UI renders feed live; in proxy mode rewrite rules may alter packets in flight (memory only — nothing on disk is touched).

---

## 🛠️ Technologies Used

### Core
- **Rust** — proxy, protocol parsing, UI server, Tauri shell
- **Tauri 2** — desktop window for the embedded UI

### Frontend
- Vanilla HTML/CSS/JS inside `index.html` — no framework, no build step

---

## ⚠️ Limitations

### Technical
- Proxy mode only sees traffic routed through it; PCAP mode observes the NIC but must be started before the client connects (mid-session joins lose S→C decoding).
- PCAP needs Npcap and an elevated process; it captures on one auto-selected physical adapter.
- Encrypted payloads decode only where the wire format is known; unknown regions stay raw.
- Rewrite rules are experimental and protocol-version specific (2.3.34.7).

### Testing Limitations
- Verified against live SoulWorker 2.3.34.7 traffic on the dev machine (capture, decode, export exercised).
- What a clone cannot re-check: live captures need a running game client and reachable server.

---

## 🔒 Privacy

- Binds loopback by default; captures stay in memory or in a local JSONL file you choose.
- No telemetry, no external calls — it only forwards the traffic you explicitly route through it.

---

## 🖼️ Asset Credits

- `assets/img/hero.jpg` — SoulWorker key art used as the banner background, from the official fan-site kit. © Gamecom / official SoulWorker fan kit terms; non-commercial fan use.
- `assets/fonts/*.woff2` — Chakra Petch, Rajdhani, Teko (SIL Open Font License).

---

## 📜 License

Ultimia Sniff is proprietary software — see [LICENSE](LICENSE) for the full terms.

**Copyright © 2026 AliesterEroan. All rights reserved.**

Personal, non-commercial use only. Intended for protocol research on software you are permitted to analyze. SoulWorker and all game assets belong to their respective owners; this project contains no game files.

## 📧 Contact

- GitHub: [AliesterEroan/ultimia-sniff](https://github.com/AliesterEroan/ultimia-sniff)
- Issues: [Create an issue](https://github.com/AliesterEroan/ultimia-sniff/issues)

---

Built with ❤️ by AliesterEroan
