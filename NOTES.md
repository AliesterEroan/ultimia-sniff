# Ultimia-sniff — packet recon notes

Running findings from the SoulWorker 2.3.34.7 wire-format recon.
Final verified formats graduate to `Ultimia/docs/` when done.

## Tools

- `sniff_proxy.py` — MITM proxy: forwards traffic unchanged, decrypts with recovered crypto, logs packets to JSONL
- `sw_tables.py` — XOR table (16x16) + AES-128-CTR keys extracted from `swemu/server/src/wire/tables.rs` (SoulWorker64.dll 2.3.34.7)
- `gen_tables.py` — regenerates `sw_tables.py` from the Rust source

## Protocol recap (from swemu docs/re-log.md — verified in swemu source)

- **Login port**: 11-byte header `magic 0x0033 | size | flag | key | mode | seq u32`; body encrypted after header
  - mode 1 = XOR table (`XOR_TABLE[key & 0x0F]`)
  - mode 3 = AES-128-CTR, key `AES_KEYS[key & 0x0F]`, counter block = seq(4) + flag + key + size(2) + "SWPK" + zeros + BE counter
- **Game/world port**: 6-byte header `version u16 | size u16 | tos | key`; body XOR-encrypted
- Header stays cleartext — module/sub-opcodes live inside the encrypted body for login, and after the 6-byte header for game

## Known swemu state (verified in handlers.rs)

14 main modules handled: System(1) Login(2) Character(3) World(4) Skill(6) Chat(7) Item(8) Shop(9)
Maze(0x11) Drop(0x14) Quest(0x15) Monster(0x17) Channel(0xF1) Gesture(0x23)

Missing entirely: League/Guild, Party, Friends, Trade, Mail, Ranking, DailyMissions,
InfiniteTower, Exchange, Events, Boosters, MyRoom, SoulMetry.
Stubs only: league info (0x22,0x03), party recruit (0x12,0x36/0x37).

## Capture plan

See `WHAT_WE_NEED.md`. Phase 1 = solo session (one account, ~45 min).
Phase 2 = two-player session (second player needs no proxy).

## Findings log

_(append dated entries below)_

### 2026-11-13 — setup
- Proxy written, Unicode/console bug fixed.
- Local test vs swemu failed: target refused connection (swemu not listening on expected port at the time).
- OpenWorker module list pulled: 30 protocol modules — cross-ref for opcode naming.

## Rust port (2026-11-13)

`sniff_proxy.py` ported to Rust — `cargo build --release` → `target/release/ultimia-sniff.exe`.
Same features: MITM forwarding, XOR/AES-CTR decrypt logging, redirect rewriting,
JSONL capture, web UI. Crypto copied verbatim from `Ultimia/server/server/src/wire/`
(tables generated from SoulWorker64.dll 2.3.34.7 — Ctr32BE nonce, NOT the Python
version's full-width CTR; Rust version is the verified one).

Config: `sniff.json` (listen/target/ui/redirect/redirect_ip/redirect_base/out/
open_browser) editable live in the UI SETTINGS tab; RESTART TO APPLY re-execs.
UI tabs: FEED / SETTINGS / CREDITS.

Verified end-to-end vs live ultimia-server + tools/client_sim.py:
- XOR mode (client mode 1): LOGIN_RESULT/SERVER_LIST/ENTER_SERVER/CHARACTER_LIST all OK
- AES mode (client mode 3, --aes): same, ALL OK
- Redirect rewrite confirmed: SERVER_LIST host rewritten to local forwarder,
  game-port session captured through it (10 pkts XOR run, 20 total after AES run)
- /api/state + /api/recent + JSONL capture file all populated correctly

### 2026-11-14 — VFUN/Steam interception model (corrected)
- Old concept was wrong for this client: docs assumed a localhost MITM (`127.0.0.1` listen). The 2.3.34.7 client only accepts login/server IPs starting `192.168` or `172.30.` — `127.0.0.1` is silently rewritten to `192.168.1.1` (FUN_1804b4ea0, per swemu config.rs).
- Correct model: sniffer listens on `0.0.0.0:15010`; the client is handed the machine's **LAN IP** (`<your-LAN-IP>`) via launch hand-off (`IP:x PORT:y fromVLauncher::swserver:...`, `--ip` args, or `ULTIMIA_GBL_RELAY`).
- `redirect_ip` must also be the LAN IP (was `127.0.0.2`) so rewritten SERVER_LIST hosts remain client-acceptable. `redirect_base` 16000 unchanged.
- Interception points for this client: launcher private/custom server field, Steam `--ip` args, `ULTIMIA_GBL_RELAY` env for all global slots. No hosts-file/proxy tricks — none exist or are needed.
- `sniff.json` updated: listen `0.0.0.0:15010`, redirect_ip `<your-LAN-IP>`. NOTE: LAN IP is DHCP-assigned — if it changes, update redirect_ip (and whatever address the client is handed).
