#!/usr/bin/env python3
"""SoulWorker official-server MITM sniffer.

Listens locally, forwards to the real server untouched, and logs every
packet decrypted (login/game-port 11-byte header protocol, modes 1=XOR / 3=AES-CTR).

Usage:
  python sniff_proxy.py --listen 127.0.0.1:15001 --target 43.159.147.134:10000
  python sniff_proxy.py --listen 127.0.0.1:15001 --target 43.159.147.134:10000 --out capture.jsonl

Point the game client at --listen instead of the real server.
Header stays cleartext; only bodies are encrypted. We never modify packets —
decryption is for the log only.
"""
import argparse, asyncio, json, struct, sys, time
from collections import deque
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from sw_tables import XOR_TABLE, AES_KEYS

HDR = 11  # magic u16 | size u16 | flag u8 | key u8 | mode u8 | seq u32

MOD_NAMES = {1:"System",2:"Login",3:"Character",4:"World",5:"Move?",6:"Skill",
             7:"Chat",8:"Item",9:"Shop",0x11:"Maze",0x14:"Drop",0x15:"Quest",
             0x17:"Monster",0xF1:"Channel",0x23:"Gesture"}

# shared UI state
STATE = {"sessions": 0, "packets": 0, "started": time.time(), "target": "",
         "redirects": 0}
EVENTS = deque(maxlen=2000)          # recent packet records for /api/recent
SUBSCRIBERS = set()                  # asyncio.Queue per SSE client

# redirect state: real (host,port) -> local listener port
REDIR = {}        # (host, port) -> local_port
REDIR_IP = "127.0.0.1"
REDIR_BASE = 16000
REDIR_NEXT = [REDIR_BASE]


def mod_name(m):
    return MOD_NAMES.get(m, f"0x{m:02x}" if isinstance(m, int) else "?")


# ---------- str8 helpers (u16 len + bytes, no terminator) ----------

def rd_str8(b, off):
    if off + 2 > len(b):
        return None
    n = int.from_bytes(b[off:off + 2], "little")
    if off + 2 + n > len(b):
        return None
    return b[off + 2:off + 2 + n], off + 2 + n


def wr_str8(s: bytes) -> bytes:
    return len(s).to_bytes(2, "little") + s


def rd_u16(b, off):
    return int.from_bytes(b[off:off + 2], "little") if off + 2 <= len(b) else None


async def ensure_redirect(host: str, port: int):
    """Return local port forwarding to real host:port, spawning listener if new."""
    global REDIR_NEXT
    key = (host, port)
    if key in REDIR:
        return REDIR[key]
    lp = REDIR_NEXT[0]
    REDIR_NEXT[0] += 1
    REDIR[key] = lp
    STATE["redirects"] += 1
    print(f"[redir] {host}:{port} -> {REDIR_IP}:{lp}", flush=True)
    await asyncio.start_server(
        lambda r, w: handle(r, w, (host, port), None, True), REDIR_IP, lp)
    return lp


def plan_sites(main, sub, payload):
    """Edit sites for connect-target fields. Returns
    [(host_str8_off, host_bytes, port, port_off), ...] or []."""
    sites = []
    try:
        if (main, sub) == (2, 0x11):        # ENTER_SERVER: str8 ip, u16 port
            r = rd_str8(payload, 0)
            if r:
                port = rd_u16(payload, r[1])
                if port is not None:
                    sites.append((0, r[0], port, r[1]))
        elif (main, sub) == (2, 4):        # SERVER_LIST: u8, i8 count, rows
            if len(payload) >= 2:
                off = 2
                for _ in range(min(payload[1], 127)):
                    if off + 4 > len(payload):
                        break
                    port = rd_u16(payload, off + 2)
                    r1 = rd_str8(payload, off + 4)      # name
                    if not r1:
                        break
                    r2 = rd_str8(payload, r1[1])        # host
                    if not r2:
                        break
                    sites.append((r1[1], r2[0], port, off + 2))
                    off = r2[1] + 9                     # +u32 load,+u32 flags,+u8
        elif (main, sub) in ((3, 0x14), (4, 0x02)):
            # SELECT_CHARACTER_RES / WORLD_ENTER_RES: 5xu32+2xu64 then str8,u16
            r = rd_str8(payload, 36)
            if r:
                port = rd_u16(payload, r[1])
                if port is not None:
                    sites.append((36, r[0], port, r[1]))
        elif (main, sub) == (3, 0x60):      # GOBACK_LOBBY: u32,u32,str8,u16,...
            r = rd_str8(payload, 8)
            if r:
                port = rd_u16(payload, r[1])
                if port is not None:
                    sites.append((8, r[0], port, r[1]))
    except Exception:
        return []
    return sites


async def rewrite_payload(main, sub, payload):
    """Return (new_payload, notes) with connect targets pointed at local
    redirect listeners, or (None, []) when nothing applied."""
    sites = plan_sites(main, sub, payload)
    if not sites:
        return None, []
    targets = {}
    for _, host_b, port, _ in sites:
        try:
            host = host_b.decode("ascii")
        except UnicodeDecodeError:
            continue
        if host == REDIR_IP:
            continue
        if (host, port) not in targets:
            targets[(host, port)] = await ensure_redirect(host, port)
    if not targets:
        return None, []
    edits, notes = [], []
    for host_off, host_b, port, port_off in sites:
        try:
            host = host_b.decode("ascii")
        except UnicodeDecodeError:
            continue
        lp = targets.get((host, port))
        if lp is None:
            continue
        notes.append(f"{host}:{port}->{REDIR_IP}:{lp}")
        edits.append((port_off, port_off + 2, lp.to_bytes(2, "little")))
        edits.append((host_off, host_off + 2 + len(host_b),
                      wr_str8(REDIR_IP.encode("ascii"))))
    if not edits:
        return None, []
    out = bytearray(payload)
    for a, b, new in sorted(edits, reverse=True):
        out[a:b] = new
    return bytes(out), notes


def crypt_body(mode, key, flag, size, seq, body: bytes) -> bytes:
    """XOR/CTR are symmetric — same routine encrypts and decrypts."""
    k = key & 0x0F
    if mode == 0:
        return body
    if mode == 1:
        row = XOR_TABLE[k]
        return bytes(b ^ row[i & 15] for i, b in enumerate(body))
    if mode == 3:
        nonce = struct.pack("<IBBH", seq, flag, key, size) + b"SWPK" + b"\0\0\0\0"
        c = Cipher(algorithms.AES(AES_KEYS[k]), modes.CTR(nonce))
        d = c.decryptor()
        return d.update(body) + d.finalize()
    return body


def decrypt_body(h, body: bytes) -> bytes:
    return crypt_body(h["mode"], h["key"], h["flag"], h["size"], h["seq"], body)


def rebuild_frame(h, new_body: bytes) -> bytes:
    """Re-header + re-encrypt a modified body. AES nonce covers the NEW size."""
    size = HDR + len(new_body)
    hdr = struct.pack("<HHBBBI", h["magic"], size, h["flag"], h["key"],
                      h["mode"], h["seq"])
    enc = crypt_body(h["mode"], h["key"], h["flag"], size, h["seq"], new_body)
    return hdr + enc


def parse_header(buf: bytes):
    if len(buf) < HDR:
        return None
    magic, size, flag, key, mode, seq = struct.unpack("<HHBBBI", buf[:HDR])
    if magic != 0x33 or size < HDR or size > 1 << 20:
        return ("BAD", buf[:HDR].hex())
    return {"magic": magic, "size": size, "flag": flag, "key": key,
            "mode": mode, "seq": seq}


def log_packet(h, tag, body, notes=None):
    mod, sub = (body[0], body[1]) if len(body) >= 2 else (None, None)
    rec = {"t": round(time.time(), 3), "dir": tag, "seq": h["seq"],
           "mode": h["mode"], "key": h["key"], "size": h["size"],
           "mod": mod, "sub": sub, "modname": mod_name(mod),
           "body_hex": body[:256].hex(), "body_len": len(body)}
    if notes:
        rec["redirect"] = notes
    line = json.dumps(rec)
    EVENTS.append(rec)
    STATE["packets"] += 1
    for q in list(SUBSCRIBERS):
        q.put_nowait(line)
    print(f"[{tag}] seq={h['seq']} mode={h['mode']} key=0x{h['key']:02x} "
          f"mod={mod_name(mod)} sub={sub} len={len(body)}"
          + (f"  [redir {','.join(notes)}]" if notes else ""), flush=True)
    return rec


async def pump(reader, writer, tag, outf=None, rewrite=False):
    """Forward reader->writer. rewrite=True (S->C only): frames are re-emitted
    per-packet so connect-target fields can be repointed at local redirects."""
    buf = b""
    try:
        while True:
            data = await reader.read(65536)
            if not data:
                break
            if not rewrite:
                writer.write(data)
                await writer.drain()
            buf += data
            while True:
                h = parse_header(buf)
                if h is None:
                    break
                if h[0] == "BAD":
                    # resync: flush everything but a possible header tail
                    if rewrite and len(buf) > HDR:
                        writer.write(buf[:-HDR])
                        await writer.drain()
                    buf = buf[-HDR:] if len(buf) >= HDR else buf
                    break
                need = h["size"]
                if len(buf) < need:
                    break
                frame, buf = buf[:need], buf[need:]
                body = decrypt_body(h, frame[HDR:])
                emit = frame
                notes = None
                if rewrite and len(body) >= 3:
                    pad = body[2]
                    if pad <= 7 and len(body) >= 3 + pad:
                        payload = body[3 + pad:]
                        mod, sub = body[0], body[1]
                        new_payload, notes = await rewrite_payload(mod, sub, payload)
                        if new_payload is not None:
                            new_body = body[:3 + pad] + new_payload
                            emit = rebuild_frame(h, new_body)
                            body = new_body  # log what client actually gets
                if rewrite:
                    writer.write(emit)
                    await writer.drain()
                rec = log_packet(h, tag, body, notes)
                if outf:
                    outf.write(json.dumps(rec) + "\n")
                    outf.flush()
    except (ConnectionResetError, BrokenPipeError, asyncio.IncompleteReadError):
        pass
    finally:
        try:
            writer.close()
        except Exception:
            pass


async def handle(client_r, client_w, target, out, redirect=False):
    try:
        srv_r, srv_w = await asyncio.open_connection(*target)
    except OSError as e:
        print(f"[!] cannot reach {target}: {e}", flush=True)
        STATE["errors"] = STATE.get("errors", 0) + 1
        client_w.close()
        return
    STATE["sessions"] += 1
    print(f"[+] session -> {target[0]}:{target[1]}", flush=True)
    try:
        await asyncio.gather(
            pump(client_r, srv_w, "C->S", out),
            pump(srv_r, client_w, "S->C", out, rewrite=redirect),
        )

    finally:
        STATE["sessions"] -= 1


# ---------------- UI (dashboard-style) ----------------

INDEX_HTML = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Ultimia Sniff — Packet Recon</title>
<style>
@font-face{font-family:'Chakra Petch';font-weight:700;src:url('/assets/fonts/chakra-petch-700.woff2') format('woff2')}
@font-face{font-family:'Rajdhani';font-weight:600;src:url('/assets/fonts/rajdhani-600.woff2') format('woff2')}
@font-face{font-family:'Rajdhani';font-weight:700;src:url('/assets/fonts/rajdhani-700.woff2') format('woff2')}
@font-face{font-family:'Teko';font-weight:700;src:url('/assets/fonts/teko-700.woff2') format('woff2')}
:root{
  --bg:#161009; --bg2:#1d140d; --panel:#241a12; --panel2:#1c130c;
  --line:#3d2c1e; --line2:#54402a;
  --txt:#f2e7d5; --dim:#ab9377;
  --org:#ff8a1e; --org2:#ffbe6e; --red:#ff4d3d; --amber:#ffc24d;
  --ok:#8fd18f; --bad:#ff6a5e;
}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--txt);font:13px/1.45 'Rajdhani',ui-monospace,Consolas,monospace}
header{position:relative;border-bottom:1px solid var(--line);background:linear-gradient(180deg,var(--bg2),var(--bg));box-shadow:0 1px 0 rgba(255,138,30,.08),0 10px 30px rgba(0,0,0,.35)}
.hero{position:relative;height:170px;overflow:hidden;
  background:linear-gradient(180deg,#241a12,#161009)}
.hero img.bg{position:absolute;inset:0;width:100%;height:100%;object-fit:cover;object-position:center 25%;opacity:.5}
.hero::after{content:'';position:absolute;inset:0;background:linear-gradient(90deg,var(--bg) 0%,rgba(22,16,9,.7) 45%,rgba(22,16,9,.1) 80%),linear-gradient(0deg,var(--bg),transparent 50%);pointer-events:none}
.hero-in{position:absolute;left:26px;bottom:14px;z-index:2}
.brand{display:flex;align-items:baseline;gap:10px}
.wordmark{font-family:'Chakra Petch';font-size:22px;font-weight:700;letter-spacing:4px;line-height:1;
  background:linear-gradient(90deg,#fff 10%,var(--org2) 55%,var(--red) 100%);
  -webkit-background-clip:text;background-clip:text;color:transparent}
.sub{font-family:'Teko';font-size:13px;color:var(--dim);letter-spacing:3px}
.sub b{color:var(--org2);font-weight:700}
.controls{position:absolute;right:26px;bottom:14px;display:flex;flex-direction:column;align-items:flex-end;gap:7px;z-index:2}
.btnrow{display:flex;gap:10px}
.btn{display:inline-flex;align-items:center;gap:7px;padding:7px 15px;border-radius:6px;border:1px solid var(--line2);background:var(--panel);color:var(--txt);font-family:'Chakra Petch';font-size:11px;font-weight:700;letter-spacing:1px;cursor:pointer;transition:.15s}
.btn:hover{border-color:var(--org);color:#fff;transform:translateY(-1px);box-shadow:0 4px 14px rgba(255,138,30,.18)}
.btn.start{background:linear-gradient(135deg,#b45309,#7c2d12);border-color:var(--org);color:#fde68a}
.btn.stop{background:linear-gradient(135deg,#7f1d1d,#450a0a);border-color:var(--red);color:#fecaca}
.note{font-family:'Chakra Petch';font-size:10px;letter-spacing:1px;color:var(--dim)}
main{padding:16px 18px;max-width:1400px;margin:0 auto}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px;margin-bottom:16px}
.card{background:linear-gradient(160deg,var(--panel),var(--panel2));border:1px solid var(--line);border-radius:8px;padding:12px 14px;position:relative;overflow:hidden;box-shadow:0 4px 16px rgba(0,0,0,.25)}
.card::before{content:'';position:absolute;top:0;left:0;right:0;height:2px;background:linear-gradient(90deg,var(--org),var(--red),var(--amber))}
.card .n{font-family:'Teko';font-size:30px;font-weight:700;color:#fff;line-height:1}
.card .l{color:var(--dim);font-size:10px;text-transform:uppercase;letter-spacing:1px;font-family:'Chakra Petch'}
.statusbar{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:16px}
.chip{display:inline-flex;align-items:center;gap:7px;padding:5px 12px;border:1px solid var(--line2);border-radius:6px;background:var(--panel);font-family:'Chakra Petch';font-size:10px;font-weight:700;letter-spacing:1px;color:var(--dim)}
.chip b{color:var(--org2);font-weight:700}
.chip .v{color:var(--txt)}
.dot{width:8px;height:8px;border-radius:50%;background:var(--bad);box-shadow:0 0 8px currentColor}
.dot.on{background:var(--ok);box-shadow:0 0 8px var(--ok)}
.livetag{margin-left:auto;display:inline-flex;align-items:center;padding:5px 14px;border-radius:6px;font-family:'Chakra Petch';font-size:11px;font-weight:700;letter-spacing:1.5px;border:1px solid var(--line2);color:var(--dim);background:var(--panel)}
.livetag.on{color:var(--ok);border-color:#2f5c2f;background:#14210f}
table{width:100%;border-collapse:collapse;background:var(--panel);border:1px solid var(--line);border-radius:8px;overflow:hidden;box-shadow:0 4px 16px rgba(0,0,0,.25)}
th{color:var(--org2);font-weight:600;text-transform:uppercase;font-size:10px;letter-spacing:1px;background:linear-gradient(180deg,#2c1f13,#221810);font-family:'Chakra Petch');padding:8px 10px;text-align:left;position:sticky;top:0}
td{padding:6px 10px;border-top:1px solid var(--line);font-size:12px;vertical-align:top}
tr:hover td{background:#2e2115}
.px{font-family:'JetBrains Mono',Consolas,monospace;font-size:11px;color:#c9b49a;word-break:break-all;max-width:520px}
.tag{display:inline-block;padding:1px 8px;border-radius:4px;background:#3a2410;color:var(--org2);font-size:10px;border:1px solid #6b4218;font-family:'Chakra Petch';letter-spacing:.5px}
.dir-c{color:var(--org2)} .dir-s{color:var(--amber)}
.toolbar{display:flex;gap:8px;margin-bottom:12px;align-items:center;flex-wrap:wrap}
input[type=text]{background:#120c07;border:1px solid var(--line2);border-radius:6px;color:var(--txt);font-family:'Rajdhani';font-size:13px;padding:7px 12px;outline:none;min-width:260px}
input[type=text]:focus{border-color:var(--org)}
label.flt{font-family:'Chakra Petch';font-size:10px;font-weight:700;letter-spacing:1px;color:var(--dim);display:inline-flex;gap:6px;align-items:center;cursor:pointer}
.feedwrap{max-height:70vh;overflow:auto;border-radius:8px}
#feed td{white-space:nowrap}
#feed td.px{white-space:normal}
.mono{font-family:'JetBrains Mono',Consolas,monospace;font-size:11px}
tr.sel td{background:#33220f}
.detail{background:#120c07;border:1px solid var(--line);border-radius:8px;padding:12px;margin-top:12px;display:none}
.detail h4{margin:0 0 8px;font-family:'Chakra Petch';font-size:11px;letter-spacing:1.5px;color:var(--org2)}
</style></head><body>
<header><div class="hero">
  <img class="bg" src="/assets/img/hero.jpg" alt="">
  <div class="hero-in"><div class="brand">
    <div class="wordmark">ULTIMIA SNIFF</div>
    <div class="sub">PACKET RECON · <b id="liveWord">LIVE</b></div>
  </div></div>
  <div class="controls">
    <span class="note" id="status">connecting…</span>
    <div class="btnrow">
      <button class="btn stop" id="btnClear"><svg viewBox="0 0 24 24" style="width:12px;height:12px;fill:currentColor"><path d="M6 6h12v12H6z"/></svg>CLEAR VIEW</button>
    </div>
  </div>
</div></header>
<main>
  <div class="cards" id="cards"></div>
  <div class="statusbar">
    <span class="chip"><i class="dot" id="dotProxy"></i>PROXY<b class="v" id="vListen">—</b></span>
    <span class="chip"><i class="dot" id="dotTarget"></i>TARGET<b class="v" id="vTarget">—</b></span>
    <span class="chip">SESSIONS<b class="v" id="vSessions">0</b></span>
    <span class="chip">PACKETS<b class="v" id="vPackets">0</b></span>
    <span class="chip">REDIRECTS<b class="v" id="vRedirs">0</b></span>
    <span class="chip">UPTIME<b class="v" id="vUptime">—</b></span>
    <span class="livetag off" id="liveTag">OFFLINE</span>
  </div>
  <div class="toolbar">
    <input type="text" id="filter" placeholder="filter — module, sub, hex, dir… (e.g. League, C->S, 0x22)">
    <label class="flt"><input type="checkbox" id="autoTop" checked> autoscroll</label>
    <label class="flt"><input type="checkbox" id="follow"> follow tail</label>
  </div>
  <div class="feedwrap"><table id="feed"><thead><tr>
    <th>time</th><th>dir</th><th>module</th><th>sub</th><th>seq</th><th>mode</th><th>size</th><th>payload (decrypted)</th>
  </tr></thead><tbody id="feedBody"></tbody></table></div>
  <div class="detail" id="detail"><h4 id="detailTitle"></h4><div class="mono" id="detailBody"></div></div>
</main>
<script>
const $=id=>document.getElementById(id);
let packets=[], filter='', sel=-1;
function esc(s){return String(s).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]))}
function fmtT(t){const d=new Date(t*1000);return d.toTimeString().slice(0,8)+'.'+String(d.getMilliseconds()).padStart(3,'0')}
function render(){
  const f=filter.toLowerCase();
  const rows=packets.filter(p=>!f||JSON.stringify(p).toLowerCase().includes(f)).slice(-500);
  $('feedBody').innerHTML=rows.map(p=>{
    const i=packets.indexOf(p);
    return `<tr data-i="${i}" class="${i===sel?'sel':''}">
      <td class="mono">${fmtT(p.t)}</td>
      <td class="${p.dir==='C->S'?'dir-c':'dir-s'} mono">${p.dir}</td>
      <td><span class="tag">${esc(p.modname||'?')}</span></td>
      <td class="mono">${p.sub==null?'—':'0x'+p.sub.toString(16).padStart(2,'0')}</td>
      <td class="mono">${p.seq}</td><td class="mono">${p.mode}</td><td class="mono">${p.body_len}</td>
      <td class="px">${esc(p.body_hex||'')}</td></tr>`}).join('');
}
$('feedBody').addEventListener('click',e=>{
  const tr=e.target.closest('tr'); if(!tr)return;
  sel=+tr.dataset.i; const p=packets[sel];
  $('detail').style.display='block';
  $('detailTitle').textContent=`${p.dir} · ${p.modname||'?'} · sub 0x${(p.sub||0).toString(16)} · seq ${p.seq} · mode ${p.mode} key 0x${p.key.toString(16).padStart(2,'0')}`+(p.redirect?'\nREDIRECT: '+p.redirect.join(', '):'');
  $('detailBody').textContent=p.body_hex||'';
  render();
});
$('filter').addEventListener('input',e=>{filter=e.target.value;render()});
$('btnClear').onclick=()=>{fetch('/api/clear');packets=[];sel=-1;$('detail').style.display='none';render()};
// SSE live feed
const es=new EventSource('/api/stream');
es.onmessage=m=>{const p=JSON.parse(m.data);packets.push(p);if(packets.length>5000)packets=packets.slice(-4000);render();
  if($('autoTop').checked)$('feedBody').parentElement.scrollTop=1e9;};
es.onerror=()=>{$('status').textContent='reconnecting…';$('liveTag').className='livetag off';$('liveWord').textContent='OFFLINE'};
// state polling
async function poll(){try{
  const s=await(await fetch('/api/state')).json();
  $('vListen').textContent=s.listen||'—';$('vTarget').textContent=s.target||'—';
  $('vSessions').textContent=s.sessions;$('vPackets').textContent=s.packets;
  $('vRedirs').textContent=s.redirects||0;
  $('vUptime').textContent=s.uptime;$('dotProxy').className='dot on';$('dotTarget').className='dot '+(s.sessions>0?'on':'');
  $('liveTag').className='livetag on';$('liveTag').textContent='LIVE';$('liveWord').textContent='LIVE';
  $('status').textContent='live via SSE — no refresh needed';
  $('cards').innerHTML=[
    ['SESSIONS',s.sessions],['PACKETS',s.packets],['TARGET',s.target||'—'],['UPTIME',s.uptime]
  ].map(c=>`<div class="card"><div class="n">${c[1]}</div><div class="l">${c[0]}</div></div>`).join('');
}catch(e){$('status').textContent='proxy unreachable'}}
poll();setInterval(poll,2000);
// backlog
fetch('/api/recent').then(r=>r.json()).then(a=>{packets=a;render()});
</script></body></html>"""

FONT_TYPES = {".woff2": "font/woff2"}


async def ui_client(r, w):
    try:
        req = await r.readuntil(b"\r\n\r\n")
        line = req.split(b"\r\n", 1)[0].decode("latin1")
        method, path, _ = (line.split(" ") + ["", ""])[:3]
        path = path.split("?", 1)[0]
        if path == "/":
            body = INDEX_HTML.encode()
            w.write(b"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n"
                    b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body)
        elif path.startswith("/assets/"):
            fp = path.lstrip("/").replace("/", "\\")
            ctype = "font/woff2" if fp.endswith(".woff2") else \
                    "image/jpeg" if fp.endswith((".jpg", ".jpeg")) else \
                    "image/png" if fp.endswith(".png") else "application/octet-stream"
            try:
                data = open(fp, "rb").read()
                w.write(b"HTTP/1.1 200 OK\r\nContent-Type: " + ctype.encode() +
                        b"\r\nContent-Length: " + str(len(data)).encode() + b"\r\n\r\n" + data)
            except OSError:
                w.write(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
        elif path == "/api/state":
            up = int(time.time() - STATE["started"])
            st = dict(STATE); st["uptime"] = f"{up//3600:02d}:{(up%3600)//60:02d}:{up%60:02d}"
            body = json.dumps(st).encode()
            w.write(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: " +
                    str(len(body)).encode() + b"\r\n\r\n" + body)
        elif path == "/api/recent":
            body = json.dumps(list(EVENTS)).encode()
            w.write(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: " +
                    str(len(body)).encode() + b"\r\n\r\n" + body)
        elif path == "/api/stream":
            q = asyncio.Queue()
            SUBSCRIBERS.add(q)
            w.write(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n"
                    b"Cache-Control: no-cache\r\nConnection: keep-alive\r\n\r\n")
            try:
                while True:
                    line = await asyncio.wait_for(q.get(), 15)
                    w.write(b"data: " + line.encode() + b"\n\n")
                    await w.drain()
            except (asyncio.TimeoutError, ConnectionResetError, BrokenPipeError):
                pass
            finally:
                SUBSCRIBERS.discard(q)
            return
        elif path == "/api/clear":
            EVENTS.clear(); STATE["packets"] = 0
            w.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
        else:
            w.write(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
    except (asyncio.IncompleteReadError, ConnectionResetError, BrokenPipeError):
        pass
    finally:
        try:
            w.close()
        except Exception:
            pass


async def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--listen", default="127.0.0.1:15001")
    ap.add_argument("--target", required=True, help="real server ip:port")
    ap.add_argument("--out", help="jsonl capture file")
    ap.add_argument("--ui", default="127.0.0.1:8378", help="UI listen addr ('' to disable)")
    ap.add_argument("--redirect", action="store_true",
                    help="rewrite server-list/enter/select host:port to local "
                         "forwarders so ALL game connections get captured")
    ap.add_argument("--redirect-ip", default="127.0.0.1",
                    help="IP written into rewritten packets (client must reach it)")
    ap.add_argument("--redirect-base", type=int, default=16000,
                    help="first local port for redirect listeners")
    args = ap.parse_args()
    global REDIR_IP, REDIR_BASE, REDIR_NEXT
    REDIR_IP = args.redirect_ip
    REDIR_BASE = args.redirect_base
    REDIR_NEXT = [REDIR_BASE]
    host, port = args.listen.rsplit(":", 1)
    th, tp = args.target.rsplit(":", 1)
    target = (th, int(tp))
    STATE["listen"] = args.listen
    STATE["target"] = args.target
    out = open(args.out, "a", encoding="utf-8") if args.out else None
    print(f"[*] sniff proxy {args.listen} -> {args.target}  (Ctrl+C to stop)", flush=True)
    if args.redirect:
        print(f"[*] redirect ON — rewritten targets will point at {REDIR_IP}:{REDIR_BASE}+", flush=True)
    servers = [await asyncio.start_server(
        lambda r, w: handle(r, w, target, out, args.redirect), host, int(port))]
    if args.ui:
        uh, up = args.ui.rsplit(":", 1)
        servers.append(await asyncio.start_server(ui_client, uh, int(up)))
        print(f"[*] UI: http://{args.ui}", flush=True)
    async with servers[0]:
        await asyncio.gather(*(s.serve_forever() for s in servers))


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
