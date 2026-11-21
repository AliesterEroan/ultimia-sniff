# What we need — SoulWorker private server gap list

Plain-English version. Two parts: **what's missing in our server** (the code side, my job) and **what only you can do** (the playing/capturing side).

---

## Part 1 — The feature table (verified against swemu's actual code)

swemu's server only answers 14 packet groups right now. Everything else either doesn't exist or only has an empty placeholder.

### CONFIRMED MISSING — no code at all in swemu

| Feature | What it is in game | What we need to capture |
|---|---|---|
| **Guild / League** | Guild board, apply/join, invite flows, promote, kick, guild shop, notice | Browse board + apply to join solo; invite/promote/kick in phase 2 |
| **Party** | Invite, accept, kick, leave, party matching board | Post on party finder solo; invite/accept/kick in phase 2 |
| **Friends** | Add/remove, friend list, whisper, recruit board | Open list + try add-by-name solo; accept/whisper in phase 2 |
| **Trade** | Player-to-player item trading | Open trade window solo; actual trade in phase 2 |
| **Mail** | In-game mailbox | Open mail + inbox list solo; send/receive in phase 2 |
| **Ranking** | Leaderboards — level, BP, maze clears, PvP | Open each ranking tab |
| **Daily missions** | Dailies that reset every day | Open dailies, claim a reward |
| **Infinite Tower** | Endless tower climbing mode | Enter tower, climb a floor if possible |
| **Exchange** | Currency/item exchange NPC or window | Open exchange, do one exchange |
| **Events** | Limited-time event content | Only if events are running — skip if not |
| **Boosters** | XP/cash boost items or pass | Open booster window |
| **MyRoom** | Personal room/housing feature | Open MyRoom if it exists in client |
| **SoulMetry** | DPS meter — shows your damage breakdown | Enable meter in a fight (also a separate SoulMeter tool exists) |

### EXISTS BUT ONLY AS AN EMPTY STUB

| Feature | Status |
|---|---|
| League info query `(0x22,0x03)` | Server replies with an empty list — client doesn't crash but shows nothing |
| Party recruit board `(0x12,0x36/0x37)` | Same — placeholder replies only |

### ALREADY WORKING in swemu (no capture needed, but we'll sanity-check some anyway)

Login, character select/create/delete, world entry, movement, skills, chat/channels, items/inventory, shop, quests (partial), mazes, monsters, drops, gestures.

> Caveat: "working" means swemu answers the packets the client sends in normal solo play. Some of these may still behave differently from official — that's why the capture session also includes a few normal actions (quest turn-in, shop buy) as a sanity check.

---

## Part 2 — What YOU need to do (the part I can't do for you)

### Before capture day

1. **At least one official Global account** with a character — Phase 1 solo works with one. A second account is only needed if you want to test two simultaneous logins yourself later.
   - Guild board applications and party finder posts work solo — no second account required.
   - If you do attempt guild creation, check level/fee requirements first.
2. **The game installed and working on official servers** — normal Global login, no mods.
3. **Tell me the install path** — last known: `E:\VFUN\Soulworker`. Confirm it's still there.

### Ban risk (honest version)

- The proxy only **forwards** your traffic unchanged — the official server sees normal gameplay, no way to detect the middleman
- Passive sniffing = same risk as Wireshark; known SW private-server devs have done this openly for years
- We will **not** inject, replay, or fuzz packets against official servers — captures stay read-only
- ToS technically prohibits analysis, but enforcement targets cheats/bots/RMT, not traffic recording
- Extra-safe option: run the first capture on your second account instead of your main

### You can only do ONE login at a time — that's fine, we split it

**Phase 1 — solo session (~30-45 min, do whenever):**

You play alone through the proxy. Covers most of the list because windows send packets even when empty:

1. Log in, walk around, open every social window once: friends, party, guild, mail, trade, ranking, dailies, tower, exchange, MyRoom, boosters — just opening them sends packets
2. **Guild board:** browse guilds and apply to join an existing one — no second account needed, the guild master just gets a notification
3. **Party finder:** post yourself on the board
4. Friend request: try adding a character by name — may send even if they're offline
5. Bonus sanity checks: one quest turn-in, one shop purchase

This phase alone maps roughly 60-70% of the missing features.

**Phase 2 — two-player session (later, whenever you find someone):**

- The other player does NOT need the proxy, a second account, or even to know — they just play on official normally
- You play through the proxy and do: friend accept, party invite/accept/kick, guild invite, whisper, player trade
- Could be your second account on a friend's PC, or any willing player on official

### What I'll handle (don't worry about)

- Running the proxy, decrypting traffic, logging every packet
- Figuring out which packet = which button
- Writing the verified wire-format doc
- Turning it into server code later (after Qoder's restructure lands)

### One warning

Guild creation on official costs **real money or rare items**. If you'd rather not spend, we can capture everything *except* guild creation first — joining an existing guild or the guild board might be enough to map most packets, and we create-test later on our own server.

---

## Status right now

- Proxy tool: built, waiting at `E:\Projects\Gaming\swemu-sniff\sniff_proxy.py`
- Local test against swemu: failed once because swemu stopped listening — needs a quick recheck before we're confident the proxy forwards correctly
- Next step: I get the proxy verified locally, then we schedule your capture session
