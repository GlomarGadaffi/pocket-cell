# pocket-cell architecture

Written 2026-12-24. Sources: `third_party/NoModem` at `9d2c0de` (upstream paths below are relative to it),
pocket-dial at `4b20afbd` (read from a local clone, not fetched), and the three notes in `docs/research/`.

**A phone on this cell cannot make emergency calls.** Nothing planned here changes that. A SIP client that dials
an emergency number is not an emergency service.

**Nothing transmits until gate G0 passes.** This repository holds no radio code.

Outcome of the work planned here: [`RESULTS.md`](RESULTS.md).

Labels: **code** = read from source. **calc** = arithmetic on those. **upstream model** = upstream's host
simulation, as run for `docs/research/tower-internals.md` with a harness that is not in this repository.
**assumed** = not verified. Nothing in this document was measured on a radio, a board or a phone.

## 1. Result, and how the goal changes

1. **The unmodified tower cannot carry a call to pocket-dial.** It forwards no traffic, its largest IP packet is
   254 bytes, and its downlink is one 46-byte block at best every second frame, waiting for an acknowledgement
   after each packet. G.711 at 20 ms needs five such blocks every 20 ms.
2. **A gateway is necessary and not sufficient.** The voice goal needs changes inside the tower's scheduler and
   MAC/RLC, which live in the read-only submodule.
3. **The gateway cannot run on the tower's chip as it is** (about 500 bytes of heap to spare, section 4.5).

So the goal is split:

| Part | What | State |
|---|---|---|
| A | `cell_gateway`: portable IPv4 gateway, host tested | written, tested with MSVC; connected to nothing |
| B | `link_model`: model of the radio link and a voice score | written, checked against upstream's model |
| C | Voice decision (gate G1) on the output of B | current tower fails (simulated); owner's decision open |
| D | Tower changes, gateway device, on-air test | not started; gated |

SIP signalling and small data may work with much smaller tower changes than voice needs (section 4.3). That is
the useful intermediate target if G1 fails.

## 2. Data flow

```
 phone, test SIM, SIP app        tower (ESP32-S3, upstream)          gateway device                 wired LAN
 10.45.0.2                       10.45.0.1
   |  LTE (cabled or shielded,     |                                   |                               |
   |  only after G0)               |  forwarding hook + IP tunnel      |  cell_gateway                 |
   +------------------------------>+---------------------------------->+  cg_input(PHONE)              |
   |                               |  (not built; serial or SPI,       |  check, reassemble, policy,   |
   |                               |   assumed)                        |  queue: voice > SIP > other   |
   |                               |                                   |  cg_output(LAN) ------------->+ pocket-dial
   |                               |                                   |                               + other phones
   |<------------------------------+<----------------------------------+  cg_output(PHONE), pulled     |
                                        only when the tower has room   |<------------- cg_input(LAN) --+
```

- **Routing, not NAT, is the default.** pocket-dial has NAT traversal and `rport` handling off and carries
  extension-to-extension RTP directly phone to phone (pocket-dial `docs/PHONE_COMPATIBILITY.md` section 1,
  `docs/ARCHITECTURE.md:100`). The phone's SDP names 10.45.0.2, so the PBX and every other phone need that
  address to be reachable: the LAN router gets a route `10.45.0.0/24 via gw_lan_ip`. NAT mode is kept for a LAN
  where no route can be added; SIP media through NAT mode additionally needs the phone app to advertise
  `gw_lan_ip` and static port forwards, and is **not verified** with any app.
- **Default deny.** Only configured peers, protocols and port ranges are forwarded. With direct media the rules
  must cover the other phones' RTP, not only the PBX.
- **The gateway, not the tower, answers DNS and ping** once traffic is forwarded.
- **Queues live in the gateway.** The adapter pulls a downlink packet only when the tower can send it, so voice
  priority and staleness are applied at the last moment. The tower's 448-byte queue holds at most one packet.
- **pocket-dial stays a separate device** reached by SIP and RTP. No code is shared. Set it to Secure mode: a
  phone on another subnet is never MAC-locked in Learn mode (pocket-dial `src/SIP/Registrar.cpp:395`).

## 3. Corrections to the research notes

Checked against the source. Where the notes disagree with this table, this table is right.

| Claim | Resolution |
|---|---|
| `voice-options.md` as first written (since corrected there): downlink "at most one per frame", about 37 kbit/s, 100 blocks/s | Wrong. At most one new data block per **two** frames: `send_dcch` sets `msg4_until` two frames ahead (`enb/m4/enb_m4.c:170`) and `gap()` then skips the subframe-1 capture that wakes the scheduler (`:291`). Ceiling 50 blocks/s, 18.4 kbit/s of SDU. `tower-internals.md` is right |
| So G.711 is over capacity "by about 2.5 times" | About **5 times** before acknowledgements: 250 blocks/s needed, 50 available |
| `voice-options.md`: stop-and-wait costs blocks plus 2 frames | A k-block packet takes `2(k-1) + 3 + d` frames, d = decode delay (section 4.2) |
| `tower-internals.md`: SIP over TCP with the MSS clamped to 214 might pass | No use for this PBX: pocket-dial is UDP only (`docs/PHONE_COMPATIBILITY.md`, "Transport"). MSS clamping is kept for other TCP |
| `voice-options.md` as first written (since corrected there): SIP needs the tower to carry 1,500-byte packets, and the gateway cannot fix the uplink | That is one route. The other is a 254-byte link MTU in the Attach Accept with the phone fragmenting and the gateway reassembling (section 4.3, not verified on any phone) |
| "Route, do not NAT" against a task asking for NAT | Both modes; route is the default (section 2) |
| Upstream's host model as the reference for timing | It places a deferred uplink grant one frame earlier than the firmware does: `conn_test.c:232` grants in the first frame after the block, while `enb_m4.c:249` only notes the wish and grants at the next wake. The link model follows the firmware and keeps the other as a switch for validation |

## 4. Budgets

### 4.1 Packet sizes (calc; codec frame sizes from RFC 3551 and RFC 4867, recalled, not re-fetched)

IPv4 + UDP + RTP is 40 bytes. PDCP adds 2. k = downlink blocks of 46 bytes.

| Codec | ptime ms | IP bytes | IP kbit/s | k | Packets/s needed | pocket-dial relays it |
|---|--:|--:|--:|--:|--:|---|
| G.711 / G.722 | 10 | 120 | 96.0 | 3 | 100 | yes (G.722 only between two G.722 phones) |
| G.711 / G.722 | 20 | 200 | 80.0 | 5 | 50 | yes |
| G.711 / G.722 | 30 | 280 | 74.7 | over 254 B | 33 | yes |
| G.729 | 20 | 60 | 24.0 | 2 | 50 | no |
| G.729 | 60 | 100 | 13.3 | 3 | 16.7 | no |
| AMR 12.2 | 20 | 72 | 28.8 | 2 | 50 | no |
| AMR 12.2 | 60 | 135 | 18.0 | 3 | 16.7 | no |

### 4.2 Current tower capacity (code, calc)

Downlink, one direction, no loss. One packet at a time; blocks every 2 frames; the last block polls; the phone's
STATUS needs a grant in the next wake and d frames of decoding.

`cycle = 2(k-1) + 3 + d` frames of 10 ms, plus one when that is a multiple of 4: a grant that would fall on the
last grant's HARQ process moves one frame later (`core/tower_conn.h:92`).

| k | 2 | 3 | 5 | 6 (254 B) |
|---|--:|--:|--:|--:|
| packets/s at d = 0 / 1 / 2 | 20 / 16.7 / 14.3 | 14.3 / 11.1 / 11.1 | 9.1 / 7.7 / 7.7 | 7.7 / 7.1 / 6.7 |

At d = 2 and 254 bytes this is 13.5 kbit/s, the same as the upstream model's figure. No row of the table in 4.1
reaches its needed packet rate: **no codec in that table keeps up at ptime 60 ms or less, even one way**, before
the uplink takes its share.

The uplink makes it worse in two ways:

- A sparse uplink stream empties the phone's buffer with each packet, so each packet is polled and costs one
  downlink STATUS block (TS 36.322 5.2.2; `core/tower_attach.c:755` shows the tower's own use of the rule).
- A frame carries a new downlink block or a grant, not both (`enb_m4.c:249`).

Uplink alone: one grant per `1 + d` frames, about 170 bytes of SDU each: 136 / 68 / 45 kbit/s at d = 0 / 1 / 2.
G.711 at 20 ms needs about 80 kbit/s, so **the uplink also fails unless d = 0**. d on the chip is not recorded.

**d = 0 is an optimistic bound, probably not reachable** (calc, not measured). d counts only decoding. A granted
block's subframe 6 ends 7.0 ms into its frame, and for a grant in the next frame the firmware must also finish
building that grant's control region by 10.7 ms (`enb/m4/enb_m4.c:260-268`). Upstream records 2.4 to 3.3 ms for
that build (`enb/proto_stream/enb_stream.h:65`), which leaves about 0.4 to 1.3 ms for the front end, the turbo
decode and the uplink processing, and `pump()` may build a downlink block first (`enb_m4.c:461`).

### 4.3 MTU

- 254 bytes of IP each way: `TOWER_SDU_BYTES = 256` less PDCP (`core/tower_attach.h:43`). The Attach Accept's
  protocol options carry a DNS server and no MTU (`core/tower_attach.c:224`), so the phone uses its own.
- A 1000-byte SIP datagram at MTU 254 is 5 fragments (four of 232 payload bytes, one of 52), about 0.7 s on the
  current downlink at d = 2 (calc).
- **Cheapest route to working signalling (assumed, to be tested):** add the IPv4 Link MTU container (identifier
  0x0010, 3GPP TS 24.008 10.5.6.3, recalled) with 254 to those protocol options. The phone then fragments its own
  datagrams, a forwarding hook placed before `answer_ip` passes the fragments (which `answer_ip` itself drops,
  `tower_attach.c:551`), and the gateway reassembles. No buffer in the tower grows. Whether any phone accepts an
  MTU that small is **not verified**.
- The gateway must reassemble toward the LAN: pocket-dial drops non-final fragments under 256 payload bytes
  (pocket-dial `docs/ARCHITECTURE.md`, "The IPv4 input guard").
- Toward the phone the gateway fragments to `phone_mtu`. A DF packet over it gets ICMP 3/4.

### 4.4 Delay, for a tower that had the capacity (assumed)

| Part | ms |
|---|--:|
| Packetisation | 20 |
| Uplink: wait for scheduling request, grant, decode | 30 to 60 |
| Gateway, tunnel and LAN | under 10 |
| Receive jitter buffer | 40 |
| **One way** | **about 100 to 130** |

ITU-T G.114 (from search summaries, not read): under 150 ms comfortable, 400 ms planning ceiling. A lost last
downlink block costs 200 ms (`TOWER_CONN_POLL`, `core/tower_conn.h:16`).

### 4.5 Memory and placement

| Item | Size | Basis |
|---|---|---|
| Tower internal heap spare | about 500 B in one block; no PSRAM | code comment, `enb_m4.c:700` |
| `cg_storage_t` | 112 KiB, static | header |
| of which queues, at most | voice 2x8x640, SIP 2x4x4096, other 2x4x4096 = 74 KiB | calc |
| of which reassembly | 2 sides x 2 x 4096 = 16 KiB | calc |

So the gateway runs on a second device (an ESP32-S3 with an SPI Ethernet chip, or a small Linux host) joined to
the tower by a packet tunnel over UART or SPI. The tower side of that tunnel must fit in almost no heap: one
packet each way, reusing the 448-byte queue in RTC memory. Whether it fits is **unknown** and is measured at
stage S7. Tunnel rate needed for today's tower is under 200 kbit/s; for G.711 both ways under 300 kbit/s with
framing (calc), so a 921600 baud UART would do (assumed).

Upstream's user-plane ciphering allocates from the heap for every AES block (`core/tower_crypto.c:21-23`). That
is upstream's code; the no-heap-after-init rule applies to ours.

### 4.6 Other limits that shape the design

- One phone. Released after 300 s without uplink data (`core/tower_conn.h:21`) and there is no paging, so the
  app must register or keep alive more often than that (use 240 s or less), or incoming calls fail.
- The cell stops after 1800 s (`apps/cell_tower/main/app_main.c:54`, per the research note).
- The phone's own dialer is not expected to work (no IMS voice, no 2G/3G to fall back to). A SIP app is the only
  route considered.
- Whether an app keeps running on a mobile network the phone judges to have no internet is **not verified**.
  Vendor connectivity checks are not faked.

## 5. Gates

| Gate | Question | Pass | Fail |
|---|---|---|---|
| **G0** transmit permission | Has the owner confirmed in writing everything in `research/spectrum-safety.md` section 8: full containment or an authorization, permitted frequencies (the upstream defaults are not, over the air in the US), own phone and test SIM with MCC 001 or 999, another working phone for emergencies, a way to cut power? | All items confirmed | No firmware that transmits is built, configured or run |
| **G1** voice worth building | Is there a named, buildable set of tower changes for which `link_model` gives, for a PBX-relayable codec, R >= 70 and 95th percentile one-way delay <= 400 ms in **both** directions at 1 % block loss? | Plan stage S6 | Drop voice; keep signalling and data |
| **G2** gateway fit | Do the S1 tests pass? | Use it | Fix |
| **G3** signalling | Does a REGISTER and a call set up through the gateway at MTU 254 (S4)? | Continue | Raise the tower MTU or stop |
| **G4** memory | With the hook and tunnel in, does the tower's radio still start, with the free heap recorded? | Continue | Free RAM upstream or stop |

The current tower is expected to fail G1. R >= 70 is the usual "some users dissatisfied" boundary (ITU-T G.109,
recalled, not verified).

## 6. Module contracts

### 6.1 `cell_gateway` (C11)

The headers are the contract: `components/cell_gateway/include/cell_gateway.h` and `cg_checksum.h`. Sources go
in `components/cell_gateway/src/`, tests in `host/tests/*_test.c`. No ESP-IDF headers, no heap, no recursion,
loops bounded by the named limits, builds under MSVC `/W4 /WX` and GCC with the flags in `host/CMakeLists.txt`.

Outside the module: Ethernet and ARP (the LAN adapter), the tunnel framing, the tower hook.

### 6.2 `link_model` (Python 3, standard library only)

Files: `sim/link_model.py` (importable, and a command line), `sim/test_link_model.py` (`unittest`; ctest picks
up `sim/test_*.py`). No code shared with upstream or the gateway. Deterministic: the only randomness is
`random.Random(seed)`, and equal arguments give equal results.

**Units.** Time in integer microseconds or milliseconds from 0, documented per field; sizes in bytes; rates in
kbit/s (1000 bit/s) of **IP packet** bytes; losses as fractions 0..1.

**Interface** (frozen names; dataclasses, more fields allowed with defaults). `Link(config).dl_source` lets a real
sender, asked only when the link has room, be the downlink; the end-to-end test uses it for the gateway.

```
Codec(name, ptime_ms, payload_bytes, ie, bpl, lookahead_ms, pbx_relayable, ie_source)
LinkConfig(name, decode_frames, dl_block_data_bytes, ul_grant_data_bytes, dl_block_period_frames,
           rlc_mode ("am"|"um"), concatenate, grant_blocks_dl, mtu_bytes, host_model_grant,
           dl_loss, ul_loss, ul_recovery_frames, queue, block_with_capture)
PRESETS: dict[str, LinkConfig]          # the names in the table below
CODECS: list[Codec]                     # every row of section 4.1, plus G.729 40, AMR 4.75, Opus 8k
saturate(config, direction, packet_bytes, seconds, seed) -> float kbit/s      # "dl", "ul" or "both" -> (dl, ul)
ping(config, ip_bytes, count, seed) -> float                                  # mean round trip, ms
run_call(codec, config, seconds, seed, jitter_buffer_ms=40) -> CallResult(dl=Stream, ul=Stream)
Stream(offered, delivered, lost_fraction, late_fraction, delay_ms_mean, delay_ms_p95, delay_ms_max,
       jitter_ms, r_factor, mos)
```

`py -3 sim/link_model.py` prints the codec x preset table and the G1 verdict; `--json` writes the same as JSON;
`--seed` and `--seconds` are accepted. A full run finishes in about a minute.

**Scheduling rules** for the current tower, from `enb_m4.c`, `tower_conn.c`, `tower_attach.c`:

1. Frames of 10 ms. The scheduler acts only on a wake: the subframe-1 capture, in a frame with no downlink block
   on air and no grant; or d frames after a granted uplink block (subframe 6 of the grant frame).
2. A downlink block decided in frame n is on air in subframe 5 of n+1 and arrives at its end. Frame n+1 has no
   capture wake, so the next block is decided no earlier than n+2.
3. A grant decided at a wake in frame n is for frame n+1: DCI in subframe 2, data in subframe 6. One grant
   outstanding; none while a block is ahead (it waits for the next free wake); no new block while a grant is
   outstanding. A grant whose frame has the same value mod 4 as the last grant's moves one frame later.
4. At a scheduling-request wake the grant has priority. At a decode wake the downlink block goes first and the
   grant waits.
5. A STATUS owed to the phone goes before data and never shares a block.
6. One downlink packet at a time. The next starts only after a STATUS has acknowledged all of it. A missing
   block is resent after the STATUS that follows the poll, or after 20 frames when the polled block itself was
   lost. Data blocks are sent once.
7. A phone block with data polls when it empties the phone's buffer; the tower then owes a STATUS. A lost uplink
   block is recovered `ul_recovery_frames` later (default 20, assumed).
8. An uplink packet over `mtu_bytes` is refused. A downlink packet over it is fragmented first.
9. `host_model_grant=True` replaces the wait in rule 3 by a grant in the first frame after the block, as
   upstream's `conn_test.c` does. For validation only.

**Sender queues** follow the gateway: voice drops the oldest beyond 8 packets and any packet older than 100 ms.
A test reads those two constants from `cell_gateway.h` and fails if the model's differ. A second test case runs
the tower's own 448-byte drop-tail queue for comparison.

**Presets.**

| Name | Meaning | Status |
|---|---|---|
| `tower_d0`, `tower_d1`, `tower_d2` | current code: 46 B down per 2 frames, 170 B up, AM, MTU 254 | code; d assumed; `tower_d0` is an optimistic bound (section 4.2) |
| `tower_um` | as `tower_d1` with RLC UM: no downlink STATUS wait | hypothetical |
| `rewrite_2f` | 215 B (1720 bit) down per 2 frames, UM, concatenation, grant each frame alongside it, d = 0, MTU 1500 | hypothetical; needs a second 8.6 KB control buffer, DL encoder work (`enb/enb_sib1.h:27` stops at 488 bits), and a block and a granted capture in one frame |
| `rewrite_1384` | 170 B down **and** 170 B up every frame, otherwise as above | hypothetical upper case; needs the same three things |

No one has measured what the hardware allows. The two `rewrite` presets are scenarios, not bounds, and the
output must say so.

**Neither `rewrite` preset fits today's tower**, and the model prices no CPU time or RAM, so it cannot show this
(calc from source figures, not measured):

- RAM: one 8.6 KB control buffer serves blocks and grants (`enb/proto_stream/enb_stream.h:56`), so a grant beside
  a block needs a second one. About 500 bytes of heap are spare (`enb/m4/enb_m4.c:700`).
- CPU on core 0: with today's builder a control region takes 2.4 to 3.3 ms (`enb_stream.h:63-65`; the grant's
  DCI is rebuilt for every grant, `enb_m4.c:249-264`) and the PBCH about 3 ms a frame
  (`enb/proto_stream/enb_stream.c:786`). `rewrite_1384` needs a grant, a block and a PBCH in each frame: 7.8 to
  9.6 ms of every 10 ms. `rewrite_2f` with G.711 at 20 ms needs 2 grants (202 bytes per 20 ms against 170 per
  grant), 1 block and 2 PBCH per 20 ms: 13.2 to 15.9 ms. Uplink decode, downlink encode and the stager, also on
  core 0, come on top.
- Time in the frame: both put a data block in subframe 5 and a granted uplink capture in subframe 6 of one frame,
  with that grant's DCI in subframe 2. Upstream does not. Staging the subframe-5 overlay takes the whole gap, and a
  grant frame's subframe-2 burst needs the gap to stage too (`enb/m4/enb_m4.c:286-290`); "the grant's frame has no
  room for the overlay" (`enb_m4.c:424-425`); and the stager leaves the overlay off the subframe 5 before a Msg3
  capture, "no time" (`enb/proto_stream/enb_stream.c:568-575`). A second control buffer does not remove this.
  Whether it is a limit of this software or of the radio's and CPU's timing is unknown.

A new builder might cache the regions or build them faster. None has been written or shown. Nor has a stager that
puts both in one frame.

**Without a block and a capture in one frame** (`block_with_capture=False`, simulated, seeds 1 to 12, 1 % and no
loss): `rewrite_1384` carries G.711 both ways at no ptime, and `rewrite_2f` only at 30 ms (R 81 to 85 at 1 %
loss). The arithmetic agrees: a grant carries 170 bytes and a G.711 packet with PDCP is 202 bytes at 20 ms, so
`rewrite_2f` needs 1 + 1.19 frames of every 2 and `rewrite_1384` 1.19 + 1.19. At 30 ms `rewrite_2f` needs
282/215 + 282/170 = 2.97 frames of every 3. It gets there in the model only because a frame goes to the side whose
oldest packet has waited longer; with fixed priority or strict turns one direction fails there too (seed 1,
variants that are not in this repository).

**Voice score** (ITU-T G.107 E-model, reduced; recalled, the implementer checks it and cites what was checked):
`R = 93.2 - Id - Ie_eff`, `Id = 0.024 d + 0.11 (d - 177.3) [d > 177.3]` (Cole and Rosenbluth, 2001),
`Ie_eff = Ie + (95 - Ie) P / (P / BurstR + Bpl)` with P the loss in percent, late packets included.
`MOS = 1` for R <= 0, `4.5` for R >= 100, else `1 + 0.035 R + R (R - 60)(100 - R) 7e-6`.
d is mouth to ear: ptime + lookahead + network delay to the playout point + 5 ms for gateway and LAN, where the
playout point is the smallest network delay seen plus the jitter buffer. Ie and Bpl come from G.113 Appendix I
where it has the codec; any other value is marked assumed in `ie_source`. G.722 is wideband and outside this
formula: report it with the G.711 numbers for transport and no score. Jitter is RFC 3550 section 6.4.1.

The one-way delay that G1 limits (`one_way_ms_p95`) is the same sum as d, with the 95th percentile network delay in
place of the playout point where that is later.

## 7. Test strategy

- **Expected values never come from the code under test.** They come from RFC vectors, hand-built packets whose
  bytes and checksums are worked out by a small independent routine in the test, the derivations in section 4,
  or the upstream model.
- **Gateway.** RFC 1071 and RFC 1624 examples; incremental update against full recompute over random changes;
  one test per verdict and per numbered step of `cg_input`; each timeout at one millisecond before and at the
  limit, including across the clock wrap; table and queue exhaustion at the exact limits; fragment reorder,
  duplicate, overlap; a fuzz test with a fixed seed (random bytes, and mutated valid packets with repaired
  checksums so they get past step 2) of at least 1,000,000 inputs, also run once with `POCKET_CELL_ASAN=1`.
  Every negative check is paired with a positive one (the valid twin is forwarded).
- **Link model** (validation). With `host_model_grant=True`, against the upstream model (values from
  `tower-internals.md`): 254 B down only 13.5 kbit/s (d = 1 and 2); up only 66.9 (d = 1) and 44.6 (d = 2);
  both 11.1 / 43.8 (d = 1) and 6.7 / 26.6 (d = 2), within 15 %; ping 84 B 80 ms, 254 B 180 ms (d = 1) and
  190 ms (d = 2), within 20 ms. With the firmware rules, against section 4.2: the cycle formula exactly on a
  lossless one-way run. A disagreement is reported, not tuned away.
- **End to end** (`host/e2e`): a simulated phone and a SIP echo stub exchange DNS, SIP and RTP through the real
  gateway, with the link model's timing. Expected values come from section 4.2 and from what the two ends sent.
- **What host tests cannot show:** phone behaviour, decode time, free heap, radio loss. Those belong to S3, S7
  and S8.

## 8. Roadmap

| Stage | Work | Pass | Fail |
|---|---|---|---|
| S0 | Research, this document, headers, host build | `tools\hosttest.cmd` exits 0; headers compile under `/W4 /WX` | - |
| S1 | `cell_gateway` | All section 7 gateway tests pass, with and without ASan; `sizeof` within `CG_STORAGE_BYTES` | Any failure |
| S2 | `link_model` | Validation within tolerance; prints the G1 table | Outside tolerance |
| S3 | On the ordinary LAN and Wi-Fi, no test cell: register the intended SIP app to pocket-dial, call, capture | SIP datagram sizes, ptime and RTP ports recorded; all datagrams <= 4096 B | Larger ones: revisit limits |
| S4 | Linux adapter (TUN) for the gateway; a softphone in a namespace with MTU 254, routed through it to pocket-dial | REGISTER accepted; 60 s echo call with audio both ways; with and without the link model's delay and loss applied by netem (assumed tool) | No registration or one-way audio |
| S5 | Owner's G1 decision | Recorded in this repository | - |
| S6 | Tower changes in this repository's `firmware/` or a fork: forwarding hook, link MTU, and if G1 passed the scheduler work. Host tests against upstream's air model | Upstream attach and connection tests still pass; a packet crosses both ways in the model; predicted rates match S2 | Any failure |
| S7 | **After G0.** Compile in GitHub Actions (ESP-IDF 6.1.1); gateway firmware and tunnel on real boards | Builds; radio starts; free heap recorded; tunnel passes packets for 1 hour without loss on the bench. Until then everything here is **not compiled** | G4 |
| S8 | **After G0**, contained setup only | Ping table against 4.2; SIP registration; if G1 passed, a call with measured loss and delay giving R >= 70 | Record and stop |

## 9. Decisions open for the owner

1. How to change the tower: patched copy of `tower_attach.c` / `enb_m4.c` under `firmware/`, a fork, or changes
   proposed upstream. All are AGPL-3.0.
2. Which device runs the gateway.
3. Whether voice is worth a scheduler rewrite (G1), or whether registration, signalling and data are enough.
4. The lab (G0).
5. Whether SIP should rank above voice in `cg_output` (RESULTS, finding 1).
