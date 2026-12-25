# The NoModem test cell: data path, hook points, capacity

Source: `third_party/NoModem` at commit `9d2c0de44b8a285ef93622aacff0a7deec94aa25`. Paths below are relative to
that submodule. `core/` means `components/tower/core/`, `enb/` means `components/tower/enb/`.

Nothing here was compiled for the ESP32-S3 or run on a radio. Each number is marked as **code** (read from the
source), **simulated** (upstream's host air model, see "How the simulated numbers were made"), **upstream
reports** or **assumed**.

A phone on this cell cannot make calls, including emergency calls (`README.md:367`).

## Result

- The data path carries IPv4 packets of at most **254 bytes** each way (code). Larger ones are refused. The phone
  is not told this MTU.
- Ping and DNS are answered inside `core/tower_attach.c` (`answer_ip`, line 543). Nothing is forwarded.
- Simulated capacity is about **13 kbit/s down** and **45 to 67 kbit/s up**, one direction at a time, with
  254-byte packets. It is lower with both directions busy.
- **A two-way call with a 20 ms codec does not work on this implementation** (simulated), including G.729 at a
  60-byte IP packet. Two-way traffic without loss needed packet intervals of 100 to 200 ms.
- The limits that decide this are mostly implementation choices, not the radio hardware. Lifting them means
  changing upstream's scheduler and downlink, not just adding a gateway.

## Where things run (code)

- Core 1: the radio task `tower`, 12288-byte stack (`apps/cell_tower/main/app_main.c:32-33,196`). It streams the
  downlink and runs `gap()` (`enb/m4/enb_m4.c:275`), which captures uplink subframes.
- Core 0: the detect task `enb_prach` (4096-byte stack, `enb/m4/enb_m4.c:662`), a stager, a PBCH builder and a
  reporter (`enb/proto_stream/enb_stream.c`).
- All of `struct tower_conn` and `struct tower_link` (MAC, RLC, PDCP, NAS, ping, DNS) is driven from the detect
  task. There is no lock, so any other task must hand packets to it through its own queue.

## A user packet, uplink

1. The phone sends a scheduling request (SR) on PUCCH. Its occasions are subframe 1 of every frame
   (`M4_SR_SF`, `enb/m4/enb_m4.c`). `gap()` captures subframe 1.
2. The detect task finds the SR and calls `schedule_grant()` (`enb_m4.c:245`): DCI 0 in subframe 2 of a later
   frame, 8 PRBs, I_MCS 10, transport block 1384 bits (`enb_m4.c:55-57`).
3. The phone transmits in subframe 6. The radio core runs the front end, the detect task runs
   `enb_pusch_decode_iq()`.
4. `uplink()` -> `tower_conn_ul()` -> `tower_attach_ul()` (`core/tower_conn.c:123`, `core/tower_attach.c:688`).
5. `ul_rlc()` (line 651) reassembles RLC AM; `deliver()` (636) calls `ul_drb()` (607).
6. `ul_drb()` deciphers the PDCP payload in place (line 615, `s3_lte_eea2` in `components/common/lte_sec`) and
   passes it to `answer_ip()`.
7. `answer_ip()` rewrites the packet into its own reply:
   - ICMP echo to 10.45.0.1: echo reply.
   - UDP port 53 to 10.45.0.1: `answer_dns()` (498). One name, `tower.lab`, resolves; all others get NXDOMAIN.
   - TCP to anything: RST.
   - Anything else: ICMP port unreachable.
   - Dropped silently: fragments, IP options (`ip[0] != 0x45`), bad IP checksum, a source other than the
     phone's address, destinations of 224.x and up, IPv6.
8. The reply joins `tower_link.queue` (448 bytes, `core/tower_attach.h:46`). Refusals join only while at most
   160 bytes would wait (`tower_attach.c:621`). On overflow the lowest-ranked, newest packet goes. Rank: echo
   reply, then UDP, then everything else (line 142).

## A user packet, downlink

1. `pump()` (`enb_m4.c:426`) runs when the detect task wakes. It does nothing while a block is still on air, a
   grant is outstanding or a Msg3 is due.
2. `tower_conn_dl()` (`core/tower_conn.c:170`) -> `tower_attach_dl()` (`tower_attach.c:723`). With no SDU in
   flight, `send_next()` (171) takes one packet from the queue and `send_packet()` (161) adds the PDCP header
   and ciphers it.
3. It is cut into RLC AM PDUs of one 51-byte MAC block each (TBS 408, `core/tower_conn.h:13`): 46 bytes of SDU
   per block.
4. `send_dcch()` encodes the block on 6 PRBs as an overlay on subframe 5. A data-bearer block is sent once
   (`tower_conn.h:88`); signalling blocks three times.
5. The next SDU starts only after the phone's RLC STATUS has acknowledged the whole current one
   (`tower_attach.c:736`, `ul_rlc`). Downlink is stop-and-wait per IP packet, and every packet costs an uplink
   grant for its STATUS.
6. A lost block is resent after a STATUS NACK, or after 20 frames (200 ms) without an answer
   (`tower_conn.h:16`).

## Where a forwarding hook can attach without editing upstream

None of this has been built or linked. `ul_drb`, `answer_ip` and `answer_dns` are `static`, so they cannot be
replaced from outside.

**Downlink (clean).** `struct tower_link` is public (`core/tower_attach.h`). A packet is queued by writing a
2-byte big-endian length and the IP packet at `queue + waiting` and adding `2 + length` to `waiting`. Do this in
the detect task, for example in a wrapper of `tower_conn_dl` (`-Wl,--wrap=tower_conn_dl`), which is called from
another translation unit (`enb_m4.c`). Conditions: `state == TOWER_ATTACH_ACTIVE`, length 28 to 254,
`waiting + 2 + length <= TOWER_QUEUE_BYTES`. The queue ranks forwarded TCP with refusals, which affects only
what is dropped on overflow. The host harness below injects exactly this way and the packets reached the model
phone.

**Uplink (works on paper, fragile).** `--wrap=s3_lte_eea2`: after the real function, when `key` is the live
link's `as.k_up_enc` and `direction` is uplink, `out` holds the plain IP packet (or the head of a long one). The
wrapper can copy a whole packet for a non-local destination to a queue, then set `out[0] = 0` so that
`answer_ip` produces nothing. Heads must pass unchanged so that reassembly and refusal still work. It breaks
silently if upstream changes how `ul_drb` deciphers, and sees nothing with EEA0 (`cipher()`,
`tower_attach.c:44`, skips the call).

**Uplink (sturdier).** Build a patched copy of `tower_attach.c` in this repo's `firmware/` in place of the
upstream file, with one callback before `answer_ip`. The submodule stays unedited and the licence is the same
(AGPL-3.0), but the copy must be re-merged when the pin moves. Raising the MTU needs this anyway:
`TOWER_SDU_BYTES` is an enum in a header.

## MTU (code)

- `TOWER_SDU_BYTES = 256` is the PDCP PDU each way, so 254 bytes of IP (`tower_attach.h:43`). `tx.sdu` and the
  work area are that size.
- Uplink RLC reassembly is 288 bytes, the out-of-order hold 192 (`core/CMakeLists.txt:21`).
- A longer uplink packet is recognised by its head and refused; the rest is dropped (`ul_rlc`).
- The Attach Accept's protocol options carry only the DNS server (`tower_attach.c:224`), no IPv4 link MTU. The
  phone's MTU is therefore its own default (assumed 1400 to 1500, not checked on a phone).
- Consequences (assumed, not tested): SIP over UDP messages with SDP usually exceed 254 bytes, so they would be
  refused. SIP over TCP could pass if the gateway clamps the MSS in both SYNs to 214. Raw G.711 at 20 ms is a
  200-byte IP packet and fits; at 30 ms (280 bytes) it does not.

## Scheduling and half duplex (code)

One radio, so the cell cannot receive while it transmits. SIB2 declares subframes 1, 2, 3, 6, 7 and 8 as MBSFN
(`enb/enb_sib2.h:101`), so the phone does not expect reference signals there.

| Subframe | In the default build |
|---|---|
| 0 | TX: sync, MIB, SIB2, RAR and PHICH |
| 1 | RX: PRACH or SR. Skipped before a subframe 5 with a block, and in a grant frame |
| 2 | TX only in a grant frame (DCI 0) |
| 3, 4 | unused. Subframe 4 is in the transmit mask (`enb_m4.c:719`) but is not built by default |
| 5 | TX: sync, SIB1, the DCI, and the data block when there is one |
| 6 | RX only when a grant or a Msg3 is due |
| 7, 8 | unused |
| 9 | TX: reference signals only (`TOWER_CRS_SF 0x200`, `app_main.c:42`; `enb_stream.c:734`) |

- One grant is outstanding at a time (`grant_due`), so at most one uplink block per frame.
- A grant also waits while a downlink block is ahead, because both use one 8.6 KB control-region buffer
  (`enb_m4.c:249`, `enb_stream.h`). A frame carries either a new downlink block or a grant.
- A downlink block normally goes out every second frame at best: the frame carrying it has no subframe-1
  capture, so the detect task is not woken to build the next one (`enb_m4.c:288`; matches the simulation).
- The cell sends no timing advance and no paging. An attached phone is released after 300 s without uplink data
  (`TOWER_CONN_IDLE`), and the cell stops after 1800 s (`app_main.c:54`). A released phone cannot be reached
  from the LAN until it sends something itself. SIP keepalives under 300 s would avoid the release.

## Memory and CPU (code)

- No PSRAM is configured or used. Everything is in internal SRAM.
- The heap is effectively full. `enb_m4.c` (near line 680) says the PRACH detector's second 8 KB block has about
  500 bytes to spare, and that code or static data added to RAM makes "radio start failed". The boot path
  de-initialises NVS to free heap (`app_main.c:89`). CRS subframe 4 is left out for lack of heap and staging
  time (`app_main.c:42`).
- `tower_link` (about 3.5 KB) sits in RTC slow memory for this reason (`enb_m4.c:130`).
- Runtime free-heap figures are printed by the firmware but none are recorded in the repo. **Headroom for a LAN
  driver and buffers is unknown and probably near zero.**
- `aes_128_encrypt_block` allocates and frees a context for every 16-byte block (`core/tower_crypto.c`). The
  user-plane data path therefore uses the heap after init.
- Core 1 is the radio's. On core 0 the PBCH builder takes about 3 ms per 10 ms frame
  (`enb_stream.c:786`), and decodes take more. Each control region, a block's or a grant's, takes 2.4 to 3.3 ms
  (`enb_stream.h:65`). Console output stalls radio turns (`enb_m4.c:649`).
- The LAN link is an open problem. The ESP32-S3 has no Ethernet MAC and its radio is in use, so it needs an SPI
  Ethernet chip or a serial path over USB (assumed; neither was studied for RAM, pins or timing).

## Capacity

### Ceilings from the code (no decode or acknowledgement delay)

| Direction | Per block | Best spacing | Ceiling |
|---|---|---|---|
| Up | 1384 bits (about 168 bytes of SDU) | every frame | 138 kbit/s of blocks, about 134 kbit/s of IP |
| Down | 408 bits (46 bytes of SDU) | every 2nd frame | 18 kbit/s of IP |

The uplink ceiling assumes decode and grant both finish within one frame. Decode time on the chip is printed by
the firmware but not recorded in the repo. Building the grant's control region alone takes 2.4 to 3.3 ms of that
frame (`enb/proto_stream/enb_stream.h:65`, upstream's figure), which leaves about 0.4 to 1.3 ms after subframe 6
for the front end and the decode (calc), so this ceiling is probably not reachable.

### Simulated: ping round trip to the tower

40 pings each, no loss, no other traffic, frames of 10 ms. "1f" and "2f" are the model's decode delay.

| IP bytes | 84 | 160 | 200 | 254 |
|---|---|---|---|---|
| Mean, 2f | 80 ms | 130 ms | 180 ms | 190 ms |
| Mean, 1f | 80 ms | 110 ms | 160 ms | 180 ms |

Upstream reports 900 of 900 pings over 15 minutes with one Android phone (`README.md:365`), without times.

### Simulated: saturation, 30 s, no loss

| Traffic | Decode 2f: down / up | Decode 1f: down / up |
|---|---|---|
| Down only, 254 B | 13.5 / - | 13.5 / - |
| Up only, 254 B | - / 44.6 | - / 66.9 |
| Up only, 60 B | - / 34.9 | - / 54.8 |
| Both, 254 B | 6.7 / 26.6 | 11.1 / 43.8 |

Values are kbit/s of IP packets delivered.

### Simulated: the same packet rate both ways

| IP bytes, interval | Delivered down, 2f / 1f | Delivered up, 2f / 1f |
|---|---|---|
| 200 B, 20 ms (G.711 shape) | 8 % / 13 % | 33 % / 54 % |
| 73 B, 20 ms (AMR 12.2 shape) | 20 % / 12 % | 88 % / 100 % |
| 60 B, 20 ms (G.729 shape) | 10 % / 12 % | 100 % / 100 % |
| 60 B, 100 ms | 100 % / 100 % | 100 % / 100 % |
| 100 B, 120 ms | 100 % / 100 % | 100 % / 100 % |
| 200 B, 100 ms | 20 % / 46 % | 100 % / 100 % |
| 200 B, 200 ms | 100 % / 100 % | 100 % / 100 % |

Where delivery was 100 %, the mean one-way downlink delay was 70 to 210 ms. Under overload it was 0.4 to 2.7 s,
and some overloaded rows delivered less at a lower offered rate than at a higher one. Do not interpolate between
rows. Packet sizes assume RTP over UDP over IPv4 (40 bytes of headers) with payloads of 160, 33 and 20 bytes
(RFC 3551 and RFC 4867, from memory, not re-fetched). There is no header compression.

### What this means for a call

A conventional softphone sends 50 packets per second each way. The simulated downlink manages about 5 to 10 small
packets per second when the uplink is busy, so incoming audio would mostly be lost. A very long packet time
(200 ms) fits, at a delay that is poor for conversation; whether any phone app or pocket-dial accepts it was not
checked. One-way or push-to-talk audio was not simulated at low bit rates.

## Fundamental limits and current implementation limits

| Limit | Kind |
|---|---|
| No receive while transmitting; sync and system information must keep going out | Fundamental for one S3 radio |
| Turning the radio costs time (200 to 250 us, `enb_m4.c` comment on `M4_LEAD_US`) | Hardware and driver |
| About 512 KB SRAM, two cores, software PHY | Fundamental for this chip |
| MTU 254, queue 448 bytes | Implementation, bought with RAM |
| Downlink 51-byte blocks on 6 PRBs, subframe 5 only | Implementation. The encoder stops at 488 bits (`enb_sib1.h:27`), so much larger blocks need new code |
| Downlink one SDU at a time, waiting for STATUS | Implementation |
| Next downlink block built only on an uplink-capture wake | Implementation |
| Downlink block and uplink grant cannot share a frame: one control buffer (`enb_m4.c:249`) | Implementation, bought with RAM |
| The same: no time to stage the block in a grant's frame (`enb_m4.c:286-290` and `:424-425`, `enb_stream.c:568-575`) | Implementation or radio and CPU timing: unknown. RAM alone does not remove it |
| One uplink grant per frame, 8 PRBs, QPSK, TBS 1384 | Implementation; the decoder's size is set by 8 KB buffers |
| Subframes 3, 4, 7, 8 unused | Implementation; how many could be used has not been measured |
| RLC AM on the data bearer (retransmits instead of dropping; no UM bearer for voice) | Implementation |
| One phone, no paging, 300 s idle release, 1800 s run | Implementation |

No figure is given for what a rewrite could reach. That depends on staging and decode times on the chip, which
this study could not measure.

## How the simulated numbers were made

`core/host/conn_test.c` runs the tower's real `tower_conn` and `tower_attach` code against upstream's phone-side
stack over a frame-by-frame model of the air schedule. It was built unchanged in logic with MSVC 2022 in a
temporary directory and reported `tower_conn: PASS (0 checks failed)`. Building it needed MSVC shims only: GNU
variadic macros and `__attribute__` removed, `strncasecmp` and `EKEYREJECTED` defined, a `setvbuf` call that
the MSVC runtime aborts on disabled.

A temporary harness added the measurements: it attaches the model phone, then for 3000 frames injects downlink
packets straight into `tower_link.queue` as described above and queues uplink packets to a multicast address
(which the tower does not answer) in upstream's model of a modem's uplink (173-byte blocks). "1f" is the same
test with `decode_frames` changed from 2 to 1. The harness is not in this repository, so these numbers cannot be
re-run from it yet.

What the model leaves out: radio errors in these runs, decode and staging time beyond the fixed delay, CPU load,
missed bursts, uplink HARQ retransmissions, a real phone's RLC and scheduler, background traffic from the phone
(upstream records a phone sending 71 packets, 23.5 kB, in 5 s: `conn_test.c:564`), and a LAN link. All of these
except possibly a faster real decode make a real cell worse than the model.

## To measure first, once a cabled or shielded setup is confirmed by the owner

1. Ping round-trip times at 84 and 254 bytes against the table above.
2. The printed decode time and free-heap figures.
3. What the phone sends by default: packet sizes and whether a SIP client gets through at all.
