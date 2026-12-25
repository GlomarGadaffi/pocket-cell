# Ways to carry a voice call over the test cell

Written 2026-12-24. This is analysis only. Nothing here was run on a radio, a board or a phone, and no
firmware was compiled.

**A phone on this cell cannot make emergency calls.** This is true for every option below. A SIP app
that dials an emergency number is not an emergency call service and must not be relied on.

Any transmit work is out of scope until the owner confirms a cabled or shielded setup and permission
for the frequencies.

## Sources and labels

| Label | Meaning |
|---|---|
| **upstream** | Read from NoModem at `9d2c0de` (`third_party/NoModem`). Paths below are relative to it. "Upstream reports" is their measurement, not ours. |
| **pocket-dial** | Read from a local clone, `origin/main` at `4b20afbd` (not fetched again for this note). |
| **spec** | A published standard, cited. |
| **calc** | Arithmetic from spec and upstream numbers. |
| **assumed** | A guess or design figure. Not verified. |

## Answer

1. **No option works on the unmodified tower.** It forwards nothing: it answers ping and DNS itself
   and refuses all other traffic (upstream, `components/tower/core/tower_attach.c:484`).
2. **A SIP app on the data bearer is the only practical route.** Native VoLTE needs far more than the
   tower has, and circuit-switched fallback needs a 2G or 3G network that does not exist here.
3. **A forwarding hook alone is not enough.** Three further limits block a call to pocket-dial:
   - The tower carries at most a 254-byte IP packet (calc from `tower_attach.h:43`).
   - pocket-dial relays only G.711 and G.722, about 80 kbit/s of IP each way at 20 ms.
   - The tower's downlink tops out near 18.4 kbit/s of packet data before acknowledgement waits: at most one new
     46-byte block every second frame (calc from `enb_m4.c:170` and `:291`).
4. **So the answer to "can it carry a call to pocket-dial" is: not with the tower as it is.** The tower
   must be changed, or a transcoding element must be added. The host-side IP gateway is still needed
   in every case.

## The three options

| | SIP app over data | Native VoLTE with minimal IMS | Circuit-switched fallback |
|---|---|---|---|
| Phone dialer works | No, app only | Yes, if the phone enables VoLTE on this PLMN | Would, with a 2G/3G network |
| Tower changes | Forwarding, larger packets or a 254-byte link MTU, more capacity | All of those, plus second PDN, dedicated bearer, RLC UM, ROHC, IMS indication, paging | A whole 2G or 3G cell and a CS core |
| Extra servers | pocket-dial only | IMS core (P/I/S-CSCF, HSS link) and a bridge to pocket-dial | MSC and radio access network |
| Verdict | Do this | Out of scope | Not available |

### SIP app over the data bearer

The phone runs a SIP client (for example Linphone). The gateway routes its IP packets to the wired
LAN, where pocket-dial is an ordinary SIP and RTP server.

pocket-dial facts that constrain the app:

- SIP over UDP only (pocket-dial, `docs/PHONE_COMPATIBILITY.md:17`).
- It does not transcode. It relays PCMU, PCMA and G.722 and refuses an offer with none of them with
  488 (`docs/PHONE_COMPATIBILITY.md:20` and `:46`, `src/SIP/RequestsHandler.cpp:2502`). Server
  services such as echo and voicemail are PCMU only. **G.729, AMR and Opus cannot be used.**
- A phone on another subnet is never MAC-locked in Learn mode, so it should be set up in Secure mode
  (`src/SIP/Registrar.cpp:395`).

Not verified: whether Linphone or any other app registers and stays registered on a mobile network
that Android or iOS has judged to have no internet. Vendor push services need internet, so the app has
to hold its own registration in the background.

### Native VoLTE with a minimal IMS

GSMA IR.92 v24.0 (<https://www.gsma.com/newsroom/wp-content/uploads/IR.92-v24.0.pdf>) requires, among
other things:

- IMS AKA with IPsec; integrity protection is mandatory for phone and network (2.2.2).
- Robust header compression in phone and network, at least profiles 0x0001 and 0x0002 (4.2).
- RLC unacknowledged mode for the voice bearer (QCI 1), acknowledged mode for signalling (QCI 5) (4.3.3).
- AMR and AMR-WB speech codecs in the phone, with `ptime` 20.

The tower has one bearer at QCI 9, RLC acknowledged mode only, no header compression, and
deliberately does not announce IMS voice (upstream, `tower_attach.c:214-245`). pocket-dial has no IMS
AKA, no IPsec and no AMR, so a separate IMS core and an IMS-to-SIP bridge would be needed.

Phones also differ in whether they enable VoLTE on a test PLMN at all. Community reports say iPhones do
on 001/01 and Android depends on the model and carrier configuration
(<https://lists.kamailio.org/pipermail/sr-users/2021-March/112137.html>,
<https://blog.apnic.net/2025/04/03/deploying-open-source-ims-and-mobile-core-networks-with-open5gs/>).
These are dated, second-hand and not checked here.

### Circuit-switched fallback

Fallback moves the phone to GERAN or UTRAN for the call (3GPP TS 23.272). There is none, so it is not
available.

It still matters for attach. A voice-centric phone that learns that neither IMS voice nor fallback is
available is told to disable LTE and look for 2G or 3G (3GPP TS 24.301 v17.6.0, table 4.3.2.2 and
clause 5.5.1.3.4.3,
<https://www.etsi.org/deliver/etsi_ts/124300_124399/124301/17.06.00_60/ts_124301v170600p.pdf>).
Upstream avoids this by answering a combined attach with the combined result
(`tower_attach.c:212-214`), and reports one Android phone staying attached. The same lines mean a call
from the phone's own dialer will try fallback and fail. **Do not expect the dialer to work.**

## Tower limits

| Item | Value | Where |
|---|---|---|
| Duplex | One radio, sends and listens in turns; 10 ms frames | upstream `docs/how-it-works.md:47-49` |
| Downlink connection block | 408 bits (51 bytes), in subframe 5; a new one at best every second frame | `tower_conn.h:13`, `enb_m4.c:170`, `:291` |
| Uplink grant | 1384 bits (173 bytes); one outstanding at a time; none while a downlink block is pending | `enb_m4.c:57`, `:242-248` |
| Scheduling request | One occasion per 10 ms | `enb_m4.c:46` |
| Bearer | One data bearer, RLC AM, no ROHC | `tower_attach.c:236-247` |
| Downlink queueing | One SDU at a time; the next waits for the phone's RLC STATUS | `tower_attach.h:9`, `tower_attach.c:679`, `:736` |
| Lost last block | Resent after 20 frames (200 ms) without an answer | `tower_conn.h:16` |
| Largest packet | PDCP PDU of 256 bytes, so IP packet of 254 | `tower_attach.h:43`, `tower_attach.c:617` |
| Phones | One at a time | upstream `README.md:367` |
| Idle release | 30,000 frames (5 min) without uplink data | `tower_conn.h:21` |
| Measured by upstream | 900 of 900 pings over 15 minutes, one Android phone, cable | upstream `README.md:365` |

Upstream states no throughput, latency or jitter figure that I found. The capacity figures below are
calculations, not measurements.

Data bytes per downlink block: 51 - 1 (MAC) - 2 (spare MAC subheader room the tower reserves) - 2
(RLC AM) = 46 (calc from `tower_attach.c:728` and `:756`). A block on air takes two frames: it is marked busy
two frames ahead (`enb_m4.c:170`) and the scheduler's wake is skipped meanwhile (`:291`). That is at most
50 blocks/s, or 18.4 kbit/s of PDCP data, and real figures are lower.

Data bytes per uplink grant: about 170 (calc: 173 less MAC and RLC headers, assumed 3 bytes).

## Bitrate and packet rate

IPv4 + UDP + RTP headers are 40 bytes, uncompressed. Frame sizes: G.711 64 kbit/s and G.729 10 bytes
per 10 ms (RFC 3551, <https://www.rfc-editor.org/rfc/rfc3551>); AMR 12.2 is 244 bits and AMR 4.75 is
95 bits per 20 ms, packed here in bandwidth-efficient mode as 4 + n x (6 + bits) bits
(RFC 4867, <https://www.rfc-editor.org/rfc/rfc4867>); Opus is taken at 8 kbit/s, inside RFC 7587's
narrowband range (<https://www.rfc-editor.org/rfc/rfc7587>), with constant bitrate assumed.

"With ROHC" assumes headers shrink to 3 bytes (RFC 3095 allows 1 byte plus a 2-byte UDP checksum,
<https://www.rfc-editor.org/rfc/rfc3095>) and adds 2 bytes PDCP. The tower has no ROHC.

"Blocks needed" is downlink blocks per second for one direction, ignoring acknowledgements and losses;
the tower has at most 50 blocks/s. "Stop-and-wait limit" is the packet rate the tower could reach downlink, one
direction, no loss, with a decode delay d of 0 / 1 / 2 frames (ARCHITECTURE section 4.2; d is not recorded for
the chip).

| Codec | ptime ms | Payload B | IP B | IP kbit/s | With ROHC, B (kbit/s) | Packets/s | Blocks per packet | Blocks needed/s | With ROHC, blocks/s | Stop-and-wait limit, packets/s |
|---|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|
| G.711 | 20 | 160 | 200 | 80.0 | 165 (66.0) | 50.0 | 5 | 250 | 200 | 9.1 / 7.7 / 7.7 |
| G.711 | 40 | 320 | 360 | 72.0 | 325 (65.0) | 25.0 | over 254 B | - | - | - |
| G.711 | 60 | 480 | 520 | 69.3 | 485 (64.7) | 16.7 | over 254 B | - | - | - |
| G.729 | 20 | 20 | 60 | 24.0 | 25 (10.0) | 50.0 | 2 | 100 | 50 | 20 / 16.7 / 14.3 |
| G.729 | 40 | 40 | 80 | 16.0 | 45 (9.0) | 25.0 | 2 | 50 | 25 | 20 / 16.7 / 14.3 |
| G.729 | 60 | 60 | 100 | 13.3 | 65 (8.7) | 16.7 | 3 | 50 | 33 | 14.3 / 11.1 / 11.1 |
| AMR 12.2 | 20 | 32 | 72 | 28.8 | 37 (14.8) | 50.0 | 2 | 100 | 50 | 20 / 16.7 / 14.3 |
| AMR 12.2 | 40 | 63 | 103 | 20.6 | 68 (13.6) | 25.0 | 3 | 75 | 50 | 14.3 / 11.1 / 11.1 |
| AMR 12.2 | 60 | 95 | 135 | 18.0 | 100 (13.3) | 16.7 | 3 | 50 | 50 | 14.3 / 11.1 / 11.1 |
| AMR 4.75 | 20 | 14 | 54 | 21.6 | 19 (7.6) | 50.0 | 2 | 100 | 50 | 20 / 16.7 / 14.3 |
| AMR 4.75 | 40 | 26 | 66 | 13.2 | 31 (6.2) | 25.0 | 2 | 50 | 25 | 20 / 16.7 / 14.3 |
| AMR 4.75 | 60 | 39 | 79 | 10.5 | 44 (5.9) | 16.7 | 2 | 33 | 17 | 20 / 16.7 / 14.3 |
| Opus 8k | 20 | 20 | 60 | 24.0 | 25 (10.0) | 50.0 | 2 | 100 | 50 | 20 / 16.7 / 14.3 |
| Opus 8k | 40 | 40 | 80 | 16.0 | 45 (9.0) | 25.0 | 2 | 50 | 25 | 20 / 16.7 / 14.3 |
| Opus 8k | 60 | 60 | 100 | 13.3 | 65 (8.7) | 16.7 | 3 | 50 | 33 | 14.3 / 11.1 / 11.1 |

RTCP is not included.

Reading the table:

- **G.711 cannot fit**, by a factor of about 5 in downlink blocks, before the uplink or
  acknowledgements are counted. In the uplink a 202-byte PDCP PDU also needs two grants. G.722 has the
  same bitrate.
- **Low-rate codecs do not fit either.** In the last column every 20 ms and 40 ms row fails. Of the 60 ms rows
  (16.7 packets/s) only AMR 4.75 has margin, at d = 0 (20/s); at d = 1 it has none. Uplink grants compete with
  the same downlink. pocket-dial relays none of these codecs.
- **What the tower would need for G.711 at 20 ms** (calc): about 205 bytes (1,640 bits) down every
  20 ms, so blocks roughly 4.5 times today's size at today's best rate of one every two frames, plus RLC UM or
  several SDUs in flight, plus at least 100 uplink grants per second at today's size or a larger grant. Whether the S3
  can do this is unknown.

## Signalling size

SIP messages with SDP are commonly several hundred bytes to more than 1,000 (assumed; no capture taken
from this app and PBX). RFC 3261 18.1.1 expects a congestion-controlled transport above 1,300 bytes
(<https://www.rfc-editor.org/rfc/rfc3261>), and pocket-dial has only UDP.

With a 254-byte limit and nothing else changed, **a SIP app cannot be expected even to register**. The tower's
address configuration sends a DNS server and no MTU (`tower_attach.c:224`), so the phone has no reason to send
small packets. There are two routes, and neither has been tried on a phone:

- Larger packets in the tower. The SDU, RLC buffer and PDU-count limits (`TOWER_SDU_BYTES`, `TOWER_TX_PDUS`,
  `tower_attach.h:43-44`; `components/tower/core/CMakeLists.txt`) must rise to carry a 1,500-byte packet.
- A 254-byte link MTU in the Attach Accept, with the phone fragmenting its own datagrams and the gateway
  reassembling (ARCHITECTURE 4.3). No tower buffer grows, but the forwarding hook has to pass fragments. Whether
  any phone accepts an MTU that small is **not verified**.

For either:

- Downlink: the gateway could fragment IP to 254 bytes and leave reassembly to the phone. A 1,000-byte
  message then takes about 5 fragments of 6 blocks each (calc).
- Uplink: the phone's packets are refused above 254 bytes, and the gateway, which is behind the tower, cannot
  change that. One of the two routes above is needed.
- Toward pocket-dial: it drops non-final fragments under 256 bytes of payload
  (pocket-dial, `docs/ARCHITECTURE.md:338`). **The gateway must reassemble and never pass small
  fragments on.**

## Latency, jitter and loss

| Need | Value | Basis |
|---|---|---|
| One-way delay, comfortable | under 150 ms | ITU-T G.114 |
| One-way delay, planning ceiling | 400 ms | ITU-T G.114 |
| Loss | about 1 % tolerable for voice | IR.92 4.3.3 |
| Jitter | keep within a 2-packet receive buffer | assumed design target |

G.114 figures come from search summaries of ITU's page
(<https://www.itu.int/dms_pubrec/itu-t/rec/g/T-REC-G.114-200305-I!!SUM-HTM-E.htm>); I did not read the
Recommendation itself.

One-way budget estimate for a 20 ms stream on a tower that had enough capacity. Every radio and network
figure is assumed:

| Part | ms |
|---|--:|
| Packetisation | 20 |
| Codec look-ahead (G.711 none; Opus SILK 5 ms plus up to 1.5 ms resampling, RFC 6716) | 0 to 7 |
| Uplink: wait for scheduling request, grant, decode | 30 to 60 |
| Gateway and LAN | under 5 |
| Receive jitter buffer | 40 |
| **Total** | **about 95 to 135** |

At 60 ms `ptime` add about 40 ms of packetisation and a longer buffer, which passes 150 ms.
Jitter sources on this tower are the 10 ms frame grid, shared uplink and downlink turns and, far worse,
the 200 ms resend of a lost last block. RLC AM turns loss into delay, which is why IR.92 uses UM for
voice.

## Does an ordinary phone accept this network?

Test SIM and PLMN: the tower only serves MCC 001 or 999 (`tower_core.c:74`), and that restriction stays.

| Topic | What is known | What is not |
|---|---|---|
| Attach | Upstream: one Android phone, APN added by hand ("some phones never try to sign in without one", `docs/getting-started.md`), held 15 minutes | Any iPhone; other Android models |
| Internet check | Android probes `connectivitycheck.gstatic.com/generate_204` and `www.google.com/generate_204` ([NetworkStack config](https://android.googlesource.com/platform/packages/modules/NetworkStack/+/refs/heads/main/res/values/config.xml)). The tower answers unknown names NXDOMAIN, so validation will fail | How each phone then treats the network: whether apps keep using it, and whether data-stall recovery restarts the data call or radio (actions exist in AOSP telephony; trigger conditions not checked) |
| Wi-Fi | - | Assumed: turn Wi-Fi off, or the phone will prefer a validated Wi-Fi network |
| DNS | The phone is given the tower as DNS server. NXDOMAIN with an SOA is deliberate: upstream says Android retries on REFUSED and iOS avoids such a server (`tower_attach.c:492-497`) | Effect of automatic Private DNS on each phone |
| Refusals | TCP gets RST, other UDP gets ICMP port unreachable, so sockets fail fast (`tower_attach.c:521-600`) | - |
| NTP | Android's default is `ntp://time.android.com` ([framework config](https://android.googlesource.com/platform/frameworks/base/+/refs/heads/main/core/res/res/values/config.xml)); Apple lists `time.apple.com` UDP 123 (<https://support.apple.com/en-us/101555>). Both are unreachable | I found no network-time (EMM Information) message in the tower, so the clock is whatever the phone already has. UDP SIP with digest does not depend on it (assumed); TLS would |
| Apple checks | Apple lists `captive.apple.com` for validation (same page) | Behaviour on a cellular network where it fails |

**Do not fake the vendor connectivity endpoints.** Answer honestly, fail fast, and test what each phone
does.

The PBX can be given to the app as an IP address, so calls need no DNS or NTP service. The gateway
should still answer DNS negatively and refuse other traffic quickly, as the tower does.

## Incoming calls while idle

The tower rejects a Service Request (`tower_attach.h:103-104`) and I found no paging in
`components/tower`. After the idle release the PBX cannot reach the phone until the phone attaches
again. SIP refresh or keepalive traffic more often than every 5 minutes would prevent the release
(calc from `tower_conn.h:21`); not tested.

## What this means for the gateway (the first host-side part)

Design points that follow from the above:

- **Route, do not NAT.** SIP and SDP carry addresses and pocket-dial has NAT traversal off. The wired
  side needs a route to the phone's subnet (the tower hands out 10.45.0.2, `enb_m4.c:133`).
- Accept only the attached phone's source address, and forward only to the configured PBX and media
  peers. No internet, so the phone's background traffic does not reach the LAN. It still takes radio capacity:
  uplink for each packet and downlink for each refusal sent back (RESULTS, "End to end").
- Reassemble toward the LAN; fragment toward the phone to a configurable limit.
- Bounded queues with voice first, and drop the oldest voice packet rather than queue it.
- Negative DNS, TCP RST and ICMP unreachable for everything else.
- Keep packet size and queue limits as named constants; today's tower value is 254 bytes.

Connecting it to the tower needs a packet-in and packet-out hook inside upstream's `tower_attach.c`,
where refusals are built today. The submodule is read-only for this repository, so that means a patch,
a fork or an upstream change. This is an open decision for the owner.

## Open questions, in the order they should be settled

All radio tests wait for the owner's confirmation of a shielded or cabled setup and frequency permission.

1. Does the phone accept a 254-byte link MTU and fragment its own datagrams (ARCHITECTURE 4.3)? If not, can
   the tower be changed to carry 1,500-byte packets? SIP needs one of the two.
2. How many blocks per second and what round trip does it really achieve? Upstream's host test
   (`components/tower/core/host/conn_test.c`) simulates the exchange and could answer part of this
   without radio. It was not run here.
3. Can the S3 send a downlink block of 1,640 bits or more? If not, G.711 is impossible and a
   transcoder or a codec change in pocket-dial would be needed. Transcoding is outside this repository's
   gateway and pocket-dial excludes it (`docs/FEATURE_ROADMAP.md:293`).
4. Do the intended phones keep a SIP app working on an unvalidated mobile network?
