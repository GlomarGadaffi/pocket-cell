# Results: go or no-go

2026-12-24. **Nothing here was measured on a radio, a board or a phone.** Every radio number is **simulated** by
`sim/link_model.py`, a model written from upstream's source at `third_party/NoModem` `9d2c0de`. Gateway behaviour
was tested on a Windows PC with MSVC. No firmware was compiled, and this repository holds none.

**A phone on this cell cannot make emergency calls.**

## Answer

**No. A phone call cannot be carried from a phone on this test cell to pocket-dial today.**

- The tower forwards no traffic (`components/tower/core/tower_attach.c`, `answer_ip`). No forwarding hook, tunnel
  or LAN adapter exists, so the gateway built here is connected to nothing.
- Even with those, the modelled current tower cannot carry the voice. It needs changes to its scheduler and
  downlink first, and nobody has shown that such changes can be built.
- Call signalling is a different matter: in simulation a registration and a call set-up pass through the gateway
  at the tower's 254-byte limit. That is the part worth trying next, and it needs no radio.

## Gates (defined in ARCHITECTURE section 5)

| Gate | Question | State on 2026-12-24 |
|---|---|---|
| G0 | May anything transmit? | **No-go.** None of the items in `research/spectrum-safety.md` section 8 is confirmed |
| G1 | Is voice worth building? | **No-go on the current tower** (simulated). Not passed for any hypothetical tower either |
| G2 | Does the gateway pass its tests? | **Go** with MSVC, with and without AddressSanitizer. GCC has not been run: CI will be its first build |
| G3 | Do a REGISTER and a call set up through the gateway at MTU 254? | **Not run.** It needs stage S4: a real softphone and pocket-dial. The simulation below says it is plausible |
| G4 | Does the tower's radio still start with a hook and tunnel added? | **Not run.** Not built |

## G1: voice (simulated)

G1 asks for a codec pocket-dial relays (G.711 or G.722; G.722 gets no score) with R >= 70 and a 95th percentile
one-way delay of 400 ms or less, in both directions, at 1 % block loss.

Capacity of the current code with 254-byte packets and no loss, kbit/s of IP, down/up. d is the decode delay in
frames, which is not recorded for the chip. G.711 at 20 ms needs 80 each way.

| | d = 0 | d = 1 | d = 2 |
|---|--:|--:|--:|
| One direction at a time | 15.6 / 133.9 | 14.5 / 66.9 | 13.5 / 44.6 |
| Both directions busy | 11.3 / 44.4 | 6.8 / 26.7 | 6.8 / 26.7 |

G.711, 1 % block loss, 60 s calls, range over seeds 1 to 12. R must reach 70.

| Tower | ptime ms | R down | R up | Never arrived, % down/up | Lost or late, % down/up |
|---|--:|--:|--:|--:|--:|
| current, d = 1 | 10 | 11 to 13 | 0 to 15 | 93-94 / 72-73 | 99-100 / 100 |
| current, d = 1 | 20 | 0 to 1 | 0 to 15 | 92 / 66-67 | 98-100 / 84-100 |
| current, d = 1 | 30 | 0 | 0 | 100 / 100 | 100 / 100 |

d = 0 and d = 2 fail too (R at most 15). At 30 ms a packet is 280 bytes, two fragments at MTU 254, and by the time
the second could go it is over the 100 ms voice age limit, so nothing arrives downlink. The uplink figure at 30 ms
says nothing: the model refuses an uplink packet over the MTU where a phone would fragment it.

The only rows that meet G1's numbers belong to towers that do not exist:

| Hypothetical tower (ARCHITECTURE 6.2) | ptime ms | R down | R up | p95 one-way delay ms, down/up |
|---|--:|--:|--:|--:|
| `rewrite_2f`: 215 B down every 2 frames, no downlink ACK wait | 20 | 87-88 | 83-86 | 51-58 / 59-60 |
| `rewrite_2f` | 30 | 81-85 | 82-85 | 88 / 70-71 |
| `rewrite_1384`: 170 B each way every frame | 10 | 87-88 | 86-87 | 38-39 / 40-41 |
| `rewrite_1384` | 20 | 82-85 | 82-85 | 58-59 / 59-60 |
| `rewrite_1384` | 30 | 82-86 | 81-85 | 68-69 / 70-71 |

Read these with two warnings. They are scenarios, not bounds: what the hardware allows has not been measured. And
they assume the phone conceals lost packets (G.711 with Appendix I, Bpl 25.1). Without concealment (Bpl 4.3) none
of them reaches 70 in both directions. The voice score inputs and their sources are in `sim/link_model.py`.

The set of passing rows was the same for seeds 1 to 12, for one 300 s run and at zero loss.

## End to end through the gateway (simulated radio, real gateway code)

`host/e2e`: a simulated phone resolves `pbx.lan`, registers, calls, sends 10 s of G.711 at 20 ms and hangs up. A
stub answers the SIP and returns each RTP packet. The real `cell_gateway` sits between them; `link_model` supplies
the timing, and asks the gateway for a downlink packet only when the link has room.

No loss, seed 1. Times in ms from request to final answer, as the phone sees them.

| Tower | REGISTER | INVITE to 200 | BYE | RTP sent / reached stub / came back | RTP round trip, median / p95 |
|---|--:|--:|--:|--:|--:|
| current, d = 0 | 220 | 500 | 180 | 500 / 279 / 68 | 350 / 380 |
| current, d = 1 | 280 | 590 | 200 | 500 / 166 / 40 | 470 / 520 |
| current, d = 2 | 300 | 660 | 230 | 500 / 166 / 40 | 480 / 530 |
| `rewrite_2f` (hypothetical) | 80 | 140 | 80 | 500 / 500 / 500 | 50 / 50 |

The round trip covers only the packets that came back. The stub returns only what reached it, so the downlink
carried less than a real far end would send.

At 1 % block loss, seeds 1 to 20: every call completed on all four towers. REGISTER took 220 to 350 ms and INVITE
500 to 870 ms on the current tower. On it 35 to 66 of 500 RTP packets came back. On `rewrite_2f` a lost block
cost a SIP retransmission (up to two transmissions per request) and 7 to 24 of 500 RTP packets did not return.

What these runs assume, all in the design's favour unless measurement says otherwise:

- The phone uses an MTU of 254 and fragments its own datagrams. Upstream's Attach Accept sends no MTU
  (ARCHITECTURE 4.3), and no phone has been checked.
- SIP messages of 450 to 680 bytes. No real app was captured; real messages are probably larger.
- The stub challenges nothing, so a registration has no authentication round trip. It is not pocket-dial.
- SIP retransmission timers of RFC 3261. 5 ms from the stub to the gateway.
- The model's own simplifications, listed at the top of `sim/link_model.py`.

## Findings that change the design

1. **SIP waits behind voice.** `cg_output` sends voice first, strictly. In a simulated run on the current tower an
   OPTIONS from the PBX, sent 1 s into 3 s of speech, arrived only after the speech had ended, 2.17 s after it was
   sent; with no speech it took 56 ms. On a link that cannot keep up, a hold, a re-INVITE or a keepalive waits for
   silence.
   Whether SIP should rank above voice is open.
2. **A partly sent voice datagram is dropped when it reaches 100 ms**, so voice over 254 bytes is close to
   undeliverable on the current tower.
3. **Fixed during integration:** two stray fragments from any LAN host could hold both reassembly slots for 15 s
   and block the PBX's fragmented datagrams. A LAN fragment whose source and protocol no rule names is now dropped
   before it takes a slot. A permitted host, or one spoofing its address, can still fill them.
4. ARCHITECTURE 4.2 gave two downlink figures one frame short (upstream moves a grant whenever it falls on the
   same HARQ process as the last, `core/tower_conn.h:92`). Corrected.

## What was run

On Windows 11 with MSVC (Visual Studio 2022 Build Tools), `/W4 /WX`:

- `tools\hosttest.cmd`: 9 of 9 ctest entries passed. Gateway checks: api 244, checksum 12, flow 1069, input 353,
  policy 784, queue 532, fuzz 18,664,033 over 3,000,000 inputs with a fixed seed.
- With `POCKET_CELL_ASAN=1`: 8 of 8 passed. The end-to-end test is not built in that configuration.
- `sizeof(struct cg)` is 94,340 bytes on x64, of a 114,688-byte storage. Not measured for the ESP32-S3.

Not run: any GCC build, the CI workflow, any ESP-IDF build, any radio, board, phone or pocket-dial. The gateway
and most of its tests were written by the same author; there has been no independent review.

## Reproducing the numbers

```
tools\hosttest.cmd build-host
py -3 -B sim/link_model.py                      (also --seed N, --seconds N, --loss F, --json)
py -3 -B host/e2e/e2e_call.py build-host\cg_e2e_shim.dll      (also --seed N, --loss 0.01)
```

The ranges over seeds come from repeating these with `--seed`. Finding 1's arrival times come from
`host/e2e/test_e2e.py`, which asserts their bounds (after 4.0 s with speech, before 2.5 s without).

## Next

No radio is needed for any of these.

1. S3: register the intended SIP app to pocket-dial on an ordinary network and capture the message sizes.
2. S4: a Linux TUN adapter for the gateway, and a softphone at MTU 254 routed through it to pocket-dial.
3. Owner decision (G1): drop voice and aim for registration, signalling and small data, or fund a tower
   scheduler rewrite whose feasibility is unknown.
