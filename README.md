# pocket-cell

A study of one question: can an ESP32-S3 LTE test cell ([NoModem](https://github.com/jonathanmuller/NoModem),
`apps/cell_tower`) carry a phone call from a phone with a test SIM to a
[pocket-dial](https://github.com/GlomarGadaffi/pocket-dial) SIP PBX? And the first missing part for it: an IPv4
gateway between the cell's one phone and a wired LAN.

## Warnings

- **A phone on this cell cannot make emergency calls.** Not through a SIP app either. Never leave anyone with such
  a phone as their only way to call for help.
- **Nothing here transmits, and nothing here tells you how to.** Operating a cell over the air on these
  frequencies needs authorization you almost certainly do not have; a leaking cell can also cut nearby people off
  from emergency service and warnings. Read [`docs/research/spectrum-safety.md`](docs/research/spectrum-safety.md).
  No transmit step happens until its section 8 is confirmed: a contained (cabled or shielded) setup or an
  authorization, permitted frequencies, your own phone and test SIM, another working phone, and a way to cut power.
- Test network codes only (MCC 001 or 999). Do not imitate a real network or serve a phone that is not yours.

## Result

**A call cannot be carried today.** The unmodified tower forwards no traffic, and in simulation it cannot carry
two-way G.711 even if it did. Registration and call set-up through the gateway look possible in simulation. The
numbers and the go or no-go for each gate are in [`docs/RESULTS.md`](docs/RESULTS.md).

| Shown, on a PC | Not shown |
|---|---|
| `cell_gateway` passes its host tests with MSVC, with and without AddressSanitizer | Any GCC or ESP32-S3 build of it that was linked or run |
| A simulated phone registers and calls a SIP echo stub through the real gateway code | Any real phone, SIP app, pocket-dial or network stack |
| A link model roughly matches figures noted from a temporary run of upstream's host code, which is not kept here. The published results use a different grant setting, checked only by hand against the source | Anything measured on a radio: every radio figure is a model |
| | The tower forwarding hook, the tunnel to it and the LAN adapter: none is written |

## What is here

| Path | Contents |
|---|---|
| `components/cell_gateway/` | Portable C11, no heap, no ESP-IDF. Packet in, packet out: checks, reassembly, default-deny policy, route or NAT, voice and SIP queues, DNS and ping |
| `sim/link_model.py` | Python model of the radio link and a G.107 voice score |
| `host/` | Host build, unit and fuzz tests, and `host/e2e/`, the end-to-end test |
| `docs/` | [`ARCHITECTURE.md`](docs/ARCHITECTURE.md), [`RESULTS.md`](docs/RESULTS.md), research notes |
| `third_party/NoModem` | Upstream, pinned as a submodule, unmodified. Read by people, not by the build |

There is no firmware directory.

## Run the tests

They need CMake 3.20 or later, a C11 compiler and Python 3 (standard library only). The submodule is not needed.

Windows, with Visual Studio 2022 Build Tools and Ninja:

```
tools\hosttest.cmd build-host
```

Linux with GCC (this is what CI runs; it had not been run when this was written):

```
cmake -S host -B build -DCMAKE_BUILD_TYPE=RelWithDebInfo
cmake --build build -j 2
ctest --test-dir build --output-on-failure
```

Set `POCKET_CELL_ASAN=1` before configuring to build with AddressSanitizer (and UBSan with GCC). That build leaves
the end-to-end test out.

The model's report: `py -3 -B sim/link_model.py` (`python3` on Linux).

## Limits of the gateway

One phone. IPv4 only, no IP options, ICMP, TCP and UDP. Datagrams up to 4096 bytes, 32 flows, 8 rules. A new flow
needs a rule, and packets of a live flow pass in both directions. Each side reassembles two datagrams at once.
On the phone side a datagram that has received nothing for 1 s gives way to a new one, so lost fragments do not
block the phone; on the LAN side two incomplete datagrams refuse further fragmented ones until the 15 s timeout.

**One exception to the rules:** an ICMP error (types 3, 11, 12) that quotes a live flow is forwarded whoever sends
it. The sender must know or guess the flow's addresses and ports. At most 576 bytes of it are forwarded, including
whatever it carries past the quote.

Voice goes ahead of SIP, so on a link too slow for the voice, SIP waits. A permitted or address-spoofing LAN host
can fill the reassembly slots, and 24 of the 32 flow entries, which blocks new flows from the LAN; the other 8 stay
for flows the phone starts. It has had no independent security review. The full contract is in
[`cell_gateway.h`](components/cell_gateway/include/cell_gateway.h).

## Licence

AGPL-3.0, see [`LICENSE`](LICENSE). NoModem is AGPL-3.0 too. pocket-dial is a separate program reached over
standard SIP and RTP; this repository shares no code with it.
