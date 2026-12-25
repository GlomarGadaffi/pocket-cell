"""Model of the test cell's radio link and a voice score for a call over it (ARCHITECTURE section 6.2).

A MODEL. Nothing here was measured on a radio, a board or a phone. It moves packet lengths, not packets, over a
frame-by-frame schedule read from third_party/NoModem at 9d2c0de. Python standard library only; no code is shared
with upstream or with the gateway. Equal arguments give equal results.

The schedule that follows upstream (paths relative to third_party/NoModem/components/tower):
  - a grant needs the control region, so it waits while a downlink block is ahead      enb/m4/enb_m4.c:245-269
  - a polled downlink block books the phone's STATUS grant at once                    enb/m4/enb_m4.c:426-439
  - no scheduling request is heard in a block frame or a grant frame, or while busy   enb/m4/enb_m4.c:288-299
  - a quiet phone's SR is not heard in two frames of five                             core/tower_conn.h:64
  - a grant that would reuse the last grant's HARQ process moves one frame            core/tower_conn.h:92
  - one downlink SDU at a time, STATUS first, resends and the poll                    core/tower_attach.c:723-770
  - a missing STATUS: the polled block again after 20 frames, then every fifth time   core/tower_conn.c:170-219
  - host_model_grant: upstream's air model instead of the first two rules             core/host/conn_test.c:228-265

The rewrite presets (grant_blocks_dl False) drop those scheduling rules, and by default also put a downlink block and
a granted uplink capture in one frame, which upstream does not (enb/m4/enb_m4.c:286-290 and :424-425,
enb/proto_stream/enb_stream.c:568-575). block_with_capture=False forbids that.

Simplifications, all in the model's favour unless said otherwise: a transport block is lost or received whole (no
HARQ); DCIs, scheduling requests and the tower's own STATUS are never lost; decode takes a whole number of frames;
building a control region or the PBCH takes no time; the link never gives up; the gateway, the tunnel to the tower and
the LAN take no time of their own (the voice score adds 5 ms for them); the tower receiver's room for only one block
ahead of a lost one is not modelled; the phone sends nothing but what the caller gives it (upstream recorded a phone
sending 71 packets in 5 s, core/host/conn_test.c:564).

Time is in integer microseconds from 0 unless a name says otherwise, sizes are bytes, rates are kbit/s of IP packets.

Outside sources:
  G.107 (06/2015)      https://www.itu.int/rec/T-REC-G.107-201506-I       default R, MOS (B-4), Table 3 ranges: read
  G.113 App. I (05/02) https://www.itu.int/rec/T-REC-G.113-200205-S!App1  Table I.3 Ie and Bpl: read. A superseded
                       edition; later ones were not read
  RFC 3550 6.4.1       https://www.rfc-editor.org/rfc/rfc3550             jitter: from memory
  RFC 3551, RFC 4867   https://www.rfc-editor.org/rfc/rfc3551 and /rfc4867   payload sizes: ARCHITECTURE 4.1
  Id's delay fit       Cole and Rosenbluth, ACM SIGCOMM CCR 31(2), 2001: not read; matches web search excerpts
  codec look-ahead     from memory (Opus: docs/research/voice-options.md, RFC 6716): not verified
"""
import argparse
import dataclasses
import heapq
import json
import math
import random
from collections import deque

FRAME_US = 10_000
SR_READY_US = 1_000     # data waiting when subframe 1 begins goes into the scheduling request
SR_US = 2_000           # subframe 1 is over: the SR wake; the phone also builds a granted block here
DL_END_US = 6_000       # end of subframe 5
UL_END_US = 7_000       # end of subframe 6

POLL_FRAMES = 20        # TOWER_CONN_POLL
POLL_SPREAD = 5         # TOWER_CONN_SPREAD
QUIET_FRAMES = 10       # TOWER_CONN_QUIET
SR_HOLD_FRAMES = 3      # M4_SR_HOLD

PDCP_BYTES = 2
HEADER_BYTES = 40       # IPv4 + UDP + RTP
STATUS_BYTES = 4        # assumed: an RLC STATUS PDU and its MAC subheader inside an uplink block
LI_BYTES = 2            # assumed: what each further SDU in one block costs
TOWER_QUEUE_BYTES = 448

CG_VOICE_QUEUE_DEPTH = 8        # components/cell_gateway/include/cell_gateway.h; a test compares both
CG_VOICE_MAX_AGE_MS = 100

GATEWAY_LAN_MS = 5      # ARCHITECTURE 6.2
SOURCE_PPM = 200        # assumed: the two voice clocks against the cell's, so that their phase moves over the frame
DRAIN_US = 3_000_000    # time after the last source packet for what is under way


# ------------------------------------------------------------------------------------------------- tables

@dataclasses.dataclass(frozen=True)
class Codec:
    name: str
    ptime_ms: int
    payload_bytes: int
    ie: object              # G.107 equipment impairment factor, None: no score
    bpl: object             # G.107 packet loss robustness factor, None: no score
    lookahead_ms: float
    pbx_relayable: bool
    ie_source: str


@dataclasses.dataclass(frozen=True)
class LinkConfig:
    name: str
    decode_frames: int
    dl_block_data_bytes: int
    ul_grant_data_bytes: int
    dl_block_period_frames: int
    rlc_mode: str                   # "am" or "um"
    concatenate: bool               # downlink; the phone's blocks always do (TS 36.322 6.2.1.4)
    grant_blocks_dl: bool           # True: the current tower, one control buffer and a scheduler that waits for wakes
    mtu_bytes: int
    host_model_grant: bool = False
    dl_loss: float = 0.0            # fraction of transport blocks
    ul_loss: float = 0.0
    ul_recovery_frames: int = 20    # assumed
    queue: str = "gateway"          # downlink sender queue: "gateway", or "tower" (448 bytes, drop tail)
    block_with_capture: bool = True  # rewrite presets only: False gives each frame a block or a granted capture


def _tower(name, decode_frames, **changes):
    return dataclasses.replace(LinkConfig(name, decode_frames, 46, 170, 2, "am", False, True, 254), **changes)


PRESETS = {
    "tower_d0": _tower("tower_d0", 0),
    "tower_d1": _tower("tower_d1", 1),
    "tower_d2": _tower("tower_d2", 2),
    "tower_um": _tower("tower_um", 1, rlc_mode="um"),
    "rewrite_2f": LinkConfig("rewrite_2f", 0, 215, 170, 2, "um", True, False, 1500),
    "rewrite_1384": LinkConfig("rewrite_1384", 0, 170, 170, 1, "um", True, False, 1500),
}

_G113 = "ITU-T G.113 App. I (05/2002) Table I.3"
_WIDEBAND = "no score: wideband, outside the narrowband formula"


def _codecs():
    out = []
    for ptime in (10, 20, 30):
        out.append(Codec("G.711", ptime, 8 * ptime, 0, 25.1, 0.0, True,
                         _G113 + ", G.711 with App. I loss concealment; without it Bpl is 4.3"))
        out.append(Codec("G.722", ptime, 8 * ptime, None, None, 1.5, True, _WIDEBAND))
    for ptime, payload in ((20, 20), (40, 40), (60, 60)):
        out.append(Codec("G.729", ptime, payload, 11, 19.0, 5.0, False, _G113 + ", G.729A+VAD"))
    for ptime, payload in ((20, 32), (60, 95)):
        out.append(Codec("AMR 12.2", ptime, payload, 5, 10.0, 5.0, False,
                         "assumed: G.113 has no AMR; GSM-EFR (also ACELP at 12.2 kbit/s), " + _G113))
    for ptime, payload in ((20, 14), (60, 39)):
        out.append(Codec("AMR 4.75", ptime, payload, 15, 10.0, 5.0, False, "assumed: a guess, no source"))
    for ptime, payload in ((20, 20), (60, 60)):
        out.append(Codec("Opus 8k", ptime, payload, 11, 19.0, 6.5, False,
                         "assumed: no G.113 entry; the G.729A+VAD figures borrowed"))
    return out


CODECS = _codecs()


# ------------------------------------------------------------------------------------------------- results

@dataclasses.dataclass(frozen=True)
class Stream:
    offered: int
    delivered: int
    lost_fraction: float            # never arrived
    late_fraction: float            # arrived after the playout point; both are fractions of offered
    delay_ms_mean: object           # network delay, sender's queue to receiver, of all delivered packets
    delay_ms_p95: object
    delay_ms_max: object
    jitter_ms: float                # RFC 3550 6.4.1, at the end of the run
    r_factor: object
    mos: object
    mouth_to_ear_ms: object = None  # the d of the score
    one_way_ms_p95: object = None   # as mouth_to_ear_ms, with delay_ms_p95 where that is later than the playout
                                    # point: what gate G1 limits
    burst_ratio: float = 1.0


@dataclasses.dataclass(frozen=True)
class CallResult:
    dl: Stream                      # LAN to phone
    ul: Stream                      # phone to LAN


# ------------------------------------------------------------------------------------------------- voice score

def r_factor(d_ms, loss_fraction, ie, bpl, burst_ratio=1.0):
    """R = 93.2 - Id - Ie,eff. 93.2 is G.107 (06/2015) 7.7's default rating; Id is Cole and Rosenbluth 2001's fit as
    later papers quote it (the paper itself was not read); Ie,eff is G.107 equation 7-29 (its symbols did not survive
    text extraction, so the form is from ARCHITECTURE 6.2)."""
    delay = 0.024 * d_ms + (0.11 * (d_ms - 177.3) if d_ms > 177.3 else 0.0)
    percent = 100.0 * loss_fraction
    loss = (95.0 - ie) * percent / (percent / burst_ratio + bpl)
    return 93.2 - delay - (ie + loss)


def mos_from_r(r):
    """G.107 (06/2015) Annex B, equation B-4."""
    if r <= 0:
        return 1.0
    if r >= 100:
        return 4.5
    return 1.0 + 0.035 * r + r * (r - 60.0) * (100.0 - r) * 7e-6


def burst_ratio(lost):
    """G.107's BurstR from a loss pattern: mean run of losses against the mean run of independent losses, 1/(1-p).
    Not below 1: the formula is not meant for losses more regular than random."""
    count = sum(1 for x in lost if x)
    runs = sum(1 for i, x in enumerate(lost) if x and (i == 0 or not lost[i - 1]))
    if not count or count == len(lost):
        return 1.0
    return max(1.0, count / runs * (1.0 - count / len(lost)))


def jitter(transits):
    """RFC 3550 6.4.1 over the transit times of the packets in arrival order."""
    j = 0.0
    for before, after in zip(transits, transits[1:]):
        j += (abs(after - before) - j) / 16.0
    return j


def percentile95(values):
    ordered = sorted(values)
    return ordered[(95 * len(ordered) + 99) // 100 - 1]


# ------------------------------------------------------------------------------------------------- queues

class VoiceQueue:
    """The gateway's voice class: the oldest goes when a ninth arrives, and nothing older than 100 ms is sent."""

    def __init__(self, depth=CG_VOICE_QUEUE_DEPTH, max_age_us=CG_VOICE_MAX_AGE_MS * 1000):
        self.depth, self.max_age_us = depth, max_age_us
        self._items = deque()

    def push(self, item, now_us):
        if len(self._items) == self.depth:
            self._items.popleft()
        self._items.append((item, now_us))

    def head(self, now_us):
        while self._items and now_us - self._items[0][1] > self.max_age_us:
            self._items.popleft()
        return self._items[0][0] if self._items else None

    def pop(self):
        self._items.popleft()


class TowerQueue:
    """Upstream's downlink queue: 448 bytes of packets, each behind 2 bytes of length. Voice packets all have the same
    rank there, so the newest is the one that does not fit (tower_attach.c, take())."""

    def __init__(self, capacity=TOWER_QUEUE_BYTES):
        self.capacity, self.used = capacity, 0
        self._items = deque()

    def push(self, item, ip_bytes):
        if self.used + 2 + ip_bytes > self.capacity:
            return False
        self.used += 2 + ip_bytes
        self._items.append((item, ip_bytes))
        return True

    def pop(self):
        if not self._items:
            return None
        item, ip_bytes = self._items.popleft()
        self.used -= 2 + ip_bytes
        return item


# ------------------------------------------------------------------------------------------------- the link

@dataclasses.dataclass(eq=False)
class Packet:
    direction: str
    seq: int
    ip_bytes: int
    t_us: int
    voice: bool
    done_us: object = None
    parts: int = 1          # fragments still to arrive
    data: object = None     # the packet's bytes, when a caller cares; the model itself reads only ip_bytes


@dataclasses.dataclass(eq=False)
class _Sdu:
    """One PDCP SDU on the radio: a packet or a fragment of one."""
    packet: Packet
    size: int
    taken: int = 0                                      # bytes put into blocks
    received: int = 0
    pieces: list = dataclasses.field(default_factory=list)  # downlink: the length of each PDU built
    got: set = dataclasses.field(default_factory=set)       # downlink: PDUs the phone has
    resend: set = dataclasses.field(default_factory=set)    # downlink: PDUs the STATUS named


@dataclasses.dataclass
class _DlBlock:
    pieces: list            # (sdu, index); empty: the tower's STATUS
    poll: bool = False


@dataclasses.dataclass
class _UlBlock:
    items: list             # (sdu, bytes)
    status: object          # the phone's STATUS: (sdu, missing) or None
    poll: bool
    more: bool              # its BSR


def _fragments(ip_bytes, mtu):
    """IP lengths after fragmentation, as cg_output() cuts them."""
    if ip_bytes <= mtu:
        return [ip_bytes]
    step, left, out = (mtu - 20) // 8 * 8, ip_bytes - 20, []
    while left > mtu - 20:
        out.append(20 + step)
        left -= step
    out.append(20 + left)
    return out


class Link:
    """The cell and its one phone. Packets go in with send() or saturate(), run() advances time, and delivered holds
    them in the order they arrived. drop_dl and drop_ul name blocks to lose by their number, for tests.

    Set dl_source to let a real sender be the downlink: a callable(now_us) that returns the next IP packet's bytes, at
    most mtu_bytes long, or None. It is called only when the link can take a packet, and the model's own downlink
    queues are then unused."""

    def __init__(self, config, seed=0, drop_dl=(), drop_ul=()):
        if config.rlc_mode not in ("am", "um") or config.queue not in ("gateway", "tower"):
            raise ValueError("rlc_mode or queue")
        if config.rlc_mode == "am" and config.concatenate:
            raise ValueError("concatenation is modelled for UM only")
        self.c = config
        self.am = config.rlc_mode == "am"
        self._rng = random.Random(f"loss-{seed}")
        self._drop_dl, self._drop_ul = frozenset(drop_dl), frozenset(drop_ul)
        self.delivered = {"dl": [], "ul": []}
        self.dl_blocks = self.ul_blocks = 0
        self.on_delivery = None             # called with (packet, now_us)
        self.dl_source = None
        self._seq = {"dl": 0, "ul": 0}
        self._coming = []                   # heap of packets not yet at their sender
        self._order = 0
        self._saturate = {}
        self._frame = 0
        # Gateway or tower: downlink senders, the SDU in flight
        self._voice = VoiceQueue()
        self._other = deque()
        self._tower = TowerQueue()
        self._cut = (None, deque())         # the datagram being fragmented, its fragments left
        self._tx = None
        self._status_owed = False
        # Scheduler
        self._air = {}                      # frame -> _DlBlock
        self._until = 0                     # no new block before this frame
        self._dl_frame = 0                  # frame of the last polled block
        self._polls = 0
        self._grants = set()                # frames with a granted block still to be built
        self._grant_frame = None            # blocking mode: the one outstanding grant
        self._last_grant = 0
        self._grant_wanted = False
        self._granted = {}                  # frame -> (number, _UlBlock)
        self._decoding = deque()            # (frame it is done, grant frame, _UlBlock, lost)
        self._heard = 0
        self._sr_until = 0
        self._gap = False                   # the tower has to report a lost uplink block
        # Phone
        self._buffer = deque()              # _Sdu, not yet fully in a block
        self._retx = deque()                # (frame from which, items)
        self._phone_status = None
        self._ul_order = deque()            # AM: SDUs sent, waiting to be delivered in order

    # ---- sources

    def _packet(self, direction, ip_bytes, t_us, voice):
        packet = Packet(direction, self._seq[direction], ip_bytes, t_us, voice)
        self._seq[direction] += 1
        return packet

    def send(self, direction, ip_bytes, at_us, voice=True):
        packet = self._packet(direction, ip_bytes, at_us, voice)
        self._order += 1
        heapq.heappush(self._coming, (at_us, self._order, packet))
        return packet

    def saturate(self, direction, ip_bytes):
        """The sender of this direction never runs out."""
        if direction == "ul" and ip_bytes > self.c.mtu_bytes:
            return
        self._saturate[direction] = ip_bytes

    def _inject(self, now):
        while self._coming and self._coming[0][0] <= now:
            packet = heapq.heappop(self._coming)[2]
            if packet.direction == "dl":
                self._arrive_dl(packet)
            else:
                self._arrive_ul(packet)

    def _arrive_dl(self, packet):
        if self.c.queue == "tower":
            cut = _fragments(packet.ip_bytes, self.c.mtu_bytes)
            packet.parts = len(cut)
            for ip_bytes in cut:            # a fragment that does not fit leaves parts above 0: never delivered
                self._tower.push(_Sdu(packet, ip_bytes + PDCP_BYTES), ip_bytes)
        elif packet.voice:
            self._voice.push(packet, packet.t_us)
        else:
            self._other.append(packet)

    def _arrive_ul(self, packet):
        if packet.ip_bytes > self.c.mtu_bytes:
            return                          # refused
        if packet.voice:
            waiting = [s for s in self._buffer if s.packet.voice and not s.taken]
            if len(waiting) == CG_VOICE_QUEUE_DEPTH:
                self._buffer.remove(waiting[0])
        self._buffer.append(_Sdu(packet, packet.ip_bytes + PDCP_BYTES))

    def _expire(self, now):
        """The phone's voice packets age like the gateway's (assumed); one that is under way stays."""
        stale = [s for s in self._buffer
                 if s.packet.voice and not s.taken and now - s.packet.t_us > CG_VOICE_MAX_AGE_MS * 1000]
        for sdu in stale:
            self._buffer.remove(sdu)

    # ---- the tower's downlink

    def _pull_dl(self, now):
        if self.dl_source is not None:
            data = self.dl_source(now)
            if data is None:
                return None
            packet = self._packet("dl", len(data), now, False)
            packet.data = data
            return _Sdu(packet, len(data) + PDCP_BYTES)
        if self.c.queue == "tower":
            sdu = self._tower.pop()
            if sdu is None and "dl" in self._saturate:
                self._arrive_dl(self._packet("dl", self._saturate["dl"], now, False))
                sdu = self._tower.pop()
            return sdu
        head = self._voice.head(now)
        voice = head is not None
        if head is None:
            if not self._other and "dl" in self._saturate:
                self._other.append(self._packet("dl", self._saturate["dl"], now, False))
            if not self._other:
                return None
            head = self._other[0]
        owner, left = self._cut
        if owner is not head:
            left = deque(_fragments(head.ip_bytes, self.c.mtu_bytes))
            head.parts = len(left)
            self._cut = (head, left)
        ip_bytes = left.popleft()
        if not left:
            if voice:
                self._voice.pop()
            else:
                self._other.popleft()
        return _Sdu(head, ip_bytes + PDCP_BYTES)

    def _dl_next(self, now):
        """The next downlink block: a STATUS before data, never both (tower_attach_dl)."""
        if self._status_owed:
            self._status_owed = False
            return _DlBlock([])
        room = self.c.dl_block_data_bytes
        if self.am:
            if self._tx is None:
                self._tx = self._pull_dl(now)
            sdu = self._tx
            if sdu is None:
                return None
            if sdu.resend:
                index = min(sdu.resend)
                sdu.resend.remove(index)
            elif sdu.taken < sdu.size:
                index = len(sdu.pieces)
                sdu.pieces.append(min(room, sdu.size - sdu.taken))
                sdu.taken += sdu.pieces[index]
            else:
                return None                 # all sent, the STATUS is due
            return _DlBlock([(sdu, index)], not sdu.resend and sdu.taken == sdu.size)
        pieces = []
        while room > 0:
            if self._tx is None:
                self._tx = self._pull_dl(now)
            sdu = self._tx
            overhead = LI_BYTES if pieces else 0
            if sdu is None or room <= overhead:
                break
            take = min(sdu.size - sdu.taken, room - overhead)
            pieces.append((sdu, len(sdu.pieces)))
            sdu.pieces.append(take)
            sdu.taken += take
            room -= take + overhead
            if sdu.taken == sdu.size:
                self._tx = None
            if not self.c.concatenate:
                break
        return _DlBlock(pieces) if pieces else None

    def _retry(self, n, now):
        """t-PollRetransmit (tower_conn_dl): after 20 frames without an answer, and then every fifth time."""
        sdu = self._tx
        if not self.am or sdu is None or n - self._dl_frame < POLL_FRAMES:
            return None
        send = self._polls % POLL_SPREAD == 0
        self._polls += 1
        if not send:
            self._dl_frame = n
            return None
        if sdu.taken == sdu.size:
            sdu.resend.add(len(sdu.pieces) - 1)
        return self._dl_next(now)

    def _decide_dl(self, n, now):
        block = self._dl_next(now) or self._retry(n, now)
        if block is None:
            return None
        self._air[n + 1] = block
        self._until = n + self.c.dl_block_period_frames
        if block.poll:
            self._dl_frame = n
        return block

    # ---- the scheduler of the current tower

    def _grant_due(self, n):
        return self._grant_frame is not None and self._grant_frame >= n

    def _schedule_grant(self, n):
        if self._grant_due(n):
            return
        at = n + 1
        self._grant_wanted = n < self._until
        if self._grant_wanted:
            if not self.c.host_model_grant:
                return
            at = max(at, self._until)       # conn_test.c books the first frame after the block at once
            self._grant_wanted = False
        frame = at + (1 if at % 4 == self._last_grant % 4 else 0)
        self._grant_frame = self._last_grant = frame
        self._grants.add(frame)

    def _pump(self, n, now):
        if self._grant_wanted:
            self._schedule_grant(n)
        if n >= self._until and not self._grant_due(n):
            block = self._decide_dl(n, now)
            if block is not None and block.poll and not self.c.host_model_grant:
                self._schedule_grant(n)     # the STATUS needs a grant and the phone may not ask

    def _sr_wake(self, n, now):
        quiet = n - self._heard >= QUIET_FRAMES and n % 5 < 2
        if self._phone_has_data(n) and (n < self._sr_until or not quiet):
            self._sr_until = n + SR_HOLD_FRAMES
            self._schedule_grant(n)
        self._pump(n, now)

    # ---- the scheduler of a rewrite

    def _downlink_first(self, now):
        """Whether the oldest packet waiting at the tower is at least as old as the phone's. A saturating or outside
        sender at the tower that shows no packet yet counts as queued now; a saturating phone with none yet goes
        first, since its packets are made only when it is granted."""
        if self._tx is not None:
            waiting = self._tx.packet.t_us
        elif self.c.queue == "tower":
            waiting = self._tower._items[0][0].packet.t_us if self._tower._items else None
        else:
            head = self._voice.head(now) or (self._other[0] if self._other else None)
            waiting = None if head is None else head.t_us
        if waiting is None:
            if "dl" not in self._saturate and self.dl_source is None:
                return False
            waiting = now
        if self._buffer:
            return waiting <= self._buffer[0].packet.t_us
        return "ul" not in self._saturate

    def _schedule_rewrite(self, n, now):
        """Frame n + 1: a grant when the phone has data and, each period, a block. Without block_with_capture only one
        of the two, and the side whose oldest packet has waited longer gets it. That rule is this model's, chosen to
        favour the design: with fixed priority or strict turns rewrite_2f loses one direction at 30 ms too."""
        shared = self.c.block_with_capture
        grant = self._phone_has_data(n)
        if n >= self._until and (shared or not grant or self._downlink_first(now)):
            if self._decide_dl(n, now) is not None and not shared:
                grant = False
        if grant:
            self._grants.add(n + 1)

    # ---- the phone

    def _phone_has_data(self, n):
        self._expire(n * FRAME_US + SR_US)
        return ("ul" in self._saturate
                or self._phone_status is not None
                or bool(self._retx and self._retx[0][0] <= n)
                or bool(self._buffer and self._buffer[0].packet.t_us <= n * FRAME_US + SR_READY_US))

    def _build_ul(self, n):
        now = n * FRAME_US + SR_US
        self._expire(now)
        room = self.c.ul_grant_data_bytes
        status, self._phone_status = self._phone_status, None
        if status is not None:
            room -= STATUS_BYTES
        items = []
        if self._retx and self._retx[0][0] <= n:
            items = self._retx.popleft()[1]     # a PDU sent again keeps its size
        else:
            if "ul" in self._saturate:
                while sum(s.size - s.taken for s in self._buffer) < 2 * self.c.ul_grant_data_bytes:
                    self._buffer.append(_Sdu(self._packet("ul", self._saturate["ul"], now, False),
                                             self._saturate["ul"] + PDCP_BYTES))
            while self._buffer and self._buffer[0].packet.t_us <= now:
                sdu = self._buffer[0]
                overhead = LI_BYTES if items else 0
                if room <= overhead:
                    break
                take = min(sdu.size - sdu.taken, room - overhead)
                if self.am and not sdu.taken:
                    self._ul_order.append(sdu)
                sdu.taken += take
                items.append((sdu, take))
                room -= take + overhead
                if sdu.taken == sdu.size:
                    self._buffer.popleft()
        more = bool(self._retx and self._retx[0][0] <= n) or bool(self._buffer and self._buffer[0].packet.t_us <= now)
        poll = self.am and bool(items) and not more
        return _UlBlock(items, status, poll, more)

    def _hear(self, block, now):
        """The phone receives a downlink block."""
        for sdu, index in block.pieces:
            if index not in sdu.got:
                sdu.got.add(index)
                sdu.received += sdu.pieces[index]
                if sdu.received == sdu.size:
                    self._deliver(sdu, now)
        if block.poll:
            sdu = block.pieces[-1][0]
            self._phone_status = (sdu, {i for i in range(len(sdu.pieces)) if i not in sdu.got})

    def _deliver(self, sdu, now):
        packet = sdu.packet
        packet.parts -= 1
        if packet.parts == 0:
            packet.done_us = now
            self.delivered[packet.direction].append(packet)
            if self.on_delivery is not None:
                self.on_delivery(packet, now)

    # ---- the tower's uplink

    def _decoded(self, n, grant_frame, block, lost):
        """A granted block is through the decoder. Returns whether the tower grants again (the BSR)."""
        if lost:                            # no CRC: the tower learns nothing
            if self.am and block.items:
                self._retx.append((grant_frame + self.c.ul_recovery_frames, block.items))
                self._gap = True
            return False
        now = n * FRAME_US + UL_END_US
        if block.items or block.status is not None:
            self._heard = n
            self._polls = 0
        if self._gap and block.items:       # a block ahead of a lost one: the STATUS goes at once (ul_rlc)
            self._status_owed, self._gap = True, False
        if block.status is not None and block.status[0] is self._tx:
            sdu, missing = block.status
            if missing:
                sdu.resend |= missing
            elif sdu.taken == sdu.size:
                self._tx = None
        for sdu, count in block.items:
            sdu.received += count
            if not self.am and sdu.received == sdu.size:
                self._deliver(sdu, now)
        while self._ul_order and self._ul_order[0].received == self._ul_order[0].size:
            self._deliver(self._ul_order.popleft(), now)
        if block.poll:
            self._status_owed = True
        return block.more

    # ---- time

    def _lost(self, number, drops, fraction):
        return number in drops or (fraction > 0.0 and self._rng.random() < fraction)

    def _step(self, n):
        start = n * FRAME_US
        current = self.c.grant_blocks_dl
        self._inject(start + SR_US)
        if n in self._grants:
            self._grants.remove(n)
            self._granted[n] = self._build_ul(n)
        elif current and n >= self._until and not self._decoding:
            self._sr_wake(n, start + SR_US)
        if not current:
            self._schedule_rewrite(n, start + SR_US)
        block = self._air.pop(n, None)
        if block is not None:
            self._inject(start + DL_END_US)
            if not self._lost(self.dl_blocks, self._drop_dl, self.c.dl_loss):
                self._hear(block, start + DL_END_US)
            self.dl_blocks += 1
        self._inject(start + UL_END_US)
        granted = self._granted.pop(n, None)
        if granted is not None:
            lost = self._lost(self.ul_blocks, self._drop_ul, self.c.ul_loss)
            self.ul_blocks += 1
            self._decoding.append((n + self.c.decode_frames, n, granted, lost))
        while self._decoding and self._decoding[0][0] <= n:
            _, grant_frame, ul, lost = self._decoding.popleft()
            if current:
                self._grant_frame = None
            more = self._decoded(n, grant_frame, ul, lost)
            self._inject(start + UL_END_US)     # an answer made just now may go at this wake
            if current:
                if more:
                    self._pump(n, start + UL_END_US)
                    self._schedule_grant(n)
                self._pump(n, start + UL_END_US)

    @property
    def now_frame(self):
        """The next frame run() will work on."""
        return self._frame

    def run(self, until_us):
        while self._frame * FRAME_US < until_us:
            self._step(self._frame)
            self._frame += 1


# ------------------------------------------------------------------------------------------------- experiments

def saturate(config, direction, packet_bytes, seconds, seed):
    """kbit/s of IP packets delivered when the sender never runs out. "both" returns (down, up)."""
    if direction not in ("dl", "ul", "both"):
        raise ValueError("direction")
    link = Link(config, seed)
    wanted = ("dl", "ul") if direction == "both" else (direction,)
    for d in wanted:
        link.saturate(d, packet_bytes)
    link.run(seconds * 1_000_000)
    rates = tuple(sum(p.ip_bytes for p in link.delivered[d]) * 8 / seconds / 1000 for d in wanted)
    return rates if direction == "both" else rates[0]


def ping(config, ip_bytes, count, seed):
    """Mean round trip to the gateway's own address in ms, one ping about every second; inf when none returns.

    Counted in whole frames, as upstream's conn_test.c counts it: the request is queued as a frame starts and the reply
    counts in the frame that brings it. A phone's own traffic starts anywhere in a frame and its last bit arrives 6 ms
    into one, so what an application sees is about 11 ms longer on average."""
    link = Link(config, seed)
    rng = random.Random(f"ping-{seed}")
    requests = {}
    times = []

    def answer(packet, now):
        if packet.direction == "ul":
            requests[link.send("dl", packet.ip_bytes, now, voice=False).seq] = packet.t_us
        else:
            times.append((now // FRAME_US - requests[packet.seq] // FRAME_US) * FRAME_US / 1000)

    link.on_delivery = answer
    for i in range(count):
        link.send("ul", ip_bytes, (10 + i * 100 + rng.randrange(10)) * FRAME_US, voice=False)
    link.run(count * 1_000_000 + DRAIN_US)
    return sum(times) / len(times) if times else math.inf


def stream_stats(packets, codec, jitter_buffer_ms):
    """One direction's packets, in the order they were sent, as a Stream."""
    arrived = [p for p in packets if p.done_us is not None]
    delays = [(p.done_us - p.t_us) / 1000 for p in arrived]
    playout = (min(delays) if delays else 0.0) + jitter_buffer_ms
    unheard = [p.done_us is None or (p.done_us - p.t_us) / 1000 > playout for p in packets]
    late = sum(unheard) - (len(packets) - len(arrived))
    ratio = burst_ratio(unheard)
    fixed = codec.ptime_ms + codec.lookahead_ms + GATEWAY_LAN_MS
    mouth_to_ear = fixed + playout
    r = mos = None
    if codec.ie is not None:
        if all(unheard):
            r, mos = 0.0, 1.0
        else:
            # Clamped to the scale: G.107 (06/2015) Table 3 allows 20 % loss at most, and far beyond it the
            # formula goes negative. Such a score says "unusable" and no more.
            r = min(100.0, max(0.0, r_factor(mouth_to_ear, sum(unheard) / len(packets), codec.ie, codec.bpl, ratio)))
            mos = mos_from_r(r)
    p95 = percentile95(delays) if delays else None
    in_order = sorted(arrived, key=lambda p: (p.done_us, p.seq))
    return Stream(
        offered=len(packets),
        delivered=len(arrived),
        lost_fraction=(len(packets) - len(arrived)) / len(packets),
        late_fraction=late / len(packets),
        delay_ms_mean=sum(delays) / len(delays) if delays else None,
        delay_ms_p95=p95,
        delay_ms_max=max(delays) if delays else None,
        jitter_ms=jitter([(p.done_us - p.t_us) / 1000 for p in in_order]),
        r_factor=r,
        mos=mos,
        mouth_to_ear_ms=mouth_to_ear,
        one_way_ms_p95=None if p95 is None else fixed + max(p95, playout),
        burst_ratio=ratio,
    )


def run_call(codec, config, seconds, seed, jitter_buffer_ms=40):
    """A two-way call: a packet each way every ptime for this many seconds."""
    link = Link(config, seed)
    rng = random.Random(f"phase-{seed}")
    sent = {}
    for direction, ppm in (("dl", -SOURCE_PPM), ("ul", SOURCE_PPM)):
        phase = rng.randrange(codec.ptime_ms * 1000)
        period = codec.ptime_ms * 1000 + codec.ptime_ms * ppm // 1000
        sent[direction] = [link.send(direction, codec.payload_bytes + HEADER_BYTES, t)
                           for t in range(phase, seconds * 1_000_000, period)]
    link.run(seconds * 1_000_000 + DRAIN_US)
    return CallResult(*(stream_stats(sent[d], codec, jitter_buffer_ms) for d in ("dl", "ul")))


def g1_pass(codec, result):
    """Gate G1's numbers: a codec pocket-dial relays, R >= 70 and p95 one-way delay <= 400 ms, both directions."""
    return codec.pbx_relayable and codec.ie is not None and all(
        s.r_factor is not None and s.r_factor >= 70 and s.one_way_ms_p95 is not None and s.one_way_ms_p95 <= 400
        for s in (result.dl, result.ul))


# ------------------------------------------------------------------------------------------------- report

def _label(codec):
    return f"{codec.name} {codec.ptime_ms}"


def build_report(seed, seconds, block_loss):
    results, passing, without_plc = [], {name: [] for name in PRESETS}, []
    for name, preset in PRESETS.items():
        config = dataclasses.replace(preset, dl_loss=block_loss, ul_loss=block_loss)
        for codec in CODECS:
            call = run_call(codec, config, seconds, seed)
            ok = g1_pass(codec, call)
            results.append({"codec": codec.name, "ptime_ms": codec.ptime_ms, "preset": name,
                            "pbx_relayable": codec.pbx_relayable, "ie_source": codec.ie_source,
                            "dl": dataclasses.asdict(call.dl), "ul": dataclasses.asdict(call.ul), "g1_pass": ok})
            if ok:
                passing[name].append(_label(codec))
                if codec.name == "G.711" and any(
                        r_factor(s.mouth_to_ear_ms, s.lost_fraction + s.late_fraction, codec.ie, 4.3,
                                 s.burst_ratio) < 70 for s in (call.dl, call.ul)):
                    without_plc.append(f"{name} {_label(codec)}")
    capacity = {}
    for name, preset in PRESETS.items():
        both = saturate(preset, "both", 254, seconds, seed)
        capacity[name] = {"dl": saturate(preset, "dl", 254, seconds, seed),
                          "ul": saturate(preset, "ul", 254, seconds, seed), "both_dl": both[0], "both_ul": both[1]}
    unshared = {}
    for name in ("rewrite_2f", "rewrite_1384"):
        config = dataclasses.replace(PRESETS[name], block_with_capture=False, dl_loss=block_loss, ul_loss=block_loss)
        unshared[name] = [_label(c) for c in CODECS
                          if c.pbx_relayable and c.ie is not None and g1_pass(c, run_call(c, config, seconds, seed))]
    current = [n for n in ("tower_d0", "tower_d1", "tower_d2") if passing[n]]
    hypothetical = [n for n in ("tower_um", "rewrite_2f", "rewrite_1384") if passing[n]]
    verdict = [
        "Current tower (tower_d0, tower_d1, tower_d2): " +
        (f"meets the G1 numbers in {', '.join(current)}." if current else "FAILS G1: no codec pocket-dial relays."),
        "Hypothetical presets that meet the numbers: " +
        ("; ".join(f"{n} ({', '.join(passing[n])})" for n in hypothetical) if hypothetical else "none") + ".",
        "With a data block and a granted capture kept in different frames, as today's code keeps them: " +
        "; ".join(f"{n} ({', '.join(v) or 'nothing passes'})" for n, v in unshared.items()) + ".",
        "G1 itself is not passed: it also needs a named, buildable set of tower changes, and no preset is one.",
    ]
    if without_plc:
        verdict.append("Without loss concealment in the phone (G.711 Bpl 4.3) these drop below R 70: "
                       + ", ".join(without_plc) + ".")
    notes = [
        "Model only: nothing was measured on a radio, a board or a phone.",
        "tower_um, rewrite_2f and rewrite_1384 are hypothetical scenarios, not bounds: what the hardware allows has "
        "not been measured, and nobody has shown that these can be built.",
        "rewrite_2f and rewrite_1384, the presets that pass, do not fit today's tower. Both need a second 8.6 KB "
        "control buffer and new downlink encoder work (enb_sib1.h:27 stops at 488 bits), with about 500 bytes of heap "
        "to spare (enb_m4.c:700). With today's builder one control region, a grant's or a block's, takes 2.4 to "
        "3.3 ms of core 0 (enb_stream.h:65) and the PBCH about 3 ms a frame (enb_stream.c:786): about 7.8 to 9.6 ms "
        "of each 10 ms for rewrite_1384, and 13.2 to 15.9 ms of each 20 ms for rewrite_2f with G.711 at 20 ms, before "
        "decoding, encoding and staging (from source figures, not measured). No replacement has been shown.",
        "rewrite_2f and rewrite_1384 also put a data block (subframe 5) and a granted uplink capture (subframe 6) in "
        "the same frame. Today's code does not, for reasons of time that a second buffer does not remove: staging the "
        "subframe-5 overlay takes the whole gap and a grant frame's subframe-2 burst needs it too (enb_m4.c:286-290), "
        "the grant's frame has no room for the overlay (enb_m4.c:424-425), and the stager leaves it off the subframe 5 "
        "before a Msg3 capture (enb_stream.c:568-575). Whether this is a limit of the software or of radio and CPU "
        "timing is not known.",
        "tower_d0 is an optimistic bound: d counts only decoding, and the firmware must also build the grant's "
        "control region (2.4 to 3.3 ms, enb_stream.h:65) within the same frame, which leaves about 0.4 to 1.3 ms to "
        "receive and decode the uplink block. d = 0 is probably not reachable (not measured).",
        "The phone sends nothing but the call: no background traffic.",
        "tower_d0, d1, d2 follow upstream's code; the decode delay on the chip (0, 1 or 2 frames) is not recorded.",
        f"Each transport block is lost with probability {block_loss}, independently, in both directions.",
        "pocket-dial relays only G.711 and G.722; the other codecs cannot be used with it as it is. G.722 is "
        "wideband and gets no score.",
        "R is clamped to 0..100. G.107 allows at most 20 % loss, so a score on a heavily lossy stream only says "
        "unusable.",
    ]
    return {"seed": seed, "seconds": seconds, "block_loss": block_loss, "notes": notes, "capacity_254": capacity,
            "results": results, "g1": {"passing": passing, "passing_unshared": unshared, "verdict": verdict}}


def _number(value):
    return "-" if value is None else f"{value:.0f}"


def format_report(report):
    names = list(PRESETS)
    by_key = {(r["codec"], r["ptime_ms"], r["preset"]): r for r in report["results"]}
    head = f"{'':<15}" + "".join(f"{n:>14}" for n in names)
    lines = [f"Link model, seed {report['seed']}, {report['seconds']} s per run, "
             f"block loss {100 * report['block_loss']:g} %. Cells are down/up (down = LAN to phone).", ""]
    lines += ["Capacity with 254-byte packets and no loss, kbit/s of IP", head]
    for label, keys in (("one way", ("dl", "ul")), ("both ways", ("both_dl", "both_ul"))):
        cells = [report["capacity_254"][n] for n in names]
        lines.append(f"{label:<15}" + "".join(f"{f'{c[keys[0]]:.1f}/{c[keys[1]]:.1f}':>14}" for c in cells))
    tables = (
        ("Voice score R (70 is gate G1's floor)", lambda s: _number(s["r_factor"])),
        ("One-way delay with the 40 ms jitter buffer, 95th percentile, ms (G1: 400 at most; delivered packets only)",
         lambda s: _number(s["one_way_ms_p95"])),
        ("Packets lost or too late for the 40 ms jitter buffer, %",
         lambda s: _number(100 * (s["lost_fraction"] + s["late_fraction"]))),
    )
    for title, cell in tables:
        lines += ["", title, head]
        for codec in CODECS:
            row = [by_key[(codec.name, codec.ptime_ms, n)] for n in names]
            mark = "" if codec.pbx_relayable else " *"
            lines.append(f"{_label(codec) + mark:<15}" +
                         "".join(f"{cell(r['dl']) + '/' + cell(r['ul']):>14}" for r in row))
    lines += ["", "* pocket-dial does not relay this codec.", "", "Gate G1"]
    lines += ["  " + v for v in report["g1"]["verdict"]]
    lines += ["", "Read with these"]
    lines += ["  - " + n for n in report["notes"]]
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--json", action="store_true", help="the report as JSON")
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--seconds", type=int, default=60, help="simulated length of each run")
    parser.add_argument("--loss", type=float, default=0.01, help="fraction of transport blocks lost, both directions")
    args = parser.parse_args(argv)
    if args.seconds < 1 or not 0.0 <= args.loss <= 1.0:
        parser.error("--seconds must be at least 1 and --loss a fraction")
    report = build_report(args.seed, args.seconds, args.loss)
    print(json.dumps(report, indent=1, allow_nan=False) if args.json else format_report(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
