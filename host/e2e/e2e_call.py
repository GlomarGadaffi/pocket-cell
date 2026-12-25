# SPDX-License-Identifier: AGPL-3.0-or-later
"""A simulated phone and a SIP echo stub with the real cell_gateway between them, timed by sim/link_model.py.

    phone app  ->  modelled LTE uplink  ->  cg_input(PHONE)  ->  cg_output(LAN)  ->  stub PBX
    phone app  <-  modelled LTE downlink <- cg_output(PHONE) <-  cg_input(LAN)   <-  stub PBX

The packets are real bytes and the gateway is the real C code (through cg_e2e_shim). The radio is a MODEL: nothing
here was measured on a radio, a board or a phone, and the stub is not pocket-dial. The phone and the stub build and
check packets with the routines below, which share no code with the gateway.

Assumed: 5 ms from the stub to the gateway (ARCHITECTURE 6.2), no delay the other way, the message sizes of the
templates below (no real app was captured; real ones are likely larger), a phone that fragments its own datagrams to
the link MTU, and SIP retransmission timers T1 = 500 ms and T2 = 4 s (RFC 3261 17.1).

The phone sends only this call's traffic, unless --burst adds a burst of its own: 71 TCP SYNs of 105 bytes over 5 s to
a host no rule names, from the moment it starts. Upstream recorded a phone sending 71 packets, 23.5 kB, in 5 s
(third_party/NoModem/components/tower/core/host/conn_test.c:564); the burst here is lighter in bytes.

    py -3 -B host/e2e/e2e_call.py <path to the cg_e2e_shim library> [--seconds N] [--seed N] [--loss F] [--burst]
"""
import argparse
import ctypes
import dataclasses
import heapq
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "sim"))

import link_model as lm  # noqa: E402


def address(a, b, c, d):
    return (a << 24) | (b << 16) | (c << 8) | d


def dotted(value):
    return ".".join(str(value >> shift & 255) for shift in (24, 16, 8, 0))


PHONE_IP, GW_PHONE_IP = address(10, 45, 0, 2), address(10, 45, 0, 1)
GW_LAN_IP, PBX_IP = address(192, 168, 1, 2), address(192, 168, 1, 10)
SIDE_PHONE, SIDE_LAN = 0, 1
FORWARDED, LOCAL_REPLY, REFUSED, FRAGMENT_HELD = 0, 1, 2, 3     # cg_verdict_t, cell_gateway.h
DROP_POLICY = 9
SIP_PORT, PHONE_RTP, PBX_RTP, DNS_PORT, PHONE_DNS_PORT = 5060, 4000, 10000, 53, 40000
LAN_US = 5_000
PTIME_US = 20_000
T1_US, T2_US, GIVE_UP_US = 500_000, 4_000_000, 32_000_000
BURST_PACKETS, BURST_BYTES, BURST_US = 71, 105, 5_000_000
INTERNET_IP = address(8, 8, 8, 8)     # an address no rule names


# ------------------------------------------------------------------------------------------------- packets

def checksum(data):
    """RFC 1071."""
    if len(data) % 2:
        data += b"\0"
    total = sum(int.from_bytes(data[i:i + 2], "big") for i in range(0, len(data), 2))
    while total >> 16:
        total = (total & 0xffff) + (total >> 16)
    return ~total & 0xffff


def ip_header(src, dst, ident, payload_length, flags_offset=0, ttl=64, protocol=17):
    head = bytearray(20)
    head[0] = 0x45
    head[2:4] = (20 + payload_length).to_bytes(2, "big")
    head[4:6] = ident.to_bytes(2, "big")
    head[6:8] = flags_offset.to_bytes(2, "big")
    head[8], head[9] = ttl, protocol
    head[12:16] = src.to_bytes(4, "big")
    head[16:20] = dst.to_bytes(4, "big")
    head[10:12] = checksum(bytes(head)).to_bytes(2, "big")
    return bytes(head)


def udp_packet(src, dst, sport, dport, data, ident):
    length = 8 + len(data)
    segment = sport.to_bytes(2, "big") + dport.to_bytes(2, "big") + length.to_bytes(2, "big")
    pseudo = src.to_bytes(4, "big") + dst.to_bytes(4, "big") + b"\0\x11" + length.to_bytes(2, "big")
    total = checksum(pseudo + segment + b"\0\0" + data) or 0xffff
    return ip_header(src, dst, ident, length) + segment + total.to_bytes(2, "big") + data


def tcp_syn(src, dst, sport, ident, total):
    """A SYN of `total` bytes of IP (RFC 9293 3.1), the part past the header being data."""
    segment = bytearray(total - 20)
    segment[0:2], segment[2:4] = sport.to_bytes(2, "big"), (443).to_bytes(2, "big")
    segment[12], segment[13] = 0x50, 0x02
    segment[14:16] = (4096).to_bytes(2, "big")
    pseudo = src.to_bytes(4, "big") + dst.to_bytes(4, "big") + b"\0\x06" + len(segment).to_bytes(2, "big")
    segment[16:18] = checksum(pseudo + bytes(segment)).to_bytes(2, "big")
    return ip_header(src, dst, ident, len(segment), protocol=6) + bytes(segment)


@dataclasses.dataclass(frozen=True)
class Udp:
    src: int
    dst: int
    ttl: int
    sport: int
    dport: int
    data: bytes


def parse_udp(packet):
    """A whole UDP packet; raises if a length or a checksum is wrong."""
    if packet[0] != 0x45 or int.from_bytes(packet[2:4], "big") != len(packet) or packet[9] != 17:
        raise AssertionError("not a whole IPv4 UDP packet")
    if checksum(packet[:20]) != 0:
        raise AssertionError("IP header checksum")
    segment = packet[20:]
    if int.from_bytes(segment[4:6], "big") != len(segment):
        raise AssertionError("UDP length")
    pseudo = packet[12:20] + b"\0\x11" + len(segment).to_bytes(2, "big")
    if segment[6:8] != b"\0\0" and checksum(pseudo + segment) != 0:
        raise AssertionError("UDP checksum")
    return Udp(int.from_bytes(packet[12:16], "big"), int.from_bytes(packet[16:20], "big"), packet[8],
               int.from_bytes(segment[0:2], "big"), int.from_bytes(segment[2:4], "big"), segment[8:])


def fragment(packet, mtu):
    """RFC 791 3.2: what the phone's own stack does when the link MTU is small."""
    if len(packet) <= mtu:
        return [packet]
    body, step, out = packet[20:], (mtu - 20) // 8 * 8, []
    offset = 0
    while offset < len(body):
        last = len(body) - offset <= mtu - 20
        part = body[offset:] if last else body[offset:offset + step]
        out.append(ip_header(int.from_bytes(packet[12:16], "big"), int.from_bytes(packet[16:20], "big"),
                             int.from_bytes(packet[4:6], "big"), len(part), (0 if last else 0x2000) | offset // 8,
                             packet[8], packet[9]) + part)
        offset += len(part)
    return out


class Reassembler:
    """For a link that keeps order and loses nothing for good, which is what the model's AM downlink does."""

    def __init__(self):
        self._held = {}

    def add(self, packet):
        field = int.from_bytes(packet[6:8], "big")
        if checksum(packet[:20]) != 0:
            raise AssertionError("IP header checksum")
        if not field & 0x3fff:
            return packet
        key = packet[4:6] + packet[9:10] + packet[12:20]
        offset = (field & 0x1fff) * 8
        first, body = self._held.get(key, (packet[:20], b""))
        if offset != len(body):
            raise AssertionError("fragment missing or out of order")
        body += packet[20:]
        if field & 0x2000:
            self._held[key] = (first, body)
            return None
        self._held.pop(key, None)
        return ip_header(int.from_bytes(first[12:16], "big"), int.from_bytes(first[16:20], "big"),
                         int.from_bytes(first[4:6], "big"), len(body), 0, first[8], first[9]) + body


def dns_query(name, ident):
    labels = b"".join(bytes([len(part)]) + part.encode() for part in name.split("."))
    return ident.to_bytes(2, "big") + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + labels + b"\0\x00\x01\x00\x01"


def rtp(seq, ssrc):
    """RFC 3550 header, payload type 0 (PCMU), 160 payload bytes that differ from packet to packet."""
    return (b"\x80\x00" + (seq & 0xffff).to_bytes(2, "big") + (seq * 160 & 0xffffffff).to_bytes(4, "big")
            + ssrc.to_bytes(4, "big") + bytes((seq + i) & 255 for i in range(160)))


# ------------------------------------------------------------------------------------------------- SIP

def sdp(ip, port):
    return "".join(line + "\r\n" for line in (
        "v=0", f"o=- 1 1 IN IP4 {dotted(ip)}", "s=call", f"c=IN IP4 {dotted(ip)}", "t=0 0",
        f"m=audio {port} RTP/AVP 0 101", "a=rtpmap:0 PCMU/8000", "a=rtpmap:101 telephone-event/8000",
        "a=fmtp:101 0-15", "a=ptime:20", "a=sendrecv"))


def sip_message(start, headers, body=""):
    lines = [start] + headers + (["Content-Type: application/sdp"] if body else [])
    lines.append(f"Content-Length: {len(body)}")
    return ("\r\n".join(lines) + "\r\n\r\n" + body).encode()


def sip_parse(data):
    head, _, body = data.decode().partition("\r\n\r\n")
    lines = head.split("\r\n")
    headers = dict(line.split(": ", 1) for line in lines[1:])
    if int(headers["Content-Length"]) != len(body):
        raise AssertionError("SIP message cut")
    return lines[0], headers, body


def request(method, target, branch, cseq, to_tag="", body=""):
    me = dotted(PHONE_IP)
    headers = [
        f"Via: SIP/2.0/UDP {me}:{SIP_PORT};branch=z9hG4bK{branch};rport",
        "Max-Forwards: 70",
        "From: \"Cell phone\" <sip:101@pbx.lan>;tag=phone1",
        f"To: <{target}>" + (f";tag={to_tag}" if to_tag else ""),
        f"Call-ID: {'reg' if method == 'REGISTER' else 'call'}-1@{me}",
        f"CSeq: {cseq} {method}",
        f"Contact: <sip:101@{me}:{SIP_PORT};transport=udp>",
        "Allow: INVITE, ACK, CANCEL, BYE, OPTIONS, NOTIFY, REFER, MESSAGE, INFO",
        "Supported: replaces, outbound",
        "User-Agent: simulated-phone/1",
    ]
    return sip_message(f"{method} {target} SIP/2.0", headers, body)


def response(headers, code, reason, body="", extra=()):
    copied = [f"{name}: {headers[name]}" for name in ("Via", "From", "To", "Call-ID", "CSeq")]
    if code > 100 and ";tag=" not in headers["To"]:
        copied[2] += ";tag=pbx1"
    return sip_message(f"SIP/2.0 {code} {reason}", copied + list(extra), body)


class Pbx:
    """The echo stub: 200 OK to REGISTER, INVITE and BYE, and RTP returned as it came. The gateway answers DNS."""

    def __init__(self, call):
        self.call = call
        self.received = []          # (now_us, Udp)
        self.acked = False
        self._ok = None             # the 200 to INVITE, sent again until the ACK (RFC 3261 13.3.1.4)

    def send(self, data, sport, dport, at_us):
        self.call.to_gateway(udp_packet(PBX_IP, PHONE_IP, sport, dport, data, self.call.ident()), at_us)

    def receive(self, packet, now):
        udp = parse_udp(packet)
        self.received.append((now, udp))
        if udp.dport == PBX_RTP:
            self.send(udp.data, PBX_RTP, udp.sport, now + LAN_US)
            return
        start, headers, _ = sip_parse(udp.data)
        method = start.split(" ")[0]
        if method == "SIP/2.0":
            return                  # the phone's answer to a request of ours
        if method == "ACK":
            self.acked, self._ok = True, None
            return
        replies = []
        if method == "INVITE":
            replies.append(response(headers, 100, "Trying"))
            ok = response(headers, 200, "OK", sdp(PBX_IP, PBX_RTP), [f"Contact: <sip:600@{dotted(PBX_IP)}:5060>"])
            replies.append(ok)
            if self._ok is None and not self.acked:
                self._ok = (ok, udp.sport)
                self.call.timer(now + T1_US, lambda t: self._again(t, T1_US))
        elif method == "REGISTER":
            replies.append(response(headers, 200, "OK", extra=[f"Contact: {headers['Contact']};expires=240"]))
        else:
            replies.append(response(headers, 200, "OK"))
        for data in replies:
            self.send(data, SIP_PORT, udp.sport, now + LAN_US)

    def _again(self, now, wait):
        if self._ok is None or wait > GIVE_UP_US // 2:
            return
        self.send(self._ok[0], SIP_PORT, self._ok[1], now)
        wait = min(2 * wait, T2_US)
        self.call.timer(now + wait, lambda t: self._again(t, wait))


@dataclasses.dataclass
class Transaction:
    name: str
    bytes: int                      # of the IP datagram, before fragmentation
    started_us: int
    done_us: object = None
    sent: int = 0                   # times
    provisional: bool = False

    @property
    def ms(self):
        return None if self.done_us is None else (self.done_us - self.started_us) / 1000


class Phone:
    """DNS, REGISTER, INVITE, ACK, RTP for a while, BYE."""

    def __init__(self, call, talk_us):
        self.call, self.talk_us = call, talk_us
        self.transactions = {}
        self.received = []          # (now_us, Udp)
        self.rtp_sent = {}          # seq -> time sent
        self.rtp_back = {}          # seq -> time returned
        self.pbx_address = None
        self.done = False
        self._reassembler = Reassembler()
        self._packets = {}

    def _emit(self, packet, at_us, voice=False):
        for part in fragment(packet, self.call.mtu):
            self.call.to_tower(part, at_us, voice)

    def _start(self, name, data, dst, sport, dport, now):
        packet = udp_packet(PHONE_IP, dst, sport, dport, data, self.call.ident())
        self.transactions[name] = Transaction(name, len(packet), now)
        self._packets[name] = packet
        self._again(name, now, T1_US)

    def _again(self, name, now, wait):
        t = self.transactions[name]
        if t.done_us is not None or (name == "INVITE" and t.provisional) or now - t.started_us >= GIVE_UP_US:
            return
        t.sent += 1
        packet = self._packets[name]
        # a retransmission is a new datagram: its own identification
        self._emit(udp_packet(PHONE_IP, int.from_bytes(packet[16:20], "big"), int.from_bytes(packet[20:22], "big"),
                              int.from_bytes(packet[22:24], "big"), packet[28:], self.call.ident()), now)
        following = 2 * wait if name == "INVITE" else min(2 * wait, T2_US)
        self.call.timer(now + wait, lambda at: self._again(name, at, following))

    def start(self, now):
        self._start("DNS", dns_query("pbx.lan", 7), GW_PHONE_IP, PHONE_DNS_PORT, DNS_PORT, now)

    def _sip(self, method, data, now):
        self._start(method, data, self.pbx_address, SIP_PORT, SIP_PORT, now)

    def receive(self, packet, now):
        whole = self._reassembler.add(packet)
        if whole is None or whole[9] == 6:     # 6: the gateway's RST to a SYN of the burst
            return
        udp = parse_udp(whole)
        self.received.append((now, udp))
        if udp.dport == PHONE_DNS_PORT:
            self._dns(udp.data, now)
        elif udp.dport == PHONE_RTP:
            seq = int.from_bytes(udp.data[2:4], "big")
            if seq in self.rtp_sent:
                if udp.data != rtp(seq, 0x70686f6e):
                    raise AssertionError("echoed RTP differs from what was sent")
                self.rtp_back.setdefault(seq, now)
        else:
            self._sip_response(udp.data, now)

    def _dns(self, data, now):
        t = self.transactions["DNS"]
        if t.done_us is not None:
            return
        if data[:2] != b"\x00\x07" or not data[2] & 0x80 or data[3] & 0x0f or data[6:8] != b"\x00\x01":
            raise AssertionError("DNS answer")
        t.done_us = now
        self.pbx_address = int.from_bytes(data[-4:], "big")
        self._sip("REGISTER", request("REGISTER", "sip:pbx.lan", "reg1", 1), now)

    def _sip_response(self, data, now):
        start, headers, _ = sip_parse(data)
        if not start.startswith("SIP/2.0 "):
            return                  # a request from the PBX: recorded in received, not answered
        code, method = int(start.split(" ")[1]), headers["CSeq"].split(" ")[1]
        t = self.transactions[method]
        if code < 200:
            t.provisional = True
            return
        first = t.done_us is None
        if first:
            t.done_us = now
        if method == "INVITE":      # every 200 gets an ACK (RFC 3261 13.2.2.4)
            ack = request("ACK", "sip:600@pbx.lan", "ack1", 2, "pbx1")
            self._emit(udp_packet(PHONE_IP, self.pbx_address, SIP_PORT, SIP_PORT, ack, self.call.ident()), now)
        if not first:
            return
        if method == "REGISTER":
            self._sip("INVITE", request("INVITE", "sip:600@pbx.lan", "inv1", 2, body=sdp(PHONE_IP, PHONE_RTP)), now)
        elif method == "INVITE":
            self._talk(now, 0)
        elif method == "BYE":
            self.done = True

    def _talk(self, now, seq):
        if seq * PTIME_US >= self.talk_us:
            # a moment for the last echoes, then hang up
            self.call.timer(now + 1_000_000,
                            lambda at: self._sip("BYE", request("BYE", "sip:600@pbx.lan", "bye1", 3, "pbx1"), at))
            return
        self.rtp_sent[seq] = now
        self._emit(udp_packet(PHONE_IP, self.pbx_address, PHONE_RTP, PBX_RTP, rtp(seq, 0x70686f6e),
                              self.call.ident()), now, voice=True)
        self.call.timer(now + PTIME_US, lambda at: self._talk(at, seq + 1))


# ------------------------------------------------------------------------------------------------- the wiring

class Gateway:
    """cell_gateway through cg_e2e_shim. Keeps the clock from running backwards, and counts what it was told."""

    def __init__(self, library, mtu):
        self._lib = ctypes.CDLL(os.path.abspath(library))
        self._lib.e2e_open.argtypes = [ctypes.c_uint32] * 3
        self._lib.e2e_input.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32, ctypes.c_uint32]
        self._lib.e2e_output.argtypes = [ctypes.c_int, ctypes.c_uint32, ctypes.c_char_p, ctypes.c_uint32]
        self._lib.e2e_voice_dropped.argtypes = [ctypes.c_int, ctypes.POINTER(ctypes.c_uint32),
                                                ctypes.POINTER(ctypes.c_uint32)]
        status = self._lib.e2e_open(mtu, GW_LAN_IP, PBX_IP)
        if status != 0:
            raise RuntimeError(f"cg_init: status {status}")
        self._buffer = ctypes.create_string_buffer(4096)
        self._ms = 0
        self.verdicts = []          # (side, verdict)

    def _clock(self, now_us):
        self._ms = max(self._ms, now_us // 1000)
        return self._ms

    def input(self, side, packet, now_us):
        verdict = self._lib.e2e_input(side, packet, len(packet), self._clock(now_us))
        if verdict < 0:
            raise RuntimeError(f"cg_input: status {-verdict}")
        self.verdicts.append((side, verdict))
        return verdict

    def output(self, side, now_us):
        length = self._lib.e2e_output(side, self._clock(now_us), self._buffer, len(self._buffer))
        if length < 0:
            raise RuntimeError(f"cg_output: status {-length}")
        return self._buffer.raw[:length] if length else None

    def voice_dropped(self, side):
        stale, oldest = ctypes.c_uint32(), ctypes.c_uint32()
        status = self._lib.e2e_voice_dropped(side, ctypes.byref(stale), ctypes.byref(oldest))
        if status != 0:
            raise RuntimeError(f"cg_get_stats: status {status}")
        return stale.value, oldest.value


class Call:
    """One phone, the modelled link, the gateway and the stub, on one clock in microseconds."""

    def __init__(self, library, preset, seed=1, loss=0.0, talk_us=0):
        config = dataclasses.replace(lm.PRESETS[preset], dl_loss=loss, ul_loss=loss)
        self.mtu = config.mtu_bytes
        self.gateway = Gateway(library, self.mtu)
        self.link = lm.Link(config, seed)
        self.link.dl_source = lambda now: self.gateway.output(SIDE_PHONE, now)
        self.link.on_delivery = self._delivered
        self.pbx = Pbx(self)
        self.phone = Phone(self, talk_us)
        self._events = []           # (time, order, action(time))
        self._order = 0
        self._ident = 0

    def ident(self):
        self._ident = self._ident % 0xffff + 1
        return self._ident

    def timer(self, at_us, action):
        self._order += 1
        heapq.heappush(self._events, (at_us, self._order, action))

    def to_tower(self, packet, at_us, voice=False):
        """The phone hands a packet to its modem."""
        self.link.send("ul", len(packet), at_us, voice).data = packet

    def to_gateway(self, packet, at_us):
        """A packet from the LAN reaches the gateway at at_us."""
        self.timer(at_us, lambda at: self.gateway.input(SIDE_LAN, packet, at))

    def _delivered(self, packet, now):
        if packet.direction == "dl":
            self.phone.receive(packet.data, now)
            return
        self.gateway.input(SIDE_PHONE, packet.data, now)
        out = self.gateway.output(SIDE_LAN, now)
        while out is not None:
            self.pbx.receive(out, now)
            out = self.gateway.output(SIDE_LAN, now)

    def run(self, until_us, stop=lambda: False):
        """Frame by frame. Timers that fall due inside a frame run before it, so LAN arrivals are up to 10 ms early
        or late against the radio; the link is asked for the phone's packets at their exact times."""
        frame = self.link.now_frame
        while frame * lm.FRAME_US < until_us and not stop():
            end = (frame + 1) * lm.FRAME_US
            while self._events and self._events[0][0] < end:
                at, _, action = heapq.heappop(self._events)
                action(at)
            self.link.run(end)
            frame += 1


# ------------------------------------------------------------------------------------------------- a whole call

def place_call(library, preset, seconds=10, seed=1, loss=0.0, burst=False):
    """DNS, registration, a call with `seconds` of speech in each direction, hang-up. Returns the Call afterwards."""
    call = Call(library, preset, seed, loss, seconds * 1_000_000)
    call.timer(100_000, call.phone.start)
    if burst:
        for i in range(BURST_PACKETS):
            call.to_tower(tcp_syn(PHONE_IP, INTERNET_IP, 41000 + i, call.ident(), BURST_BYTES),
                          100_000 + i * BURST_US // BURST_PACKETS)
    limit = (seconds + 120) * 1_000_000
    call.run(limit, lambda: call.phone.done)
    call.run(call.link.now_frame * lm.FRAME_US + 1_000_000)     # what is still under way
    return call


def median(values):
    return sorted(values)[len(values) // 2] if values else None


def summary(call):
    phone = call.phone
    arrived = [(int.from_bytes(u.data[2:4], "big"), at) for at, u in call.pbx.received if u.dport == PBX_RTP]
    up = [(at - phone.rtp_sent[seq]) / 1000 for seq, at in arrived]
    round_trip = [(at - phone.rtp_sent[seq]) / 1000 for seq, at in phone.rtp_back.items()]
    stale, oldest = call.gateway.voice_dropped(SIDE_PHONE)
    return {
        "transactions": {t.name: (t.bytes, t.ms, t.sent) for t in phone.transactions.values()},
        "completed": phone.done,
        "rtp_sent": len(phone.rtp_sent), "rtp_at_pbx": len(arrived), "rtp_back": len(phone.rtp_back),
        "up_ms_median": median(up), "up_ms_p95": lm.percentile95(up) if up else None,
        "round_trip_ms_median": median(round_trip),
        "round_trip_ms_p95": lm.percentile95(round_trip) if round_trip else None,
        "gateway_stale": stale, "gateway_oldest": oldest,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("library", help="the cg_e2e_shim shared library from the host build")
    parser.add_argument("--seconds", type=int, default=10, help="length of the speech")
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--loss", type=float, default=0.0, help="fraction of transport blocks lost, both directions")
    parser.add_argument("--burst", action="store_true", help="add the phone's own burst of refused traffic")
    args = parser.parse_args(argv)
    print(f"SIMULATED. {args.seconds} s of G.711 at 20 ms each way, block loss {100 * args.loss:g} %, "
          f"seed {args.seed}{', with the phone burst' if args.burst else ''}. Times in ms.")
    for preset in ("tower_d0", "tower_d1", "tower_d2", "rewrite_2f"):
        s = summary(place_call(args.library, preset, args.seconds, args.seed, args.loss, args.burst))
        print(f"\n{preset}: call {'completed' if s['completed'] else 'DID NOT COMPLETE'}")
        for name, (size, ms, sent) in s["transactions"].items():
            shown = "no answer" if ms is None else f"{ms:.0f}"
            print(f"  {name:<9} request {size:>4} B, answered after {shown:>5}, sent {sent} time(s)")
        print(f"  RTP: {s['rtp_sent']} sent, {s['rtp_at_pbx']} reached the stub, {s['rtp_back']} came back; "
              f"gateway discarded {s['gateway_stale']} as stale and {s['gateway_oldest']} as oldest")
        for label, key in (("phone to stub", "up_ms"), ("round trip", "round_trip_ms")):
            if s[key + "_median"] is not None:
                print(f"  {label}: median {s[key + '_median']:.0f}, p95 {s[key + '_p95']:.0f}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
