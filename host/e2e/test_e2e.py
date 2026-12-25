# SPDX-License-Identifier: AGPL-3.0-or-later
"""End to end: a simulated phone and a SIP echo stub through the real gateway over the modelled link.

Run by ctest, which passes the path of the cg_e2e_shim library as the first argument. Expected values come from
RFC 1071, from ARCHITECTURE section 4.2's arithmetic worked out here, and from what the two ends sent: never from the
gateway or the model."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import e2e_call as e2e  # noqa: E402

LIBRARY = None


class Helpers(unittest.TestCase):
    def test_checksum_against_published_vectors(self):
        # RFC 1071 section 3: the sum of these bytes is ddf2, so the checksum is 220d.
        self.assertEqual(e2e.checksum(bytes.fromhex("0001f203f4f5f6f7")), 0x220d)
        # A worked IPv4 header example (https://en.wikipedia.org/wiki/Internet_checksum): b861.
        self.assertEqual(e2e.checksum(bytes.fromhex("450000730000400040110000c0a80001c0a800c7")), 0xb861)

    def test_fragments_put_together_again(self):
        whole = e2e.udp_packet(e2e.PHONE_IP, e2e.PBX_IP, 5060, 5060, bytes(range(256)) * 3, 9)
        parts = e2e.fragment(whole, 254)
        self.assertEqual([len(p) for p in parts], [252, 252, 252, 20 + 8 + 768 - 3 * 232])
        together = e2e.Reassembler()
        self.assertEqual([together.add(p) for p in parts], [None, None, None, whole])


class Timing(unittest.TestCase):
    """The gateway as the downlink's sender, against ARCHITECTURE 4.2 worked by hand."""

    def test_a_lone_1000_byte_datagram(self):
        # At MTU 254 it is 980 payload bytes: four fragments of 232 and one of 52, that is 252, 252, 252, 252 and 72
        # bytes of IP. With 2 bytes of PDCP they are 6, 6, 6, 6 and 2 blocks of 46. A k-block packet takes
        # 2(k-1) + 3 + d frames: 14 each for the first four at d = 1. The last one's two blocks are decided in frames
        # 0 and 2 of its cycle, the second is on air in frame 3 and has arrived 6 ms into it. So, from a start at
        # frame 100: 4 * 14 + 3 = 59 frames and 6 ms.
        call = e2e.Call(LIBRARY, "tower_d1")
        packet = e2e.udp_packet(e2e.PBX_IP, e2e.PHONE_IP, 5060, 5060, bytes(972), 1)
        self.assertEqual(len(packet), 1000)
        call.to_gateway(packet, 1_000_000)
        sizes, whole, reassembler = [], [], e2e.Reassembler()

        def deliver(piece, now):
            sizes.append(len(piece.data))
            datagram = reassembler.add(piece.data)
            if datagram is not None:
                whole.append((now, e2e.parse_udp(datagram).data))

        call.link.on_delivery = deliver
        call.run(3_000_000)
        self.assertEqual(sizes, [252, 252, 252, 252, 72])
        self.assertEqual(whole, [(1_596_000, bytes(972))])


class WholeCall(unittest.TestCase):
    def check_both_ends(self, call):
        phone, pbx = call.phone, call.pbx
        self.assertTrue(phone.done, "the BYE was answered")
        self.assertEqual(set(phone.transactions), {"DNS", "REGISTER", "INVITE", "BYE"})
        self.assertEqual(phone.pbx_address, e2e.PBX_IP, "the gateway answered pbx.lan")
        self.assertTrue(pbx.acked)
        # Route mode: addresses unchanged, one hop taken from the TTL (parse_udp has checked every checksum).
        self.assertEqual({(u.src, u.dst, u.ttl) for _, u in pbx.received}, {(e2e.PHONE_IP, e2e.PBX_IP, 63)})
        self.assertEqual({(u.src, u.ttl) for _, u in phone.received if u.src != e2e.GW_PHONE_IP},
                         {(e2e.PBX_IP, 63)})
        # The stub got the requests byte for byte, however many pieces each went up in.
        sent = {
            "REGISTER": e2e.request("REGISTER", "sip:pbx.lan", "reg1", 1),
            "INVITE": e2e.request("INVITE", "sip:600@pbx.lan", "inv1", 2, body=e2e.sdp(e2e.PHONE_IP, e2e.PHONE_RTP)),
            "BYE": e2e.request("BYE", "sip:600@pbx.lan", "bye1", 3, "pbx1"),
        }
        for method, data in sent.items():
            self.assertIn(data, [u.data for _, u in pbx.received], method)
        # Nothing was refused or dropped on the way in.
        self.assertEqual({v for _, v in call.gateway.verdicts} - {e2e.FORWARDED, e2e.LOCAL_REPLY, e2e.FRAGMENT_HELD},
                         set())

    def test_hypothetical_link_carries_the_whole_call(self):
        # rewrite_2f: a hypothetical tower that does not exist (ARCHITECTURE 6.2). No loss: every packet comes back.
        call = e2e.place_call(LIBRARY, "rewrite_2f", seconds=5)
        self.check_both_ends(call)
        self.assertNotIn((e2e.SIDE_PHONE, e2e.FRAGMENT_HELD), call.gateway.verdicts, "MTU 1500: nothing to join")
        self.assertEqual(len(call.phone.rtp_sent), 250)
        self.assertEqual(sorted(call.phone.rtp_back), list(range(250)))
        self.assertEqual(call.gateway.voice_dropped(e2e.SIDE_PHONE), (0, 0))

    def test_current_tower_sets_up_the_call_and_loses_most_of_the_voice(self):
        call = e2e.place_call(LIBRARY, "tower_d1", seconds=10)
        self.check_both_ends(call)
        # MTU 254: the large requests went up in pieces and the gateway joined them.
        self.assertGreater(call.phone.transactions["INVITE"].bytes, 254)
        self.assertIn((e2e.SIDE_PHONE, e2e.FRAGMENT_HELD), call.gateway.verdicts)
        self.assertEqual(len(call.phone.rtp_sent), 500)
        # Every echo the gateway took for the phone was either delivered or counted as discarded.
        echoed = sum(1 for _, u in call.pbx.received if u.dport == e2e.PBX_RTP)
        stale, oldest = call.gateway.voice_dropped(e2e.SIDE_PHONE)
        self.assertGreater(echoed, 0)
        self.assertEqual(len(call.phone.rtp_back) + stale + oldest, echoed)
        # A 200-byte packet is 5 blocks: 2*4 + 3 + 1 = 12 frames, 13 by the HARQ rule (tower_conn.h:92). So at most
        # 1 / 0.13 s = 7.7 a second come down, against 50 sent: at most 77 of the 500 over the 10 s of speech, and
        # no more than the second allowed for stragglers adds.
        self.assertGreater(len(call.phone.rtp_back), 0)
        self.assertLessEqual(len(call.phone.rtp_back), 77 + 8)

    def test_the_phones_own_traffic_slows_the_signalling(self):
        quiet = e2e.place_call(LIBRARY, "tower_d2", seconds=0)
        busy = e2e.place_call(LIBRARY, "tower_d2", seconds=0, burst=True)
        self.assertTrue(busy.phone.done, "the call still completes")
        # 71 SYNs from the phone to a host no rule names. By cell_gateway.h each is refused with a RST, or dropped
        # when the error cap or the 4-deep queue toward the phone has no room for one.
        verdicts = [v for side, v in busy.gateway.verdicts if side == e2e.SIDE_PHONE]
        self.assertEqual(verdicts.count(e2e.REFUSED) + verdicts.count(e2e.DROP_POLICY), 71)
        self.assertGreater(verdicts.count(e2e.REFUSED), 0, "the RSTs share the narrow downlink")
        for method in ("REGISTER", "INVITE"):
            self.assertGreater(busy.phone.transactions[method].ms, 1.5 * quiet.phone.transactions[method].ms, method)


class VoiceBeforeSip(unittest.TestCase):
    """cg_output's order is strict: while voice arrives faster than the link takes it, a SIP datagram waits."""

    def options_arrives(self, preset, with_voice):
        call = e2e.Call(LIBRARY, preset)
        arrived = []
        call.link.on_delivery = lambda piece, now: arrived.append((now, piece.data))
        options = e2e.sip_message("OPTIONS sip:101@10.45.0.2 SIP/2.0", ["CSeq: 1 OPTIONS"])
        if with_voice:  # three seconds of speech from the PBX, from 1 s to 4 s
            for seq in range(150):
                call.pbx.send(e2e.rtp(seq, 1), e2e.PBX_RTP, e2e.PHONE_RTP, 1_000_000 + seq * e2e.PTIME_US)
        call.pbx.send(options, 5060, 5060, 2_000_000)
        call.run(6_000_000)
        times = [now for now, data in arrived if int.from_bytes(data[20:22], "big") == 5060]
        self.assertEqual(len(times), 1, "delivered once")
        return times[0]

    def test_current_tower_holds_the_request_until_the_speech_ends(self):
        self.assertLess(self.options_arrives("tower_d1", with_voice=False), 2_500_000)
        self.assertGreater(self.options_arrives("tower_d1", with_voice=True), 4_000_000)

    def test_a_link_with_room_does_not(self):
        self.assertLess(self.options_arrives("rewrite_2f", with_voice=True), 2_100_000)


if __name__ == "__main__":
    if len(sys.argv) < 2:
        raise SystemExit("usage: test_e2e.py <cg_e2e_shim library> [unittest arguments]")
    LIBRARY = sys.argv.pop(1)
    unittest.main()
