"""Tests for link_model.py. Expected values are worked out by hand here, or come from outside this repository's code:
ARCHITECTURE section 4, the upstream model's figures in docs/research/tower-internals.md, the timing rules of
third_party/NoModem, ITU-T G.107 (06/2015), ITU-T G.113 Appendix I (05/2002) and RFC 3550."""
import contextlib
import dataclasses
import io
import json
import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import link_model as lm  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOWER = ("tower_d0", "tower_d1", "tower_d2")


def preset(base, **changes):
    return dataclasses.replace(lm.PRESETS[base], **changes)


def codec(name, ptime):
    found = [c for c in lm.CODECS if c.name == name and c.ptime_ms == ptime]
    assert len(found) == 1, (name, ptime, found)
    return found[0]


def saturated_times_ms(config, direction, ip_bytes, seconds=4):
    link = lm.Link(config, seed=1)
    link.saturate(direction, ip_bytes)
    link.run(seconds * 1_000_000)
    return [p.done_us / 1000 for p in link.delivered[direction]]


class Tables(unittest.TestCase):
    def test_preset_table(self):
        self.assertEqual(set(lm.PRESETS), {*TOWER, "tower_um", "rewrite_2f", "rewrite_1384"})
        for d, name in enumerate(TOWER):
            c = lm.PRESETS[name]
            self.assertEqual((c.decode_frames, c.dl_block_data_bytes, c.ul_grant_data_bytes, c.dl_block_period_frames,
                              c.rlc_mode, c.concatenate, c.grant_blocks_dl, c.mtu_bytes, c.host_model_grant),
                             (d, 46, 170, 2, "am", False, True, 254, False))
        self.assertEqual(preset("tower_um"), preset("tower_d1", name="tower_um", rlc_mode="um"))
        r = lm.PRESETS["rewrite_2f"]
        self.assertEqual((r.decode_frames, r.dl_block_data_bytes, r.ul_grant_data_bytes, r.dl_block_period_frames,
                          r.rlc_mode, r.concatenate, r.grant_blocks_dl, r.mtu_bytes),
                         (0, 215, 170, 2, "um", True, False, 1500))
        self.assertEqual(preset("rewrite_1384"), preset("rewrite_2f", name="rewrite_1384", dl_block_data_bytes=170,
                                                        dl_block_period_frames=1))

    def test_ip_sizes_and_blocks_of_section_4_1(self):
        # (name, ptime) -> (IP bytes, downlink blocks of 46 bytes)
        table = {("G.711", 10): (120, 3), ("G.711", 20): (200, 5), ("G.711", 30): (280, None),
                 ("G.722", 20): (200, 5), ("G.729", 20): (60, 2), ("G.729", 40): (80, 2), ("G.729", 60): (100, 3),
                 ("AMR 12.2", 20): (72, 2), ("AMR 12.2", 60): (135, 3), ("AMR 4.75", 20): (54, 2),
                 ("Opus 8k", 20): (60, 2)}
        for (name, ptime), (ip, blocks) in table.items():
            c = codec(name, ptime)
            self.assertEqual(c.payload_bytes + 40, ip, (name, ptime))
            if blocks is not None:
                self.assertEqual(-(-(ip + 2) // 46), blocks, (name, ptime))

    def test_scores_come_from_g113_or_are_marked(self):
        # G.113 App. I Table I.3: G.711 with App. I concealment 0 / 25.1, G.729A+VAD 11 / 19.0, GSM-EFR 5 / 10.0.
        self.assertEqual((codec("G.711", 20).ie, codec("G.711", 20).bpl), (0, 25.1))
        self.assertEqual((codec("G.729", 20).ie, codec("G.729", 20).bpl), (11, 19.0))
        self.assertEqual((codec("AMR 12.2", 20).ie, codec("AMR 12.2", 20).bpl), (5, 10.0))
        for c in lm.CODECS:
            self.assertEqual(c.pbx_relayable, c.name in ("G.711", "G.722"), c.name)
            if c.name == "G.722":
                self.assertIsNone(c.ie)
            elif c.name in ("AMR 12.2", "AMR 4.75", "Opus 8k"):
                self.assertIn("assumed", c.ie_source)
            else:
                self.assertIn("G.113", c.ie_source)

    def test_voice_queue_limits_match_the_gateway_header(self):
        with open(os.path.join(ROOT, "components", "cell_gateway", "include", "cell_gateway.h"), encoding="utf-8") as f:
            header = f.read()
        depth = re.search(r"#define\s+CG_VOICE_QUEUE_DEPTH\s+(\d+)u", header)
        age = re.search(r"voice_max_age_ms;\s*/\*\s*default\s+(\d+)", header)
        self.assertEqual(lm.CG_VOICE_QUEUE_DEPTH, int(depth.group(1)))
        self.assertEqual(lm.CG_VOICE_MAX_AGE_MS, int(age.group(1)))


class UpstreamModel(unittest.TestCase):
    """host_model_grant=True against the upstream model's figures (tower-internals.md, "Simulated")."""

    def host(self, d):
        return preset(f"tower_d{d}", host_model_grant=True)

    def near(self, got, want, what):
        self.assertLessEqual(abs(got - want), 0.15 * want, f"{what}: {got:.2f} against {want}")

    def test_one_direction(self):
        self.near(lm.saturate(self.host(1), "dl", 254, 30, 1), 13.5, "down, d=1")
        self.near(lm.saturate(self.host(2), "dl", 254, 30, 1), 13.5, "down, d=2")
        self.near(lm.saturate(self.host(1), "ul", 254, 30, 1), 66.9, "up, d=1")
        self.near(lm.saturate(self.host(2), "ul", 254, 30, 1), 44.6, "up, d=2")

    def test_both_directions(self):
        for d, down, up in ((1, 11.1, 43.8), (2, 6.7, 26.6)):
            dl, ul = lm.saturate(self.host(d), "both", 254, 30, 1)
            self.near(dl, down, f"down of both, d={d}")
            self.near(ul, up, f"up of both, d={d}")

    def test_the_same_packet_rate_both_ways(self):
        # tower-internals.md, "Simulated: the same packet rate both ways": per cent delivered at decode 2 and 1 frames.
        # Its harness puts downlink packets straight into the tower's own queue.
        rows = ((200, 20, (8, 13), (33, 54)), (73, 20, (20, 12), (88, 100)), (60, 20, (10, 12), (100, 100)),
                (60, 100, (100, 100), (100, 100)), (100, 120, (100, 100), (100, 100)),
                (200, 100, (20, 46), (100, 100)), (200, 200, (100, 100), (100, 100)))
        for size, every_ms, down, up in rows:
            for column, d in enumerate((2, 1)):
                link = lm.Link(dataclasses.replace(self.host(d), queue="tower"), seed=1)
                count = 30_000 // every_ms
                for i in range(count):
                    for direction in ("dl", "ul"):
                        link.send(direction, size, i * every_ms * 1000, voice=False)
                link.run(30_000_000)
                for direction, want in (("dl", down[column]), ("ul", up[column])):
                    got = 100 * len(link.delivered[direction]) / count
                    self.assertAlmostEqual(got, want, delta=2, msg=(size, every_ms, d, direction))

    def test_ping(self):
        # Every seed, not one: the seed places the pings against the frames kept for preambles.
        for d, size, want in ((1, 84, 80), (2, 84, 80), (1, 254, 180), (2, 254, 190)):
            for seed in range(1, 51):
                self.assertLessEqual(abs(lm.ping(self.host(d), size, 40, seed) - want), 20, (d, size, seed))


class FirmwareRules(unittest.TestCase):
    # Frames per downlink packet of k blocks: 2(k-1) + 3 + d (ARCHITECTURE 4.2), and one more whenever that is a
    # multiple of 4: the next grant would fall on the previous one's HARQ process and tower_conn_grant_frame()
    # (tower_conn.h:98) moves it. Section 4.2 leaves that out, so (k, d) = (3, 1) and (5, 1) differ from its table.
    CYCLE = {(2, 0): 5, (2, 1): 6, (2, 2): 7, (3, 0): 7, (3, 1): 9, (3, 2): 9,
             (5, 0): 11, (5, 1): 13, (5, 2): 13, (6, 0): 13, (6, 1): 14, (6, 2): 15}
    IP = {2: 70, 3: 120, 5: 200, 6: 254}

    def test_downlink_cycle(self):
        for (k, d), frames in self.CYCLE.items():
            times = saturated_times_ms(lm.PRESETS[f"tower_d{d}"], "dl", self.IP[k])
            gaps = {b - a for a, b in zip(times[1:], times[2:])}
            self.assertEqual(gaps, {frames * 10.0}, (k, d))

    def test_first_packet(self):
        # Blocks decided in frames 0 and 2, the second on air in subframe 5 of frame 3.
        self.assertEqual(saturated_times_ms(lm.PRESETS["tower_d1"], "dl", 70)[0], 36.0)

    def test_host_model_cycle_differs_by_the_preamble_frames(self):
        # conn_test.c grants the STATUS only on an SR, and an SR is not heard in a frame kept for preambles.
        times = saturated_times_ms(preset("tower_d1", host_model_grant=True), "dl", 254)
        self.assertEqual({b - a for a, b in zip(times[3:], times[4:])}, {150.0})

    def test_uplink_alone(self):
        # One 170-byte grant per 1 + d frames, 254 IP bytes in each 256 bytes of PDCP.
        for d, want in ((0, 134.9), (1, 67.5), (2, 45.0)):
            got = lm.saturate(lm.PRESETS[f"tower_d{d}"], "ul", 254, 20, 1)
            self.assertAlmostEqual(got, want, delta=0.02 * want, msg=f"d={d}")

    def test_both_directions_are_slower_than_the_upstream_model(self):
        # Deferred grant plus the HARQ rule: one uplink block and one downlink block per 5 frames at d = 1 and 2.
        for d in (1, 2):
            dl, ul = lm.saturate(lm.PRESETS[f"tower_d{d}"], "both", 254, 30, 1)
            self.assertAlmostEqual(dl, 6.77, delta=0.2, msg=f"d={d}")
            self.assertAlmostEqual(ul, 27.0, delta=0.9, msg=f"d={d}")

    def test_no_request_is_heard_while_a_block_is_on_air(self):
        # UM, so no STATUS grant. The downlink block is decided in frame 13 and on air in 14. The phone's data is ready
        # for frame 14, where nothing is heard; 15 and 16 are kept for preambles from a quiet phone. SR in frame 17,
        # grant 18, decoded in 19.
        link = lm.Link(lm.PRESETS["tower_um"], seed=1)
        link.send("dl", 30, 125_000, voice=False)
        packet = link.send("ul", 70, 139_000, voice=False)
        link.run(1_000_000)
        self.assertEqual(packet.done_us, 197_000)

    def test_uplink_over_the_mtu_is_refused(self):
        self.assertEqual(lm.saturate(lm.PRESETS["tower_d1"], "ul", 280, 5, 1), 0.0)
        self.assertGreater(lm.saturate(lm.PRESETS["tower_d1"], "ul", 254, 5, 1), 0.0)
        self.assertEqual(lm.ping(lm.PRESETS["tower_d1"], 280, 3, 1), float("inf"))

    def test_downlink_over_the_mtu_is_fragmented(self):
        link = lm.Link(lm.PRESETS["tower_d1"], seed=1)
        packet = link.send("dl", 280, 0, voice=False)
        link.run(2_000_000)
        self.assertIsNotNone(packet.done_us)
        # 280 bytes are a fragment of 20 + 232 and one of 20 + 28: 6 + 2 blocks, two acknowledgements.
        self.assertEqual(link.dl_blocks, 8)


class Losses(unittest.TestCase):
    def first_delivery_ms(self, direction, **drops):
        link = lm.Link(lm.PRESETS["tower_d1"], seed=1, **drops)
        packet = link.send(direction, 70, 0, voice=False)
        link.run(1_000_000)
        return None if packet.done_us is None else packet.done_us / 1000

    def test_lost_polled_block_costs_the_poll_timer(self):
        self.assertEqual(self.first_delivery_ms("dl"), 36.0)
        self.assertEqual(self.first_delivery_ms("dl", drop_dl={1}), 236.0)    # TOWER_CONN_POLL = 20 frames

    def test_lost_first_block_is_resent_after_the_status(self):
        # STATUS granted in frame 5, decoded in frame 6, the block again in frame 7.
        self.assertEqual(self.first_delivery_ms("dl", drop_dl={0}), 76.0)

    def test_lost_uplink_block(self):
        # Lossless: grant in frame 1, decoded in frame 2. Lost: recovered from frame 21 on; the SR of frame 21 falls
        # in a preamble frame, so frame 22, grant 23, decoded 24.
        self.assertEqual(self.first_delivery_ms("ul"), 27.0)
        self.assertEqual(self.first_delivery_ms("ul", drop_ul={0}), 247.0)

    def test_am_delivers_everything_late_um_loses_packets(self):
        for mode, complete in (("am", True), ("um", False)):
            link = lm.Link(preset("tower_d1", rlc_mode=mode, dl_loss=0.05), seed=3)
            link.saturate("dl", 200)
            link.run(20_000_000)
            ids = [p.seq for p in link.delivered["dl"]]
            self.assertGreater(len(ids), 100)
            self.assertEqual(ids == list(range(len(ids))), complete, mode)
        lossless = lm.saturate(lm.PRESETS["tower_d1"], "dl", 200, 20, 3)
        self.assertLess(lm.saturate(preset("tower_d1", dl_loss=0.05), "dl", 200, 20, 3), lossless)

    def test_everything_lost(self):
        self.assertEqual(lm.saturate(preset("tower_d1", dl_loss=1.0), "dl", 200, 5, 1), 0.0)
        result = lm.run_call(codec("G.711", 20), preset("rewrite_1384", dl_loss=1.0), 5, 1)
        self.assertEqual((result.dl.delivered, result.dl.lost_fraction, result.dl.r_factor, result.dl.mos,
                          result.dl.delay_ms_p95), (0, 1.0, 0.0, 1.0, None))
        self.assertEqual(result.ul.lost_fraction, 0.0)


class SharedFrames(unittest.TestCase):
    """The rewrite presets also put a data block (subframe 5) and a granted capture (subframe 6) in one frame, which
    upstream's firmware does not do (enb_m4.c:424-425, enb_stream.c:568-575). block_with_capture=False forbids it."""
    REWRITES = ("rewrite_2f", "rewrite_1384")

    def test_no_frame_carries_both_when_forbidden(self):
        for name in self.REWRITES:
            for shared in (True, False):
                link = lm.Link(preset(name, block_with_capture=shared), seed=1)
                link.saturate("dl", 200)
                link.saturate("ul", 200)
                link.run(10_000_000)
                self.assertGreater(min(link.dl_blocks, link.ul_blocks), 100, (name, shared))
                if shared:          # a grant in nearly every frame and a block at least every second one
                    self.assertGreater(link.dl_blocks + link.ul_blocks, 1.4 * link.now_frame, name)
                else:
                    self.assertLessEqual(link.dl_blocks + link.ul_blocks, link.now_frame, name)

    def test_g711_when_forbidden(self):
        # A G.711 packet with PDCP is 8 * ptime + 42 bytes each way every ptime / 10 frames; a grant carries 170.
        # 20 ms: rewrite_2f needs 1 block frame + 202/170 = 2.19 of every 2, rewrite_1384 2 * 202/170 = 2.38 of 2.
        # 10 ms: 122 bytes a frame, over rewrite_2f's 215 per 2 frames; rewrite_1384 needs 1.44 frames of 1.
        # 30 ms: rewrite_1384 needs 3.32 of 3; rewrite_2f 282/215 + 282/170 = 2.97 of 3, so it just fits.
        for name, ptime, fits in (("rewrite_2f", 10, False), ("rewrite_2f", 20, False), ("rewrite_2f", 30, True),
                                  ("rewrite_1384", 10, False), ("rewrite_1384", 20, False),
                                  ("rewrite_1384", 30, False)):
            config = preset(name, block_with_capture=False, dl_loss=0.01, ul_loss=0.01)
            c = codec("G.711", ptime)
            self.assertEqual(lm.g1_pass(c, lm.run_call(c, config, 60, 1)), fits, (name, ptime))


class OutsideSender(unittest.TestCase):
    """dl_source: the downlink's packets come from a real sender, which is asked only when the link has room."""

    def test_one_packet_keeps_its_bytes_and_the_schedule(self):
        # 200 bytes + 2 of PDCP are 5 blocks of 46: decided at frame 0, on air in frames 1, 3, 5, 7, 9, and the last
        # one has arrived when subframe 5 of frame 9 ends, at 96 ms.
        link = lm.Link(lm.PRESETS["tower_d1"])
        waiting, asked = [bytes(range(200))], []

        def source(now_us):
            asked.append(now_us)
            return waiting.pop() if waiting else None

        link.dl_source = source
        link.run(300_000)
        self.assertEqual([(p.data, p.ip_bytes, p.done_us) for p in link.delivered["dl"]],
                         [(bytes(range(200)), 200, 96_000)])
        self.assertEqual(asked[0], 2_000)
        self.assertNotIn(12_000, asked, "not asked while a block is on air")


class Queues(unittest.TestCase):
    def test_gateway_voice_queue(self):
        q = lm.VoiceQueue()
        for i in range(9):
            q.push(i, 0)
        self.assertEqual(q.head(100_000), 1)      # 0 was the oldest of nine; 100 ms old is still sent
        self.assertIsNone(q.head(100_001))        # older than 100 ms
        q.push(9, 200_000)
        self.assertEqual(q.head(200_000), 9)

    def test_tower_queue_is_drop_tail_of_448_bytes(self):
        q = lm.TowerQueue()
        self.assertEqual([q.push("a", 200), q.push("b", 200), q.push("c", 200)], [True, True, False])
        self.assertEqual(q.pop(), "a")
        self.assertTrue(q.push("c", 200))

    def test_tower_queue_holds_old_packets_longer(self):
        g = codec("G.711", 20)
        gateway = lm.run_call(g, lm.PRESETS["tower_d1"], 20, 1)
        tower = lm.run_call(g, preset("tower_d1", queue="tower"), 20, 1)
        self.assertGreater(gateway.dl.delivered, 0)
        self.assertGreater(tower.dl.delay_ms_p95, gateway.dl.delay_ms_p95)


class Score(unittest.TestCase):
    def test_mos_against_g107_table_b1(self):
        # The table prints 4.03 for R = 80, where its own equation B-4 gives 4.024.
        for r, mos in ((90, 4.34), (80, 4.03), (70, 3.60)):
            self.assertAlmostEqual(lm.mos_from_r(r), mos, delta=0.01)
        self.assertEqual((lm.mos_from_r(-5), lm.mos_from_r(0), lm.mos_from_r(100), lm.mos_from_r(120)),
                         (1.0, 1.0, 4.5, 4.5))

    def test_r_by_hand(self):
        self.assertAlmostEqual(lm.r_factor(100, 0.0, 0, 25.1), 93.2 - 2.4, places=6)
        # Id = 0.024 * 277.3 + 0.11 * 100 = 17.6552; Ie,eff = 11 + 84 * 1 / (1 + 19) = 15.2
        self.assertAlmostEqual(lm.r_factor(277.3, 0.01, 11, 19.0), 93.2 - 17.6552 - 15.2, places=6)
        # P = 20 %, BurstR = 2: Ie,eff = 95 * 20 / (10 + 10) = 95
        self.assertAlmostEqual(lm.r_factor(0, 0.2, 0, 10.0, 2.0), 93.2 - 95, places=6)

    def test_burst_ratio(self):
        self.assertAlmostEqual(lm.burst_ratio([0, 0, 0, 0, 1, 1, 0, 0, 0, 0]), 2 * 0.8)
        self.assertEqual(lm.burst_ratio([1, 0, 1, 0]), 1.0)     # more regular than random counts as random
        self.assertEqual(lm.burst_ratio([0, 0]), 1.0)
        self.assertEqual(lm.burst_ratio([1, 1]), 1.0)

    def test_late_packets_count_as_lost(self):
        # Delays 10, 10, 60, 50 ms and one lost: playout at 10 + 40 = 50, so the 60 ms one is late.
        packets = [lm.Packet("dl", i, 200, i * 20_000, True, None if d is None else i * 20_000 + d * 1000)
                   for i, d in enumerate((10, 10, 60, 50, None))]
        s = lm.stream_stats(packets, codec("G.711", 20), 40)
        self.assertEqual((s.offered, s.delivered, s.lost_fraction, s.late_fraction), (5, 4, 0.2, 0.2))
        self.assertEqual((s.delay_ms_max, s.mouth_to_ear_ms, s.one_way_ms_p95), (60, 75, 85))
        # Id = 0.024 * 75; Ie,eff = 95 * 40 / (40 + 25.1)
        self.assertAlmostEqual(s.r_factor, 93.2 - 1.8 - 95 * 40 / 65.1, places=6)

    def test_one_way_delay_includes_the_jitter_buffer(self):
        # Delays 10, 10, 12, 14 ms: everything is played 10 + 40 = 50 ms after it was sent, so one way is
        # 20 (packetisation) + 5 (gateway and LAN) + 50 = 75 ms, although no packet took over 14 ms to arrive.
        packets = [lm.Packet("dl", i, 200, i * 20_000, True, i * 20_000 + d * 1000)
                   for i, d in enumerate((10, 10, 12, 14))]
        s = lm.stream_stats(packets, codec("G.711", 20), 40)
        self.assertEqual((s.delay_ms_p95, s.mouth_to_ear_ms, s.one_way_ms_p95), (14, 75, 75))

    def test_rfc3550_jitter(self):
        # D = 16, J = 1; D = -16, J = 1 + 15 / 16
        self.assertAlmostEqual(lm.jitter([10, 26, 10]), 1.9375)
        self.assertEqual(lm.jitter([7]), 0.0)

    def test_percentile_is_nearest_rank(self):
        self.assertEqual(lm.percentile95(list(range(1, 21))), 19)
        self.assertEqual(lm.percentile95(list(range(100, 0, -1))), 95)
        self.assertEqual(lm.percentile95([4]), 4)


class Calls(unittest.TestCase):
    def test_current_tower_cannot_carry_g711(self):
        r = lm.run_call(codec("G.711", 20), lm.PRESETS["tower_d1"], 20, 1)
        self.assertIn(r.dl.offered, (999, 1000, 1001))
        # At most one packet per 12 frames, so at least 1 - 8.34 / 50 of the stream is lost.
        self.assertGreater(r.dl.lost_fraction, 0.8)
        for s in (r.dl, r.ul):               # R is a 0 to 100 scale, however far out of range the loss is
            self.assertTrue(0 <= s.r_factor <= 100, s.r_factor)
        self.assertFalse(lm.g1_pass(codec("G.711", 20), r))

    def test_g711_30ms_does_not_get_through_mtu_254(self):
        r = lm.run_call(codec("G.711", 30), lm.PRESETS["tower_d1"], 10, 1)
        self.assertEqual(r.ul.delivered, 0)      # 280 bytes from the phone are refused
        # Down, two fragments: the first takes at least 14 frames (k = 6), so when the second is asked for the
        # datagram is older than the gateway's 100 ms and is discarded. The 20 ms packet is not cut and gets through.
        self.assertEqual(r.dl.delivered, 0)
        self.assertGreater(lm.run_call(codec("G.711", 20), lm.PRESETS["tower_d1"], 10, 1).dl.delivered, 0)

    def test_enough_capacity_gives_a_good_call(self):
        c = codec("G.711", 20)
        r = lm.run_call(c, lm.PRESETS["rewrite_1384"], 20, 1)
        for s in (r.dl, r.ul):
            self.assertEqual((s.lost_fraction, s.late_fraction), (0.0, 0.0))
            self.assertLess(s.delay_ms_max, 60)
            self.assertGreater(s.r_factor, 85)
            self.assertEqual(s.one_way_ms_p95, s.mouth_to_ear_ms)    # no packet is later than the playout point
        self.assertTrue(lm.g1_pass(c, r))

    def test_g1_needs_a_relayable_codec_and_both_directions(self):
        good = lm.run_call(codec("G.711", 20), lm.PRESETS["rewrite_1384"], 10, 1)
        self.assertFalse(lm.g1_pass(codec("G.729", 20), good))       # pocket-dial does not relay it
        self.assertFalse(lm.g1_pass(codec("G.722", 20), good))       # no score
        for field, value in (("r_factor", 69.9), ("one_way_ms_p95", 400.1), ("one_way_ms_p95", None)):
            for side in ("dl", "ul"):
                worse = dataclasses.replace(good, **{side: dataclasses.replace(getattr(good, side), **{field: value})})
                self.assertFalse(lm.g1_pass(codec("G.711", 20), worse), (side, field, value))

    def test_g722_has_transport_figures_and_no_score(self):
        r = lm.run_call(codec("G.722", 20), lm.PRESETS["rewrite_1384"], 5, 1)
        self.assertEqual((r.dl.r_factor, r.dl.mos), (None, None))
        self.assertGreater(r.dl.delivered, 200)

    def test_same_arguments_same_result(self):
        config = preset("tower_d1", dl_loss=0.01, ul_loss=0.01)
        c = codec("AMR 12.2", 60)
        self.assertEqual(lm.run_call(c, config, 20, 5), lm.run_call(c, config, 20, 5))
        self.assertNotEqual(lm.run_call(c, config, 20, 5), lm.run_call(c, config, 20, 6))


class CommandLine(unittest.TestCase):
    def run_main(self, *args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(lm.main(list(args)), 0)
        return out.getvalue()

    def test_json(self):
        doc = json.loads(self.run_main("--json", "--seconds", "3", "--seed", "4"))
        self.assertEqual((doc["seed"], doc["seconds"], doc["block_loss"]), (4, 3, 0.01))
        self.assertEqual(len(doc["results"]), len(lm.CODECS) * len(lm.PRESETS))
        self.assertIn("not bounds", " ".join(doc["notes"]))
        self.assertEqual(set(doc["g1"]["passing"]), set(lm.PRESETS))
        notes = " ".join(doc["notes"])
        # What stands against the presets that pass, from upstream: a control region takes 2.4 to 3.3 ms
        # (enb_stream.h:65) and the heap has about 500 bytes to spare (enb_m4.c:700).
        for words in ("2.4 to 3.3 ms", "500 bytes", "second 8.6 KB", "rewrite_2f", "tower_d0 is an optimistic bound"):
            self.assertIn(words, notes)
        # The third thing that stands against them: a block and a granted capture in one frame.
        for words in ("same frame", "enb_m4.c:286-290", "enb_m4.c:424-425", "enb_stream.c:568-575"):
            self.assertIn(words, notes)
        self.assertEqual(set(doc["g1"]["passing_unshared"]), {"rewrite_2f", "rewrite_1384"})

    def test_table(self):
        text = self.run_main("--seconds", "3")
        for word in (*lm.PRESETS, "G1", "not bounds", "G.711 20"):
            self.assertIn(word, text)


class Documents(unittest.TestCase):
    def test_voice_note_states_the_downlink_ceiling(self):
        # At most one new 46-byte block every second 10 ms frame (upstream enb_m4.c:170 and :291):
        # 46 * 8 bit / 20 ms = 18.4 kbit/s, 50 blocks a second, and G.711 at 20 ms needs 250.
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "docs", "research", "voice-options.md")
        with open(path, encoding="utf-8") as handle:
            text = handle.read()
        for right in ("18.4 kbit/s", "50 blocks/s", "about 5"):
            self.assertIn(right, text)
        for wrong in ("37 kbit/s", "36.8 kbit/s", "at most one per frame", "at most 100", "about 2.5"):
            self.assertNotIn(wrong, text)

    def read(self, *parts):
        with open(os.path.join(ROOT, "docs", *parts), encoding="utf-8") as handle:
            return handle.read()

    def test_voice_note_gives_both_routes_to_signalling(self):
        # ARCHITECTURE 4.3: larger packets in the tower, or a 254-byte link MTU and the phone fragmenting.
        text = self.read("research", "voice-options.md")
        for wrong in ("Without this there is no SIP", "The gateway cannot fix this"):
            self.assertNotIn(wrong, text)
        for right in ("link MTU", "ARCHITECTURE 4.3"):
            self.assertIn(right, text)

    def test_results_scores_are_what_the_model_gives(self):
        """The hypothetical-tower table states the range of R over seeds 1 to 12 at 1 % loss."""
        table = self.read("RESULTS.md").split("| Hypothetical tower (", 1)[1].split("\n\n", 1)[0]
        rows = re.findall(r"^\| `(rewrite_\w+)`[^|]*\| (\d+) \| ([\d-]+) \| ([\d-]+) \|", table, re.MULTILINE)
        self.assertEqual(len(rows), 5)
        for name, ptime, down, up in rows:
            config = preset(name, dl_loss=0.01, ul_loss=0.01)
            calls = [lm.run_call(codec("G.711", int(ptime)), config, 60, seed) for seed in range(1, 13)]
            for published, side in ((down, "dl"), (up, "ul")):
                scores = [getattr(call, side).r_factor for call in calls]
                low, high = f"{min(scores):.0f}", f"{max(scores):.0f}"
                self.assertEqual(published, low if low == high else f"{low}-{high}", (name, ptime, side))


if __name__ == "__main__":
    unittest.main()
