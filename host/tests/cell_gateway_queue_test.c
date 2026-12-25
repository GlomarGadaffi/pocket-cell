/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Reassembly, output fragmentation, MTU handling, queues and priority. */

#include "cell_gateway_testkit.h"

static uint8_t whole[5000];
static uint8_t frag[5000];

static cg_verdict_t send_frag(cg_side_t side, size_t offset, size_t n, int more, uint32_t now)
{
    size_t len = tk_frag(frag, whole, offset, n, more);
    return tk_in(side, frag, len, now);
}

/* A 600-byte datagram from the phone: 580 bytes of IP payload. */
static size_t make_whole(void)
{
    return tk_udp(whole, TK_PHONE, TK_PBX, 4000, 5060, 572);
}

static void expect_whole_on_lan(size_t n, uint32_t now)
{
    CHECK_EQ(tk_take(CG_SIDE_LAN, now), n);
    CHECK(tk_good(tk_out, n));
    CHECK_EQ(tk_out[8], 63);
    CHECK_EQ(tk_r16(tk_out + 6), 0);
    CHECK_EQ(tk_r16(tk_out + 4), tk_r16(whole + 4));
    CHECK(memcmp(tk_out + 20, whole + 20, n - 20u) == 0);
}

static void reassembly(void)
{
    size_t n;
    tk_start_default();
    n = make_whole();
    CHECK_EQ(send_frag(CG_SIDE_PHONE, 0, 232, 1, 0), CG_V_FRAGMENT_HELD);
    CHECK_EQ(send_frag(CG_SIDE_PHONE, 232, 232, 1, 0), CG_V_FRAGMENT_HELD);
    CHECK_EQ(send_frag(CG_SIDE_PHONE, 464, 116, 0, 0), CG_V_FORWARDED);
    expect_whole_on_lan(n, 0);

    /* reversed, with an exact duplicate */
    n = make_whole();
    CHECK_EQ(send_frag(CG_SIDE_PHONE, 464, 116, 0, 0), CG_V_FRAGMENT_HELD);
    CHECK_EQ(send_frag(CG_SIDE_PHONE, 232, 232, 1, 0), CG_V_FRAGMENT_HELD);
    CHECK_EQ(send_frag(CG_SIDE_PHONE, 232, 232, 1, 0), CG_V_FRAGMENT_HELD);
    CHECK_EQ(send_frag(CG_SIDE_PHONE, 464, 116, 0, 0), CG_V_FRAGMENT_HELD);
    CHECK_EQ(send_frag(CG_SIDE_PHONE, 0, 232, 1, 0), CG_V_FORWARDED);
    expect_whole_on_lan(n, 0);
    tk_nothing_queued(0);

    /* bad checksum of the whole datagram is found on completion */
    n = make_whole();
    whole[100] ^= 1u;
    CHECK_EQ(send_frag(CG_SIDE_PHONE, 0, 232, 1, 0), CG_V_FRAGMENT_HELD);
    CHECK_EQ(send_frag(CG_SIDE_PHONE, 232, 348, 0, 0), CG_V_DROP_CHECKSUM);
    tk_nothing_queued(0);
}

/* Each bad fragment discards the datagram: the remainder then never completes it. */
static void overlaps(void)
{
#define FIRST()                                                         \
    do {                                                                \
        tk_start_default();                                             \
        (void)make_whole();                                             \
        CHECK_EQ(send_frag(CG_SIDE_PHONE, 0, 232, 1, 0), CG_V_FRAGMENT_HELD); \
    } while (0)
#define GONE()                                                                      \
    do {                                                                            \
        CHECK_EQ(send_frag(CG_SIDE_PHONE, 232, 348, 0, 0), CG_V_FRAGMENT_HELD);     \
        tk_nothing_queued(0);                                                       \
    } while (0)
    FIRST(); /* partial overlap */
    CHECK_EQ(send_frag(CG_SIDE_PHONE, 224, 232, 1, 0), CG_V_DROP_FRAGMENT);
    GONE();
    FIRST(); /* inside an earlier fragment */
    CHECK_EQ(send_frag(CG_SIDE_PHONE, 8, 16, 1, 0), CG_V_DROP_FRAGMENT);
    GONE();
    FIRST(); /* covering an earlier one */
    CHECK_EQ(send_frag(CG_SIDE_PHONE, 0, 240, 1, 0), CG_V_DROP_FRAGMENT);
    GONE();
    FIRST(); /* same range, different bytes */
    whole[50] ^= 1u;
    CHECK_EQ(send_frag(CG_SIDE_PHONE, 0, 232, 1, 0), CG_V_DROP_FRAGMENT);
    GONE();
    FIRST(); /* two final fragments with different ends */
    CHECK_EQ(send_frag(CG_SIDE_PHONE, 464, 116, 0, 0), CG_V_FRAGMENT_HELD);
    CHECK_EQ(send_frag(CG_SIDE_PHONE, 464, 100, 0, 0), CG_V_DROP_FRAGMENT);
    FIRST(); /* data past the end */
    CHECK_EQ(send_frag(CG_SIDE_PHONE, 464, 116, 0, 0), CG_V_FRAGMENT_HELD);
    CHECK_EQ(send_frag(CG_SIDE_PHONE, 576, 16, 1, 0), CG_V_DROP_FRAGMENT);
    FIRST(); /* an end before data already held */
    CHECK_EQ(send_frag(CG_SIDE_PHONE, 400, 80, 1, 0), CG_V_FRAGMENT_HELD);
    CHECK_EQ(send_frag(CG_SIDE_PHONE, 240, 100, 0, 0), CG_V_DROP_FRAGMENT);
    FIRST(); /* non-final length not a multiple of 8, or empty */
    CHECK_EQ(send_frag(CG_SIDE_PHONE, 232, 100, 1, 0), CG_V_DROP_MALFORMED);
    CHECK_EQ(send_frag(CG_SIDE_PHONE, 232, 0, 1, 0), CG_V_DROP_MALFORMED);
    CHECK_EQ(send_frag(CG_SIDE_PHONE, 232, 0, 0, 0), CG_V_DROP_MALFORMED);
}

/* A LAN host that no rule names must not be able to hold the two LAN-side slots and so block the PBX's fragmented
 * datagrams (step 4). */
static void stranger_takes_no_slot(void)
{
    uint16_t i;
    tk_start_default();
    for (i = 0; i < CG_REASSEMBLY_PER_SIDE; i++) {
        (void)tk_udp(whole, TK_ROGUE, TK_PHONE, 5060, 4000, 572);
        CHECK_EQ(send_frag(CG_SIDE_LAN, 0, 232, 1, 0), CG_V_DROP_POLICY);
    }
    /* the permitted peer still has every slot */
    for (i = 0; i < CG_REASSEMBLY_PER_SIDE; i++) {
        (void)tk_udp(whole, TK_PBX, TK_PHONE, 5060, 4000, 572);
        CHECK_EQ(send_frag(CG_SIDE_LAN, 0, 232, 1, 0), CG_V_FRAGMENT_HELD);
    }
    /* a permitted address, but a protocol its rules do not name (the peer at .11 has UDP only) */
    tk_start_default();
    (void)tk_udp(whole, TK_PEER, TK_PHONE, 4000, 4000, 572);
    whole[9] = CG_PROTO_TCP;
    tk_fix_ip(whole);
    CHECK_EQ(send_frag(CG_SIDE_LAN, 0, 232, 1, 0), CG_V_DROP_POLICY);
}

static void reassembly_limits(void)
{
    size_t n;
    uint32_t t = 0xfffffff0u;
    cg_config_t c;

    /* CG_MAX_DATAGRAM exactly, and one byte more */
    tk_start_default();
    n = tk_udp(whole, TK_PHONE, TK_PBX, 4000, 5060, CG_MAX_DATAGRAM - 28u);
    CHECK_EQ(send_frag(CG_SIDE_PHONE, 0, 2048, 1, 0), CG_V_FRAGMENT_HELD);
    CHECK_EQ(send_frag(CG_SIDE_PHONE, 2048, 2028, 0, 0), CG_V_FORWARDED);
    CHECK_EQ(tk_take(CG_SIDE_LAN, 0), 1500);
    (void)n;
    tk_start_default();
    (void)tk_udp(whole, TK_PHONE, TK_PBX, 4000, 5060, CG_MAX_DATAGRAM - 27u);
    CHECK_EQ(send_frag(CG_SIDE_PHONE, 0, 2048, 1, 0), CG_V_FRAGMENT_HELD);
    CHECK_EQ(send_frag(CG_SIDE_PHONE, 2048, 2029, 0, 0), CG_V_DROP_TOO_BIG);
    /* and that released the slot: two more datagrams fit */
    (void)make_whole();
    CHECK_EQ(send_frag(CG_SIDE_PHONE, 0, 232, 1, 0), CG_V_FRAGMENT_HELD);
    (void)make_whole();
    CHECK_EQ(send_frag(CG_SIDE_PHONE, 0, 232, 1, 0), CG_V_FRAGMENT_HELD);
    (void)make_whole();
    CHECK_EQ(send_frag(CG_SIDE_PHONE, 0, 232, 1, 0), CG_V_DROP_TABLE_FULL);
    /* the other side has its own slots */
    (void)tk_udp(whole, TK_PBX, TK_PHONE, 5060, 4000, 572);
    CHECK_EQ(send_frag(CG_SIDE_LAN, 0, 232, 1, 0), CG_V_FRAGMENT_HELD);

    /* timeout: complete at the limit, too late 1 ms after, without cg_tick and across the wrap */
    tk_config(&c);
    tk_start(&c);
    n = make_whole();
    CHECK_EQ(send_frag(CG_SIDE_PHONE, 0, 232, 1, t), CG_V_FRAGMENT_HELD);
    CHECK_EQ(send_frag(CG_SIDE_PHONE, 232, 348, 0, t + 15000u), CG_V_FORWARDED);
    expect_whole_on_lan(n, t + 15000u);
    n = make_whole();
    CHECK_EQ(send_frag(CG_SIDE_PHONE, 0, 232, 1, t), CG_V_FRAGMENT_HELD);
    CHECK_EQ(send_frag(CG_SIDE_PHONE, 232, 348, 0, t + 15001u), CG_V_FRAGMENT_HELD);
    tk_nothing_queued(t + 15001u);

    /* cg_tick frees both slots */
    tk_start(&c);
    (void)make_whole();
    CHECK_EQ(send_frag(CG_SIDE_PHONE, 0, 232, 1, 0), CG_V_FRAGMENT_HELD);
    (void)make_whole();
    CHECK_EQ(send_frag(CG_SIDE_PHONE, 0, 232, 1, 0), CG_V_FRAGMENT_HELD);
    CHECK_EQ(cg_tick(tk_gw, 16000), CG_OK);
    (void)make_whole();
    CHECK_EQ(send_frag(CG_SIDE_PHONE, 0, 232, 1, 16000), CG_V_FRAGMENT_HELD);
}

/* A fragment of the 600-byte datagram with IP identification `id`: index 0 is the first, 1 the final one. */
static cg_verdict_t send_half(cg_side_t side, uint16_t id, int index, uint32_t now)
{
    if (side == CG_SIDE_PHONE) {
        (void)make_whole();
    } else {
        (void)tk_udp(whole, TK_PBX, TK_PHONE, 5060, 4000, 572);
    }
    tk_w16(whole + 4, id);
    tk_fix_ip(whole);
    return (index == 0) ? send_frag(side, 0, 232, 1, now) : send_frag(side, 232, 348, 0, now);
}

/* Lost fragments must not stop the phone's fragmented datagrams for reassembly_timeout_ms (step 4): on the phone side
 * a slot that has stored nothing for 1000 ms gives way to a new datagram. */
static void lost_fragments_do_not_stall_the_phone(void)
{
    static const uint32_t starts[] = {0u, 0xfffffc00u}; /* the second run crosses the clock wrap */
    size_t r;
    for (r = 0; r < 2u; r++) {
        uint32_t t = starts[r];

        /* two datagrams each lose their second half; 1 ms short of 1 s both slots are still theirs */
        tk_start_default();
        CHECK_EQ(send_half(CG_SIDE_PHONE, 1, 0, t), CG_V_FRAGMENT_HELD);
        CHECK_EQ(send_half(CG_SIDE_PHONE, 2, 0, t + 500u), CG_V_FRAGMENT_HELD);
        CHECK_EQ(send_half(CG_SIDE_PHONE, 3, 0, t + 999u), CG_V_DROP_TABLE_FULL);
        CHECK_EQ(send_half(CG_SIDE_PHONE, 3, 0, t + 1000u), CG_V_FRAGMENT_HELD);
        CHECK_EQ(tk_stats().reassembly_evicted, 1);
        /* the longest idle one (id 1) gave way, not id 2 */
        CHECK_EQ(send_half(CG_SIDE_PHONE, 2, 1, t + 1000u), CG_V_FORWARDED);
        CHECK_EQ(send_half(CG_SIDE_PHONE, 3, 1, t + 1000u), CG_V_FORWARDED);

        /* a datagram that is still arriving keeps its slot, however old it is */
        tk_start_default();
        CHECK_EQ(send_half(CG_SIDE_PHONE, 1, 0, t), CG_V_FRAGMENT_HELD);
        CHECK_EQ(send_half(CG_SIDE_PHONE, 2, 0, t + 100u), CG_V_FRAGMENT_HELD);
        (void)make_whole();
        tk_w16(whole + 4, 1);
        tk_fix_ip(whole);
        CHECK_EQ(send_frag(CG_SIDE_PHONE, 232, 232, 1, t + 900u), CG_V_FRAGMENT_HELD);
        CHECK_EQ(send_half(CG_SIDE_PHONE, 3, 0, t + 1100u), CG_V_FRAGMENT_HELD); /* takes id 2's slot */
        (void)make_whole();
        tk_w16(whole + 4, 1);
        tk_fix_ip(whole);
        CHECK_EQ(send_frag(CG_SIDE_PHONE, 464, 116, 0, t + 1100u), CG_V_FORWARDED);

        /* an exact duplicate is not progress */
        tk_start_default();
        CHECK_EQ(send_half(CG_SIDE_PHONE, 1, 0, t), CG_V_FRAGMENT_HELD);
        CHECK_EQ(send_half(CG_SIDE_PHONE, 2, 0, t), CG_V_FRAGMENT_HELD);
        CHECK_EQ(send_half(CG_SIDE_PHONE, 1, 0, t + 900u), CG_V_FRAGMENT_HELD);
        CHECK_EQ(send_half(CG_SIDE_PHONE, 2, 0, t + 900u), CG_V_FRAGMENT_HELD);
        CHECK_EQ(send_half(CG_SIDE_PHONE, 3, 0, t + 1000u), CG_V_FRAGMENT_HELD);

        /* the LAN side keeps both slots until reassembly_timeout_ms */
        tk_start_default();
        CHECK_EQ(send_half(CG_SIDE_LAN, 1, 0, t), CG_V_FRAGMENT_HELD);
        CHECK_EQ(send_half(CG_SIDE_LAN, 2, 0, t), CG_V_FRAGMENT_HELD);
        CHECK_EQ(send_half(CG_SIDE_LAN, 3, 0, t + 15000u), CG_V_DROP_TABLE_FULL);
        CHECK_EQ(send_half(CG_SIDE_LAN, 3, 0, t + 15001u), CG_V_FRAGMENT_HELD);
        CHECK_EQ(tk_stats().reassembly_evicted, 0);
    }
}

/* Take every packet for the phone, rebuild the datagram from the fragments, compare. */
static void expect_fragments(const uint8_t *original, size_t n, size_t mtu, uint32_t now)
{
    static uint8_t got[5000];
    size_t expected_step = ((mtu - 20u) / 8u) * 8u;
    size_t done = 0;
    unsigned i;
    memset(got, 0, sizeof got);
    for (i = 0; i < 200u && done < n - 20u; i++) {
        size_t len = tk_take(CG_SIDE_PHONE, now);
        size_t remaining = n - 20u - done;
        int last = remaining <= mtu - 20u;
        CHECK_EQ(len, 20u + (last ? remaining : expected_step));
        if (len < 20u || len > mtu) {
            return;
        }
        CHECK(tk_fold(tk_add(0, tk_out, 20)) == 0u);
        CHECK_EQ(tk_r16(tk_out + 4), tk_r16(original + 4));
        CHECK_EQ(tk_r16(tk_out + 6), (last ? 0u : 0x2000u) | (done / 8u));
        memcpy(got + 20u + done, tk_out + 20, len - 20u);
        done += len - 20u;
    }
    CHECK_EQ(done, n - 20u);
    CHECK(memcmp(got + 20, original + 20, n - 20u) == 0);
    CHECK_EQ(tk_take(CG_SIDE_PHONE, now), 0);
}

static void output_fragmentation(void)
{
    size_t n;
    cg_config_t c;
    tk_config(&c);
    tk_start(&c);
    /* 1000 bytes at MTU 254: five packets, four of 232 payload bytes (ARCHITECTURE 4.3) */
    n = tk_udp(whole, TK_PBX, TK_PHONE, 5060, 4000, 972);
    CHECK_EQ(tk_in(CG_SIDE_LAN, whole, n, 0), CG_V_FORWARDED);
    expect_fragments(whole, n, 254, 0);
    /* exactly the MTU is not fragmented */
    n = tk_udp(whole, TK_PBX, TK_PHONE, 5060, 4000, 226);
    CHECK_EQ(n, 254);
    CHECK_EQ(tk_in(CG_SIDE_LAN, whole, n, 0), CG_V_FORWARDED);
    CHECK_EQ(tk_take(CG_SIDE_PHONE, 0), 254);
    CHECK_EQ(tk_r16(tk_out + 6), 0);
    /* the smallest MTU */
    c.phone_mtu = 68;
    tk_start(&c);
    n = tk_udp(whole, TK_PBX, TK_PHONE, 5060, 4000, 200);
    CHECK_EQ(tk_in(CG_SIDE_LAN, whole, n, 0), CG_V_FORWARDED);
    expect_fragments(whole, n, 68, 0);
    /* a generated reply is fragmented too, with an identification of its own */
    tk_config(&c);
    tk_start(&c);
    n = tk_echo(whole, TK_PHONE, TK_GWP, 8, 1, 1, 600);
    CHECK_EQ(tk_in(CG_SIDE_PHONE, whole, n, 0), CG_V_LOCAL_REPLY);
    CHECK_EQ(tk_take(CG_SIDE_PHONE, 0), 252);
    CHECK_EQ(tk_r16(tk_out + 6), 0x2000);
}

static void dont_fragment(void)
{
    size_t n;
    tk_start_default();
    n = tk_udp(whole, TK_PBX, TK_PHONE, 5060, 4000, 227);
    whole[6] = 0x40;
    tk_fix_ip(whole);
    CHECK_EQ(n, 255);
    CHECK_EQ(tk_in(CG_SIDE_LAN, whole, n, 0), CG_V_DROP_TOO_BIG);
    CHECK_EQ(tk_take(CG_SIDE_PHONE, 0), 0);
    CHECK_EQ(tk_take(CG_SIDE_LAN, 0), 56);
    CHECK(tk_good(tk_out, 56));
    CHECK_EQ(tk_r32(tk_out + 12), TK_GWL);
    CHECK_EQ(tk_r32(tk_out + 16), TK_PBX);
    CHECK_EQ(tk_out[20], 3);
    CHECK_EQ(tk_out[21], 4);
    CHECK_EQ(tk_r32(tk_out + 24), 254); /* RFC 1191: next-hop MTU */
    CHECK(memcmp(tk_out + 28, whole, 28) == 0);
    /* DF within the MTU passes and keeps DF */
    n = tk_udp(whole, TK_PBX, TK_PHONE, 5060, 4000, 226);
    whole[6] = 0x40;
    tk_fix_ip(whole);
    CHECK_EQ(tk_in(CG_SIDE_LAN, whole, n, 0), CG_V_FORWARDED);
    CHECK_EQ(tk_take(CG_SIDE_PHONE, 0), 254);
    CHECK_EQ(tk_r16(tk_out + 6), 0x4000);
}

static size_t voice(uint16_t seq, size_t n)
{
    size_t len = tk_udp(whole, TK_PBX, TK_PHONE, 10000, 4000, n);
    tk_w16(whole + 4, seq);
    tk_fix_ip(whole);
    return len;
}

static size_t sip(uint16_t seq, size_t n)
{
    size_t len = tk_udp(whole, TK_PBX, TK_PHONE, 5060, 5060, n);
    tk_w16(whole + 4, seq);
    tk_fix_ip(whole);
    return len;
}

static size_t other(uint16_t seq)
{
    size_t len = tk_echo(whole, TK_PBX, TK_PHONE, 8, 3, seq, 8);
    tk_w16(whole + 4, seq);
    tk_fix_ip(whole);
    return len;
}

static void expect_id(uint16_t id, uint32_t now)
{
    CHECK(tk_take(CG_SIDE_PHONE, now) != 0u);
    CHECK_EQ(tk_r16(tk_out + 4), id);
}

static void priority_and_depth(void)
{
    size_t n;
    unsigned i;
    tk_start_default();
    n = other(1);
    CHECK_EQ(tk_in(CG_SIDE_LAN, whole, n, 0), CG_V_FORWARDED);
    n = sip(2, 20);
    CHECK_EQ(tk_in(CG_SIDE_LAN, whole, n, 0), CG_V_FORWARDED);
    n = voice(3, 40);
    CHECK_EQ(tk_in(CG_SIDE_LAN, whole, n, 0), CG_V_FORWARDED);
    n = voice(4, 40);
    CHECK_EQ(tk_in(CG_SIDE_LAN, whole, n, 0), CG_V_FORWARDED);
    expect_id(3, 0);
    expect_id(4, 0);
    expect_id(2, 0);
    expect_id(1, 0);

    /* voice keeps the newest 8 */
    tk_start_default();
    for (i = 0; i < CG_VOICE_QUEUE_DEPTH + 3u; i++) {
        n = voice((uint16_t)(10u + i), 40);
        CHECK_EQ(tk_in(CG_SIDE_LAN, whole, n, 0), CG_V_FORWARDED);
    }
    CHECK_EQ(tk_oldest(CG_SIDE_PHONE), 3);
    for (i = 3; i < CG_VOICE_QUEUE_DEPTH + 3u; i++) {
        expect_id((uint16_t)(10u + i), 0);
    }
    CHECK_EQ(tk_take(CG_SIDE_PHONE, 0), 0);

    /* SIP and other keep the oldest 4 */
    tk_start_default();
    for (i = 0; i < CG_SIP_QUEUE_DEPTH; i++) {
        n = sip((uint16_t)(20u + i), 20);
        CHECK_EQ(tk_in(CG_SIDE_LAN, whole, n, 0), CG_V_FORWARDED);
        n = other((uint16_t)(30u + i));
        CHECK_EQ(tk_in(CG_SIDE_LAN, whole, n, 0), CG_V_FORWARDED);
    }
    n = sip(29, 20);
    CHECK_EQ(tk_in(CG_SIDE_LAN, whole, n, 0), CG_V_DROP_QUEUE_FULL);
    n = other(39);
    CHECK_EQ(tk_in(CG_SIDE_LAN, whole, n, 0), CG_V_DROP_QUEUE_FULL);
    for (i = 0; i < CG_SIP_QUEUE_DEPTH; i++) {
        expect_id((uint16_t)(20u + i), 0);
    }
    for (i = 0; i < CG_OTHER_QUEUE_DEPTH; i++) {
        expect_id((uint16_t)(30u + i), 0);
    }

    /* 640 bytes is still voice, 641 is not */
    tk_start_default();
    n = other(1);
    CHECK_EQ(tk_in(CG_SIDE_LAN, whole, n, 0), CG_V_FORWARDED);
    n = voice(2, CG_VOICE_MAX_BYTES - 27u);
    CHECK_EQ(tk_in(CG_SIDE_LAN, whole, n, 0), CG_V_FORWARDED);
    n = voice(3, CG_VOICE_MAX_BYTES - 28u);
    CHECK_EQ(tk_in(CG_SIDE_LAN, whole, n, 0), CG_V_FORWARDED);
    expect_id(3, 0);
    expect_id(3, 0);
    expect_id(3, 0);
    expect_id(1, 0);
    expect_id(2, 0);
}

static void stale_voice(void)
{
    static const uint32_t starts[] = {0u, 0xffffffc0u};
    size_t i;
    size_t n;
    for (i = 0; i < 2u; i++) {
        uint32_t t = starts[i];
        tk_start_default();
        n = voice(1, 40);
        CHECK_EQ(tk_in(CG_SIDE_LAN, whole, n, t), CG_V_FORWARDED);
        n = voice(2, 40);
        CHECK_EQ(tk_in(CG_SIDE_LAN, whole, n, t + 1u), CG_V_FORWARDED);
        expect_id(1, t + 100u);
        CHECK_EQ(tk_stale(CG_SIDE_PHONE), 0);
        CHECK_EQ(tk_take(CG_SIDE_PHONE, t + 102u), 0);
        CHECK_EQ(tk_stale(CG_SIDE_PHONE), 1);
    }
    /* a datagram half sent ages out too: its other fragments never follow */
    tk_start_default();
    n = voice(3, 400);
    CHECK_EQ(tk_in(CG_SIDE_LAN, whole, n, 0), CG_V_FORWARDED);
    CHECK_EQ(tk_take(CG_SIDE_PHONE, 0), 252);
    CHECK_EQ(tk_take(CG_SIDE_PHONE, 101), 0);
    CHECK_EQ(tk_stale(CG_SIDE_PHONE), 1);
    /* SIP does not age */
    tk_start_default();
    n = sip(5, 20);
    CHECK_EQ(tk_in(CG_SIDE_LAN, whole, n, 0), CG_V_FORWARDED);
    expect_id(5, 100000u);
}

/* Voice passes between two fragments of a SIP datagram; SIP datagrams do not interleave with each other. */
static void interleave(void)
{
    size_t n;
    tk_start_default();
    n = sip(50, 472); /* 500 bytes: 232, 232, 16 */
    CHECK_EQ(tk_in(CG_SIDE_LAN, whole, n, 0), CG_V_FORWARDED);
    n = sip(51, 20);
    CHECK_EQ(tk_in(CG_SIDE_LAN, whole, n, 0), CG_V_FORWARDED);
    CHECK_EQ(tk_take(CG_SIDE_PHONE, 0), 252);
    CHECK_EQ(tk_r16(tk_out + 4), 50);
    n = voice(52, 40);
    CHECK_EQ(tk_in(CG_SIDE_LAN, whole, n, 0), CG_V_FORWARDED);
    expect_id(52, 0);
    CHECK_EQ(tk_take(CG_SIDE_PHONE, 0), 252);
    CHECK_EQ(tk_r16(tk_out + 4), 50);
    CHECK_EQ(tk_r16(tk_out + 6), 0x2000u | 29u);
    CHECK_EQ(tk_take(CG_SIDE_PHONE, 0), 36);
    CHECK_EQ(tk_r16(tk_out + 4), 50);
    CHECK_EQ(tk_r16(tk_out + 6), 58);
    expect_id(51, 0);

    /* a voice datagram half sent and then pushed out: the next one starts from its beginning */
    tk_start_default();
    n = voice(60, 400);
    CHECK_EQ(tk_in(CG_SIDE_LAN, whole, n, 0), CG_V_FORWARDED);
    CHECK_EQ(tk_take(CG_SIDE_PHONE, 0), 252);
    {
        unsigned i;
        for (i = 1; i <= CG_VOICE_QUEUE_DEPTH; i++) {
            n = voice((uint16_t)(60u + i), 40);
            CHECK_EQ(tk_in(CG_SIDE_LAN, whole, n, 0), CG_V_FORWARDED);
        }
    }
    expect_id(61, 0);
    CHECK_EQ(tk_r16(tk_out + 6), 0);
    CHECK_EQ(tk_out_len, 68);
}

int main(void)
{
    reassembly();
    overlaps();
    reassembly_limits();
    stranger_takes_no_slot();
    lost_fragments_do_not_stall_the_phone();
    output_fragmentation();
    dont_fragment();
    priority_and_depth();
    stale_voice();
    interleave();
    return tk_report();
}
