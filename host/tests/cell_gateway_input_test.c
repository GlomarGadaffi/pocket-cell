/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* cg_input steps 1 to 5: structure, header checksum, addresses, transport. Each rejected packet sits next to a
 * valid twin that is forwarded, so that "nothing came out" is never the only evidence. */

#include "cell_gateway_testkit.h"

static uint8_t p[6000];

static size_t good_udp(void)
{
    return tk_udp(p, TK_PHONE, TK_PBX, 4000, 5060, 12);
}

static void expect_drop(cg_side_t side, size_t n, cg_verdict_t expected, int line)
{
    cg_verdict_t v = tk_in(side, p, n, 0);
    if (v != expected) {
        printf("case at line %d: verdict %d, expected %d\n", line, (int)v, (int)expected);
    }
    CHECK_EQ(v, expected);
    tk_nothing_queued(0);
}

#define DROP(side, n, v) expect_drop((side), (n), (v), __LINE__)

static void forwarded_byte_exact(void)
{
    uint8_t expect[64];
    size_t n;
    tk_start_default();
    n = good_udp();
    CHECK_EQ(tk_in(CG_SIDE_PHONE, p, n, 0), CG_V_FORWARDED);
    CHECK_EQ(tk_take(CG_SIDE_PHONE, 0), 0);
    CHECK_EQ(tk_take(CG_SIDE_LAN, 0), n);
    /* route mode: only TTL and the header checksum change */
    memcpy(expect, p, n);
    expect[8] = 63;
    tk_fix_ip(expect);
    CHECK(memcmp(tk_out, expect, n) == 0);
    CHECK(tk_good(tk_out, n));
    /* and the input was not modified */
    CHECK_EQ(p[8], 64);
}

static void structure(void)
{
    size_t n;
    tk_start_default();
    n = good_udp();
    DROP(CG_SIDE_PHONE, 0, CG_V_DROP_MALFORMED);
    DROP(CG_SIDE_PHONE, 19, CG_V_DROP_MALFORMED);
    p[0] = 0x65;
    DROP(CG_SIDE_PHONE, n, CG_V_DROP_UNSUPPORTED);
    p[0] = 0x55;
    DROP(CG_SIDE_PHONE, n, CG_V_DROP_MALFORMED);
    p[0] = 0x46;
    tk_fix_ip(p);
    DROP(CG_SIDE_PHONE, n, CG_V_DROP_UNSUPPORTED);
    p[0] = 0x44;
    DROP(CG_SIDE_PHONE, n, CG_V_DROP_MALFORMED);
    n = good_udp();
    tk_w16(p + 2, 19);
    tk_fix_ip(p);
    DROP(CG_SIDE_PHONE, n, CG_V_DROP_MALFORMED);
    n = good_udp();
    DROP(CG_SIDE_PHONE, n - 1u, CG_V_DROP_MALFORMED);
    n = good_udp();
    p[6] |= 0x80u;
    tk_fix_ip(p);
    DROP(CG_SIDE_PHONE, n, CG_V_DROP_MALFORMED);

    /* link padding after the total length is ignored and not forwarded */
    n = good_udp();
    memset(p + n, 0xee, 6);
    CHECK_EQ(tk_in(CG_SIDE_PHONE, p, n + 6u, 0), CG_V_FORWARDED);
    CHECK_EQ(tk_take(CG_SIDE_LAN, 0), n);
    CHECK(tk_good(tk_out, n));

    /* 4096 is accepted, 4097 is not */
    n = tk_udp(p, TK_PHONE, TK_PBX, 4000, 5060, CG_MAX_DATAGRAM - 28u);
    CHECK_EQ(n, CG_MAX_DATAGRAM);
    CHECK_EQ(tk_in(CG_SIDE_PHONE, p, n, 0), CG_V_FORWARDED);
    CHECK(tk_take(CG_SIDE_LAN, 0) != 0u);
    tk_start_default();
    n = tk_udp(p, TK_PHONE, TK_PBX, 4000, 5060, CG_MAX_DATAGRAM - 27u);
    DROP(CG_SIDE_PHONE, n, CG_V_DROP_TOO_BIG);
}

static void header_checksum(void)
{
    size_t n;
    tk_start_default();
    n = good_udp();
    p[10] ^= 0x01u;
    DROP(CG_SIDE_PHONE, n, CG_V_DROP_CHECKSUM);
    n = good_udp();
    p[8] = 63; /* header changed, checksum not */
    DROP(CG_SIDE_PHONE, n, CG_V_DROP_CHECKSUM);
}

static void addresses(void)
{
    static const uint32_t bad[] = {0u, CG_IPV4(0, 1, 1, 1), CG_IPV4(127, 0, 0, 1), CG_IPV4(224, 0, 0, 1),
                                   CG_IPV4(240, 0, 0, 1), 0xffffffffu};
    size_t i;
    size_t n;
    cg_config_t c;
    tk_config(&c);
    c.rules[0].prefix_length = 0; /* so that only the address check can stop these */
    tk_start(&c);
    for (i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        n = tk_udp(p, TK_PHONE, bad[i], 4000, 5060, 4);
        DROP(CG_SIDE_PHONE, n, CG_V_DROP_ADDRESS);
        n = tk_udp(p, bad[i], TK_PHONE, 5060, 4000, 4);
        DROP(CG_SIDE_LAN, n, CG_V_DROP_ADDRESS);
    }
    n = tk_udp(p, CG_IPV4(10, 45, 0, 3), TK_PBX, 4000, 5060, 4);
    DROP(CG_SIDE_PHONE, n, CG_V_DROP_ADDRESS);
    n = tk_udp(p, TK_PHONE, TK_PHONE, 4000, 5060, 4);
    DROP(CG_SIDE_PHONE, n, CG_V_DROP_ADDRESS);
    n = tk_udp(p, TK_PHONE, TK_GWL, 4000, 5060, 4);
    DROP(CG_SIDE_PHONE, n, CG_V_DROP_ADDRESS);
    n = tk_udp(p, TK_PHONE, TK_PHONE, 5060, 4000, 4);
    DROP(CG_SIDE_LAN, n, CG_V_DROP_ADDRESS);
    n = tk_udp(p, TK_GWP, TK_PHONE, 5060, 4000, 4);
    DROP(CG_SIDE_LAN, n, CG_V_DROP_ADDRESS);
    n = tk_udp(p, TK_GWL, TK_PHONE, 5060, 4000, 4);
    DROP(CG_SIDE_LAN, n, CG_V_DROP_ADDRESS);
    n = tk_udp(p, TK_PBX, TK_GWP, 5060, 4000, 4);
    DROP(CG_SIDE_LAN, n, CG_V_DROP_ADDRESS);
    n = tk_udp(p, TK_PBX, TK_PEER, 5060, 4000, 4);
    DROP(CG_SIDE_LAN, n, CG_V_DROP_ADDRESS);
    n = tk_udp(p, TK_PBX, TK_PHONE, 5060, 4000, 4);
    CHECK_EQ(tk_in(CG_SIDE_LAN, p, n, 0), CG_V_FORWARDED);

    /* NAT mode: the LAN may only address the gateway */
    tk_config(&c);
    c.mode = CG_MODE_NAT;
    tk_start(&c);
    n = tk_udp(p, TK_PBX, TK_PHONE, 5060, 4000, 4);
    DROP(CG_SIDE_LAN, n, CG_V_DROP_ADDRESS);
}

static void transport_udp(void)
{
    size_t n;
    tk_start_default();
    n = good_udp();
    p[30] ^= 0x10u;
    DROP(CG_SIDE_PHONE, n, CG_V_DROP_CHECKSUM);
    n = good_udp();
    tk_w16(p + 24, 8u + 11u);
    tk_fix_l4(p);
    DROP(CG_SIDE_PHONE, n, CG_V_DROP_MALFORMED);
    n = good_udp();
    tk_w16(p + 24, 8u + 13u);
    DROP(CG_SIDE_PHONE, n, CG_V_DROP_MALFORMED);
    n = tk_ip(p, CG_PROTO_UDP, TK_PHONE, TK_PBX, 7);
    DROP(CG_SIDE_PHONE, n, CG_V_DROP_MALFORMED);

    /* a checksum of 0 means none; it stays 0 */
    n = good_udp();
    tk_w16(p + 26, 0);
    p[30] ^= 0x10u;
    CHECK_EQ(tk_in(CG_SIDE_PHONE, p, n, 0), CG_V_FORWARDED);
    CHECK_EQ(tk_take(CG_SIDE_LAN, 0), n);
    CHECK_EQ(tk_r16(tk_out + 26), 0);
}

static void transport_icmp(void)
{
    size_t n;
    tk_start_default();
    n = tk_echo(p, TK_PHONE, TK_PBX, 8, 1, 1, 16);
    p[30] ^= 1u;
    DROP(CG_SIDE_PHONE, n, CG_V_DROP_CHECKSUM);
    n = tk_ip(p, CG_PROTO_ICMP, TK_PHONE, TK_PBX, 7);
    DROP(CG_SIDE_PHONE, n, CG_V_DROP_MALFORMED);
    n = tk_echo(p, TK_PHONE, TK_PBX, 8, 1, 1, 16);
    CHECK_EQ(tk_in(CG_SIDE_PHONE, p, n, 0), CG_V_FORWARDED);
}

static void transport_tcp(void)
{
    static const uint8_t mss[4] = {2, 4, 0x05, 0xb4};
    static const uint8_t len0[4] = {8, 0, 1, 1};
    static const uint8_t len1[4] = {8, 1, 1, 1};
    static const uint8_t past[4] = {8, 5, 1, 1};
    static const uint8_t cut[4] = {1, 1, 1, 8};
    static const uint8_t short_mss[4] = {2, 3, 1, 1};
    static const uint8_t eol[4] = {0, 9, 9, 9};
    size_t n;
    cg_config_t c;
    tk_config(&c);
    c.errors_per_second = 0;
    tk_start(&c);

#define SYN_WITH(o) tk_tcp(p, TK_PHONE, TK_PBX, 4000, 5060, 1, 0, TK_SYN, (o), 4, 0)
    n = SYN_WITH(mss);
    p[32] = 0x40;
    tk_fix_l4(p);
    DROP(CG_SIDE_PHONE, n, CG_V_DROP_MALFORMED);
    n = SYN_WITH(mss);
    p[32] = 0x70;
    tk_fix_l4(p);
    DROP(CG_SIDE_PHONE, n, CG_V_DROP_MALFORMED);
    n = SYN_WITH(mss);
    p[37] ^= 1u;
    DROP(CG_SIDE_PHONE, n, CG_V_DROP_CHECKSUM);
    n = tk_ip(p, CG_PROTO_TCP, TK_PHONE, TK_PBX, 19);
    DROP(CG_SIDE_PHONE, n, CG_V_DROP_MALFORMED);
    n = SYN_WITH(len0);
    DROP(CG_SIDE_PHONE, n, CG_V_DROP_MALFORMED);
    n = SYN_WITH(len1);
    DROP(CG_SIDE_PHONE, n, CG_V_DROP_MALFORMED);
    n = SYN_WITH(past);
    DROP(CG_SIDE_PHONE, n, CG_V_DROP_MALFORMED);
    n = SYN_WITH(cut);
    DROP(CG_SIDE_PHONE, n, CG_V_DROP_MALFORMED);
    n = SYN_WITH(short_mss);
    DROP(CG_SIDE_PHONE, n, CG_V_DROP_MALFORMED);
    n = SYN_WITH(eol);
    CHECK_EQ(tk_in(CG_SIDE_PHONE, p, n, 0), CG_V_FORWARDED);
    CHECK_EQ(tk_take(CG_SIDE_LAN, 0), n);
    CHECK(tk_good(tk_out, n));
}

static void other_protocols(void)
{
    size_t n;
    tk_start_default();
    n = tk_ip(p, 47, TK_PHONE, TK_PBX, 16);
    DROP(CG_SIDE_PHONE, n, CG_V_DROP_UNSUPPORTED);
    n = tk_ip(p, 2, TK_PHONE, TK_GWP, 8);
    DROP(CG_SIDE_PHONE, n, CG_V_DROP_UNSUPPORTED);
}

int main(void)
{
    forwarded_byte_exact();
    structure();
    header_checksum();
    addresses();
    transport_udp();
    transport_icmp();
    transport_tcp();
    other_protocols();
    return tk_report();
}
