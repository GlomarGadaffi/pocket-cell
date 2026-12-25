/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* cg_input steps 6 to 8: the gateway's own addresses, default deny, refusals, TTL, the error rate cap, DNS.
 * RST fields follow RFC 9293 section 3.10.7.1, ICMP errors RFC 792, DNS messages RFC 1035 and RFC 2308. */

#include "cell_gateway_testkit.h"

static uint8_t p[5000];

/* An ICMP error taken from `side` that quotes the header and 8 bytes of the packet in p. */
static void expect_icmp_error(cg_side_t side, uint32_t from, uint32_t to, uint8_t type, uint8_t code,
                              uint32_t rest)
{
    size_t n = tk_take(side, 0);
    CHECK_EQ(n, 20u + 8u + 28u);
    if (n != 56u) {
        return;
    }
    CHECK(tk_good(tk_out, n));
    CHECK_EQ(tk_out[8], 64);
    CHECK_EQ(tk_out[9], CG_PROTO_ICMP);
    CHECK_EQ(tk_r32(tk_out + 12), from);
    CHECK_EQ(tk_r32(tk_out + 16), to);
    CHECK_EQ(tk_out[20], type);
    CHECK_EQ(tk_out[21], code);
    CHECK_EQ(tk_r32(tk_out + 24), rest);
    CHECK(memcmp(tk_out + 28, p, 28) == 0);
}

static void gateway_ping(void)
{
    size_t n;
    tk_start_default();
    n = tk_echo(p, TK_PHONE, TK_GWP, 8, 0x1122, 7, 40);
    CHECK_EQ(tk_in(CG_SIDE_PHONE, p, n, 0), CG_V_LOCAL_REPLY);
    CHECK_EQ(tk_take(CG_SIDE_LAN, 0), 0);
    CHECK_EQ(tk_take(CG_SIDE_PHONE, 0), n);
    CHECK(tk_good(tk_out, n));
    CHECK_EQ(tk_r32(tk_out + 12), TK_GWP);
    CHECK_EQ(tk_r32(tk_out + 16), TK_PHONE);
    CHECK_EQ(tk_out[8], 64);
    CHECK_EQ(tk_out[20], 0);
    CHECK_EQ(tk_r32(tk_out + 24), 0x11220007u);
    CHECK(memcmp(tk_out + 28, p + 28, 40) == 0);

    /* an all zero echo is the corner where a patched checksum goes wrong */
    memset(p + 28, 0, 4);
    n = tk_icmp(p, TK_PHONE, TK_GWP, 8, 0, 0, p + 28, 4);
    CHECK_EQ(tk_in(CG_SIDE_PHONE, p, n, 0), CG_V_LOCAL_REPLY);
    CHECK_EQ(tk_take(CG_SIDE_PHONE, 0), n);
    CHECK(tk_good(tk_out, n));

    /* from the LAN: only a source that a rule permits for ICMP */
    n = tk_echo(p, TK_PBX, TK_GWL, 8, 5, 1, 8);
    CHECK_EQ(tk_in(CG_SIDE_LAN, p, n, 0), CG_V_LOCAL_REPLY);
    CHECK_EQ(tk_take(CG_SIDE_LAN, 0), n);
    CHECK_EQ(tk_r32(tk_out + 12), TK_GWL);
    CHECK_EQ(tk_r32(tk_out + 16), TK_PBX);
    n = tk_echo(p, TK_PEER, TK_GWL, 8, 5, 1, 8);
    CHECK_EQ(tk_in(CG_SIDE_LAN, p, n, 0), CG_V_DROP_POLICY);
    n = tk_udp(p, TK_PBX, TK_GWL, 5060, 5060, 8);
    CHECK_EQ(tk_in(CG_SIDE_LAN, p, n, 0), CG_V_DROP_POLICY);
    n = tk_tcp(p, TK_PBX, TK_GWL, 5060, 22, 1, 0, TK_SYN, NULL, 0, 0);
    CHECK_EQ(tk_in(CG_SIDE_LAN, p, n, 0), CG_V_DROP_POLICY);
    tk_nothing_queued(0);
}

static void gateway_refusals(void)
{
    size_t n;
    tk_start_default();
    /* SYN without ACK: seq 0, ack = SEG.SEQ + SEG.LEN, which counts the SYN */
    n = tk_tcp(p, TK_PHONE, TK_GWP, 4000, 80, 1000, 0, TK_SYN, NULL, 0, 0);
    CHECK_EQ(tk_in(CG_SIDE_PHONE, p, n, 0), CG_V_REFUSED);
    CHECK_EQ(tk_take(CG_SIDE_PHONE, 0), 40);
    CHECK(tk_good(tk_out, 40));
    CHECK_EQ(tk_r32(tk_out + 12), TK_GWP);
    CHECK_EQ(tk_r32(tk_out + 16), TK_PHONE);
    CHECK_EQ(tk_r16(tk_out + 20), 80);
    CHECK_EQ(tk_r16(tk_out + 22), 4000);
    CHECK_EQ(tk_r32(tk_out + 24), 0);
    CHECK_EQ(tk_r32(tk_out + 28), 1001);
    CHECK_EQ(tk_out[33], TK_RST | TK_ACK);

    /* data and FIN without ACK: both counted */
    n = tk_tcp(p, TK_PHONE, TK_GWP, 4000, 80, 0xfffffffeu, 0, TK_FIN, NULL, 0, 5);
    CHECK_EQ(tk_in(CG_SIDE_PHONE, p, n, 0), CG_V_REFUSED);
    CHECK_EQ(tk_take(CG_SIDE_PHONE, 0), 40);
    CHECK_EQ(tk_r32(tk_out + 28), 4);

    /* with ACK: seq = SEG.ACK, RST alone */
    n = tk_tcp(p, TK_PHONE, TK_GWP, 4000, 80, 7, 0x12345678u, TK_ACK, NULL, 0, 3);
    CHECK_EQ(tk_in(CG_SIDE_PHONE, p, n, 0), CG_V_REFUSED);
    CHECK_EQ(tk_take(CG_SIDE_PHONE, 0), 40);
    CHECK_EQ(tk_r32(tk_out + 24), 0x12345678u);
    CHECK_EQ(tk_out[33], TK_RST);

    /* never a RST for a RST */
    n = tk_tcp(p, TK_PHONE, TK_GWP, 4000, 80, 7, 0, TK_RST, NULL, 0, 0);
    CHECK_EQ(tk_in(CG_SIDE_PHONE, p, n, 0), CG_V_DROP_POLICY);
    tk_nothing_queued(0);

    n = tk_udp(p, TK_PHONE, TK_GWP, 4000, 123, 20);
    CHECK_EQ(tk_in(CG_SIDE_PHONE, p, n, 0), CG_V_REFUSED);
    expect_icmp_error(CG_SIDE_PHONE, TK_GWP, TK_PHONE, 3, 3, 0);

    n = tk_icmp(p, TK_PHONE, TK_GWP, 13, 0, 0, NULL, 12);
    CHECK_EQ(tk_in(CG_SIDE_PHONE, p, n, 0), CG_V_DROP_POLICY);
    n = tk_echo(p, TK_PHONE, TK_GWP, 0, 1, 1, 4);
    CHECK_EQ(tk_in(CG_SIDE_PHONE, p, n, 0), CG_V_DROP_POLICY);
    tk_nothing_queued(0);
}

static void default_deny(void)
{
    cg_config_t c;
    size_t n;
    CHECK_EQ(cg_config_default(&c), CG_OK);
    c.gw_lan_ip = TK_GWL;
    tk_start(&c);
    n = tk_udp(p, TK_PHONE, TK_PBX, 4000, 5060, 4);
    CHECK_EQ(tk_in(CG_SIDE_PHONE, p, n, 0), CG_V_REFUSED);
    expect_icmp_error(CG_SIDE_PHONE, TK_GWP, TK_PHONE, 3, 3, 0);
    n = tk_tcp(p, TK_PHONE, TK_PBX, 4000, 5060, 10, 0, TK_SYN, NULL, 0, 0);
    CHECK_EQ(tk_in(CG_SIDE_PHONE, p, n, 0), CG_V_REFUSED);
    CHECK_EQ(tk_take(CG_SIDE_PHONE, 0), 40);
    /* the refusal comes from the address the phone was talking to */
    CHECK_EQ(tk_r32(tk_out + 12), TK_PBX);
    CHECK_EQ(tk_r16(tk_out + 20), 5060);
    n = tk_echo(p, TK_PHONE, TK_PBX, 8, 1, 1, 4);
    CHECK_EQ(tk_in(CG_SIDE_PHONE, p, n, 0), CG_V_DROP_POLICY);
    n = tk_udp(p, TK_PBX, TK_PHONE, 5060, 4000, 4);
    CHECK_EQ(tk_in(CG_SIDE_LAN, p, n, 0), CG_V_DROP_POLICY);
    n = tk_tcp(p, TK_PBX, TK_PHONE, 5060, 4000, 10, 0, TK_SYN, NULL, 0, 0);
    CHECK_EQ(tk_in(CG_SIDE_LAN, p, n, 0), CG_V_DROP_POLICY);
    n = tk_echo(p, TK_PBX, TK_PHONE, 8, 1, 1, 4);
    CHECK_EQ(tk_in(CG_SIDE_LAN, p, n, 0), CG_V_DROP_POLICY);
    tk_nothing_queued(0);
}

static cg_verdict_t send_udp(cg_side_t side, uint32_t src, uint32_t dst, uint16_t sport, uint16_t dport,
                             uint32_t now)
{
    size_t n = tk_udp(p, src, dst, sport, dport, 4);
    cg_verdict_t v = tk_in(side, p, n, now);
    while (tk_take(CG_SIDE_PHONE, now) != 0u) {
    }
    while (tk_take(CG_SIDE_LAN, now) != 0u) {
    }
    return v;
}

static void rules(void)
{
    cg_config_t c;
    tk_start_default();
    /* port range edges, by destination from the phone */
    CHECK_EQ(send_udp(CG_SIDE_PHONE, TK_PHONE, TK_PBX, 1, 10000, 0), CG_V_FORWARDED);
    CHECK_EQ(send_udp(CG_SIDE_PHONE, TK_PHONE, TK_PBX, 2, 20000, 0), CG_V_FORWARDED);
    CHECK_EQ(send_udp(CG_SIDE_PHONE, TK_PHONE, TK_PBX, 3, 9999, 0), CG_V_REFUSED);
    CHECK_EQ(send_udp(CG_SIDE_PHONE, TK_PHONE, TK_PBX, 4, 20001, 0), CG_V_REFUSED);
    CHECK_EQ(send_udp(CG_SIDE_PHONE, TK_PHONE, TK_ROGUE, 5, 5060, 0), CG_V_REFUSED);
    /* by source from the LAN */
    CHECK_EQ(send_udp(CG_SIDE_LAN, TK_PEER, TK_PHONE, 4000, 1, 0), CG_V_FORWARDED);
    CHECK_EQ(send_udp(CG_SIDE_LAN, TK_PEER, TK_PHONE, 4999, 2, 0), CG_V_FORWARDED);
    CHECK_EQ(send_udp(CG_SIDE_LAN, TK_PEER, TK_PHONE, 3999, 3, 0), CG_V_DROP_POLICY);
    CHECK_EQ(send_udp(CG_SIDE_LAN, TK_PEER, TK_PHONE, 5000, 4, 0), CG_V_DROP_POLICY);
    CHECK_EQ(send_udp(CG_SIDE_LAN, TK_ROGUE, TK_PHONE, 4000, 5, 0), CG_V_DROP_POLICY);

    /* prefixes: address bits beyond the prefix are ignored */
    CHECK_EQ(cg_config_default(&c), CG_OK);
    c.gw_lan_ip = TK_GWL;
    tk_add_rule(&c, CG_IPV4(172, 16, 5, 77), 24, CG_PROTO_UDP, 1, 65535);
    tk_start(&c);
    CHECK_EQ(send_udp(CG_SIDE_PHONE, TK_PHONE, CG_IPV4(172, 16, 5, 1), 1, 9, 0), CG_V_FORWARDED);
    CHECK_EQ(send_udp(CG_SIDE_PHONE, TK_PHONE, CG_IPV4(172, 16, 5, 254), 1, 9, 0), CG_V_FORWARDED);
    CHECK_EQ(send_udp(CG_SIDE_PHONE, TK_PHONE, CG_IPV4(172, 16, 6, 1), 1, 9, 0), CG_V_REFUSED);
    CHECK_EQ(send_udp(CG_SIDE_PHONE, TK_PHONE, CG_IPV4(172, 16, 4, 255), 1, 9, 0), CG_V_REFUSED);
    c.rules[0].prefix_length = 0;
    tk_start(&c);
    CHECK_EQ(send_udp(CG_SIDE_PHONE, TK_PHONE, CG_IPV4(8, 8, 8, 8), 1, 9, 0), CG_V_FORWARDED);
}

static void flows_permit_replies(void)
{
    cg_config_t c;
    CHECK_EQ(cg_config_default(&c), CG_OK);
    c.gw_lan_ip = TK_GWL;
    tk_add_rule(&c, TK_PBX, 32, CG_PROTO_UDP, 5060, 5060);
    tk_start(&c);
    CHECK_EQ(send_udp(CG_SIDE_PHONE, TK_PHONE, TK_PBX, 4000, 5060, 0), CG_V_FORWARDED);
    CHECK_EQ(send_udp(CG_SIDE_LAN, TK_PBX, TK_PHONE, 5060, 4000, 0), CG_V_FORWARDED);
    /* the same ports from another peer are not this flow */
    CHECK_EQ(send_udp(CG_SIDE_LAN, TK_PEER, TK_PHONE, 5060, 4000, 0), CG_V_DROP_POLICY);
}

static void ttl(void)
{
    size_t n;
    tk_start_default();
    n = tk_udp(p, TK_PHONE, TK_PBX, 4000, 5060, 4);
    p[8] = 1;
    tk_fix_ip(p);
    CHECK_EQ(tk_in(CG_SIDE_PHONE, p, n, 0), CG_V_DROP_TTL);
    CHECK_EQ(tk_take(CG_SIDE_LAN, 0), 0);
    expect_icmp_error(CG_SIDE_PHONE, TK_GWP, TK_PHONE, 11, 0, 0);
    p[8] = 0;
    tk_fix_ip(p);
    CHECK_EQ(tk_in(CG_SIDE_PHONE, p, n, 0), CG_V_DROP_TTL);
    CHECK(tk_take(CG_SIDE_PHONE, 0) != 0u);
    n = tk_udp(p, TK_PBX, TK_PHONE, 5060, 4000, 4);
    p[8] = 1;
    tk_fix_ip(p);
    CHECK_EQ(tk_in(CG_SIDE_LAN, p, n, 0), CG_V_DROP_TTL);
    expect_icmp_error(CG_SIDE_LAN, TK_GWL, TK_PBX, 11, 0, 0);
    p[8] = 2;
    tk_fix_ip(p);
    CHECK_EQ(tk_in(CG_SIDE_LAN, p, n, 0), CG_V_FORWARDED);
    CHECK_EQ(tk_take(CG_SIDE_PHONE, 0), n);
    CHECK_EQ(tk_out[8], 1);
    CHECK(tk_good(tk_out, n));
    /* a local reply is not forwarding: TTL 1 to the gateway is answered */
    n = tk_echo(p, TK_PHONE, TK_GWP, 8, 1, 1, 4);
    p[8] = 1;
    tk_fix_ip(p);
    CHECK_EQ(tk_in(CG_SIDE_PHONE, p, n, 0), CG_V_LOCAL_REPLY);
}

static unsigned refused_of(unsigned count, uint32_t now)
{
    unsigned refused = 0;
    unsigned i;
    for (i = 0; i < count; i++) {
        if (send_udp(CG_SIDE_PHONE, TK_PHONE, TK_ROGUE, 4000, 5060, now) == CG_V_REFUSED) {
            refused++;
        }
    }
    return refused;
}

static void rate_cap(void)
{
    cg_config_t c;
    tk_config(&c);
    tk_start(&c);
    CHECK_EQ(refused_of(25, 1000), 10);
    CHECK_EQ(tk_stats().errors_suppressed, 15);
    CHECK_EQ(tk_count(CG_SIDE_PHONE, CG_V_DROP_POLICY), 15);
    CHECK_EQ(refused_of(1, 1099), 0); /* 99 ms at 10 per second is not yet one token */
    CHECK_EQ(refused_of(2, 1100), 1);
    CHECK_EQ(refused_of(25, 1600), 5);
    CHECK_EQ(refused_of(25, 100000), 10); /* never more than one second's worth */

    c.errors_per_second = 0;
    tk_start(&c);
    CHECK_EQ(refused_of(3, 0), 0);
    CHECK_EQ(tk_stats().errors_suppressed, 3);

    /* RSTs and TTL errors draw on the same bucket, and DROP_TTL stands when suppressed */
    c.errors_per_second = 1;
    tk_start(&c);
    CHECK_EQ(refused_of(1, 5000), 1);
    {
        size_t n = tk_tcp(p, TK_PHONE, TK_GWP, 1, 2, 3, 0, TK_SYN, NULL, 0, 0);
        CHECK_EQ(tk_in(CG_SIDE_PHONE, p, n, 5000), CG_V_DROP_POLICY);
        n = tk_udp(p, TK_PHONE, TK_PBX, 4000, 5060, 4);
        p[8] = 1;
        tk_fix_ip(p);
        CHECK_EQ(tk_in(CG_SIDE_PHONE, p, n, 5000), CG_V_DROP_TTL);
    }
    tk_nothing_queued(5000);
}

static void no_error_about_an_error(void)
{
    size_t n;
    uint8_t quoted[64];
    cg_config_t c;
    tk_config(&c);
    tk_start(&c);
    CHECK_EQ(send_udp(CG_SIDE_PHONE, TK_PHONE, TK_PBX, 4000, 5060, 0), CG_V_FORWARDED);
    (void)tk_udp(quoted, TK_PHONE, TK_PBX, 4000, 5060, 4);
    n = tk_icmp(p, TK_PBX, TK_PHONE, 3, 3, 0, quoted, 28);
    p[8] = 1;
    tk_fix_ip(p);
    CHECK_EQ(tk_in(CG_SIDE_LAN, p, n, 0), CG_V_DROP_TTL);
    tk_nothing_queued(0);
}

/* ------------------------------------------------------------------------------------------------- DNS */

/* id 0x4242, RD set, one question */
static size_t dns_query(const uint8_t *qname, size_t qname_bytes, uint16_t qtype, uint16_t qclass)
{
    uint8_t m[400];
    size_t n = 12;
    memset(m, 0, sizeof m);
    tk_w16(m, 0x4242);
    tk_w16(m + 2, 0x0100);
    tk_w16(m + 4, 1);
    memcpy(m + n, qname, qname_bytes);
    n += qname_bytes;
    tk_w16(m + n, qtype);
    tk_w16(m + n + 2, qclass);
    n += 4;
    (void)tk_udp(p, TK_PHONE, TK_GWP, 3333, 53, n);
    memcpy(p + 28, m, n);
    tk_fix_l4(p);
    return 28u + n;
}

static const uint8_t name_pbx[] = {3, 'P', 'b', 'X', 3, 'l', 'a', 'n', 0};

static void expect_dns_header(size_t n, uint16_t flags, uint16_t answers, uint16_t authorities)
{
    CHECK(tk_good(tk_out, n));
    CHECK_EQ(tk_r32(tk_out + 12), TK_GWP);
    CHECK_EQ(tk_r32(tk_out + 16), TK_PHONE);
    CHECK_EQ(tk_r16(tk_out + 20), 53);
    CHECK_EQ(tk_r16(tk_out + 22), 3333);
    CHECK_EQ(tk_r16(tk_out + 28), 0x4242);
    CHECK_EQ(tk_r16(tk_out + 30), flags);
    CHECK_EQ(tk_r16(tk_out + 32), 1);
    CHECK_EQ(tk_r16(tk_out + 34), answers);
    CHECK_EQ(tk_r16(tk_out + 36), authorities);
    CHECK_EQ(tk_r16(tk_out + 38), 0);
}

/* The SOA: root owner and names, type 6, class IN, TTL 600, MINIMUM 600. */
static void expect_soa(size_t at, size_t end)
{
    CHECK_EQ(end, at + 33u);
    if (end != at + 33u) {
        return;
    }
    CHECK_EQ(tk_out[at], 0);
    CHECK_EQ(tk_r16(tk_out + at + 1), 6);
    CHECK_EQ(tk_r16(tk_out + at + 3), 1);
    CHECK_EQ(tk_r32(tk_out + at + 5), 600);
    CHECK_EQ(tk_r16(tk_out + at + 9), 22);
    CHECK_EQ(tk_out[at + 11], 0);
    CHECK_EQ(tk_out[at + 12], 0);
    CHECK_EQ(tk_r32(tk_out + at + 29), 600);
}

static void dns(void)
{
    static const uint8_t other[] = {3, 'w', 'w', 'w', 3, 'l', 'a', 'n', 0};
    static const uint8_t longer[] = {3, 'p', 'b', 'x', 3, 'l', 'a', 'n', 1, 'x', 0};
    static const uint8_t shorter[] = {3, 'p', 'b', 'x', 0};
    static const uint8_t dotted[] = {7, 'p', 'b', 'x', '.', 'l', 'a', 'n', 0};
    static const uint8_t pointer[] = {0xc0, 0x0c};
    static const uint8_t reserved[] = {0x40, 'a', 0};
    static const uint8_t overrun[] = {60, 'a', 'b'};
    size_t n;
    size_t q;
    cg_config_t c;
    tk_config(&c);
    c.dns_ttl_s = 77;
    tk_start(&c);

    /* configured name, type A, without regard to case */
    n = dns_query(name_pbx, sizeof name_pbx, 1, 1);
    q = sizeof name_pbx + 4u;
    CHECK_EQ(tk_in(CG_SIDE_PHONE, p, n, 0), CG_V_LOCAL_REPLY);
    n = tk_take(CG_SIDE_PHONE, 0);
    CHECK_EQ(n, 28u + 12u + q + 16u);
    expect_dns_header(n, 0x8500, 1, 0);
    CHECK(memcmp(tk_out + 40, p + 40, q) == 0);
    CHECK_EQ(tk_r16(tk_out + 40 + q), 0xc00c);
    CHECK_EQ(tk_r16(tk_out + 40 + q + 2), 1);
    CHECK_EQ(tk_r16(tk_out + 40 + q + 4), 1);
    CHECK_EQ(tk_r32(tk_out + 40 + q + 6), 77);
    CHECK_EQ(tk_r16(tk_out + 40 + q + 10), 4);
    CHECK_EQ(tk_r32(tk_out + 40 + q + 12), TK_PBX);

    /* configured name, other type: no error, no answer */
    n = dns_query(name_pbx, sizeof name_pbx, 28, 1);
    CHECK_EQ(tk_in(CG_SIDE_PHONE, p, n, 0), CG_V_LOCAL_REPLY);
    n = tk_take(CG_SIDE_PHONE, 0);
    expect_dns_header(n, 0x8500, 0, 1);
    expect_soa(40u + q, n);

    /* other names: NXDOMAIN */
#define NX(name)                                                         \
    do {                                                                 \
        n = dns_query((name), sizeof(name), 1, 1);                       \
        CHECK_EQ(tk_in(CG_SIDE_PHONE, p, n, 0), CG_V_LOCAL_REPLY);       \
        n = tk_take(CG_SIDE_PHONE, 0);                                   \
        expect_dns_header(n, 0x8503, 0, 1);                              \
        expect_soa(40u + sizeof(name) + 4u, n);                          \
    } while (0)
    NX(other);
    NX(longer);
    NX(shorter);
    NX(dotted);

    /* RD is copied, and additional records in the query are ignored */
    n = dns_query(name_pbx, sizeof name_pbx, 1, 1);
    tk_w16(p + 30, 0);
    tk_w16(p + 38, 1);
    tk_fix_l4(p);
    CHECK_EQ(tk_in(CG_SIDE_PHONE, p, n, 0), CG_V_LOCAL_REPLY);
    n = tk_take(CG_SIDE_PHONE, 0);
    expect_dns_header(n, 0x8400, 1, 0);

#define BADQ(mutate)                                                       \
    do {                                                                   \
        n = dns_query(name_pbx, sizeof name_pbx, 1, 1);                    \
        mutate;                                                            \
        tk_fix_l4(p);                                                      \
        CHECK_EQ(tk_in(CG_SIDE_PHONE, p, n, 0), CG_V_DROP_MALFORMED);      \
    } while (0)
    BADQ(tk_w16(p + 30, 0x8100)); /* a response */
    BADQ(tk_w16(p + 30, 0x2900)); /* opcode 5 */
    BADQ(tk_w16(p + 32, 0));
    BADQ(tk_w16(p + 32, 2));
    BADQ(tk_w16(p + 34, 1));
    BADQ(tk_w16(p + 36, 1));
    n = dns_query(name_pbx, sizeof name_pbx, 1, 3);
    CHECK_EQ(tk_in(CG_SIDE_PHONE, p, n, 0), CG_V_DROP_MALFORMED);
#define BADNAME(name)                                                      \
    do {                                                                   \
        n = dns_query((name), sizeof(name), 1, 1);                         \
        CHECK_EQ(tk_in(CG_SIDE_PHONE, p, n, 0), CG_V_DROP_MALFORMED);      \
    } while (0)
    BADNAME(pointer);
    BADNAME(reserved);
    BADNAME(overrun);
    /* truncated inside the header, the name and the fixed part */
    n = tk_udp(p, TK_PHONE, TK_GWP, 3333, 53, 11);
    CHECK_EQ(tk_in(CG_SIDE_PHONE, p, n, 0), CG_V_DROP_MALFORMED);
    n = dns_query(name_pbx, sizeof name_pbx, 1, 1);
    n = tk_udp(p, TK_PHONE, TK_GWP, 3333, 53, n - 28u);
    memset(p + 28, 0, n - 28u);
    tk_w16(p + 32, 1);
    memset(p + 40, 1, n - 40u); /* labels that never end */
    tk_fix_l4(p);
    CHECK_EQ(tk_in(CG_SIDE_PHONE, p, n, 0), CG_V_DROP_MALFORMED);
    tk_nothing_queued(0);

    /* a name of more than 255 bytes on the wire */
    {
        uint8_t big[258];
        size_t i;
        for (i = 0; i < 256u; i += 2u) {
            big[i] = 1;
            big[i + 1u] = 'a';
        }
        big[256] = 0;
        n = dns_query(big, 257, 1, 1);
        CHECK_EQ(tk_in(CG_SIDE_PHONE, p, n, 0), CG_V_DROP_MALFORMED);
        big[254] = 0; /* 255 bytes is the limit and is answered */
        n = dns_query(big, 255, 1, 1);
        CHECK_EQ(tk_in(CG_SIDE_PHONE, p, n, 0), CG_V_LOCAL_REPLY);
    }
}

/* A generated packet needs a place in the "other" queue. */
static void full_queue(void)
{
    size_t n;
    unsigned i;
    tk_start_default();
    for (i = 0; i < CG_OTHER_QUEUE_DEPTH; i++) {
        n = tk_echo(p, TK_PHONE, TK_GWP, 8, 1, (uint16_t)i, 4);
        CHECK_EQ(tk_in(CG_SIDE_PHONE, p, n, 0), CG_V_LOCAL_REPLY);
    }
    CHECK_EQ(tk_in(CG_SIDE_PHONE, p, n, 0), CG_V_DROP_QUEUE_FULL);
    n = tk_udp(p, TK_PHONE, TK_ROGUE, 4000, 5060, 4);
    CHECK_EQ(tk_in(CG_SIDE_PHONE, p, n, 0), CG_V_DROP_POLICY);
    n = tk_udp(p, TK_PHONE, TK_PBX, 4000, 5060, 4);
    p[8] = 1;
    tk_fix_ip(p);
    CHECK_EQ(tk_in(CG_SIDE_PHONE, p, n, 0), CG_V_DROP_TTL);
    CHECK_EQ(tk_stats().errors_suppressed, 0);
    for (i = 0; i < CG_OTHER_QUEUE_DEPTH; i++) {
        CHECK(tk_take(CG_SIDE_PHONE, 0) != 0u);
        CHECK_EQ(tk_r16(tk_out + 26), i);
    }
    CHECK_EQ(tk_take(CG_SIDE_PHONE, 0), 0);
}

int main(void)
{
    gateway_ping();
    gateway_refusals();
    default_deny();
    rules();
    flows_permit_replies();
    ttl();
    rate_cap();
    no_error_about_an_error();
    dns();
    full_queue();
    return tk_report();
}
