/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Flows: table limits, expiry at the limit and across the clock wrap, TCP states, ICMP errors, NAT, forwards and
 * the MSS clamp. "Expired" is taken to mean older than the timeout: age == timeout is still alive. */

#include "cell_gateway_testkit.h"

static uint8_t p[2000];

static void drain(uint32_t now)
{
    while (tk_take(CG_SIDE_PHONE, now) != 0u) {
    }
    while (tk_take(CG_SIDE_LAN, now) != 0u) {
    }
}

static cg_verdict_t go(cg_side_t side, size_t n, uint32_t now)
{
    cg_verdict_t v = tk_in(side, p, n, now);
    drain(now);
    return v;
}

/* Only the phone may start a flow to this peer, so a LAN packet passes exactly while the flow lives. */
static void one_way_config(cg_config_t *c)
{
    CHECK_EQ(cg_config_default(c), CG_OK);
    c->gw_lan_ip = TK_GWL;
    tk_add_rule(c, TK_PBX, 32, CG_PROTO_UDP, 5060, 5060);
    tk_add_rule(c, TK_PBX, 32, CG_PROTO_TCP, 80, 80);
    tk_add_rule(c, TK_PBX, 32, CG_PROTO_ICMP, 0, 0);
}

/* The LAN side of the one-way setup: a source port that no rule lists. */
#define UDP_OUT(now) go(CG_SIDE_PHONE, tk_udp(p, TK_PHONE, TK_PBX, 4000, 5060, 4), (now))
#define TCP_OUT(flags, now) \
    go(CG_SIDE_PHONE, tk_tcp(p, TK_PHONE, TK_PBX, 4000, 80, 1, 1, (flags), NULL, 0, 0), (now))
#define TCP_IN(flags, now) \
    go(CG_SIDE_LAN, tk_tcp(p, TK_PBX, TK_PHONE, 80, 4000, 1, 1, (flags), NULL, 0, 0), (now))

/* A probe that does not refresh the flow: an ICMP error quoting it. */
static cg_verdict_t probe(uint8_t protocol, uint16_t phone_port, uint16_t peer_port, uint32_t now)
{
    uint8_t q[64];
    if (protocol == CG_PROTO_UDP) {
        (void)tk_udp(q, TK_PHONE, TK_PBX, phone_port, peer_port, 4);
    } else {
        (void)tk_tcp(q, TK_PHONE, TK_PBX, phone_port, peer_port, 1, 0, TK_ACK, NULL, 0, 0);
    }
    return go(CG_SIDE_LAN, tk_icmp(p, TK_ROUTER, TK_PHONE, 3, 1, 0, q, 28), now);
}

/* The flow made or last refreshed at `last` is alive at last + timeout and gone 1 ms later. */
static void expect_lifetime(uint8_t protocol, uint16_t peer_port, uint32_t last, uint32_t timeout)
{
    CHECK_EQ(probe(protocol, 4000, peer_port, last + timeout - 1u), CG_V_FORWARDED);
    CHECK_EQ(probe(protocol, 4000, peer_port, last + timeout), CG_V_FORWARDED);
    CHECK_EQ(probe(protocol, 4000, peer_port, last + timeout + 1u), CG_V_DROP_POLICY);
}

static void udp_expiry(void)
{
    static const uint32_t starts[] = {0u, 1000u, 0xfffffff0u};
    size_t i;
    cg_config_t c;
    one_way_config(&c);
    for (i = 0; i < 3u; i++) {
        uint32_t t = starts[i];
        tk_start(&c);
        CHECK_EQ(UDP_OUT(t), CG_V_FORWARDED);
        expect_lifetime(CG_PROTO_UDP, 5060, t, 300000u);
        /* refreshed from the LAN side */
        tk_start(&c);
        CHECK_EQ(UDP_OUT(t), CG_V_FORWARDED);
        CHECK_EQ(go(CG_SIDE_LAN, tk_udp(p, TK_PBX, TK_PHONE, 5060, 4000, 4), t + 299000u), CG_V_FORWARDED);
        expect_lifetime(CG_PROTO_UDP, 5060, t + 299000u, 300000u);
    }
}

static void tcp_states(void)
{
    cg_config_t c;
    uint32_t t = 0xffff0000u;
    one_way_config(&c);

    tk_start(&c); /* SYN only */
    CHECK_EQ(TCP_OUT(TK_SYN, t), CG_V_FORWARDED);
    expect_lifetime(CG_PROTO_TCP, 80, t, 240000u);

    tk_start(&c); /* SYN, SYN-ACK: still transitory */
    CHECK_EQ(TCP_OUT(TK_SYN, t), CG_V_FORWARDED);
    CHECK_EQ(TCP_IN(TK_SYN | TK_ACK, t + 1u), CG_V_FORWARDED);
    expect_lifetime(CG_PROTO_TCP, 80, t + 1u, 240000u);

#define HANDSHAKE()                                                  \
    do {                                                             \
        tk_start(&c);                                                \
        CHECK_EQ(TCP_OUT(TK_SYN, t), CG_V_FORWARDED);                \
        CHECK_EQ(TCP_IN(TK_SYN | TK_ACK, t), CG_V_FORWARDED);        \
        CHECK_EQ(TCP_OUT(TK_ACK, t), CG_V_FORWARDED);                \
    } while (0)
    HANDSHAKE();
    expect_lifetime(CG_PROTO_TCP, 80, t, 7440000u);

    HANDSHAKE(); /* one FIN: still established */
    CHECK_EQ(TCP_OUT(TK_FIN | TK_ACK, t), CG_V_FORWARDED);
    CHECK_EQ(probe(CG_PROTO_TCP, 4000, 80, t + 240001u), CG_V_FORWARDED);

    HANDSHAKE(); /* FIN from each side */
    CHECK_EQ(TCP_OUT(TK_FIN | TK_ACK, t), CG_V_FORWARDED);
    CHECK_EQ(TCP_IN(TK_FIN | TK_ACK, t + 5u), CG_V_FORWARDED);
    expect_lifetime(CG_PROTO_TCP, 80, t + 5u, 240000u);

    HANDSHAKE(); /* RST */
    CHECK_EQ(TCP_IN(TK_RST, t + 9u), CG_V_FORWARDED);
    expect_lifetime(CG_PROTO_TCP, 80, t + 9u, 240000u);

    HANDSHAKE(); /* a new connection on the same ports starts over */
    CHECK_EQ(TCP_IN(TK_RST, t), CG_V_FORWARDED);
    CHECK_EQ(TCP_OUT(TK_SYN, t), CG_V_FORWARDED);
    CHECK_EQ(TCP_IN(TK_SYN | TK_ACK, t), CG_V_FORWARDED);
    CHECK_EQ(TCP_OUT(TK_ACK, t), CG_V_FORWARDED);
    expect_lifetime(CG_PROTO_TCP, 80, t, 7440000u);
}

static void icmp_expiry_and_direction(void)
{
    cg_config_t c;
    uint32_t t = 500u;
    one_way_config(&c);
    tk_start(&c);
    /* a reply without a request is not let in */
    CHECK_EQ(go(CG_SIDE_LAN, tk_echo(p, TK_PBX, TK_PHONE, 0, 7, 1, 4), t), CG_V_DROP_POLICY);
    CHECK_EQ(go(CG_SIDE_PHONE, tk_echo(p, TK_PHONE, TK_PBX, 8, 7, 1, 4), t), CG_V_FORWARDED);
    CHECK_EQ(go(CG_SIDE_LAN, tk_echo(p, TK_PBX, TK_PHONE, 0, 8, 1, 4), t), CG_V_DROP_POLICY);
    CHECK_EQ(go(CG_SIDE_LAN, tk_echo(p, TK_PBX, TK_PHONE, 0, 7, 1, 4), t + 60000u), CG_V_FORWARDED);
    CHECK_EQ(go(CG_SIDE_LAN, tk_echo(p, TK_PBX, TK_PHONE, 0, 7, 2, 4), t + 60001u), CG_V_DROP_POLICY);
    /* the phone's reply to a request it did not receive is not let out */
    CHECK_EQ(go(CG_SIDE_PHONE, tk_echo(p, TK_PHONE, TK_ROGUE, 0, 9, 1, 4), t), CG_V_DROP_POLICY);
    /* other ICMP types */
    CHECK_EQ(go(CG_SIDE_PHONE, tk_icmp(p, TK_PHONE, TK_PBX, 13, 0, 0, NULL, 12), t), CG_V_DROP_POLICY);
    CHECK_EQ(go(CG_SIDE_PHONE, tk_icmp(p, TK_PHONE, TK_PBX, 8, 1, 0, NULL, 12), t), CG_V_DROP_POLICY);
}

static void table_limit(void)
{
    cg_config_t c;
    unsigned i;
    tk_config(&c);
    tk_start(&c);
    for (i = 0; i < CG_MAX_FLOWS; i++) {
        CHECK_EQ(go(CG_SIDE_PHONE, tk_udp(p, TK_PHONE, TK_PBX, (uint16_t)(2000u + i), 5060, 4), i),
                 CG_V_FORWARDED);
    }
    CHECK_EQ(go(CG_SIDE_PHONE, tk_udp(p, TK_PHONE, TK_PBX, 3000, 5060, 4), 100), CG_V_DROP_TABLE_FULL);
    CHECK_EQ(go(CG_SIDE_PHONE, tk_echo(p, TK_PHONE, TK_PBX, 8, 1, 1, 4), 100), CG_V_DROP_TABLE_FULL);
    CHECK_EQ(go(CG_SIDE_LAN, tk_udp(p, TK_PEER, TK_PHONE, 4000, 9, 4), 100), CG_V_DROP_TABLE_FULL);
    /* live flows are kept and still work */
    CHECK_EQ(go(CG_SIDE_PHONE, tk_udp(p, TK_PHONE, TK_PBX, 2000, 5060, 4), 100), CG_V_FORWARDED);
    /* flow 1 (made at 1) has expired at 300002; no cg_tick is needed */
    CHECK_EQ(go(CG_SIDE_PHONE, tk_udp(p, TK_PHONE, TK_PBX, 3000, 5060, 4), 300002u), CG_V_FORWARDED);
    CHECK_EQ(cg_tick(tk_gw, 700000u), CG_OK);
    for (i = 0; i < CG_MAX_FLOWS; i++) {
        CHECK_EQ(go(CG_SIDE_PHONE, tk_udp(p, TK_PHONE, TK_PBX, (uint16_t)(4000u + i), 5060, 4), 700000u),
                 CG_V_FORWARDED);
    }
}

/* A LAN host, permitted or spoofing a permitted address, gets at most 24 of the 32 entries: 8 stay for flows the
 * phone starts. */
static void lan_flows_leave_room(void)
{
    cg_config_t c;
    unsigned i;
    tk_config(&c);
    tk_start(&c);
    for (i = 0; i < CG_MAX_FLOWS; i++) {
        CHECK_EQ(go(CG_SIDE_LAN, tk_udp(p, TK_PBX, TK_PHONE, 10000, (uint16_t)(20000u + i), 4), 0),
                 (i < 24u) ? CG_V_FORWARDED : CG_V_DROP_TABLE_FULL);
    }
    /* the phone's SIP to the PBX still gets through, and seven more flows of its own */
    CHECK_EQ(go(CG_SIDE_PHONE, tk_udp(p, TK_PHONE, TK_PBX, 5060, 5060, 4), 1), CG_V_FORWARDED);
    for (i = 0; i < 7u; i++) {
        CHECK_EQ(go(CG_SIDE_PHONE, tk_udp(p, TK_PHONE, TK_PBX, (uint16_t)(3000u + i), 5060, 4), 1),
                 CG_V_FORWARDED);
    }
    CHECK_EQ(go(CG_SIDE_PHONE, tk_udp(p, TK_PHONE, TK_PBX, 3100, 5060, 4), 1), CG_V_DROP_TABLE_FULL);
    /* a live flow from the LAN keeps working */
    CHECK_EQ(go(CG_SIDE_LAN, tk_udp(p, TK_PBX, TK_PHONE, 10000, 20000, 4), 2), CG_V_FORWARDED);
    /* flows 1..23 from the LAN, made at 0, have expired at 300001: there is room for a new one */
    CHECK_EQ(go(CG_SIDE_LAN, tk_udp(p, TK_PBX, TK_PHONE, 10000, 21000, 4), 300001u), CG_V_FORWARDED);
}

/* ------------------------------------------------------------------------------------------- ICMP errors */

static uint8_t big[3100];
static uint8_t big_quote[3000];

/* An ICMP error of `total` bytes quoting `quoted`, the rest of it filler. */
static size_t long_error(uint32_t from, uint32_t to, const uint8_t *quoted, size_t quoted_bytes, size_t total)
{
    tk_fill(big_quote, sizeof big_quote);
    memcpy(big_quote, quoted, quoted_bytes);
    return tk_icmp(big, from, to, 3, 3, 0, big_quote, total - 28u);
}

/* A forwarded ICMP error is at most 576 bytes (RFC 1812 4.3.2.3): no rule names its sender, so it must not be a way
 * to put kilobytes on the radio link. */
static void icmp_errors_are_cut(void)
{
    static const size_t lengths[] = {575u, 576u, 577u, 3028u};
    uint8_t q[64];
    cg_config_t c;
    size_t i;
    size_t n;
    size_t want;
    one_way_config(&c);
    c.phone_mtu = 1500;
    tk_start(&c);
    CHECK_EQ(UDP_OUT(0), CG_V_FORWARDED);
    (void)tk_udp(q, TK_PHONE, TK_PBX, 4000, 5060, 4);
    for (i = 0; i < 4u; i++) {
        n = long_error(TK_ROGUE, TK_PHONE, q, 32, lengths[i]);
        want = (n > 576u) ? 576u : n;
        CHECK_EQ(tk_in(CG_SIDE_LAN, big, n, 0), CG_V_FORWARDED);
        CHECK_EQ(tk_take(CG_SIDE_PHONE, 0), want);
        CHECK(tk_good(tk_out, want));
        CHECK_EQ(tk_out[8], 63);
        CHECK(memcmp(tk_out + 28, big + 28, want - 28u) == 0);
        CHECK_EQ(tk_take(CG_SIDE_PHONE, 0), 0);
    }

    /* DF: what has to fit the MTU is the cut error */
    c.phone_mtu = 600;
    tk_start(&c);
    CHECK_EQ(UDP_OUT(0), CG_V_FORWARDED);
    n = long_error(TK_ROUTER, TK_PHONE, q, 32, 1000);
    tk_w16(big + 6, 0x4000);
    tk_fix_ip(big);
    CHECK_EQ(tk_in(CG_SIDE_LAN, big, n, 0), CG_V_FORWARDED);
    CHECK_EQ(tk_take(CG_SIDE_PHONE, 0), 576);
    CHECK(tk_good(tk_out, 576));
}

static void icmp_errors_route(void)
{
    uint8_t q[128];
    size_t n;
    cg_config_t c;
    one_way_config(&c);
    tk_start(&c);
    CHECK_EQ(UDP_OUT(0), CG_V_FORWARDED);

    /* from a router on the LAN about the phone's datagram: forwarded, only TTL changes */
    (void)tk_udp(q, TK_PHONE, TK_PBX, 4000, 5060, 4);
    n = tk_icmp(p, TK_ROUTER, TK_PHONE, 3, 1, 0, q, 28);
    CHECK_EQ(tk_in(CG_SIDE_LAN, p, n, 0), CG_V_FORWARDED);
    CHECK_EQ(tk_take(CG_SIDE_PHONE, 0), n);
    CHECK(tk_good(tk_out, n));
    CHECK_EQ(tk_r32(tk_out + 12), TK_ROUTER);
    CHECK(memcmp(tk_out + 20, p + 20, n - 20u) == 0);

    /* from the phone about what the PBX sent */
    (void)tk_udp(q, TK_PBX, TK_PHONE, 5060, 4000, 4);
    n = tk_icmp(p, TK_PHONE, TK_PBX, 3, 3, 0, q, 28);
    CHECK_EQ(go(CG_SIDE_PHONE, n, 0), CG_V_FORWARDED);

    /* and about that, but addressed to someone other than its sender */
    CHECK_EQ(go(CG_SIDE_PHONE, tk_icmp(p, TK_PHONE, TK_PEER, 3, 3, 0, q, 28), 0), CG_V_DROP_POLICY);

#define ERR_DENIED(src, dst, type)                                                   \
    CHECK_EQ(go(CG_SIDE_LAN, tk_icmp(p, (src), (dst), (type), 0, 0, q, 28), 0), CG_V_DROP_POLICY)
    (void)tk_udp(q, TK_PHONE, TK_PBX, 4001, 5060, 4); /* no such flow */
    ERR_DENIED(TK_ROUTER, TK_PHONE, 3);
    (void)tk_udp(q, TK_PHONE, TK_PEER, 4000, 5060, 4);
    ERR_DENIED(TK_ROUTER, TK_PHONE, 3);
    (void)tk_udp(q, TK_PHONE, TK_PBX, 4000, 5060, 4);
    ERR_DENIED(TK_ROUTER, TK_PHONE, 5); /* redirect */
    ERR_DENIED(TK_ROUTER, TK_PHONE, 4); /* source quench */
    CHECK_EQ(go(CG_SIDE_LAN, tk_icmp(p, TK_ROUTER, TK_PHONE, 12, 0, 0, q, 27), 0), CG_V_DROP_POLICY);
    q[0] = 0x46;
    ERR_DENIED(TK_ROUTER, TK_PHONE, 3);
    (void)tk_udp(q, TK_PHONE, TK_PBX, 4000, 5060, 4);
    tk_w16(q + 6, 1); /* a later fragment has no ports */
    ERR_DENIED(TK_ROUTER, TK_PHONE, 3);
    (void)tk_udp(q, TK_PEER, TK_PBX, 4000, 5060, 4); /* the error is not addressed to the quoted sender */
    ERR_DENIED(TK_ROUTER, TK_PHONE, 3);
    CHECK_EQ(go(CG_SIDE_LAN, tk_icmp(p, TK_ROUTER, TK_PHONE, 11, 0, 0,
                                     (tk_udp(q, TK_PHONE, TK_PBX, 4000, 5060, 4), q), 28), 0), CG_V_FORWARDED);
}

/* ------------------------------------------------------------------------------------------------- NAT */

static void nat_config(cg_config_t *c)
{
    tk_config(c);
    c->mode = CG_MODE_NAT;
    c->nat_port_first = 50000;
    c->nat_port_last = 50002;
}

/* Send from the phone and return the LAN-side source port (or echo id), 0 if not forwarded. */
static uint16_t nat_out_udp(uint32_t dst, uint16_t sport, uint16_t dport)
{
    size_t n = tk_udp(p, TK_PHONE, dst, sport, dport, 6);
    if (tk_in(CG_SIDE_PHONE, p, n, 0) != CG_V_FORWARDED || tk_take(CG_SIDE_LAN, 0) != n) {
        return 0;
    }
    CHECK(tk_good(tk_out, n));
    CHECK_EQ(tk_r32(tk_out + 12), TK_GWL);
    CHECK_EQ(tk_r32(tk_out + 16), dst);
    CHECK_EQ(tk_r16(tk_out + 22), dport);
    CHECK_EQ(tk_out[8], 63);
    return tk_r16(tk_out + 20);
}

/* Send to gw_lan_ip:port and return the phone-side destination port, 0 if not forwarded. */
static uint16_t nat_in_udp(uint32_t src, uint16_t sport, uint16_t port)
{
    size_t n = tk_udp(p, src, TK_GWL, sport, port, 6);
    if (tk_in(CG_SIDE_LAN, p, n, 0) != CG_V_FORWARDED || tk_take(CG_SIDE_PHONE, 0) != n) {
        return 0;
    }
    CHECK(tk_good(tk_out, n));
    CHECK_EQ(tk_r32(tk_out + 12), src);
    CHECK_EQ(tk_r32(tk_out + 16), TK_PHONE);
    CHECK_EQ(tk_r16(tk_out + 20), sport);
    return tk_r16(tk_out + 22);
}

static void nat_ports(void)
{
    cg_config_t c;
    nat_config(&c);
    tk_start(&c);
    CHECK_EQ(nat_out_udp(TK_PBX, 4000, 5060), 4000);
    CHECK_EQ(nat_in_udp(TK_PBX, 5060, 4000), 4000);
    /* one phone: a second phone port never collides with the first */
    CHECK_EQ(nat_out_udp(TK_PBX, 4001, 5060), 4001);
    /* an inbound packet that matches neither a flow nor a forward */
    CHECK_EQ(nat_in_udp(TK_PBX, 5060, 4002), 0);
    CHECK_EQ(tk_count(CG_SIDE_LAN, CG_V_DROP_POLICY), 1);
    tk_nothing_queued(0);
}

static void nat_forwards(void)
{
    cg_config_t c;
    size_t n;
    nat_config(&c);
    c.forward_count = 1;
    c.forwards[0].protocol = CG_PROTO_UDP;
    c.forwards[0].lan_port = 15000;
    c.forwards[0].phone_port = 4000;
    c.forwards[0].port_count = 4;
    tk_start(&c);
    CHECK_EQ(nat_in_udp(TK_PBX, 10000, 15000), 4000);
    CHECK_EQ(nat_in_udp(TK_PBX, 10000, 15003), 4003);
    CHECK_EQ(nat_in_udp(TK_PBX, 10000, 15004), 0);
    CHECK_EQ(nat_in_udp(TK_PBX, 10000, 14999), 0);
    CHECK_EQ(nat_in_udp(TK_ROGUE, 10000, 15000), 0); /* a forward does not replace a rule */
    CHECK_EQ(nat_in_udp(TK_PBX, 9999, 15000), 0);
    /* the reply leaves from the forwarded port */
    CHECK_EQ(nat_out_udp(TK_PBX, 4000, 10000), 15000);
    /* a forwarded phone port that speaks first also uses its forwarded port (not a pool port) */
    CHECK_EQ(nat_out_udp(TK_PBX, 4001, 10000), 15001);
    CHECK_EQ(nat_in_udp(TK_PBX, 10000, 15001), 4001);
    /* a phone port inside a forward's LAN range, which belongs to another phone port, is moved to the pool */
    CHECK_EQ(nat_out_udp(TK_PBX, 15002, 10000), 50000);
    CHECK_EQ(nat_in_udp(TK_PBX, 10000, 15002), 4002);
    CHECK_EQ(nat_in_udp(TK_PBX, 10000, 50000), 15002);

    /* TCP forward */
    c.forwards[0].protocol = CG_PROTO_TCP;
    c.forwards[0].lan_port = 8080;
    c.forwards[0].phone_port = 80;
    c.forwards[0].port_count = 1;
    tk_start(&c);
    n = tk_tcp(p, TK_PBX, TK_GWL, 5060, 8080, 1, 0, TK_SYN, NULL, 0, 0);
    CHECK_EQ(tk_in(CG_SIDE_LAN, p, n, 0), CG_V_FORWARDED);
    CHECK_EQ(tk_take(CG_SIDE_PHONE, 0), n);
    CHECK_EQ(tk_r16(tk_out + 22), 80);
    CHECK(tk_good(tk_out, n));
    CHECK_EQ(nat_in_udp(TK_PBX, 5060, 8080), 0);
}

/* A port inside a forward's LAN range forces pool allocation; a pool of three fills after three. */
static void nat_pool(void)
{
    cg_config_t c;
    nat_config(&c);
    c.forward_count = 1;
    c.forwards[0].protocol = CG_PROTO_UDP;
    c.forwards[0].lan_port = 20000;
    c.forwards[0].phone_port = 30000;
    c.forwards[0].port_count = 100;
    tk_start(&c);
    CHECK_EQ(nat_out_udp(TK_PBX, 20000, 5060), 50000);
    CHECK_EQ(nat_out_udp(TK_PBX, 20001, 5060), 50001);
    CHECK_EQ(nat_out_udp(TK_PBX, 20002, 5060), 50002);
    CHECK_EQ(nat_out_udp(TK_PBX, 20003, 5060), 0);
    CHECK_EQ(tk_count(CG_SIDE_PHONE, CG_V_DROP_TABLE_FULL), 1);
    /* the same pool port serves another peer */
    CHECK_EQ(nat_out_udp(TK_PBX, 20003, 10000), 50000);
    /* existing mappings are stable */
    CHECK_EQ(nat_out_udp(TK_PBX, 20001, 5060), 50001);
}

static void nat_echo_and_errors(void)
{
    cg_config_t c;
    uint8_t q[128];
    size_t n;
    nat_config(&c);
    tk_start(&c);

    n = tk_echo(p, TK_PHONE, TK_PBX, 8, 77, 3, 10);
    CHECK_EQ(tk_in(CG_SIDE_PHONE, p, n, 0), CG_V_FORWARDED);
    CHECK_EQ(tk_take(CG_SIDE_LAN, 0), n);
    CHECK(tk_good(tk_out, n));
    CHECK_EQ(tk_r32(tk_out + 12), TK_GWL);
    CHECK_EQ(tk_r16(tk_out + 24), 77);
    n = tk_echo(p, TK_PBX, TK_GWL, 0, 77, 3, 10);
    CHECK_EQ(tk_in(CG_SIDE_LAN, p, n, 0), CG_V_FORWARDED);
    CHECK_EQ(tk_take(CG_SIDE_PHONE, 0), n);
    CHECK(tk_good(tk_out, n));
    CHECK_EQ(tk_r32(tk_out + 16), TK_PHONE);
    CHECK_EQ(tk_r16(tk_out + 24), 77);
    /* a request from the LAN is answered by the gateway, never forwarded */
    n = tk_echo(p, TK_PBX, TK_GWL, 8, 77, 3, 10);
    CHECK_EQ(tk_in(CG_SIDE_LAN, p, n, 0), CG_V_LOCAL_REPLY);
    drain(0);

    /* error from the LAN: outer and quoted addresses and ports come back to the phone's */
    CHECK_EQ(nat_out_udp(TK_PBX, 4000, 5060), 4000);
    (void)tk_udp(q, TK_GWL, TK_PBX, 4000, 5060, 6);
    n = tk_icmp(p, TK_ROUTER, TK_GWL, 3, 1, 0, q, 34);
    CHECK_EQ(tk_in(CG_SIDE_LAN, p, n, 0), CG_V_FORWARDED);
    CHECK_EQ(tk_take(CG_SIDE_PHONE, 0), n);
    CHECK(tk_good(tk_out, n));
    CHECK_EQ(tk_r32(tk_out + 12), TK_ROUTER);
    CHECK_EQ(tk_r32(tk_out + 16), TK_PHONE);
    CHECK_EQ(tk_r32(tk_out + 28 + 12), TK_PHONE);
    CHECK_EQ(tk_r32(tk_out + 28 + 16), TK_PBX);
    CHECK_EQ(tk_r16(tk_out + 48), 4000);
    CHECK(tk_fold(tk_add(0, tk_out + 28, 20)) == 0u);
    CHECK(tk_good(tk_out + 28, 34)); /* the quoted UDP checksum was corrected too */

    /* error from the phone: toward the LAN it is from the gateway and quotes gw_lan_ip */
    (void)tk_udp(q, TK_PBX, TK_PHONE, 5060, 4000, 6);
    n = tk_icmp(p, TK_PHONE, TK_PBX, 3, 3, 0, q, 34);
    CHECK_EQ(tk_in(CG_SIDE_PHONE, p, n, 0), CG_V_FORWARDED);
    CHECK_EQ(tk_take(CG_SIDE_LAN, 0), n);
    CHECK(tk_good(tk_out, n));
    CHECK_EQ(tk_r32(tk_out + 12), TK_GWL);
    CHECK_EQ(tk_r32(tk_out + 16), TK_PBX);
    CHECK_EQ(tk_r32(tk_out + 28 + 16), TK_GWL);
    CHECK_EQ(tk_r16(tk_out + 50), 4000);
    CHECK(tk_good(tk_out + 28, 34));

    /* ids and ports that differ between the sides, translated inside the quote */
    c.forward_count = 1;
    c.forwards[0].protocol = CG_PROTO_UDP;
    c.forwards[0].lan_port = 15000;
    c.forwards[0].phone_port = 4000;
    c.forwards[0].port_count = 1;
    tk_start(&c);
    CHECK_EQ(nat_out_udp(TK_PBX, 4000, 5060), 15000);
    (void)tk_udp(q, TK_GWL, TK_PBX, 15000, 5060, 6);
    n = tk_icmp(p, TK_ROUTER, TK_GWL, 11, 0, 0, q, 34);
    CHECK_EQ(tk_in(CG_SIDE_LAN, p, n, 0), CG_V_FORWARDED);
    CHECK_EQ(tk_take(CG_SIDE_PHONE, 0), n);
    CHECK(tk_good(tk_out, n));
    CHECK_EQ(tk_r16(tk_out + 48), 4000);
    CHECK(tk_good(tk_out + 28, 34));
    (void)tk_udp(q, TK_PBX, TK_PHONE, 5060, 4000, 6);
    n = tk_icmp(p, TK_PHONE, TK_PBX, 3, 3, 0, q, 34);
    CHECK_EQ(tk_in(CG_SIDE_PHONE, p, n, 0), CG_V_FORWARDED);
    CHECK_EQ(tk_take(CG_SIDE_LAN, 0), n);
    CHECK_EQ(tk_r16(tk_out + 50), 15000);
    CHECK(tk_good(tk_out + 28, 34));
    /* a long one is cut to 576 bytes and still translated */
    (void)tk_udp(q, TK_GWL, TK_PBX, 15000, 5060, 6);
    c.phone_mtu = 1500;
    tk_start(&c);
    CHECK_EQ(nat_out_udp(TK_PBX, 4000, 5060), 15000);
    n = long_error(TK_ROUTER, TK_GWL, q, 34, 1000);
    CHECK_EQ(tk_in(CG_SIDE_LAN, big, n, 0), CG_V_FORWARDED);
    CHECK_EQ(tk_take(CG_SIDE_PHONE, 0), 576);
    CHECK(tk_good(tk_out, 576));
    CHECK_EQ(tk_r32(tk_out + 16), TK_PHONE);
    CHECK_EQ(tk_r16(tk_out + 48), 4000);
    CHECK(tk_good(tk_out + 28, 34));
}

/* A UDP checksum that computes to 0 after translation is sent as 0xffff (RFC 768). */
static void udp_zero_checksum(void)
{
    cg_config_t c;
    uint8_t q[64];
    size_t n;
    nat_config(&c);
    tk_start(&c);
    n = tk_udp(p, TK_PHONE, TK_PBX, 4000, 5060, 6);
    /* choose payload so that the translated packet sums to 0xffff: compute it with the LAN addresses */
    memcpy(q, p, n);
    tk_w32(q + 12, TK_GWL);
    tk_w16(q + 28, 0);
    tk_w16(q + 26, 0);
    tk_w16(q + 28, tk_l4_residue(q));
    CHECK_EQ(tk_l4_residue(q), 0);
    tk_w16(p + 28, tk_r16(q + 28));
    tk_fix_l4(p);
    CHECK_EQ(tk_in(CG_SIDE_PHONE, p, n, 0), CG_V_FORWARDED);
    CHECK_EQ(tk_take(CG_SIDE_LAN, 0), n);
    CHECK_EQ(tk_r16(tk_out + 26), 0xffff);
    CHECK(tk_good(tk_out, n));
}

/* ------------------------------------------------------------------------------------------------- MSS */

static void mss_clamp(void)
{
    static const uint8_t aligned[4] = {2, 4, 0x05, 0xb4};
    static const uint8_t odd[8] = {1, 2, 4, 0x05, 0xb4, 1, 1, 1};
    static const uint8_t small[4] = {2, 4, 0x00, 0x64};
    cg_config_t c;
    size_t n;
    tk_config(&c);
    tk_start(&c);
    n = tk_tcp(p, TK_PHONE, TK_PBX, 4000, 5060, 1, 0, TK_SYN, aligned, 4, 0);
    CHECK_EQ(tk_in(CG_SIDE_PHONE, p, n, 0), CG_V_FORWARDED);
    CHECK_EQ(tk_take(CG_SIDE_LAN, 0), n);
    CHECK_EQ(tk_r16(tk_out + 42), 254u - 40u);
    CHECK(tk_good(tk_out, n));
    n = tk_tcp(p, TK_PBX, TK_PHONE, 5060, 4000, 1, 2, TK_SYN | TK_ACK, odd, 8, 0);
    CHECK_EQ(tk_in(CG_SIDE_LAN, p, n, 0), CG_V_FORWARDED);
    CHECK_EQ(tk_take(CG_SIDE_PHONE, 0), n);
    CHECK_EQ(tk_r16(tk_out + 43), 214);
    CHECK_EQ(tk_out[40], 1);
    CHECK_EQ(tk_out[45], 1);
    CHECK(tk_good(tk_out, n));
    n = tk_tcp(p, TK_PHONE, TK_PBX, 4000, 5060, 1, 0, TK_SYN, small, 4, 0);
    CHECK_EQ(tk_in(CG_SIDE_PHONE, p, n, 0), CG_V_FORWARDED);
    CHECK_EQ(tk_take(CG_SIDE_LAN, 0), n);
    CHECK_EQ(tk_r16(tk_out + 42), 100);
    /* only in a SYN */
    n = tk_tcp(p, TK_PHONE, TK_PBX, 4000, 5060, 1, 1, TK_ACK, aligned, 4, 0);
    CHECK_EQ(tk_in(CG_SIDE_PHONE, p, n, 0), CG_V_FORWARDED);
    CHECK_EQ(tk_take(CG_SIDE_LAN, 0), n);
    CHECK_EQ(tk_r16(tk_out + 42), 1460);
}

int main(void)
{
    udp_expiry();
    tcp_states();
    icmp_expiry_and_direction();
    table_limit();
    lan_flows_leave_room();
    icmp_errors_route();
    icmp_errors_are_cut();
    nat_ports();
    nat_forwards();
    nat_pool();
    nat_echo_and_errors();
    udp_zero_checksum();
    mss_clamp();
    return tk_report();
}
