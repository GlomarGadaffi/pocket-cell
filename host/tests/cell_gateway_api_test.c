/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Defaults, configuration checks and API misuse. Expected values are those written in cell_gateway.h. */

#include "cell_gateway_testkit.h"

static void defaults(void)
{
    cg_config_t c;
    memset(&c, 0xa5, sizeof c);
    CHECK_EQ(cg_config_default(&c), CG_OK);
    CHECK_EQ(c.phone_ip, 0x0A2D0002u);
    CHECK_EQ(c.gw_phone_ip, 0x0A2D0001u);
    CHECK_EQ(c.gw_lan_ip, 0);
    CHECK_EQ(c.mode, CG_MODE_ROUTE);
    CHECK_EQ(c.phone_mtu, 254);
    CHECK_EQ(c.lan_mtu, 1500);
    CHECK_EQ(c.rule_count, 0);
    CHECK_EQ(c.dns_count, 0);
    CHECK_EQ(c.forward_count, 0);
    CHECK_EQ(c.sip_port, 5060);
    CHECK_EQ(c.rtp_port_first, 1024);
    CHECK_EQ(c.rtp_port_last, 65535);
    CHECK_EQ(c.nat_port_first, 49152);
    CHECK_EQ(c.nat_port_last, 65535);
    CHECK_EQ(c.udp_timeout_ms, 300000);
    CHECK_EQ(c.tcp_established_timeout_ms, 7440000);
    CHECK_EQ(c.tcp_transitory_timeout_ms, 240000);
    CHECK_EQ(c.icmp_timeout_ms, 60000);
    CHECK_EQ(c.reassembly_timeout_ms, 15000);
    CHECK_EQ(c.voice_max_age_ms, 100);
    CHECK_EQ(c.errors_per_second, 10);
    CHECK_EQ(c.dns_ttl_s, 60);
}

static void expect_config(const cg_config_t *c, cg_status_t expected)
{
    cg_t *gw = (cg_t *)&tk_storage;
    CHECK_EQ(cg_init(&tk_storage, c, &gw), expected);
    if (expected == CG_OK) {
        CHECK(gw != NULL);
    } else {
        CHECK(gw == NULL);
    }
}

/* Each bad field on its own, on an otherwise good configuration. */
#define BAD(statement)                      \
    do {                                    \
        cg_config_t c;                      \
        tk_config(&c);                      \
        statement;                          \
        expect_config(&c, CG_ERR_CONFIG);   \
    } while (0)

#define GOOD(statement)                     \
    do {                                    \
        cg_config_t c;                      \
        tk_config(&c);                      \
        statement;                          \
        expect_config(&c, CG_OK);           \
    } while (0)

static void config_checks(void)
{
    GOOD((void)0);
    BAD(c.gw_lan_ip = 0);
    BAD(c.gw_lan_ip = TK_PHONE);
    BAD(c.gw_lan_ip = TK_GWP);
    BAD(c.gw_phone_ip = TK_PHONE);
    BAD(c.gw_lan_ip = CG_IPV4(224, 0, 0, 1));
    BAD(c.phone_ip = CG_IPV4(127, 0, 0, 1));
    BAD(c.phone_ip = CG_IPV4(0, 1, 2, 3));
    BAD(c.gw_phone_ip = 0xffffffffu);
    BAD(c.mode = (cg_mode_t)2);
    BAD(c.phone_mtu = 67);
    BAD(c.phone_mtu = 1501);
    GOOD(c.phone_mtu = 68);
    GOOD(c.phone_mtu = 1500);
    BAD(c.lan_mtu = 575);
    BAD(c.lan_mtu = 1501);
    GOOD(c.lan_mtu = 576);
    BAD(c.rule_count = CG_MAX_RULES + 1u);
    BAD(c.dns_count = CG_MAX_DNS_NAMES + 1u);
    BAD(c.forward_count = CG_MAX_FORWARDS + 1u);
    BAD(c.rules[0].protocol = 47);
    BAD(c.rules[0].prefix_length = 33);
    GOOD(c.rules[0].prefix_length = 0);
    BAD(c.rules[0].port_first = 5061);
    BAD(c.rules[0].port_first = 0);
    BAD(c.rules[4].port_first = 1);
    BAD((c.rules[4].port_first = 1, c.rules[4].port_last = 1));
    BAD(c.dns[0].name[0] = 0);
    BAD(memset(c.dns[0].name, 'a', sizeof c.dns[0].name));
    BAD(memcpy(c.dns[0].name, ".lan", 5));
    BAD(memcpy(c.dns[0].name, "pbx.", 5));
    BAD(memcpy(c.dns[0].name, "a..b", 5));
    GOOD(memcpy(c.dns[0].name, "a", 2));
    BAD(c.sip_port = 0);
    BAD(c.rtp_port_first = 0);
    BAD((c.rtp_port_first = 2000, c.rtp_port_last = 1999));
    BAD(c.nat_port_first = 0);
    BAD((c.nat_port_first = 50001, c.nat_port_last = 50000));
    BAD(c.udp_timeout_ms = 0);
    BAD(c.udp_timeout_ms = 0x80000000u);
    GOOD(c.udp_timeout_ms = 0x7fffffffu);
    BAD(c.tcp_established_timeout_ms = 0);
    BAD(c.tcp_transitory_timeout_ms = 0);
    BAD(c.icmp_timeout_ms = 0);
    BAD(c.reassembly_timeout_ms = 0);
    BAD(c.voice_max_age_ms = 0);
    GOOD(c.errors_per_second = 0);
}

static void forward_checks(void)
{
#define FWD(proto, lan, phone, n)                       \
    (c.mode = CG_MODE_NAT, c.forward_count = 1,         \
     c.forwards[0].protocol = (proto), c.forwards[0].lan_port = (lan), c.forwards[0].phone_port = (phone), \
     c.forwards[0].port_count = (n))
    GOOD(FWD(CG_PROTO_UDP, 5060, 5060, 1));
    GOOD(FWD(CG_PROTO_TCP, 100, 200, 10));
    BAD((FWD(CG_PROTO_UDP, 5060, 5060, 1), c.mode = CG_MODE_ROUTE));
    BAD(FWD(CG_PROTO_ICMP, 5060, 5060, 1));
    BAD(FWD(CG_PROTO_UDP, 5060, 5060, 0));
    BAD(FWD(CG_PROTO_UDP, 0, 5060, 1));
    BAD(FWD(CG_PROTO_UDP, 5060, 0, 1));
    BAD(FWD(CG_PROTO_UDP, 65535, 5060, 2));
    BAD(FWD(CG_PROTO_UDP, 5060, 65535, 2));
    GOOD(FWD(CG_PROTO_UDP, 49151, 5060, 1));
    BAD(FWD(CG_PROTO_UDP, 49151, 5060, 2));
    BAD(FWD(CG_PROTO_UDP, 5060, 49151, 2));
    BAD((FWD(CG_PROTO_UDP, 5060, 5060, 2), c.forward_count = 2, c.forwards[1] = c.forwards[0],
         c.forwards[1].lan_port = 5061, c.forwards[1].phone_port = 6000));
}

static void misuse(void)
{
    cg_config_t c;
    cg_t *gw = NULL;
    cg_verdict_t v = CG_V_COUNT;
    cg_stats_t s;
    uint8_t p[64];
    size_t n = tk_udp(p, TK_PHONE, TK_PBX, 4000, 5060, 10);
    size_t out = 99;

    tk_config(&c);
    CHECK_EQ(cg_config_default(NULL), CG_ERR_ARG);
    CHECK_EQ(cg_init(NULL, &c, &gw), CG_ERR_ARG);
    CHECK_EQ(cg_init(&tk_storage, NULL, &gw), CG_ERR_ARG);
    CHECK_EQ(cg_init(&tk_storage, &c, NULL), CG_ERR_ARG);

    memset(&tk_storage, 0, sizeof tk_storage);
    gw = (cg_t *)&tk_storage;
    CHECK_EQ(cg_input(gw, CG_SIDE_PHONE, p, n, 0, &v), CG_ERR_STATE);
    CHECK_EQ(cg_output(gw, CG_SIDE_PHONE, 0, tk_out, sizeof tk_out, &out), CG_ERR_STATE);
    CHECK_EQ(cg_tick(gw, 0), CG_ERR_STATE);
    CHECK_EQ(cg_get_stats(gw, &s), CG_ERR_STATE);

    tk_start(&c);
    CHECK_EQ(cg_input(NULL, CG_SIDE_PHONE, p, n, 0, &v), CG_ERR_ARG);
    CHECK_EQ(cg_input(tk_gw, CG_SIDE_COUNT, p, n, 0, &v), CG_ERR_ARG);
    CHECK_EQ(cg_input(tk_gw, CG_SIDE_PHONE, NULL, n, 0, &v), CG_ERR_ARG);
    CHECK_EQ(cg_input(tk_gw, CG_SIDE_PHONE, p, n, 0, NULL), CG_ERR_ARG);
    CHECK_EQ(cg_output(NULL, CG_SIDE_LAN, 0, tk_out, sizeof tk_out, &out), CG_ERR_ARG);
    CHECK_EQ(cg_output(tk_gw, CG_SIDE_COUNT, 0, tk_out, sizeof tk_out, &out), CG_ERR_ARG);
    CHECK_EQ(cg_output(tk_gw, CG_SIDE_LAN, 0, NULL, sizeof tk_out, &out), CG_ERR_ARG);
    CHECK_EQ(cg_output(tk_gw, CG_SIDE_LAN, 0, tk_out, sizeof tk_out, NULL), CG_ERR_ARG);
    CHECK_EQ(cg_tick(NULL, 0), CG_ERR_ARG);
    CHECK_EQ(cg_get_stats(tk_gw, NULL), CG_ERR_ARG);
    CHECK_EQ(cg_get_stats(NULL, &s), CG_ERR_ARG);

    /* a short buffer consumes nothing; the MTU itself is enough */
    CHECK_EQ(tk_in(CG_SIDE_PHONE, p, n, 0), CG_V_FORWARDED);
    CHECK_EQ(cg_output(tk_gw, CG_SIDE_LAN, 0, tk_out, 1499, &out), CG_ERR_BUFFER);
    CHECK_EQ(cg_output(tk_gw, CG_SIDE_LAN, 0, tk_out, 1500, &out), CG_OK);
    CHECK_EQ(out, n);
    CHECK_EQ(cg_output(tk_gw, CG_SIDE_PHONE, 0, tk_out, 253, &out), CG_ERR_BUFFER);
    CHECK_EQ(cg_output(tk_gw, CG_SIDE_PHONE, 0, tk_out, 254, &out), CG_OK);
    CHECK_EQ(out, 0);
}

static void counters(void)
{
    uint8_t p[64];
    size_t n;
    cg_stats_t s;
    tk_start_default();
    n = tk_udp(p, TK_PHONE, TK_PBX, 4000, 5060, 10);
    CHECK_EQ(tk_in(CG_SIDE_PHONE, p, n, 0), CG_V_FORWARDED);
    CHECK_EQ(tk_in(CG_SIDE_PHONE, p, n, 0), CG_V_FORWARDED);
    CHECK_EQ(tk_in(CG_SIDE_LAN, p, 10, 0), CG_V_DROP_MALFORMED);
    s = tk_stats();
    CHECK_EQ(s.verdicts[CG_SIDE_PHONE][CG_V_FORWARDED], 2);
    CHECK_EQ(s.verdicts[CG_SIDE_LAN][CG_V_DROP_MALFORMED], 1);
    CHECK_EQ(s.verdicts[CG_SIDE_LAN][CG_V_FORWARDED], 0);
}

int main(void)
{
    defaults();
    config_checks();
    forward_checks();
    misuse();
    counters();
    return tk_report();
}
