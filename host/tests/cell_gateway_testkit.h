/* SPDX-License-Identifier: AGPL-3.0-or-later */
#ifndef CELL_GATEWAY_TESTKIT_H_
#define CELL_GATEWAY_TESTKIT_H_

/* Helpers for the cell_gateway tests. Packets are built and checked with the routines here, written from the RFC
 * definitions and sharing no code with the module under test. */

#include <stdio.h>
#include <string.h>

#include "cell_gateway.h"

static int tk_failures;
static int tk_checks;

#define CHECK(cond)                                                              \
    do {                                                                         \
        tk_checks++;                                                             \
        if (!(cond)) {                                                           \
            tk_failures++;                                                       \
            if (tk_failures <= 40) {                                             \
                printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);           \
            }                                                                    \
        }                                                                        \
    } while (0)

#define CHECK_EQ(actual, expected)                                                                        \
    do {                                                                                                  \
        unsigned long long a_ = (unsigned long long)(actual);                                             \
        unsigned long long e_ = (unsigned long long)(expected);                                           \
        tk_checks++;                                                                                      \
        if (a_ != e_) {                                                                                   \
            tk_failures++;                                                                                \
            if (tk_failures <= 40) {                                                                      \
                printf("FAIL %s:%d: %s = %llu (0x%llx), expected %llu (0x%llx)\n", __FILE__, __LINE__,    \
                       #actual, a_, a_, e_, e_);                                                          \
            }                                                                                             \
        }                                                                                                 \
    } while (0)

static inline int tk_report(void)
{
    printf("%d checks, %d failed\n", tk_checks, tk_failures);
    return (tk_failures == 0) ? 0 : 1;
}

#define TK_PHONE CG_IPV4(10, 45, 0, 2)
#define TK_GWP   CG_IPV4(10, 45, 0, 1)
#define TK_GWL   CG_IPV4(192, 168, 1, 2)
#define TK_PBX   CG_IPV4(192, 168, 1, 10)
#define TK_PEER  CG_IPV4(192, 168, 1, 11)
#define TK_ROGUE CG_IPV4(192, 168, 1, 99)
#define TK_ROUTER CG_IPV4(192, 168, 1, 1)

#define TK_FIN 0x01u
#define TK_SYN 0x02u
#define TK_RST 0x04u
#define TK_ACK 0x10u

/* ------------------------------------------------------------------------------------------- bytes and sums */

static inline void tk_w16(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)((v >> 8) & 0xffu);
    p[1] = (uint8_t)(v & 0xffu);
}

static inline void tk_w32(uint8_t *p, uint32_t v)
{
    tk_w16(p, v >> 16);
    tk_w16(p + 2, v & 0xffffu);
}

static inline uint16_t tk_r16(const uint8_t *p)
{
    return (uint16_t)(((uint32_t)p[0] << 8) | p[1]);
}

static inline uint32_t tk_r32(const uint8_t *p)
{
    return ((uint32_t)tk_r16(p) << 16) | tk_r16(p + 2);
}

/* One's complement sum, byte by byte: even offsets weigh 256. */
static inline uint64_t tk_add(uint64_t sum, const uint8_t *data, size_t length)
{
    size_t i;
    for (i = 0; i < length; i++) {
        sum += ((i & 1u) == 0u) ? ((uint64_t)data[i] << 8) : (uint64_t)data[i];
    }
    return sum;
}

static inline uint16_t tk_fold(uint64_t sum)
{
    while ((sum >> 16) != 0u) {
        sum = (sum & 0xffffu) + (sum >> 16);
    }
    return (uint16_t)(~sum & 0xffffu);
}

/* Checksum of the transport part of an unfragmented packet, with whatever is in the checksum field. */
static inline uint16_t tk_l4_residue(const uint8_t *p)
{
    size_t total = tk_r16(p + 2);
    size_t n = total - 20u;
    uint64_t sum = 0;
    if (p[9] != CG_PROTO_ICMP) {
        sum = tk_add(sum, p + 12, 8);
        sum += p[9];
        sum += (uint64_t)n;
    }
    sum = tk_add(sum, p + 20, n);
    return tk_fold(sum);
}

static inline size_t tk_l4_checksum_offset(uint8_t protocol)
{
    return (protocol == CG_PROTO_ICMP) ? 2u : ((protocol == CG_PROTO_UDP) ? 6u : 16u);
}

static inline void tk_fix_ip(uint8_t *p)
{
    tk_w16(p + 10, 0);
    tk_w16(p + 10, tk_fold(tk_add(0, p, 20)));
}

static inline void tk_fix_l4(uint8_t *p)
{
    size_t off = 20u + tk_l4_checksum_offset(p[9]);
    uint16_t c;
    tk_w16(p + off, 0);
    c = tk_l4_residue(p);
    if (p[9] == CG_PROTO_UDP && c == 0u) {
        c = 0xffffu;
    }
    tk_w16(p + off, c);
}

/* A whole, unfragmented packet with good header and transport checksums. */
static inline int tk_good(const uint8_t *p, size_t length)
{
    if (length < 20u || p[0] != 0x45u || tk_r16(p + 2) != length) {
        return 0;
    }
    if (tk_fold(tk_add(0, p, 20)) != 0u) {
        return 0;
    }
    if (p[9] == CG_PROTO_UDP && tk_r16(p + 26) == 0u) {
        return 1;
    }
    return tk_l4_residue(p) == 0u;
}

/* ---------------------------------------------------------------------------------------------- builders */

static inline size_t tk_ip(uint8_t *p, uint8_t protocol, uint32_t src, uint32_t dst, size_t payload)
{
    static uint16_t id = 100;
    memset(p, 0, 20);
    p[0] = 0x45;
    tk_w16(p + 2, (uint32_t)(20u + payload));
    id++;
    tk_w16(p + 4, id);
    p[8] = 64;
    p[9] = protocol;
    tk_w32(p + 12, src);
    tk_w32(p + 16, dst);
    tk_fix_ip(p);
    return 20u + payload;
}

static inline void tk_fill(uint8_t *p, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++) {
        p[i] = (uint8_t)(i * 7u + 3u);
    }
}

static inline size_t tk_udp(uint8_t *p, uint32_t src, uint32_t dst, uint16_t sport, uint16_t dport, size_t n)
{
    size_t total = tk_ip(p, CG_PROTO_UDP, src, dst, 8u + n);
    tk_w16(p + 20, sport);
    tk_w16(p + 22, dport);
    tk_w16(p + 24, (uint32_t)(8u + n));
    tk_fill(p + 28, n);
    tk_fix_l4(p);
    return total;
}

static inline size_t tk_tcp(uint8_t *p, uint32_t src, uint32_t dst, uint16_t sport, uint16_t dport, uint32_t seq,
                            uint32_t ack, uint8_t flags, const uint8_t *options, size_t option_bytes, size_t n)
{
    size_t header = 20u + option_bytes;
    size_t total = tk_ip(p, CG_PROTO_TCP, src, dst, header + n);
    memset(p + 20, 0, header);
    tk_w16(p + 20, sport);
    tk_w16(p + 22, dport);
    tk_w32(p + 24, seq);
    tk_w32(p + 28, ack);
    p[32] = (uint8_t)((header / 4u) << 4);
    p[33] = flags;
    tk_w16(p + 34, 4096);
    if (option_bytes != 0u) {
        memcpy(p + 40, options, option_bytes);
    }
    tk_fill(p + 20u + header, n);
    tk_fix_l4(p);
    return total;
}

static inline size_t tk_icmp(uint8_t *p, uint32_t src, uint32_t dst, uint8_t type, uint8_t code, uint32_t rest,
                             const uint8_t *payload, size_t n)
{
    size_t total = tk_ip(p, CG_PROTO_ICMP, src, dst, 8u + n);
    p[20] = type;
    p[21] = code;
    tk_w16(p + 22, 0);
    tk_w32(p + 24, rest);
    if (payload != NULL) {
        memcpy(p + 28, payload, n);
    } else {
        tk_fill(p + 28, n);
    }
    tk_fix_l4(p);
    return total;
}

static inline size_t tk_echo(uint8_t *p, uint32_t src, uint32_t dst, uint8_t type, uint16_t id, uint16_t seq,
                             size_t n)
{
    return tk_icmp(p, src, dst, type, 0, ((uint32_t)id << 16) | seq, NULL, n);
}

/* Cut fragment [offset, offset+n) of the payload of a whole packet into out. */
static inline size_t tk_frag(uint8_t *out, const uint8_t *whole, size_t offset, size_t n, int more)
{
    memcpy(out, whole, 20);
    memcpy(out + 20, whole + 20 + offset, n);
    tk_w16(out + 2, (uint32_t)(20u + n));
    tk_w16(out + 6, (uint32_t)((more ? 0x2000u : 0u) | (offset / 8u)));
    tk_fix_ip(out);
    return 20u + n;
}

/* ------------------------------------------------------------------------------------------------ gateway */

static cg_storage_t tk_storage;
static cg_t *tk_gw;
static uint8_t tk_out[CG_MAX_DATAGRAM];
static size_t tk_out_len;

static inline void tk_add_rule(cg_config_t *c, uint32_t address, uint8_t prefix, uint8_t protocol, uint16_t first,
                               uint16_t last)
{
    cg_rule_t *r = &c->rules[c->rule_count];
    r->address = address;
    r->prefix_length = prefix;
    r->protocol = protocol;
    r->port_first = first;
    r->port_last = last;
    c->rule_count++;
}

/* Route mode, a PBX and one other phone permitted, one DNS name. */
static inline void tk_config(cg_config_t *c)
{
    CHECK_EQ(cg_config_default(c), CG_OK);
    c->gw_lan_ip = TK_GWL;
    tk_add_rule(c, TK_PBX, 32, CG_PROTO_UDP, 5060, 5060);
    tk_add_rule(c, TK_PBX, 32, CG_PROTO_UDP, 10000, 20000);
    tk_add_rule(c, TK_PEER, 32, CG_PROTO_UDP, 4000, 4999);
    tk_add_rule(c, TK_PBX, 32, CG_PROTO_TCP, 5060, 5061);
    tk_add_rule(c, TK_PBX, 32, CG_PROTO_ICMP, 0, 0);
    memcpy(c->dns[0].name, "pbx.lan", 8);
    c->dns[0].address = TK_PBX;
    c->dns_count = 1;
}

static inline void tk_start(const cg_config_t *c)
{
    tk_gw = NULL;
    CHECK_EQ(cg_init(&tk_storage, c, &tk_gw), CG_OK);
}

static inline void tk_start_default(void)
{
    cg_config_t c;
    tk_config(&c);
    tk_start(&c);
}

static inline cg_verdict_t tk_in(cg_side_t side, const uint8_t *packet, size_t length, uint32_t now)
{
    cg_verdict_t v = CG_V_COUNT;
    CHECK_EQ(cg_input(tk_gw, side, packet, length, now, &v), CG_OK);
    return v;
}

/* Take one packet into tk_out; returns its length, 0 if none. */
static inline size_t tk_take(cg_side_t side, uint32_t now)
{
    tk_out_len = 0;
    CHECK_EQ(cg_output(tk_gw, side, now, tk_out, sizeof tk_out, &tk_out_len), CG_OK);
    return tk_out_len;
}

static inline cg_stats_t tk_stats(void)
{
    cg_stats_t s;
    memset(&s, 0, sizeof s);
    CHECK_EQ(cg_get_stats(tk_gw, &s), CG_OK);
    return s;
}

static inline uint32_t tk_count(cg_side_t side, cg_verdict_t verdict)
{
    cg_stats_t s = tk_stats();
    return s.verdicts[side][verdict];
}

static inline uint32_t tk_stale(cg_side_t side)
{
    cg_stats_t s = tk_stats();
    return s.voice_dropped_stale[side];
}

static inline uint32_t tk_oldest(cg_side_t side)
{
    cg_stats_t s = tk_stats();
    return s.voice_dropped_oldest[side];
}

static inline void tk_nothing_queued(uint32_t now)
{
    CHECK_EQ(tk_take(CG_SIDE_PHONE, now), 0);
    CHECK_EQ(tk_take(CG_SIDE_LAN, now), 0);
}

#endif
