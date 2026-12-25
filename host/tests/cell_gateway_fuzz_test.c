/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Fuzzing with a fixed seed: random bytes, mutated valid packets with repaired checksums, and shuffled, lost and
 * overlapping fragments, in route and NAT mode. Each input sits in a heap block of exactly its length and each
 * output buffer is exactly one MTU, so that AddressSanitizer (POCKET_CELL_ASAN=1) sees any overrun.
 *
 * Checked on every packet that comes out: it is well formed with good checksums (fragments are put back together
 * here first), and default deny holds: nothing leaves on the LAN except to a permitted peer, and nothing reaches
 * the phone from an unpermitted one other than ICMP errors and TCP resets. */

#include <stdlib.h>

#include "cell_gateway_testkit.h"

#define INPUTS        3000000u
#define PER_INSTANCE  4000u

static uint32_t rng_state = 0x5eed5eedu;

static uint32_t rnd(uint32_t n)
{
    rng_state ^= rng_state << 13;
    rng_state ^= rng_state >> 17;
    rng_state ^= rng_state << 5;
    return rng_state % n;
}

static cg_config_t config;
static uint32_t now;
static unsigned long outputs;
static unsigned long verified_reassembled;
static unsigned long per_verdict[CG_V_COUNT];

/* ---------------------------------------------------------------------------------------------- outputs */

typedef struct {
    uint32_t src, dst;
    uint16_t id;
    uint8_t protocol;
    int used;
    size_t have;
    uint8_t data[CG_MAX_DATAGRAM];
} joiner_t;

static joiner_t joiners[2][12];
static unsigned next_joiner[2];
static uint8_t *out_buffer[2];
static size_t out_mtu[2];

static int permitted_peer(uint32_t address)
{
    return address == TK_PBX || address == TK_PEER;
}

static void check_whole(const uint8_t *p, size_t n)
{
    size_t l4 = n - 20u;
    if (p[9] == CG_PROTO_UDP) {
        CHECK(l4 >= 8u && tk_r16(p + 24) == l4);
        CHECK(tk_r16(p + 26) == 0u || tk_l4_residue(p) == 0u);
    } else if (p[9] == CG_PROTO_TCP) {
        CHECK(l4 >= 20u && tk_l4_residue(p) == 0u);
    } else {
        CHECK(p[9] == CG_PROTO_ICMP);
        CHECK(l4 >= 8u && tk_l4_residue(p) == 0u);
    }
}

static void check_addresses(cg_side_t side, const uint8_t *p)
{
    uint32_t src = tk_r32(p + 12);
    uint32_t dst = tk_r32(p + 16);
    int first = (tk_r16(p + 6) & 0x1fffu) == 0u;
    if (side == CG_SIDE_LAN) {
        CHECK(permitted_peer(dst));
        if (config.mode == CG_MODE_NAT) {
            CHECK(src == TK_GWL);
        } else {
            CHECK(src == TK_PHONE || src == TK_GWL);
        }
    } else {
        CHECK(dst == TK_PHONE);
        if (src != TK_GWP && !permitted_peer(src)) {
            /* only an ICMP error from a router, or a reset in the name of the refused destination */
            if (p[9] == CG_PROTO_TCP) {
                CHECK(first && p[0] == 0x45 && tk_r16(p + 2) == 40u && (p[33] & TK_RST) != 0u);
            } else {
                CHECK(p[9] == CG_PROTO_ICMP && (!first || p[20] == 3u || p[20] == 11u || p[20] == 12u));
            }
        }
    }
}

static void check_output(cg_side_t side, const uint8_t *p, size_t n)
{
    uint16_t field;
    size_t offset;
    unsigned i;
    joiner_t *j = NULL;

    outputs++;
    CHECK(n >= 20u && n <= out_mtu[side]);
    if (n < 20u) {
        return;
    }
    CHECK(p[0] == 0x45 && tk_r16(p + 2) == n);
    CHECK(tk_fold(tk_add(0, p, 20)) == 0u);
    check_addresses(side, p);
    field = tk_r16(p + 6);
    offset = (size_t)(field & 0x1fffu) * 8u;
    if ((field & 0x3fffu) == 0u) {
        check_whole(p, n);
        return;
    }
    CHECK((field & 0x4000u) == 0u);
    CHECK((field & 0x2000u) == 0u || (n - 20u) % 8u == 0u);
    for (i = 0; i < 12u; i++) {
        joiner_t *c = &joiners[side][i];
        if (c->used && c->src == tk_r32(p + 12) && c->dst == tk_r32(p + 16) && c->id == tk_r16(p + 4) &&
            c->protocol == p[9]) {
            j = c;
        }
    }
    if (offset == 0u) {
        if (j == NULL) {
            j = &joiners[side][next_joiner[side]++ % 12u];
        }
        j->used = 1;
        j->src = tk_r32(p + 12);
        j->dst = tk_r32(p + 16);
        j->id = tk_r16(p + 4);
        j->protocol = p[9];
        j->have = 0;
        memcpy(j->data, p, 20);
    }
    if (j == NULL || j->have != offset || 20u + offset + (n - 20u) > sizeof j->data) {
        return; /* the earlier fragments went stale or were pushed out */
    }
    memcpy(j->data + 20u + offset, p + 20, n - 20u);
    j->have += n - 20u;
    if ((field & 0x2000u) == 0u) {
        tk_w16(j->data + 2, (uint32_t)(20u + j->have));
        check_whole(j->data, 20u + j->have);
        verified_reassembled++;
        j->used = 0;
    }
}

static void drain(cg_side_t side, unsigned most)
{
    unsigned i;
    for (i = 0; i < most; i++) {
        size_t n = 0;
        CHECK_EQ(cg_output(tk_gw, side, now, out_buffer[side], out_mtu[side], &n), CG_OK);
        if (n == 0u) {
            return;
        }
        check_output(side, out_buffer[side], n);
    }
}

/* ----------------------------------------------------------------------------------------------- inputs */

static cg_verdict_t feed(cg_side_t side, const uint8_t *p, size_t n)
{
    cg_verdict_t v = CG_V_COUNT;
    uint8_t *exact = (uint8_t *)malloc(n);
    CHECK(exact != NULL);
    if (exact == NULL) {
        return v;
    }
    memcpy(exact, p, n);
    CHECK_EQ(cg_input(tk_gw, side, exact, n, now, &v), CG_OK);
    CHECK(v < CG_V_COUNT);
    CHECK(memcmp(exact, p, n) == 0);
    free(exact);
    if (v < CG_V_COUNT) {
        per_verdict[v]++;
    }
    return v;
}

static uint32_t some_address(cg_side_t side, int destination)
{
    static const uint32_t lan[] = {TK_PBX, TK_PBX, TK_PBX, TK_PEER, TK_ROGUE, TK_ROUTER};
    uint32_t pick = rnd(64);
    if (pick == 0u) {
        return rnd(0xffffffffu);
    }
    if (pick == 1u) {
        return destination ? TK_GWL : TK_GWP;
    }
    if (side == CG_SIDE_PHONE) {
        if (!destination) {
            return TK_PHONE;
        }
        return (rnd(4) == 0u) ? TK_GWP : lan[rnd(6)];
    }
    if (destination) {
        if (config.mode == CG_MODE_NAT) {
            return TK_GWL;
        }
        return (rnd(8) == 0u) ? TK_GWL : TK_PHONE;
    }
    return lan[rnd(6)];
}

static uint16_t some_port(void)
{
    static const uint16_t ports[] = {5060, 5060, 5061, 4000, 4000, 4001, 10000, 10001, 53, 15000, 15001, 49152};
    return (rnd(16) == 0u) ? (uint16_t)rnd(65536) : ports[rnd(12)];
}

static size_t some_size(void)
{
    uint32_t pick = rnd(32);
    if (pick == 0u) {
        return rnd(CG_MAX_DATAGRAM - 60u);
    }
    if (pick < 4u) {
        return rnd(700);
    }
    return rnd(48);
}

static size_t make_dns(uint8_t *p)
{
    static const uint8_t q[] = {3, 'p', 'b', 'x', 3, 'l', 'a', 'n', 0, 0, 1, 0, 1};
    uint8_t m[64];
    memset(m, 0, sizeof m);
    tk_w16(m, rnd(65536));
    tk_w16(m + 4, 1);
    memcpy(m + 12, q, sizeof q);
    if (rnd(2) == 0u) {
        m[13 + rnd(3)] = (uint8_t)('a' + rnd(26));
    }
    (void)tk_udp(p, TK_PHONE, TK_GWP, some_port(), 53, 12u + sizeof q);
    memcpy(p + 28, m, 12u + sizeof q);
    tk_fix_l4(p);
    return 28u + 12u + sizeof q;
}

/* A packet that is valid as far as its own bytes go. */
static size_t make_valid(uint8_t *p, cg_side_t side)
{
    uint32_t src = some_address(side, 0);
    uint32_t dst = some_address(side, 1);
    uint32_t kind = rnd(16);
    if (kind < 5u) {
        return tk_udp(p, src, dst, some_port(), some_port(), some_size());
    }
    if (kind < 8u) {
        static const uint8_t flags[] = {TK_SYN, TK_SYN | TK_ACK, TK_ACK, TK_FIN | TK_ACK, TK_RST};
        static const uint8_t options[8] = {2, 4, 0x05, 0xb4, 1, 3, 3, 7};
        size_t n = (rnd(2) == 0u) ? 0u : 8u;
        return tk_tcp(p, src, dst, some_port(), some_port(), rnd(0xffffffffu), rnd(0xffffffffu), flags[rnd(5)],
                      options, n, some_size());
    }
    if (kind < 11u) {
        return tk_echo(p, src, dst, (uint8_t)((rnd(2) == 0u) ? 8 : 0), (uint16_t)rnd(4), (uint16_t)rnd(100),
                       some_size());
    }
    if (kind < 14u) {
        /* an ICMP error quoting what a packet the other way would look like after the gateway */
        uint8_t q[CG_MAX_DATAGRAM];
        uint32_t peer = (rnd(2) == 0u) ? TK_PBX : TK_PEER;
        uint32_t ours = (config.mode == CG_MODE_NAT) ? TK_GWL : TK_PHONE;
        uint32_t qsrc = (side == CG_SIDE_LAN) ? ours : peer;
        uint32_t qdst = (side == CG_SIDE_LAN) ? peer : TK_PHONE;
        uint16_t a = some_port();
        uint16_t b = some_port();
        static const uint8_t types[] = {3, 3, 11, 12, 5};
        size_t n;
        if (rnd(4) == 0u) {
            (void)tk_echo(q, qsrc, qdst, (uint8_t)((rnd(2) == 0u) ? 8 : 0), (uint16_t)rnd(4), 1, 8);
        } else if (rnd(2) == 0u) {
            (void)tk_udp(q, qsrc, qdst, a, b, 8);
        } else {
            (void)tk_tcp(q, qsrc, qdst, a, b, 1, 1, TK_ACK, NULL, 0, 0);
        }
        n = 28u + rnd(tk_r16(q + 2) - 27u);
        return tk_icmp(p, (side == CG_SIDE_LAN && rnd(2) == 0u) ? TK_ROUTER : ((side == CG_SIDE_LAN) ? peer : TK_PHONE),
                       (side == CG_SIDE_LAN) ? qsrc : peer, types[rnd(5)], (uint8_t)rnd(5), 0, q, n);
    }
    if (kind == 14u) {
        return make_dns(p);
    }
    return tk_echo(p, (side == CG_SIDE_PHONE) ? TK_PHONE : TK_PBX, (side == CG_SIDE_PHONE) ? TK_GWP : TK_GWL, 8,
                   (uint16_t)rnd(8), 1, some_size());
}

static void repair(uint8_t *p, size_t n)
{
    size_t total;
    if (n < 20u) {
        return;
    }
    total = tk_r16(p + 2);
    tk_fix_ip(p);
    if (total >= 20u && total <= n && (tk_r16(p + 6) & 0x3fffu) == 0u &&
        (p[9] == CG_PROTO_ICMP || p[9] == CG_PROTO_UDP || p[9] == CG_PROTO_TCP) &&
        total >= 22u + tk_l4_checksum_offset(p[9])) {
        tk_fix_l4(p);
    }
}

static void mutate(uint8_t *p, size_t *n)
{
    uint32_t changes = 1u + rnd(4);
    uint32_t i;
    for (i = 0; i < changes; i++) {
        uint32_t where = rnd(8);
        size_t at = (where < 5u) ? rnd(48) : rnd((uint32_t)*n + 1u);
        if (at >= *n) {
            continue;
        }
        switch (rnd(4)) {
        case 0: p[at] ^= (uint8_t)(1u << rnd(8)); break;
        case 1: p[at] = (uint8_t)rnd(256); break;
        case 2: p[at] = (uint8_t)((rnd(2) == 0u) ? 0 : 0xff); break;
        default: p[at] = (uint8_t)(p[at] + 1u); break;
        }
    }
    if (rnd(16) == 0u) {
        *n = rnd((uint32_t)*n + 1u);
    }
    if (rnd(8) != 0u) {
        repair(p, *n);
    }
}

/* Cut a valid datagram into pieces and deliver them shuffled, with losses, repeats and damage. */
static unsigned feed_fragments(cg_side_t side)
{
    static uint8_t whole[CG_MAX_DATAGRAM + 64u];
    static uint8_t piece[CG_MAX_DATAGRAM + 64u];
    size_t offsets[8];
    size_t sizes[8];
    unsigned count = 0;
    unsigned sent = 0;
    unsigned i;
    size_t total = make_valid(whole, side);
    size_t payload = total - 20u;
    size_t at = 0;
    size_t step;

    if (rnd(32) == 0u) {
        payload = CG_MAX_DATAGRAM - 20u + rnd(2) * 8u; /* at and past the limit */
        total = tk_udp(whole, tk_r32(whole + 12), tk_r32(whole + 16), 4000, 5060, payload - 8u);
    }
    if (rnd(8) == 0u) {
        tk_w16(whole + 6, 0x4000);
    }
    step = ((payload / (2u + rnd(3))) / 8u) * 8u;
    if (step == 0u) {
        step = 8u;
    }
    while (at < payload && count < 8u) {
        size_t size = (payload - at <= step || count == 7u) ? payload - at : step;
        offsets[count] = at;
        sizes[count] = size;
        at += size;
        count++;
    }
    for (i = count; i > 1u; i--) { /* shuffle */
        unsigned other = rnd(i);
        size_t o = offsets[i - 1u];
        size_t s = sizes[i - 1u];
        offsets[i - 1u] = offsets[other];
        sizes[i - 1u] = sizes[other];
        offsets[other] = o;
        sizes[other] = s;
    }
    for (i = 0; i < count; i++) {
        size_t offset = offsets[i];
        size_t size = sizes[i];
        size_t n;
        uint32_t fault = rnd(32);
        if (fault == 0u) {
            continue; /* lost */
        }
        if (fault == 1u && offset >= 8u) {
            offset -= 8u; /* overlap */
        }
        if (fault == 2u && size > 8u) {
            size -= 8u;
        }
        n = tk_frag(piece, whole, offset, size, offsets[i] + sizes[i] < payload);
        tk_w16(piece + 6, (uint32_t)(tk_r16(piece + 6) | (tk_r16(whole + 6) & 0x4000u)));
        tk_fix_ip(piece);
        if (fault == 3u) {
            mutate(piece, &n);
        }
        (void)feed(side, piece, n);
        sent++;
        if (fault == 4u) {
            (void)feed(side, piece, n); /* repeated */
            sent++;
        }
    }
    return sent;
}

static void new_instance(unsigned instance)
{
    static const uint16_t mtus[] = {68, 254, 254, 1500, 576};
    unsigned i;
    tk_config(&config);
    tk_add_rule(&config, TK_PEER, 32, CG_PROTO_ICMP, 0, 0);
    tk_add_rule(&config, TK_PEER, 32, CG_PROTO_TCP, 1, 65535);
    config.phone_mtu = mtus[instance % 5u];
    config.lan_mtu = (uint16_t)(((instance % 3u) == 0u) ? 576 : 1500);
    config.errors_per_second = (uint16_t)(((instance % 4u) == 0u) ? 3 : 1000);
    config.udp_timeout_ms = 20000;
    config.icmp_timeout_ms = 5000;
    config.tcp_transitory_timeout_ms = 10000;
    if ((instance % 2u) == 1u) {
        config.mode = CG_MODE_NAT;
        config.nat_port_last = (uint16_t)(config.nat_port_first + 3u);
        config.forward_count = 2;
        config.forwards[0].protocol = CG_PROTO_UDP;
        config.forwards[0].lan_port = 15000;
        config.forwards[0].phone_port = 4000;
        config.forwards[0].port_count = 2;
        config.forwards[1].protocol = CG_PROTO_TCP;
        config.forwards[1].lan_port = 5060;
        config.forwards[1].phone_port = 5060;
        config.forwards[1].port_count = 2;
    }
    tk_start(&config);
    out_mtu[CG_SIDE_PHONE] = config.phone_mtu;
    out_mtu[CG_SIDE_LAN] = config.lan_mtu;
    for (i = 0; i < 2u; i++) {
        free(out_buffer[i]);
        out_buffer[i] = (uint8_t *)malloc(out_mtu[i]);
        CHECK(out_buffer[i] != NULL);
    }
    memset(joiners, 0, sizeof joiners);
    now = (instance % 7u == 3u) ? 0xffff0000u : rnd(100000);
}

/* Optional arguments: seed and number of inputs, for longer runs by hand. */
int main(int argc, char **argv)
{
    static uint8_t p[CG_MAX_DATAGRAM + 1024u]; /* random inputs go up to 5000 bytes */
    unsigned long inputs = 0;
    unsigned long at_start = 0;
    unsigned instance = 0;
    unsigned long stats_total = 0;
    unsigned v;
    unsigned long limit = INPUTS;

    if (argc > 1) {
        rng_state = (uint32_t)strtoul(argv[1], NULL, 0) | 1u;
    }
    if (argc > 2) {
        limit = strtoul(argv[2], NULL, 0);
    }
    new_instance(instance);
    while (inputs < limit) {
        cg_side_t side = (rnd(2) == 0u) ? CG_SIDE_PHONE : CG_SIDE_LAN;
        uint32_t kind = rnd(100);
        if (inputs - at_start >= PER_INSTANCE) {
            cg_stats_t s = tk_stats();
            for (v = 0; v < CG_V_COUNT; v++) {
                stats_total += s.verdicts[0][v] + s.verdicts[1][v];
            }
            at_start = inputs;
            new_instance(++instance);
        }
        now += rnd(20);
        if (rnd(500) == 0u) {
            now += rnd(30000);
        }
        if (kind < 8u) { /* random bytes, sometimes with a believable first word */
            size_t n = rnd((rnd(32) == 0u) ? 5000u : 80u);
            size_t i;
            for (i = 0; i < n; i++) {
                p[i] = (uint8_t)rnd(256);
            }
            if (n >= 20u && rnd(2) == 0u) {
                p[0] = 0x45;
                tk_w16(p + 2, (uint32_t)n);
                if (rnd(2) == 0u) {
                    tk_w16(p + 6, 0);
                    p[9] = (uint8_t)((rnd(2) == 0u) ? CG_PROTO_UDP : CG_PROTO_TCP);
                    tk_w32(p + 12, some_address(side, 0));
                    tk_w32(p + 16, some_address(side, 1));
                }
                tk_fix_ip(p);
            }
            (void)feed(side, p, n);
            inputs++;
        } else if (kind < 14u) {
            inputs += feed_fragments(side);
        } else {
            size_t n = make_valid(p, side);
            if (rnd(16) == 0u) {
                p[8] = (uint8_t)rnd(3);
                tk_fix_ip(p);
            }
            if (rnd(16) == 0u) {
                tk_w16(p + 6, 0x4000);
                tk_fix_ip(p);
            }
            if (kind < 55u) {
                mutate(p, &n);
            }
            (void)feed(side, p, n);
            inputs++;
        }
        if (rnd(3) != 0u) {
            drain((rnd(2) == 0u) ? CG_SIDE_PHONE : CG_SIDE_LAN, 1u + rnd(4));
        }
        if (rnd(64) == 0u) {
            drain(CG_SIDE_PHONE, 200);
            drain(CG_SIDE_LAN, 200);
        }
        if (rnd(100) == 0u) {
            CHECK_EQ(cg_tick(tk_gw, now), CG_OK);
        }
        if (tk_failures > 20) {
            printf("stopping after input %lu, instance %u\n", inputs, instance);
            break;
        }
    }
    {
        cg_stats_t s = tk_stats();
        for (v = 0; v < CG_V_COUNT; v++) {
            stats_total += s.verdicts[0][v] + s.verdicts[1][v];
        }
    }
    CHECK_EQ(stats_total, inputs);
    /* the run means something only if it reached every outcome */
    printf("inputs %lu, instances %u, outputs %lu, fragmented outputs rechecked %lu\nverdicts:", inputs,
           instance + 1u, outputs, verified_reassembled);
    for (v = 0; v < CG_V_COUNT; v++) {
        printf(" %u=%lu", v, per_verdict[v]);
        CHECK(per_verdict[v] > 100u);
    }
    printf("\n");
    free(out_buffer[0]);
    free(out_buffer[1]);
    return tk_report();
}
