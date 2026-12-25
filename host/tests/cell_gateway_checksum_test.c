/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* cg_checksum.h against published examples, and incremental update against a full recompute. */

#include "cell_gateway_testkit.h"
#include "cg_checksum.h"

static uint32_t rng_state = 0x1234abcdu;

static uint32_t rng(void)
{
    rng_state ^= rng_state << 13;
    rng_state ^= rng_state >> 17;
    rng_state ^= rng_state << 5;
    return rng_state;
}

/* RFC 1071 section 3, https://www.rfc-editor.org/rfc/rfc1071: sum ddf2. */
static void rfc1071(void)
{
    static const uint8_t data[8] = {0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7};
    uint32_t sum = cg_sum_add(0, data, sizeof data);
    CHECK_EQ(cg_sum_finish(sum), 0x220d);
    CHECK_EQ(cg_checksum(data, sizeof data), 0x220d);
    /* a chain split on an even boundary gives the same result */
    CHECK_EQ(cg_sum_finish(cg_sum_add(cg_sum_add(0, data, 2), data + 2, 6)), 0x220d);
}

/* RFC 1624 section 4, https://www.rfc-editor.org/rfc/rfc1624. */
static void rfc1624(void)
{
    CHECK_EQ(cg_checksum_update16(0xdd2f, 0x5555, 0x3285), 0x0000);
}

/* https://en.wikipedia.org/wiki/Internet_checksum, the IPv4 header example. */
static void ipv4_header_example(void)
{
    uint8_t h[20] = {0x45, 0x00, 0x00, 0x73, 0x00, 0x00, 0x40, 0x00, 0x40, 0x11,
                     0x00, 0x00, 0xc0, 0xa8, 0x00, 0x01, 0xc0, 0xa8, 0x00, 0xc7};
    CHECK_EQ(cg_checksum(h, sizeof h), 0xb861);
    h[10] = 0xb8;
    h[11] = 0x61;
    CHECK_EQ(cg_checksum(h, sizeof h), 0x0000);
}

static void edges(void)
{
    static const uint8_t odd[3] = {0x12, 0x34, 0x56};
    /* 0x1234 + 0x5600 = 0x6834, complemented 0x97cb */
    CHECK_EQ(cg_checksum(odd, 3), 0x97cb);
    CHECK_EQ(cg_checksum(odd, 0), 0xffff);
    CHECK_EQ(cg_checksum(NULL, 0), 0xffff);
}

/* 65535 bytes of 0xff: the sum of 0xffff words plus 0xff00 folds to 0xff00. */
static void longest(void)
{
    static uint8_t big[65535];
    memset(big, 0xff, sizeof big);
    CHECK_EQ(cg_checksum(big, sizeof big), 0x00ff);
}

static void incremental_against_full(void)
{
    uint8_t data[40];
    unsigned trial;
    unsigned mismatches16 = 0;
    unsigned mismatches32 = 0;
    for (trial = 0; trial < 200000u; trial++) {
        size_t i;
        size_t at;
        uint16_t before;
        uint16_t after;
        for (i = 0; i < sizeof data; i++) {
            data[i] = (uint8_t)rng();
        }
        data[0] = 0x45; /* never all zero, as in a real header */
        before = tk_fold(tk_add(0, data, sizeof data));
        at = 2u + 2u * (rng() % 17u);
        {
            uint16_t old_word = tk_r16(data + at);
            uint16_t new_word = (uint16_t)rng();
            if ((trial % 16u) == 0u) {
                new_word = 0xffffu;
            } else if ((trial % 16u) == 1u) {
                new_word = 0;
            }
            tk_w16(data + at, new_word);
            after = tk_fold(tk_add(0, data, sizeof data));
            if (cg_checksum_update16(before, old_word, new_word) != after) {
                mismatches16++;
            }
        }
        before = after;
        {
            uint32_t old_value = tk_r32(data + at);
            uint32_t new_value = rng();
            tk_w32(data + at, new_value);
            after = tk_fold(tk_add(0, data, sizeof data));
            if (cg_checksum_update32(before, old_value, new_value) != after) {
                mismatches32++;
            }
        }
    }
    CHECK_EQ(mismatches16, 0);
    CHECK_EQ(mismatches32, 0);
}

int main(void)
{
    rfc1071();
    rfc1624();
    ipv4_header_example();
    edges();
    longest();
    incremental_against_full();
    return tk_report();
}
