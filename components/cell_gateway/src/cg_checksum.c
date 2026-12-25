/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* The Internet checksum, RFC 1071, and incremental update, RFC 1624. */
#include "cg_checksum.h"

static uint16_t fold(uint32_t sum)
{
    /* two rounds suffice for any 32 bit value */
    sum = (sum & 0xffffu) + (sum >> 16);
    sum = (sum & 0xffffu) + (sum >> 16);
    return (uint16_t)sum;
}

uint32_t cg_sum_add(uint32_t sum, const uint8_t *data, size_t length)
{
    size_t i;
    for (i = 0; i + 1u < length; i += 2u) {
        sum += ((uint32_t)data[i] << 8) | (uint32_t)data[i + 1u];
    }
    if ((length & 1u) != 0u) {
        sum += (uint32_t)data[length - 1u] << 8;
    }
    return sum;
}

uint16_t cg_sum_finish(uint32_t sum)
{
    return (uint16_t)(~(uint32_t)fold(sum) & 0xffffu);
}

uint16_t cg_checksum(const uint8_t *data, size_t length)
{
    return cg_sum_finish(cg_sum_add(0u, data, length));
}

uint16_t cg_checksum_update16(uint16_t checksum, uint16_t old_word, uint16_t new_word)
{
    uint32_t sum = (~(uint32_t)checksum & 0xffffu) + (~(uint32_t)old_word & 0xffffu) + (uint32_t)new_word;
    return cg_sum_finish(sum);
}

uint16_t cg_checksum_update32(uint16_t checksum, uint32_t old_value, uint32_t new_value)
{
    checksum = cg_checksum_update16(checksum, (uint16_t)(old_value >> 16), (uint16_t)(new_value >> 16));
    return cg_checksum_update16(checksum, (uint16_t)(old_value & 0xffffu), (uint16_t)(new_value & 0xffffu));
}
