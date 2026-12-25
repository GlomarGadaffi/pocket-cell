/* SPDX-License-Identifier: AGPL-3.0-or-later */
#ifndef CG_CHECKSUM_H_
#define CG_CHECKSUM_H_

/* The Internet checksum (RFC 1071) and its incremental update (RFC 1624).
 *
 * Bytes are taken as 16-bit big-endian words. Every uint16_t value here (a checksum, an old word, a new word) is
 * the numeric value of that word: the checksum field of a packet is stored as  p[0] = c >> 8, p[1] = c & 0xff,
 * on every host.
 *
 * These are pure functions with no failure path. Precondition: data != NULL, or length == 0. A length of at most
 * 65535 per call, and at most 65535 bytes summed in one chain, so the 32-bit accumulator cannot wrap.
 *
 * Test vectors from the RFCs (not from this code):
 *   RFC 1071 section 3: bytes 00 01 f2 03 f4 f5 f6 f7: folded sum 0xddf2, checksum 0x220d.
 *   RFC 1624 section 4: checksum 0xdd2f, a word changes 0x5555 -> 0x3285: new checksum 0x0000.
 */

#include <stddef.h>
#include <stdint.h>

/* Add bytes to a running sum. Start with sum 0. An odd final byte counts as the high byte of a word whose low byte
 * is zero, so only the last chunk of a chain may have an odd length. */
uint32_t cg_sum_add(uint32_t sum, const uint8_t *data, size_t length);

/* Fold the running sum to 16 bits and return its one's complement. */
uint16_t cg_sum_finish(uint32_t sum);

/* cg_sum_finish(cg_sum_add(0, data, length)). Over a header whose checksum field is correct, this returns 0. */
uint16_t cg_checksum(const uint8_t *data, size_t length);

/* RFC 1624 equation 3: HC' = ~(~HC + ~m + m'). The word must be 16-bit aligned relative to the start of the
 * checksummed data. The UDP rule "a computed 0 is sent as 0xffff, and a field of 0 means no checksum" (RFC 768)
 * is the caller's job. */
uint16_t cg_checksum_update16(uint16_t checksum, uint16_t old_word, uint16_t new_word);

/* The same for a 32-bit field, such as an IPv4 address: the high word first, then the low word. */
uint16_t cg_checksum_update32(uint16_t checksum, uint32_t old_value, uint32_t new_value);

#endif
