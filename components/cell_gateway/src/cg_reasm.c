/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Step 4: reassembly into fixed slots. Any overlap other than an exact duplicate discards the datagram. */
#include "cg_internal.h"

static bool map_get(const uint8_t *map, size_t block)
{
    return (map[block / 8u] & (1u << (block % 8u))) != 0u;
}

static void map_set(uint8_t *map, size_t block)
{
    map[block / 8u] = (uint8_t)(map[block / 8u] | (1u << (block % 8u)));
}

static cg_reasm_t *find_slot(cg_t *gw, cg_side_t side, const uint8_t *packet)
{
    size_t i;
    for (i = 0; i < CG_REASSEMBLY_PER_SIDE; i++) {
        cg_reasm_t *s = &gw->reasm[side][i];
        if (s->in_use && s->source == cg_get32(packet + 12) && s->destination == cg_get32(packet + 16) &&
            s->protocol == packet[9] && s->identification == cg_get16(packet + 4)) {
            return s;
        }
    }
    return NULL;
}

/* A free slot, or on the phone side the longest idle one of at least CG_REASSEMBLY_IDLE_MS, else NULL. */
static cg_reasm_t *take_slot(cg_t *gw, cg_side_t side, uint32_t now_ms)
{
    cg_reasm_t *idle = NULL;
    uint32_t longest = 0u;
    size_t i;
    for (i = 0; i < CG_REASSEMBLY_PER_SIDE; i++) {
        cg_reasm_t *s = &gw->reasm[side][i];
        uint32_t age = (uint32_t)(now_ms - s->last_ms);
        if (!s->in_use) {
            return s;
        }
        if (age >= CG_REASSEMBLY_IDLE_MS && (idle == NULL || age > longest)) {
            idle = s;
            longest = age;
        }
    }
    if (side != CG_SIDE_PHONE || idle == NULL) {
        return NULL;
    }
    gw->stats.reassembly_evicted++;
    return idle;
}

static cg_reasm_t *new_slot(cg_t *gw, cg_side_t side, const uint8_t *packet, uint32_t now_ms)
{
    cg_reasm_t *s = take_slot(gw, side, now_ms);
    if (s == NULL) {
        return NULL;
    }
    s->in_use = true;
    s->source = cg_get32(packet + 12);
    s->destination = cg_get32(packet + 16);
    s->protocol = packet[9];
    s->identification = cg_get16(packet + 4);
    s->start_ms = now_ms;
    s->last_ms = now_ms;
    s->total = 0u;
    s->received = 0u;
    s->max_end = 0u;
    memset(s->held, 0, sizeof s->held);
    memset(s->starts, 0, sizeof s->starts);
    return s;
}

/* The fragment [offset, end) is the same as one already stored. */
static bool exact_duplicate(const cg_reasm_t *s, const uint8_t *payload, size_t offset, size_t end, bool more)
{
    size_t first = offset / 8u;
    size_t past = (end + 7u) / 8u;
    size_t block;
    if (more ? (s->total != 0u && end >= s->total) : (end != s->total)) {
        return false;
    }
    if (!map_get(s->starts, first)) {
        return false;
    }
    for (block = first; block < past; block++) {
        if (!map_get(s->held, block) || (block != first && map_get(s->starts, block))) {
            return false;
        }
    }
    if (past < CG_MAX_DATAGRAM / 8u && map_get(s->held, past) && !map_get(s->starts, past)) {
        return false; /* the stored fragment is longer */
    }
    return memcmp(s->data + CG_IP_HEADER + offset, payload, end - offset) == 0;
}

static bool any_held(const cg_reasm_t *s, size_t offset, size_t end)
{
    size_t block;
    for (block = offset / 8u; block < (end + 7u) / 8u; block++) {
        if (map_get(s->held, block)) {
            return true;
        }
    }
    return false;
}

static void store(cg_reasm_t *s, const uint8_t *packet, size_t offset, size_t n, bool more)
{
    size_t end = offset + n;
    size_t block;
    memcpy(s->data + CG_IP_HEADER + offset, packet + CG_IP_HEADER, n);
    for (block = offset / 8u; block < (end + 7u) / 8u; block++) {
        map_set(s->held, block);
    }
    map_set(s->starts, offset / 8u);
    s->received = (uint16_t)(s->received + n);
    if (end > s->max_end) {
        s->max_end = (uint16_t)end;
    }
    if (!more) {
        s->total = (uint16_t)end;
    }
    if (offset == 0u) {
        memcpy(s->data, packet, CG_IP_HEADER);
    }
}

/* Turn the header of the first fragment into the header of the whole datagram. */
static void finish_header(cg_reasm_t *s)
{
    uint8_t *h = s->data;
    cg_put16(h + 2, (uint16_t)(CG_IP_HEADER + s->total));
    cg_put16(h + 6, (uint16_t)(cg_get16(h + 6) & CG_FLAG_DF));
    cg_put16(h + 10, 0u);
    cg_put16(h + 10, cg_checksum(h, CG_IP_HEADER));
}

bool cg_reassemble(cg_t *gw, cg_side_t side, const uint8_t *packet, size_t total, uint32_t now_ms,
                   cg_reasm_t **slot, cg_verdict_t *verdict)
{
    uint16_t field = cg_get16(packet + 6);
    bool more = (field & CG_FLAG_MF) != 0u;
    size_t offset = (size_t)(field & CG_FRAG_OFFSET) * 8u;
    size_t n = total - CG_IP_HEADER;
    size_t end = offset + n;
    cg_reasm_t *s;

    if (n == 0u || (more && (n % 8u) != 0u)) {
        *verdict = CG_V_DROP_MALFORMED;
        return false;
    }
    s = find_slot(gw, side, packet);
    if (end > CG_REASM_PAYLOAD) {
        if (s != NULL) {
            s->in_use = false;
        }
        *verdict = CG_V_DROP_TOO_BIG;
        return false;
    }
    if (s == NULL) {
        s = new_slot(gw, side, packet, now_ms);
        if (s == NULL) {
            *verdict = CG_V_DROP_TABLE_FULL;
            return false;
        }
    }
    if (any_held(s, offset, end)) {
        if (exact_duplicate(s, packet + CG_IP_HEADER, offset, end, more)) {
            *verdict = CG_V_FRAGMENT_HELD;
        } else {
            s->in_use = false;
            *verdict = CG_V_DROP_FRAGMENT;
        }
        return false;
    }
    /* a second final fragment, a final one before data already held, or data past the known end */
    if (more ? (s->total != 0u && end >= s->total) : (s->total != 0u || s->max_end > end)) {
        s->in_use = false;
        *verdict = CG_V_DROP_FRAGMENT;
        return false;
    }
    store(s, packet, offset, n, more);
    s->last_ms = now_ms;
    if (s->total == 0u || s->received != s->total) {
        *verdict = CG_V_FRAGMENT_HELD;
        return false;
    }
    finish_header(s);
    *slot = s;
    return true;
}
