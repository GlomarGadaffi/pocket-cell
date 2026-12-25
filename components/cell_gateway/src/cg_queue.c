/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Step 12 and cg_output: one FIFO per class and output side, with fragmentation as packets leave. */
#include "cg_internal.h"

static uint8_t depth_of(cg_class_t class_)
{
    if (class_ == CG_CLASS_VOICE) {
        return CG_VOICE_QUEUE_DEPTH;
    }
    return (class_ == CG_CLASS_SIP) ? CG_SIP_QUEUE_DEPTH : CG_OTHER_QUEUE_DEPTH;
}

static uint8_t *entry_data(cg_t *gw, cg_side_t side, cg_class_t class_, size_t index)
{
    cg_buffers_t *b = &gw->buffers[side];
    if (class_ == CG_CLASS_VOICE) {
        return b->voice[index];
    }
    return (class_ == CG_CLASS_SIP) ? b->sip[index] : b->other[index];
}

cg_class_t cg_classify(const cg_t *gw, uint8_t protocol, uint16_t port_a, uint16_t port_b, size_t length)
{
    const cg_config_t *c = &gw->config;
    bool sip = port_a == c->sip_port || port_b == c->sip_port;
    if (protocol == CG_PROTO_UDP && !sip && port_a >= c->rtp_port_first && port_a <= c->rtp_port_last &&
        port_b >= c->rtp_port_first && port_b <= c->rtp_port_last) {
        return (length <= CG_VOICE_MAX_BYTES) ? CG_CLASS_VOICE : CG_CLASS_OTHER;
    }
    if (protocol != CG_PROTO_ICMP && sip) {
        return CG_CLASS_SIP;
    }
    return CG_CLASS_OTHER;
}

static void pop(cg_queue_t *q, uint8_t depth)
{
    q->head = (uint8_t)((q->head + 1u) % depth);
    q->count--;
    q->sent = 0u;
}

bool cg_queue_has_room(const cg_t *gw, cg_side_t out_side, cg_class_t class_)
{
    return class_ == CG_CLASS_VOICE || gw->queues[out_side][class_].count < depth_of(class_);
}

/* The buffer for the next entry, or NULL when a SIP or other queue is full. A full voice queue loses its oldest.
 * Nothing is queued until cg_queue_commit. */
uint8_t *cg_queue_reserve(cg_t *gw, cg_side_t out_side, cg_class_t class_)
{
    cg_queue_t *q = &gw->queues[out_side][class_];
    uint8_t depth = depth_of(class_);
    if (q->count >= depth) {
        if (class_ != CG_CLASS_VOICE) {
            return NULL;
        }
        pop(q, depth);
        gw->stats.voice_dropped_oldest[out_side]++;
    }
    return entry_data(gw, out_side, class_, ((size_t)q->head + q->count) % depth);
}

void cg_queue_commit(cg_t *gw, cg_side_t out_side, cg_class_t class_, uint16_t length, uint32_t now_ms)
{
    cg_queue_t *q = &gw->queues[out_side][class_];
    size_t index = ((size_t)q->head + q->count) % depth_of(class_);
    q->length[index] = length;
    q->time_ms[index] = now_ms;
    q->count++;
}

static void discard_stale_voice(cg_t *gw, cg_side_t side, uint32_t now_ms)
{
    cg_queue_t *q = &gw->queues[side][CG_CLASS_VOICE];
    size_t i;
    for (i = 0; i < CG_VOICE_QUEUE_DEPTH && q->count != 0u; i++) {
        if ((uint32_t)(now_ms - q->time_ms[q->head]) <= gw->config.voice_max_age_ms) {
            return; /* first in, first out: the rest are younger */
        }
        pop(q, CG_VOICE_QUEUE_DEPTH);
        gw->stats.voice_dropped_stale[side]++;
    }
}

/* The next packet of the head datagram: all of it, or the next fragment. */
static size_t emit(cg_t *gw, cg_side_t side, cg_class_t class_, uint8_t *buffer)
{
    cg_queue_t *q = &gw->queues[side][class_];
    const uint8_t *d = entry_data(gw, side, class_, q->head);
    size_t total = q->length[q->head];
    size_t mtu = cg_side_mtu(gw, side);
    size_t room = mtu - CG_IP_HEADER;
    size_t remaining = total - CG_IP_HEADER - q->sent;
    size_t n;
    bool last;

    if (q->sent == 0u && total <= mtu) {
        memcpy(buffer, d, total);
        pop(q, depth_of(class_));
        return total;
    }
    last = remaining <= room;
    n = last ? remaining : (room / 8u) * 8u;
    memcpy(buffer, d, CG_IP_HEADER);
    memcpy(buffer + CG_IP_HEADER, d + CG_IP_HEADER + q->sent, n);
    cg_put16(buffer + 2, (uint16_t)(CG_IP_HEADER + n));
    cg_put16(buffer + 6, (uint16_t)((last ? 0u : CG_FLAG_MF) | (q->sent / 8u)));
    cg_put16(buffer + 10, 0u);
    cg_put16(buffer + 10, cg_checksum(buffer, CG_IP_HEADER));
    if (last) {
        pop(q, depth_of(class_));
    } else {
        q->sent = (uint16_t)(q->sent + n);
    }
    return CG_IP_HEADER + n;
}

cg_status_t cg_output(cg_t *gw, cg_side_t side, uint32_t now_ms, uint8_t *buffer, size_t capacity,
                      size_t *out_length)
{
    static const cg_class_t order[CG_CLASS_COUNT] = {CG_CLASS_VOICE, CG_CLASS_SIP, CG_CLASS_OTHER};
    size_t i;
    if (gw == NULL || buffer == NULL || out_length == NULL || (side != CG_SIDE_PHONE && side != CG_SIDE_LAN)) {
        return CG_ERR_ARG;
    }
    *out_length = 0;
    if (gw->magic != CG_MAGIC) {
        return CG_ERR_STATE;
    }
    if (capacity < cg_side_mtu(gw, side)) {
        return CG_ERR_BUFFER;
    }
    cg_expire(gw, now_ms);
    discard_stale_voice(gw, side, now_ms);
    for (i = 0; i < CG_CLASS_COUNT; i++) {
        if (gw->queues[side][order[i]].count != 0u) {
            *out_length = emit(gw, side, order[i], buffer);
            break;
        }
    }
    return CG_OK;
}
