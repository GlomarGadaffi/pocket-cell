/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Steps 7 to 12: policy, TTL, flow and NAT, rewrite, MTU, queue. */
#include "cg_internal.h"

#define CG_ICMP_ERROR_MIN (CG_IP_HEADER + CG_ICMP_HEADER + CG_IP_HEADER + CG_QUOTED_BYTES)
#define CG_QUOTE_AT       (CG_IP_HEADER + CG_ICMP_HEADER)
#define CG_MSS_OVERHEAD   40u
#define CG_TCP_OPTIONS_MAX 40u

/* ------------------------------------------------------------------------------------------ patching */

/* Change bytes of a checksummed block and bring *checksum up to date, a 16 bit word at a time (RFC 1624). The
 * block starts on a word boundary and holds the whole of every word touched. */
static void patch(uint8_t *block, size_t at, const uint8_t *bytes, size_t n, uint16_t *checksum)
{
    size_t word;
    size_t i;
    for (word = at & ~(size_t)1u; word < at + n; word += 2u) {
        uint16_t old_word = cg_get16(block + word);
        for (i = 0; i < 2u; i++) {
            if (word + i >= at && word + i < at + n) {
                block[word + i] = bytes[word + i - at];
            }
        }
        *checksum = cg_checksum_update16(*checksum, old_word, cg_get16(block + word));
    }
}

static void patch16(uint8_t *block, size_t at, uint16_t value, uint16_t *checksum)
{
    uint8_t bytes[2];
    cg_put16(bytes, value);
    patch(block, at, bytes, sizeof bytes, checksum);
}

/* Replace the address at header offset `at` and update the header checksum. Returns the old address. */
static uint32_t set_address(uint8_t *ip, size_t at, uint32_t address)
{
    uint32_t old = cg_get32(ip + at);
    cg_put32(ip + at, address);
    cg_put16(ip + 10, cg_checksum_update32(cg_get16(ip + 10), old, address));
    return old;
}

static void decrement_ttl(uint8_t *ip)
{
    uint16_t checksum = cg_get16(ip + 10);
    patch16(ip, 8u, (uint16_t)(cg_get16(ip + 8) - 0x0100u), &checksum);
    cg_put16(ip + 10, checksum);
}

/* Lower an MSS option of a SYN that is above what both sides can carry unfragmented. */
static void clamp_mss(const cg_t *gw, uint8_t *tcp, uint16_t *checksum)
{
    uint16_t mtu = (gw->config.phone_mtu < gw->config.lan_mtu) ? gw->config.phone_mtu : gw->config.lan_mtu;
    uint16_t limit = (uint16_t)(mtu - CG_MSS_OVERHEAD);
    size_t header = (size_t)(tcp[12] >> 4) * 4u;
    size_t at = CG_TCP_HEADER;
    size_t i;
    /* step 5 has checked that every option fits */
    for (i = 0; i < CG_TCP_OPTIONS_MAX && at < header && tcp[at] != 0u; i++) {
        if (tcp[at] == 1u) {
            at++;
            continue;
        }
        if (tcp[at] == 2u && cg_get16(tcp + at + 2u) > limit) {
            patch16(tcp, at + 2u, limit, checksum);
        }
        at += tcp[at + 1u];
    }
}

/* Step 10 for TCP, UDP and ICMP echo. `out` holds a copy of the datagram. */
static void rewrite(const cg_t *gw, uint8_t *out, const cg_packet_t *k, const cg_flow_t *flow)
{
    bool nat = gw->config.mode == CG_MODE_NAT;
    bool from_phone = k->side == CG_SIDE_PHONE;
    uint8_t *t = out + CG_IP_HEADER;
    size_t address_at = from_phone ? 12u : 16u;
    uint32_t address = from_phone ? gw->config.gw_lan_ip : gw->config.phone_ip;
    uint16_t port = from_phone ? flow->lan_port : flow->phone_port;
    uint32_t old_address = 0;

    decrement_ttl(out);
    if (nat) {
        old_address = set_address(out, address_at, address);
    }
    if (k->protocol == CG_PROTO_ICMP) {
        /* no pseudo header, and an echo can be all zero: compute in full */
        if (nat) {
            cg_put16(t + 4, port);
            cg_put16(t + 2, 0u);
            cg_put16(t + 2, cg_checksum(t, (size_t)k->total - CG_IP_HEADER));
        }
        return;
    }
    {
        bool udp = k->protocol == CG_PROTO_UDP;
        size_t checksum_at = udp ? 6u : 16u;
        uint16_t before = cg_get16(t + checksum_at);
        uint16_t checksum = before;
        if (nat) {
            checksum = cg_checksum_update32(checksum, old_address, address);
            patch16(t, from_phone ? 0u : 2u, port, &checksum);
        }
        if (!udp && (k->tcp_flags & CG_TCP_SYN) != 0u) {
            clamp_mss(gw, t, &checksum);
        }
        if (udp && before == 0u) {
            return; /* the sender used no checksum */
        }
        if (udp && checksum == 0u) {
            checksum = 0xffffu;
        }
        cg_put16(t + checksum_at, checksum);
    }
}

/* ----------------------------------------------------------------------------------------- steps 11, 12 */

/* Steps 8, 11 and the room check of 12 for a permitted packet. True when it may be copied and queued. */
static bool may_queue(cg_t *gw, const cg_packet_t *k, cg_class_t class_, bool errors, uint32_t now_ms,
                      cg_verdict_t *verdict)
{
    cg_side_t out_side = cg_other_side(k->side);
    uint16_t mtu = cg_side_mtu(gw, out_side);
    if ((cg_get16(k->data + 6) & CG_FLAG_DF) != 0u && k->total > mtu) {
        if (errors) {
            (void)cg_send_icmp_error(gw, k, CG_ICMP_UNREACHABLE, CG_ICMP_CODE_NEEDS_FRAGMENT, mtu, now_ms);
        }
        *verdict = CG_V_DROP_TOO_BIG;
        return false;
    }
    if (!cg_queue_has_room(gw, out_side, class_)) {
        *verdict = CG_V_DROP_QUEUE_FULL;
        return false;
    }
    return true;
}

/* ------------------------------------------------------------------------------------------ ICMP errors */

/* The quoted packet of an ICMP error, read as the flow it would belong to. */
static bool quoted_key(const cg_t *gw, const cg_packet_t *k, cg_flow_t *key)
{
    const uint8_t *q = k->data + CG_QUOTE_AT;
    const uint8_t *t = q + CG_IP_HEADER;
    cg_side_t went_to = k->side;
    uint32_t source;
    uint32_t destination;
    uint16_t source_port;
    uint16_t destination_port;

    if (k->total < CG_ICMP_ERROR_MIN || q[0] != 0x45u || (cg_get16(q + 6) & CG_FRAG_OFFSET) != 0u) {
        return false;
    }
    source = cg_get32(q + 12);
    destination = cg_get32(q + 16);
    memset(key, 0, sizeof *key);
    key->protocol = q[9];
    if (key->protocol == CG_PROTO_UDP || key->protocol == CG_PROTO_TCP) {
        source_port = cg_get16(t);
        destination_port = cg_get16(t + 2);
    } else if (key->protocol == CG_PROTO_ICMP && t[1] == 0u &&
               (t[0] == CG_ICMP_ECHO_REQUEST || t[0] == CG_ICMP_ECHO_REPLY)) {
        source_port = cg_get16(t + 4);
        destination_port = source_port;
        key->initiator = (uint8_t)((t[0] == CG_ICMP_ECHO_REQUEST) ? cg_other_side(went_to) : went_to);
    } else {
        return false;
    }
    /* an error goes back to the sender of what it quotes */
    if (k->destination != source) {
        return false;
    }
    if (went_to == CG_SIDE_LAN) {
        uint32_t ours = (gw->config.mode == CG_MODE_NAT) ? gw->config.gw_lan_ip : gw->config.phone_ip;
        if (source != ours) {
            return false;
        }
        key->peer_ip = destination;
        key->lan_port = source_port;
        key->peer_port = destination_port;
    } else {
        if (destination != gw->config.phone_ip) {
            return false;
        }
        key->peer_ip = source;
        key->peer_port = source_port;
        key->phone_port = destination_port;
    }
    if (key->protocol == CG_PROTO_ICMP) {
        key->peer_port = 0u;
    }
    return true;
}

/* NAT: put the quoted packet back into the terms of the side the error goes to. */
static void rewrite_quote(const cg_t *gw, uint8_t *out, const cg_packet_t *k, const cg_flow_t *flow)
{
    bool from_lan = k->side == CG_SIDE_LAN;
    uint8_t *q = out + CG_QUOTE_AT;
    uint8_t *t = q + CG_IP_HEADER;
    size_t quoted = (size_t)k->total - CG_QUOTE_AT - CG_IP_HEADER;
    uint32_t address = from_lan ? gw->config.phone_ip : gw->config.gw_lan_ip;
    uint16_t port = from_lan ? flow->phone_port : flow->lan_port;
    uint32_t old_address;
    size_t port_at;
    size_t checksum_at;
    uint16_t checksum = 0;
    bool present;

    (void)set_address(out, from_lan ? 16u : 12u, address);
    old_address = set_address(q, from_lan ? 12u : 16u, address);
    if (flow->protocol == CG_PROTO_ICMP) {
        port_at = 4u;
        checksum_at = 2u;
    } else {
        port_at = from_lan ? 0u : 2u;
        checksum_at = (flow->protocol == CG_PROTO_UDP) ? 6u : 16u;
    }
    present = quoted >= checksum_at + 2u;
    if (present) {
        checksum = cg_get16(t + checksum_at);
    }
    if (flow->protocol == CG_PROTO_UDP && checksum == 0u) {
        present = false;
    }
    if (flow->protocol != CG_PROTO_ICMP) {
        checksum = cg_checksum_update32(checksum, old_address, address);
    }
    patch16(t, port_at, port, &checksum);
    if (present) {
        if (flow->protocol == CG_PROTO_UDP && checksum == 0u) {
            checksum = 0xffffu;
        }
        cg_put16(t + checksum_at, checksum);
    }
}

static cg_verdict_t forward_icmp_error(cg_t *gw, const cg_packet_t *k, uint32_t now_ms)
{
    cg_flow_t key;
    cg_packet_t cut = *k; /* what leaves: the error, at most CG_ICMP_ERROR_MAX bytes of it */
    const cg_flow_t *flow;
    cg_side_t out_side = cg_other_side(k->side);
    cg_verdict_t verdict = CG_V_DROP_POLICY;
    uint8_t *out;

    if (!quoted_key(gw, k, &key)) {
        return CG_V_DROP_POLICY;
    }
    /* the quote is in the terms of the side the error came from */
    flow = cg_flow_find(gw, &key, k->side);
    if (flow == NULL) {
        return CG_V_DROP_POLICY;
    }
    if (k->ttl <= 1u) {
        return CG_V_DROP_TTL; /* never an error about an error */
    }
    if (cut.total > CG_ICMP_ERROR_MAX) {
        cut.total = (uint16_t)CG_ICMP_ERROR_MAX;
    }
    if (!may_queue(gw, &cut, CG_CLASS_OTHER, false, now_ms, &verdict)) {
        return verdict;
    }
    out = cg_queue_reserve(gw, out_side, CG_CLASS_OTHER);
    if (out == NULL) {
        return CG_V_DROP_QUEUE_FULL;
    }
    memcpy(out, k->data, cut.total);
    if (cut.total != k->total) {
        uint16_t checksum = cg_get16(out + 10);
        patch16(out, 2u, cut.total, &checksum);
        cg_put16(out + 10, checksum);
    }
    decrement_ttl(out);
    if (gw->config.mode == CG_MODE_NAT) {
        rewrite_quote(gw, out, &cut, flow);
    }
    if (gw->config.mode == CG_MODE_NAT || cut.total != k->total) {
        uint8_t *icmp = out + CG_IP_HEADER;
        cg_put16(icmp + 2, 0u);
        cg_put16(icmp + 2, cg_checksum(icmp, (size_t)cut.total - CG_IP_HEADER));
    }
    cg_queue_commit(gw, out_side, CG_CLASS_OTHER, cut.total, now_ms);
    return CG_V_FORWARDED;
}

/* ------------------------------------------------------------------------------------- steps 7 and 9 */

static cg_verdict_t deny(cg_t *gw, const cg_packet_t *k, uint32_t now_ms)
{
    return (k->side == CG_SIDE_PHONE) ? cg_refuse(gw, k, now_ms) : CG_V_DROP_POLICY;
}

/* The flow this packet would belong to. */
static void packet_key(const cg_packet_t *k, cg_flow_t *key)
{
    bool from_phone = k->side == CG_SIDE_PHONE;
    bool icmp = k->protocol == CG_PROTO_ICMP;
    memset(key, 0, sizeof *key);
    key->protocol = k->protocol;
    key->peer_ip = from_phone ? k->destination : k->source;
    if (!icmp) {
        key->peer_port = from_phone ? k->destination_port : k->source_port;
    }
    key->phone_port = from_phone ? k->source_port : k->destination_port;
    key->lan_port = key->phone_port;
    key->initiator = (uint8_t)((!icmp || k->icmp_type == CG_ICMP_ECHO_REQUEST) ? k->side
                                                                              : cg_other_side(k->side));
}

/* May this packet, which matches no flow, start one? Fills in what a forward decides. */
static bool policy_allows(const cg_t *gw, const cg_packet_t *k, cg_flow_t *flow)
{
    if (k->protocol == CG_PROTO_ICMP && k->icmp_type != CG_ICMP_ECHO_REQUEST) {
        return false;
    }
    if (!cg_rule_permits(gw, flow->peer_ip, flow->protocol, flow->peer_port)) {
        return false;
    }
    if (k->side == CG_SIDE_LAN && gw->config.mode == CG_MODE_NAT) {
        return cg_forward_to_phone(gw, flow->protocol, flow->lan_port, &flow->phone_port);
    }
    return true;
}

cg_verdict_t cg_forward_packet(cg_t *gw, const cg_packet_t *k, uint32_t now_ms)
{
    cg_flow_t flow;
    cg_flow_t *entry;
    cg_side_t out_side = cg_other_side(k->side);
    cg_class_t class_;
    cg_verdict_t verdict = CG_V_DROP_POLICY;
    bool fresh = false;
    uint8_t *out;

    if (k->protocol == CG_PROTO_ICMP) {
        if (k->icmp_type == CG_ICMP_UNREACHABLE || k->icmp_type == CG_ICMP_TIME ||
            k->icmp_type == CG_ICMP_PARAMETER) {
            return forward_icmp_error(gw, k, now_ms);
        }
        if ((k->icmp_type != CG_ICMP_ECHO_REQUEST && k->icmp_type != CG_ICMP_ECHO_REPLY) || k->icmp_code != 0u) {
            return CG_V_DROP_POLICY;
        }
    }
    packet_key(k, &flow);
    entry = cg_flow_find(gw, &flow, k->side);
    if (entry != NULL) {
        flow = *entry;
    } else {
        if (!policy_allows(gw, k, &flow)) {
            return deny(gw, k, now_ms);
        }
        fresh = true;
    }
    if (k->ttl <= 1u) {
        (void)cg_send_icmp_error(gw, k, CG_ICMP_TIME, 0u, 0u, now_ms);
        return CG_V_DROP_TTL;
    }
    if (fresh) {
        entry = cg_flow_free_entry(gw, k->side);
        if (entry == NULL) {
            return CG_V_DROP_TABLE_FULL;
        }
        if (k->side == CG_SIDE_PHONE && gw->config.mode == CG_MODE_NAT &&
            !cg_nat_pick(gw, &flow, &flow.lan_port)) {
            return CG_V_DROP_TABLE_FULL;
        }
    }
    /* classed by the phone's and the peer's port, which NAT does not change */
    class_ = cg_classify(gw, k->protocol, flow.phone_port, flow.peer_port, k->total);
    if (!may_queue(gw, k, class_, true, now_ms, &verdict)) {
        return verdict;
    }
    out = cg_queue_reserve(gw, out_side, class_);
    if (out == NULL) {
        return CG_V_DROP_QUEUE_FULL;
    }
    memcpy(out, k->data, k->total);
    rewrite(gw, out, k, &flow);
    cg_queue_commit(gw, out_side, class_, k->total, now_ms);
    /* the table changes only for a packet that does leave */
    cg_flow_note(&flow, k, now_ms);
    *entry = flow;
    return CG_V_FORWARDED;
}
