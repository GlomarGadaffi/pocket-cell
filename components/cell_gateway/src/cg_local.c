/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Packets the gateway itself sends: echo replies, DNS answers, ICMP errors and TCP resets. All of them go back
 * toward the sender, in CG_CLASS_OTHER, with TTL 64. */
#include "cg_internal.h"

#define CG_DNS_HEADER      12u
#define CG_DNS_WIRE_MAX    255u
#define CG_DNS_LABEL_MAX   63u
#define CG_DNS_LABELS_MAX  128u
#define CG_DNS_TYPE_A      1u
#define CG_DNS_TYPE_SOA    6u
#define CG_DNS_CLASS_IN    1u
#define CG_DNS_FLAG_QR     0x8000u
#define CG_DNS_FLAG_OPCODE 0x7800u
#define CG_DNS_FLAG_AA     0x0400u
#define CG_DNS_FLAG_RD     0x0100u
#define CG_DNS_NXDOMAIN    3u
#define CG_DNS_A_BYTES     16u
#define CG_DNS_SOA_BYTES   33u
#define CG_DNS_NEGATIVE_TTL 600u

uint16_t cg_transport_checksum(const uint8_t *packet, size_t total)
{
    size_t n = total - CG_IP_HEADER;
    uint32_t sum = cg_sum_add(0u, packet + 12, 8u); /* both addresses */
    sum += (uint32_t)packet[9] + (uint32_t)n;
    return cg_sum_finish(cg_sum_add(sum, packet + CG_IP_HEADER, n));
}

void cg_put_ip_header(uint8_t *out, uint16_t total, uint16_t identification, uint16_t flags, uint8_t ttl,
                      uint8_t protocol, uint32_t source, uint32_t destination)
{
    out[0] = 0x45u;
    out[1] = 0u;
    cg_put16(out + 2, total);
    cg_put16(out + 4, identification);
    cg_put16(out + 6, flags);
    out[8] = ttl;
    out[9] = protocol;
    cg_put16(out + 10, 0u);
    cg_put32(out + 12, source);
    cg_put32(out + 16, destination);
    cg_put16(out + 10, cg_checksum(out, CG_IP_HEADER));
}

/* One token of the bucket that holds errors_per_second tokens and refills at that rate. */
static bool take_token(cg_t *gw, uint32_t now_ms)
{
    uint32_t rate = gw->config.errors_per_second;
    uint32_t full = rate * 1000u;
    uint32_t elapsed = now_ms - gw->bucket_ms;
    if (elapsed > 1000u) {
        elapsed = 1000u; /* a second fills it from empty */
    }
    gw->bucket_ms = now_ms;
    gw->bucket_millitokens += elapsed * rate;
    if (gw->bucket_millitokens > full) {
        gw->bucket_millitokens = full;
    }
    if (gw->bucket_millitokens < 1000u) {
        gw->stats.errors_suppressed++;
        return false;
    }
    gw->bucket_millitokens -= 1000u;
    return true;
}

/* A queue entry for an ICMP error or RST, or NULL when it may not be sent. */
static uint8_t *error_entry(cg_t *gw, cg_side_t to, uint32_t now_ms)
{
    if (!cg_queue_has_room(gw, to, CG_CLASS_OTHER) || !take_token(gw, now_ms)) {
        return NULL;
    }
    return cg_queue_reserve(gw, to, CG_CLASS_OTHER);
}

bool cg_send_icmp_error(cg_t *gw, const cg_packet_t *about, uint8_t type, uint8_t code, uint16_t mtu,
                        uint32_t now_ms)
{
    size_t payload = (size_t)about->total - CG_IP_HEADER;
    size_t quoted = CG_IP_HEADER + ((payload < CG_QUOTED_BYTES) ? payload : CG_QUOTED_BYTES);
    size_t total = CG_IP_HEADER + CG_ICMP_HEADER + quoted;
    uint32_t source = (about->side == CG_SIDE_PHONE) ? gw->config.gw_phone_ip : gw->config.gw_lan_ip;
    uint8_t *out;
    uint8_t *icmp;

    if (about->protocol == CG_PROTO_ICMP && cg_is_icmp_error(about->icmp_type)) {
        return false;
    }
    out = error_entry(gw, about->side, now_ms);
    if (out == NULL) {
        return false;
    }
    cg_put_ip_header(out, (uint16_t)total, gw->next_identification++, 0u, CG_REPLY_TTL, CG_PROTO_ICMP, source,
                     about->source);
    icmp = out + CG_IP_HEADER;
    memset(icmp, 0, CG_ICMP_HEADER);
    icmp[0] = type;
    icmp[1] = code;
    cg_put16(icmp + 6, mtu); /* zero except for "fragmentation needed", RFC 1191 */
    memcpy(icmp + CG_ICMP_HEADER, about->data, quoted);
    cg_put16(icmp + 2, cg_checksum(icmp, CG_ICMP_HEADER + quoted));
    cg_queue_commit(gw, about->side, CG_CLASS_OTHER, (uint16_t)total, now_ms);
    return true;
}

/* RFC 9293 section 3.10.7.1: the reset for a segment that has no connection. */
static bool send_reset(cg_t *gw, const cg_packet_t *about, uint32_t now_ms)
{
    const uint8_t *t = about->data + CG_IP_HEADER;
    size_t header = (size_t)(t[12] >> 4) * 4u;
    uint32_t length = (uint32_t)about->total - CG_IP_HEADER - (uint32_t)header;
    uint8_t *out = error_entry(gw, about->side, now_ms);
    uint8_t *r;

    if (out == NULL) {
        return false;
    }
    length += ((about->tcp_flags & CG_TCP_SYN) != 0u) ? 1u : 0u;
    length += ((about->tcp_flags & CG_TCP_FIN) != 0u) ? 1u : 0u;
    cg_put_ip_header(out, CG_IP_HEADER + CG_TCP_HEADER, gw->next_identification++, 0u, CG_REPLY_TTL,
                     CG_PROTO_TCP, about->destination, about->source);
    r = out + CG_IP_HEADER;
    memset(r, 0, CG_TCP_HEADER);
    cg_put16(r, about->destination_port);
    cg_put16(r + 2, about->source_port);
    r[12] = (uint8_t)((CG_TCP_HEADER / 4u) << 4);
    if ((about->tcp_flags & CG_TCP_ACK) != 0u) {
        cg_put32(r + 4, cg_get32(t + 8));
        r[13] = CG_TCP_RST;
    } else {
        cg_put32(r + 8, cg_get32(t + 4) + length);
        r[13] = CG_TCP_RST | CG_TCP_ACK;
    }
    cg_put16(r + 16, cg_transport_checksum(out, CG_IP_HEADER + CG_TCP_HEADER));
    cg_queue_commit(gw, about->side, CG_CLASS_OTHER, CG_IP_HEADER + CG_TCP_HEADER, now_ms);
    return true;
}

cg_verdict_t cg_refuse(cg_t *gw, const cg_packet_t *packet, uint32_t now_ms)
{
    if (packet->protocol == CG_PROTO_TCP && (packet->tcp_flags & CG_TCP_RST) == 0u) {
        return send_reset(gw, packet, now_ms) ? CG_V_REFUSED : CG_V_DROP_POLICY;
    }
    if (packet->protocol == CG_PROTO_UDP &&
        cg_send_icmp_error(gw, packet, CG_ICMP_UNREACHABLE, CG_ICMP_CODE_PORT, 0u, now_ms)) {
        return CG_V_REFUSED;
    }
    return CG_V_DROP_POLICY;
}

cg_verdict_t cg_reply_echo(cg_t *gw, const cg_packet_t *request, uint32_t now_ms)
{
    uint8_t *out = cg_queue_reserve(gw, request->side, CG_CLASS_OTHER);
    uint8_t *icmp;
    size_t n = (size_t)request->total - CG_IP_HEADER;

    if (out == NULL) {
        return CG_V_DROP_QUEUE_FULL;
    }
    cg_put_ip_header(out, request->total, gw->next_identification++, 0u, CG_REPLY_TTL, CG_PROTO_ICMP,
                     request->destination, request->source);
    icmp = out + CG_IP_HEADER;
    memcpy(icmp, request->data + CG_IP_HEADER, n);
    icmp[0] = CG_ICMP_ECHO_REPLY;
    cg_put16(icmp + 2, 0u);
    cg_put16(icmp + 2, cg_checksum(icmp, n));
    cg_queue_commit(gw, request->side, CG_CLASS_OTHER, request->total, now_ms);
    return CG_V_LOCAL_REPLY;
}

/* The length on the wire of an uncompressed name at message[at], or 0 if it is not well formed. */
static size_t name_length(const uint8_t *message, size_t length, size_t at)
{
    size_t used = 0;
    size_t i;
    for (i = 0; i < CG_DNS_LABELS_MAX; i++) {
        size_t label;
        if (at + used >= length) {
            return 0;
        }
        label = message[at + used];
        if (label == 0u) {
            return used + 1u;
        }
        if (label > CG_DNS_LABEL_MAX) {
            return 0; /* a pointer or a reserved form */
        }
        used += 1u + label;
        if (used + 1u > CG_DNS_WIRE_MAX) {
            return 0;
        }
    }
    return 0;
}

static uint8_t lower(uint8_t c)
{
    return (c >= (uint8_t)'A' && c <= (uint8_t)'Z') ? (uint8_t)(c + ('a' - 'A')) : c;
}

/* A well formed wire name against configured dotted text, label by label. */
static bool name_equals(const uint8_t *wire, const char *text)
{
    size_t at = 0;
    size_t t = 0;
    size_t i;
    size_t j;
    for (i = 0; i < CG_DNS_LABELS_MAX; i++) {
        size_t label = wire[at];
        if (label == 0u) {
            return i != 0u && text[t] == '\0';
        }
        if (i != 0u) {
            if (text[t] != '.') {
                return false;
            }
            t++;
        }
        for (j = 0; j < label; j++) {
            if (text[t] == '\0' || text[t] == '.' || lower((uint8_t)text[t]) != lower(wire[at + 1u + j])) {
                return false;
            }
            t++;
        }
        at += 1u + label;
    }
    return false;
}

/* A resource record header: a one or two byte name, type, class IN, TTL, data length. */
static size_t put_record(uint8_t *out, size_t name_bytes, uint16_t type, uint32_t ttl, uint16_t data_bytes)
{
    cg_put16(out + name_bytes, type);
    cg_put16(out + name_bytes + 2u, CG_DNS_CLASS_IN);
    cg_put32(out + name_bytes + 4u, ttl);
    cg_put16(out + name_bytes + 8u, data_bytes);
    return name_bytes + 10u;
}

/* SOA owned by the root: root MNAME and RNAME, serial, refresh, retry, expire, minimum. */
static void put_soa(uint8_t *out)
{
    size_t at;
    out[0] = 0u;
    at = put_record(out, 1u, CG_DNS_TYPE_SOA, CG_DNS_NEGATIVE_TTL, 22u);
    out[at] = 0u;
    out[at + 1u] = 0u;
    cg_put32(out + at + 2u, 1u);
    cg_put32(out + at + 6u, 3600u);
    cg_put32(out + at + 10u, 600u);
    cg_put32(out + at + 14u, 86400u);
    cg_put32(out + at + 18u, CG_DNS_NEGATIVE_TTL);
}

cg_verdict_t cg_reply_dns(cg_t *gw, const cg_packet_t *query, uint32_t now_ms)
{
    const uint8_t *m = query->data + CG_IP_HEADER + CG_UDP_HEADER;
    size_t length = (size_t)query->total - CG_IP_HEADER - CG_UDP_HEADER;
    const cg_dns_name_t *found = NULL;
    size_t name_bytes;
    size_t question;
    size_t answer_bytes;
    size_t total;
    size_t i;
    uint16_t flags;
    bool address_record;
    uint8_t *out;
    uint8_t *udp;
    uint8_t *r;

    if (length < CG_DNS_HEADER) {
        return CG_V_DROP_MALFORMED;
    }
    flags = cg_get16(m + 2);
    if ((flags & (CG_DNS_FLAG_QR | CG_DNS_FLAG_OPCODE)) != 0u || cg_get16(m + 4) != 1u || cg_get16(m + 6) != 0u ||
        cg_get16(m + 8) != 0u) {
        return CG_V_DROP_MALFORMED;
    }
    name_bytes = name_length(m, length, CG_DNS_HEADER);
    if (name_bytes == 0u || length - CG_DNS_HEADER - name_bytes < 4u) {
        return CG_V_DROP_MALFORMED;
    }
    question = name_bytes + 4u;
    if (cg_get16(m + CG_DNS_HEADER + name_bytes + 2u) != CG_DNS_CLASS_IN) {
        return CG_V_DROP_MALFORMED;
    }
    for (i = 0; i < gw->config.dns_count && found == NULL; i++) {
        if (name_equals(m + CG_DNS_HEADER, gw->config.dns[i].name)) {
            found = &gw->config.dns[i];
        }
    }
    address_record = found != NULL && cg_get16(m + CG_DNS_HEADER + name_bytes) == CG_DNS_TYPE_A;
    answer_bytes = address_record ? CG_DNS_A_BYTES : CG_DNS_SOA_BYTES;
    total = CG_IP_HEADER + CG_UDP_HEADER + CG_DNS_HEADER + question + answer_bytes;

    out = cg_queue_reserve(gw, query->side, CG_CLASS_OTHER);
    if (out == NULL) {
        return CG_V_DROP_QUEUE_FULL;
    }
    cg_put_ip_header(out, (uint16_t)total, gw->next_identification++, 0u, CG_REPLY_TTL, CG_PROTO_UDP,
                     query->destination, query->source);
    udp = out + CG_IP_HEADER;
    cg_put16(udp, query->destination_port);
    cg_put16(udp + 2, query->source_port);
    cg_put16(udp + 4, (uint16_t)(total - CG_IP_HEADER));
    cg_put16(udp + 6, 0u);
    r = udp + CG_UDP_HEADER;
    memset(r, 0, CG_DNS_HEADER);
    cg_put16(r, cg_get16(m));
    cg_put16(r + 2, (uint16_t)(CG_DNS_FLAG_QR | CG_DNS_FLAG_AA | (flags & CG_DNS_FLAG_RD) |
                               ((found == NULL) ? CG_DNS_NXDOMAIN : 0u)));
    cg_put16(r + 4, 1u);
    cg_put16(r + 6, address_record ? 1u : 0u);
    cg_put16(r + 8, (uint16_t)(address_record ? 0u : 1u));
    memcpy(r + CG_DNS_HEADER, m + CG_DNS_HEADER, question);
    r += CG_DNS_HEADER + question;
    if (address_record) {
        size_t at;
        cg_put16(r, (uint16_t)(0xc000u | CG_DNS_HEADER)); /* the name in the question */
        at = put_record(r, 2u, CG_DNS_TYPE_A, gw->config.dns_ttl_s, 4u);
        cg_put32(r + at, found->address);
    } else {
        put_soa(r);
    }
    {
        uint16_t checksum = cg_transport_checksum(out, total);
        cg_put16(udp + 6, (checksum == 0u) ? 0xffffu : checksum);
    }
    cg_queue_commit(gw, query->side, CG_CLASS_OTHER, (uint16_t)total, now_ms);
    return CG_V_LOCAL_REPLY;
}
