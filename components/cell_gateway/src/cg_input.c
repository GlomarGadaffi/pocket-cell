/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* cg_input, steps 1 to 6 of the order given in cell_gateway.h. */
#include "cg_internal.h"

#define CG_DNS_PORT 53u
#define CG_TCP_OPTION_END 0u
#define CG_TCP_OPTION_NOP 1u
#define CG_TCP_OPTION_MSS 2u
#define CG_TCP_OPTIONS_MAX 40u

static bool routable(uint32_t address)
{
    uint32_t top = address >> 24;
    return top != 0u && top != 127u && top < 224u;
}

static bool addresses_ok(const cg_t *gw, cg_side_t side, uint32_t source, uint32_t destination)
{
    const cg_config_t *c = &gw->config;
    if (!routable(source) || !routable(destination)) {
        return false;
    }
    if (side == CG_SIDE_PHONE) {
        /* The header names only the source. A packet for the phone itself or for the gateway's LAN address has no
         * business on the LAN: the latter could reach services of the adapter's host behind the policy. */
        return source == c->phone_ip && destination != c->phone_ip && destination != c->gw_lan_ip;
    }
    if (source == c->phone_ip || source == c->gw_phone_ip || source == c->gw_lan_ip) {
        return false;
    }
    if (destination == c->gw_lan_ip) {
        return true;
    }
    return c->mode == CG_MODE_ROUTE && destination == c->phone_ip;
}

/* Steps 1 to 3. *total is the datagram length when the result is true. */
static bool check_header(const cg_t *gw, cg_side_t side, const uint8_t *p, size_t length, size_t *total,
                         cg_verdict_t *verdict)
{
    size_t header;
    size_t claimed;
    *verdict = CG_V_DROP_MALFORMED;
    if (length < CG_IP_HEADER) {
        return false;
    }
    if ((p[0] >> 4) != 4u) {
        if ((p[0] >> 4) == 6u) {
            *verdict = CG_V_DROP_UNSUPPORTED;
        }
        return false;
    }
    header = (size_t)(p[0] & 0x0fu) * 4u;
    if (header != CG_IP_HEADER) {
        if (header > CG_IP_HEADER) {
            *verdict = CG_V_DROP_UNSUPPORTED;
        }
        return false;
    }
    claimed = cg_get16(p + 2);
    if (claimed < CG_IP_HEADER || claimed > length) {
        return false;
    }
    if (claimed > CG_MAX_DATAGRAM) {
        *verdict = CG_V_DROP_TOO_BIG;
        return false;
    }
    if ((p[6] & 0x80u) != 0u) {
        return false;
    }
    if (cg_checksum(p, CG_IP_HEADER) != 0u) {
        *verdict = CG_V_DROP_CHECKSUM;
        return false;
    }
    if (!addresses_ok(gw, side, cg_get32(p + 12), cg_get32(p + 16))) {
        *verdict = CG_V_DROP_ADDRESS;
        return false;
    }
    *total = claimed;
    return true;
}

static bool tcp_options_ok(const uint8_t *options, size_t length)
{
    size_t at = 0;
    size_t i;
    for (i = 0; i < CG_TCP_OPTIONS_MAX && at < length; i++) {
        uint8_t kind = options[at];
        size_t size;
        if (kind == CG_TCP_OPTION_END) {
            return true;
        }
        if (kind == CG_TCP_OPTION_NOP) {
            at++;
            continue;
        }
        if (length - at < 2u) {
            return false;
        }
        size = options[at + 1u];
        if (size < 2u || size > length - at || (kind == CG_TCP_OPTION_MSS && size != 4u)) {
            return false;
        }
        at += size;
    }
    return true;
}

/* Step 5: fill in the transport fields of *k. */
static bool check_transport(cg_packet_t *k, cg_verdict_t *verdict)
{
    const uint8_t *t = k->data + CG_IP_HEADER;
    size_t n = (size_t)k->total - CG_IP_HEADER;
    *verdict = CG_V_DROP_MALFORMED;
    if (k->protocol == CG_PROTO_ICMP) {
        if (n < CG_ICMP_HEADER) {
            return false;
        }
        if (cg_checksum(t, n) != 0u) {
            *verdict = CG_V_DROP_CHECKSUM;
            return false;
        }
        k->icmp_type = t[0];
        k->icmp_code = t[1];
        k->source_port = cg_get16(t + 4);
        k->destination_port = k->source_port;
        return true;
    }
    if (k->protocol == CG_PROTO_UDP) {
        if (n < CG_UDP_HEADER || cg_get16(t + 4) != n) {
            return false;
        }
        if (cg_get16(t + 6) != 0u && cg_transport_checksum(k->data, k->total) != 0u) {
            *verdict = CG_V_DROP_CHECKSUM;
            return false;
        }
    } else if (k->protocol == CG_PROTO_TCP) {
        size_t header;
        if (n < CG_TCP_HEADER) {
            return false;
        }
        header = (size_t)(t[12] >> 4) * 4u;
        if (header < CG_TCP_HEADER || header > n) {
            return false;
        }
        if (cg_transport_checksum(k->data, k->total) != 0u) {
            *verdict = CG_V_DROP_CHECKSUM;
            return false;
        }
        if (!tcp_options_ok(t + CG_TCP_HEADER, header - CG_TCP_HEADER)) {
            return false;
        }
        k->tcp_flags = t[13];
    } else {
        *verdict = CG_V_DROP_UNSUPPORTED;
        return false;
    }
    k->source_port = cg_get16(t);
    k->destination_port = cg_get16(t + 2);
    return true;
}

/* Steps 5 to 12 on a whole datagram. */
static cg_verdict_t process_datagram(cg_t *gw, cg_side_t side, const uint8_t *p, size_t total, uint32_t now_ms)
{
    cg_packet_t k;
    cg_verdict_t verdict = CG_V_DROP_MALFORMED;
    bool echo_request;

    memset(&k, 0, sizeof k);
    k.data = p;
    k.total = (uint16_t)total;
    k.side = side;
    k.ttl = p[8];
    k.protocol = p[9];
    k.source = cg_get32(p + 12);
    k.destination = cg_get32(p + 16);
    if (!check_transport(&k, &verdict)) {
        return verdict;
    }
    echo_request = k.protocol == CG_PROTO_ICMP && k.icmp_type == CG_ICMP_ECHO_REQUEST && k.icmp_code == 0u;

    if (side == CG_SIDE_PHONE && k.destination == gw->config.gw_phone_ip) {
        if (echo_request) {
            return cg_reply_echo(gw, &k, now_ms);
        }
        if (k.protocol == CG_PROTO_UDP && k.destination_port == CG_DNS_PORT) {
            return cg_reply_dns(gw, &k, now_ms);
        }
        return cg_refuse(gw, &k, now_ms); /* TCP: RST, UDP: port unreachable, ICMP: silent */
    }
    if (side == CG_SIDE_LAN && k.destination == gw->config.gw_lan_ip) {
        if (echo_request) {
            return cg_rule_permits(gw, k.source, CG_PROTO_ICMP, 0u) ? cg_reply_echo(gw, &k, now_ms)
                                                                    : CG_V_DROP_POLICY;
        }
        if (gw->config.mode != CG_MODE_NAT) {
            return CG_V_DROP_POLICY;
        }
    }
    return cg_forward_packet(gw, &k, now_ms);
}

static cg_verdict_t process(cg_t *gw, cg_side_t side, const uint8_t *packet, size_t length, uint32_t now_ms)
{
    size_t total = 0;
    cg_verdict_t verdict = CG_V_DROP_MALFORMED;
    cg_reasm_t *slot = NULL;

    if (!check_header(gw, side, packet, length, &total, &verdict)) {
        return verdict;
    }
    if ((cg_get16(packet + 6) & (CG_FLAG_MF | CG_FRAG_OFFSET)) == 0u) {
        return process_datagram(gw, side, packet, total, now_ms);
    }
    /* slots are few and held for seconds: a LAN host that no rule names does not get one */
    if (side == CG_SIDE_LAN && !cg_rule_names(gw, cg_get32(packet + 12), packet[9])) {
        return CG_V_DROP_POLICY;
    }
    if (!cg_reassemble(gw, side, packet, total, now_ms, &slot, &verdict)) {
        return verdict;
    }
    verdict = process_datagram(gw, side, slot->data, cg_get16(slot->data + 2), now_ms);
    slot->in_use = false;
    return verdict;
}

cg_status_t cg_input(cg_t *gw, cg_side_t side, const uint8_t *packet, size_t length, uint32_t now_ms,
                     cg_verdict_t *out_verdict)
{
    cg_verdict_t verdict;
    if (gw == NULL || packet == NULL || out_verdict == NULL ||
        (side != CG_SIDE_PHONE && side != CG_SIDE_LAN)) {
        return CG_ERR_ARG;
    }
    if (gw->magic != CG_MAGIC) {
        return CG_ERR_STATE;
    }
    cg_expire(gw, now_ms);
    verdict = process(gw, side, packet, length, now_ms);
    gw->stats.verdicts[side][verdict]++;
    *out_verdict = verdict;
    return CG_OK;
}
