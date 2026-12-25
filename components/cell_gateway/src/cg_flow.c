/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* The policy tables, the flow table, expiry, TCP state and NAT port choice. */
#include "cg_internal.h"

/* cg_flow_t.tcp_state. The per-side bits are shifted by the cg_side_t of the sender. */
#define CG_TCPS_SYN         0x01u
#define CG_TCPS_SYNACK      0x04u
#define CG_TCPS_ESTABLISHED 0x10u
#define CG_TCPS_FIN         0x20u
#define CG_TCPS_FIN_BOTH    0x60u
#define CG_TCPS_RST         0x80u

static bool tcp_closing(uint8_t state)
{
    return (state & CG_TCPS_RST) != 0u || (state & CG_TCPS_FIN_BOTH) == CG_TCPS_FIN_BOTH;
}

static uint32_t flow_timeout(const cg_t *gw, const cg_flow_t *f)
{
    if (f->protocol == CG_PROTO_UDP) {
        return gw->config.udp_timeout_ms;
    }
    if (f->protocol == CG_PROTO_ICMP) {
        return gw->config.icmp_timeout_ms;
    }
    if ((f->tcp_state & CG_TCPS_ESTABLISHED) != 0u && !tcp_closing(f->tcp_state)) {
        return gw->config.tcp_established_timeout_ms;
    }
    return gw->config.tcp_transitory_timeout_ms;
}

/* Older than its timeout means gone; an age equal to the timeout is still alive. */
void cg_expire(cg_t *gw, uint32_t now_ms)
{
    size_t i;
    size_t side;
    for (i = 0; i < CG_MAX_FLOWS; i++) {
        cg_flow_t *f = &gw->flows[i];
        if (f->protocol != 0u && (uint32_t)(now_ms - f->last_ms) > flow_timeout(gw, f)) {
            f->protocol = 0u;
        }
    }
    for (side = 0; side < (size_t)CG_SIDE_COUNT; side++) {
        for (i = 0; i < CG_REASSEMBLY_PER_SIDE; i++) {
            cg_reasm_t *s = &gw->reasm[side][i];
            if (s->in_use && (uint32_t)(now_ms - s->start_ms) > gw->config.reassembly_timeout_ms) {
                s->in_use = false;
            }
        }
    }
}

static bool rule_covers(const cg_rule_t *r, uint32_t address, uint8_t protocol)
{
    uint32_t mask = (r->prefix_length == 0u) ? 0u : (0xffffffffu << (32u - r->prefix_length));
    return r->protocol == protocol && ((address ^ r->address) & mask) == 0u;
}

/* Some rule is about this peer and protocol, whatever the ports. */
bool cg_rule_names(const cg_t *gw, uint32_t address, uint8_t protocol)
{
    size_t i;
    for (i = 0; i < gw->config.rule_count; i++) {
        if (rule_covers(&gw->config.rules[i], address, protocol)) {
            return true;
        }
    }
    return false;
}

bool cg_rule_permits(const cg_t *gw, uint32_t address, uint8_t protocol, uint16_t port)
{
    size_t i;
    for (i = 0; i < gw->config.rule_count; i++) {
        const cg_rule_t *r = &gw->config.rules[i];
        if (rule_covers(r, address, protocol) &&
            (protocol == CG_PROTO_ICMP || (port >= r->port_first && port <= r->port_last))) {
            return true;
        }
    }
    return false;
}

bool cg_forward_to_phone(const cg_t *gw, uint8_t protocol, uint16_t lan_port, uint16_t *phone_port)
{
    size_t i;
    for (i = 0; i < gw->config.forward_count; i++) {
        const cg_forward_t *f = &gw->config.forwards[i];
        if (f->protocol == protocol && lan_port >= f->lan_port &&
            (uint32_t)(lan_port - f->lan_port) < f->port_count) {
            *phone_port = (uint16_t)(f->phone_port + (lan_port - f->lan_port));
            return true;
        }
    }
    return false;
}

static bool forward_from_phone(const cg_t *gw, uint8_t protocol, uint16_t phone_port, uint16_t *lan_port)
{
    size_t i;
    for (i = 0; i < gw->config.forward_count; i++) {
        const cg_forward_t *f = &gw->config.forwards[i];
        if (f->protocol == protocol && phone_port >= f->phone_port &&
            (uint32_t)(phone_port - f->phone_port) < f->port_count) {
            *lan_port = (uint16_t)(f->lan_port + (phone_port - f->phone_port));
            return true;
        }
    }
    return false;
}

/* Match key against the table as seen from key_side: the phone side compares phone_port, the LAN side lan_port.
 * An ICMP flow also has to agree on who sends the requests. */
cg_flow_t *cg_flow_find(cg_t *gw, const cg_flow_t *key, cg_side_t key_side)
{
    size_t i;
    for (i = 0; i < CG_MAX_FLOWS; i++) {
        cg_flow_t *f = &gw->flows[i];
        bool port = (key_side == CG_SIDE_PHONE) ? (f->phone_port == key->phone_port)
                                                : (f->lan_port == key->lan_port);
        if (f->protocol == key->protocol && port && f->peer_ip == key->peer_ip &&
            f->peer_port == key->peer_port &&
            (key->protocol != CG_PROTO_ICMP || f->initiator == key->initiator)) {
            return f;
        }
    }
    return NULL;
}

/* An entry for a new flow that `starter` begins, or NULL. The LAN side may hold only CG_MAX_LAN_FLOWS of them, so
 * that a LAN host cannot keep the phone from starting a flow of its own. */
cg_flow_t *cg_flow_free_entry(cg_t *gw, cg_side_t starter)
{
    cg_flow_t *entry = NULL;
    size_t from_lan = 0;
    size_t i;
    for (i = 0; i < CG_MAX_FLOWS; i++) {
        cg_flow_t *f = &gw->flows[i];
        if (f->protocol == 0u) {
            entry = (entry == NULL) ? f : entry;
        } else if (f->initiator == (uint8_t)CG_SIDE_LAN) {
            from_lan++;
        }
    }
    return (starter == CG_SIDE_LAN && from_lan >= CG_MAX_LAN_FLOWS) ? NULL : entry;
}

static bool lan_port_free(const cg_t *gw, const cg_flow_t *flow, uint16_t port)
{
    size_t i;
    for (i = 0; i < CG_MAX_FLOWS; i++) {
        const cg_flow_t *f = &gw->flows[i];
        if (f->protocol == flow->protocol && f->peer_ip == flow->peer_ip && f->peer_port == flow->peer_port &&
            f->lan_port == port) {
            return false;
        }
    }
    return true;
}

/* The LAN-side port or echo identifier for a flow the phone starts in NAT mode. */
bool cg_nat_pick(cg_t *gw, const cg_flow_t *flow, uint16_t *lan_port)
{
    uint16_t wanted = 0;
    uint16_t ignored = 0;
    uint32_t i;
    if (forward_from_phone(gw, flow->protocol, flow->phone_port, &wanted)) {
        /* a static forward works both ways: the phone port it delivers to leaves from the forwarded port */
        if (lan_port_free(gw, flow, wanted)) {
            *lan_port = wanted;
            return true;
        }
    } else if (!cg_forward_to_phone(gw, flow->protocol, flow->phone_port, &ignored) &&
               lan_port_free(gw, flow, flow->phone_port)) {
        *lan_port = flow->phone_port;
        return true;
    }
    /* at most CG_MAX_FLOWS ports can be taken, so one more try than that is enough */
    for (i = 0; i <= CG_MAX_FLOWS; i++) {
        uint16_t port = gw->next_nat_port;
        gw->next_nat_port = (port >= gw->config.nat_port_last) ? gw->config.nat_port_first
                                                               : (uint16_t)(port + 1u);
        if (lan_port_free(gw, flow, port)) {
            *lan_port = port;
            return true;
        }
    }
    return false;
}

static void tcp_note(cg_flow_t *flow, uint8_t flags, cg_side_t from)
{
    uint8_t state = flow->tcp_state;
    cg_side_t to = cg_other_side(from);
    if ((flags & CG_TCP_RST) != 0u) {
        flow->tcp_state = (uint8_t)(state | CG_TCPS_RST);
        return;
    }
    if ((flags & CG_TCP_SYN) != 0u && (flags & CG_TCP_ACK) == 0u) {
        if (tcp_closing(state)) {
            state = 0u; /* the same ports used again */
        }
        state = (uint8_t)(state | (CG_TCPS_SYN << from));
    } else if ((flags & CG_TCP_SYN) != 0u) {
        if ((state & (CG_TCPS_SYN << to)) != 0u) {
            state = (uint8_t)(state | (CG_TCPS_SYNACK << from));
        }
    } else if ((flags & CG_TCP_ACK) != 0u && (state & (CG_TCPS_SYN << from)) != 0u &&
               (state & (CG_TCPS_SYNACK << to)) != 0u) {
        state = (uint8_t)(state | CG_TCPS_ESTABLISHED);
    }
    if ((flags & CG_TCP_FIN) != 0u) {
        state = (uint8_t)(state | (CG_TCPS_FIN << from));
    }
    flow->tcp_state = state;
}

/* A packet of this flow is being forwarded. */
void cg_flow_note(cg_flow_t *flow, const cg_packet_t *packet, uint32_t now_ms)
{
    if (flow->protocol == CG_PROTO_ICMP && (uint8_t)packet->side != flow->initiator) {
        return; /* echo replies do not keep an echo flow alive */
    }
    if (flow->protocol == CG_PROTO_TCP) {
        tcp_note(flow, packet->tcp_flags, packet->side);
    }
    flow->last_ms = now_ms;
}
