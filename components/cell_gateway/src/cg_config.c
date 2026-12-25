/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Defaults, configuration checks, set-up, tick and counters. */
#include "cg_internal.h"

#define CG_TIMEOUT_MAX 0x7fffffffu

cg_status_t cg_config_default(cg_config_t *config)
{
    if (config == NULL) {
        return CG_ERR_ARG;
    }
    memset(config, 0, sizeof *config);
    config->phone_ip = CG_IPV4(10, 45, 0, 2);
    config->gw_phone_ip = CG_IPV4(10, 45, 0, 1);
    config->mode = CG_MODE_ROUTE;
    config->phone_mtu = 254u;
    config->lan_mtu = 1500u;
    config->sip_port = 5060u;
    config->rtp_port_first = 1024u;
    config->rtp_port_last = 65535u;
    config->nat_port_first = 49152u;
    config->nat_port_last = 65535u;
    config->udp_timeout_ms = 300000u;
    config->tcp_established_timeout_ms = 7440000u;
    config->tcp_transitory_timeout_ms = 240000u;
    config->icmp_timeout_ms = 60000u;
    config->reassembly_timeout_ms = 15000u;
    config->voice_max_age_ms = 100u;
    config->errors_per_second = 10u;
    config->dns_ttl_s = 60u;
    return CG_OK;
}

static bool unicast(uint32_t address)
{
    uint32_t top = address >> 24;
    return top != 0u && top != 127u && top < 224u;
}

static bool range_ok(uint16_t first, uint16_t last)
{
    return first != 0u && first <= last;
}

static bool timeout_ok(uint32_t ms)
{
    return ms != 0u && ms <= CG_TIMEOUT_MAX;
}

static bool rule_ok(const cg_rule_t *rule)
{
    if (rule->prefix_length > 32u) {
        return false;
    }
    if (rule->protocol == CG_PROTO_ICMP) {
        return rule->port_first == 0u && rule->port_last == 0u;
    }
    if (rule->protocol != CG_PROTO_UDP && rule->protocol != CG_PROTO_TCP) {
        return false;
    }
    return range_ok(rule->port_first, rule->port_last);
}

static bool name_ok(const char *name)
{
    size_t i;
    size_t label = 0;
    for (i = 0; i < CG_DNS_NAME_BYTES; i++) {
        if (name[i] == '\0') {
            return label != 0u; /* also refuses the empty name and a trailing dot */
        }
        if (name[i] == '.') {
            if (label == 0u) {
                return false;
            }
            label = 0;
        } else {
            label++;
            if (label > 63u) {
                return false;
            }
        }
    }
    return false; /* not terminated */
}

/* Ranges [a, a + an) and [b, b + bn) share a port. */
static bool overlap(uint32_t a, uint32_t an, uint32_t b, uint32_t bn)
{
    return a < b + bn && b < a + an;
}

static bool forwards_ok(const cg_config_t *c)
{
    uint32_t nat_first = c->nat_port_first;
    uint32_t nat_count = (uint32_t)c->nat_port_last - nat_first + 1u;
    uint32_t i;
    uint32_t j;
    for (i = 0; i < c->forward_count; i++) {
        const cg_forward_t *f = &c->forwards[i];
        uint32_t count = f->port_count;
        if ((f->protocol != CG_PROTO_UDP && f->protocol != CG_PROTO_TCP) || count == 0u || f->lan_port == 0u ||
            f->phone_port == 0u) {
            return false;
        }
        if ((uint32_t)f->lan_port + count > 65536u || (uint32_t)f->phone_port + count > 65536u) {
            return false;
        }
        if (overlap(f->lan_port, count, nat_first, nat_count) ||
            overlap(f->phone_port, count, nat_first, nat_count)) {
            return false;
        }
        for (j = 0; j < i; j++) {
            const cg_forward_t *g = &c->forwards[j];
            if (g->protocol == f->protocol && (overlap(f->lan_port, count, g->lan_port, g->port_count) ||
                                               overlap(f->phone_port, count, g->phone_port, g->port_count))) {
                return false; /* one side would map two ways */
            }
        }
    }
    return true;
}

static bool config_ok(const cg_config_t *c)
{
    uint32_t i;
    if (!unicast(c->phone_ip) || !unicast(c->gw_phone_ip) || !unicast(c->gw_lan_ip) ||
        c->phone_ip == c->gw_phone_ip || c->phone_ip == c->gw_lan_ip || c->gw_phone_ip == c->gw_lan_ip) {
        return false;
    }
    if ((c->mode != CG_MODE_ROUTE && c->mode != CG_MODE_NAT) || c->phone_mtu < 68u || c->phone_mtu > 1500u ||
        c->lan_mtu < 576u || c->lan_mtu > 1500u) {
        return false;
    }
    if (c->rule_count > CG_MAX_RULES || c->dns_count > CG_MAX_DNS_NAMES || c->forward_count > CG_MAX_FORWARDS ||
        (c->mode == CG_MODE_ROUTE && c->forward_count != 0u)) {
        return false;
    }
    if (c->sip_port == 0u || !range_ok(c->rtp_port_first, c->rtp_port_last) ||
        !range_ok(c->nat_port_first, c->nat_port_last)) {
        return false;
    }
    if (!timeout_ok(c->udp_timeout_ms) || !timeout_ok(c->tcp_established_timeout_ms) ||
        !timeout_ok(c->tcp_transitory_timeout_ms) || !timeout_ok(c->icmp_timeout_ms) ||
        !timeout_ok(c->reassembly_timeout_ms) || !timeout_ok(c->voice_max_age_ms)) {
        return false;
    }
    for (i = 0; i < c->rule_count; i++) {
        if (!rule_ok(&c->rules[i])) {
            return false;
        }
    }
    for (i = 0; i < c->dns_count; i++) {
        if (!name_ok(c->dns[i].name)) {
            return false;
        }
    }
    return forwards_ok(c);
}

cg_status_t cg_init(cg_storage_t *storage, const cg_config_t *config, cg_t **out_gw)
{
    cg_t *gw;
    if (out_gw != NULL) {
        *out_gw = NULL;
    }
    if (storage == NULL || config == NULL || out_gw == NULL) {
        return CG_ERR_ARG;
    }
    gw = (cg_t *)(void *)storage;
    gw->magic = 0u;
    if (!config_ok(config)) {
        return CG_ERR_CONFIG;
    }
    memset(gw, 0, sizeof *gw);
    gw->config = *config;
    gw->bucket_millitokens = (uint32_t)config->errors_per_second * 1000u;
    gw->next_nat_port = config->nat_port_first;
    gw->magic = CG_MAGIC;
    *out_gw = gw;
    return CG_OK;
}

cg_status_t cg_tick(cg_t *gw, uint32_t now_ms)
{
    if (gw == NULL) {
        return CG_ERR_ARG;
    }
    if (gw->magic != CG_MAGIC) {
        return CG_ERR_STATE;
    }
    cg_expire(gw, now_ms);
    return CG_OK;
}

cg_status_t cg_get_stats(const cg_t *gw, cg_stats_t *out_stats)
{
    if (gw == NULL || out_stats == NULL) {
        return CG_ERR_ARG;
    }
    if (gw->magic != CG_MAGIC) {
        return CG_ERR_STATE;
    }
    *out_stats = gw->stats;
    return CG_OK;
}
