/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* The real cell_gateway as a shared library with a flat interface, so that the end-to-end test (Python, ctypes) can
 * drive it without mirroring C structures. Test support only: one instance, static storage, one caller. */
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "cell_gateway.h"

#if defined(_WIN32)
#define E2E_API __declspec(dllexport)
#else
#define E2E_API __attribute__((visibility("default")))
#endif

E2E_API int e2e_open(uint32_t phone_mtu, uint32_t gw_lan_ip, uint32_t pbx_ip);
E2E_API int e2e_input(int side, const uint8_t *packet, uint32_t length, uint32_t now_ms);
E2E_API int e2e_output(int side, uint32_t now_ms, uint8_t *buffer, uint32_t capacity);
E2E_API int e2e_voice_dropped(int side, uint32_t *out_stale, uint32_t *out_oldest);

static cg_storage_t storage;
static cg_t *gateway;

/* Route mode. The PBX may be reached on, and may reach the phone from, SIP port 5060 and RTP ports 10000..10001.
 * The gateway answers "pbx.lan". Returns a cg_status_t. */
int e2e_open(uint32_t phone_mtu, uint32_t gw_lan_ip, uint32_t pbx_ip)
{
    static const char name[] = "pbx.lan";
    cg_config_t config;
    cg_status_t status;

    gateway = NULL;
    status = cg_config_default(&config);
    if (status != CG_OK) {
        return (int)status;
    }
    if (phone_mtu > UINT16_MAX) {
        return (int)CG_ERR_ARG;
    }
    config.phone_mtu = (uint16_t)phone_mtu;
    config.gw_lan_ip = gw_lan_ip;
    config.rules[0].address = pbx_ip;
    config.rules[0].prefix_length = 32u;
    config.rules[0].protocol = CG_PROTO_UDP;
    config.rules[0].port_first = 5060u;
    config.rules[0].port_last = 5060u;
    config.rules[1] = config.rules[0];
    config.rules[1].port_first = 10000u;
    config.rules[1].port_last = 10001u;
    config.rule_count = 2u;
    memcpy(config.dns[0].name, name, sizeof name);
    config.dns[0].address = pbx_ip;
    config.dns_count = 1u;
    return (int)cg_init(&storage, &config, &gateway);
}

/* The verdict (0 or more), or minus the cg_status_t. */
int e2e_input(int side, const uint8_t *packet, uint32_t length, uint32_t now_ms)
{
    cg_verdict_t verdict = CG_V_COUNT;
    cg_status_t status = cg_input(gateway, (cg_side_t)side, packet, length, now_ms, &verdict);
    return (status == CG_OK) ? (int)verdict : -(int)status;
}

/* The length of the packet written (0: nothing waits), or minus the cg_status_t. */
int e2e_output(int side, uint32_t now_ms, uint8_t *buffer, uint32_t capacity)
{
    size_t length = 0;
    cg_status_t status = cg_output(gateway, (cg_side_t)side, now_ms, buffer, capacity, &length);
    return (status == CG_OK) ? (int)length : -(int)status;
}

/* Voice datagrams the gateway discarded on their way out of `side`. Returns a cg_status_t. */
int e2e_voice_dropped(int side, uint32_t *out_stale, uint32_t *out_oldest)
{
    cg_stats_t stats;
    cg_status_t status;
    if (out_stale == NULL || out_oldest == NULL || (side != (int)CG_SIDE_PHONE && side != (int)CG_SIDE_LAN)) {
        return (int)CG_ERR_ARG;
    }
    status = cg_get_stats(gateway, &stats);
    if (status != CG_OK) {
        return (int)status;
    }
    *out_stale = stats.voice_dropped_stale[side];
    *out_oldest = stats.voice_dropped_oldest[side];
    return (int)CG_OK;
}
