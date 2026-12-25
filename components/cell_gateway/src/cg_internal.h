/* SPDX-License-Identifier: AGPL-3.0-or-later */
#ifndef CG_INTERNAL_H_
#define CG_INTERNAL_H_

/* State and the calls between the source files of cell_gateway. Not part of the interface. */

#include <stdbool.h>
#include <string.h>

#include "cell_gateway.h"
#include "cg_checksum.h"

#define CG_MAGIC 0x43474157u

#define CG_IP_HEADER   20u
#define CG_UDP_HEADER  8u
#define CG_TCP_HEADER  20u
#define CG_ICMP_HEADER 8u
#define CG_QUOTED_BYTES 8u          /* transport bytes quoted by a generated ICMP error */
#define CG_REPLY_TTL   64u

#define CG_FLAG_DF     0x4000u
#define CG_FLAG_MF     0x2000u
#define CG_FRAG_OFFSET 0x1fffu

#define CG_TCP_FIN 0x01u
#define CG_TCP_SYN 0x02u
#define CG_TCP_RST 0x04u
#define CG_TCP_ACK 0x10u

#define CG_ICMP_ECHO_REPLY   0u
#define CG_ICMP_UNREACHABLE  3u
#define CG_ICMP_QUENCH       4u
#define CG_ICMP_REDIRECT     5u
#define CG_ICMP_ECHO_REQUEST 8u
#define CG_ICMP_TIME         11u
#define CG_ICMP_PARAMETER    12u
#define CG_ICMP_CODE_PORT    3u
#define CG_ICMP_CODE_NEEDS_FRAGMENT 4u

#define CG_CLASS_COUNT 3u
#define CG_REASM_PAYLOAD (CG_MAX_DATAGRAM - CG_IP_HEADER)
#define CG_REASM_MAP_BYTES (CG_MAX_DATAGRAM / 8u / 8u)

/* A live flow. protocol 0 marks a free entry. */
typedef struct {
    uint32_t peer_ip;
    uint32_t last_ms;
    uint16_t peer_port;   /* 0 for ICMP */
    uint16_t phone_port;  /* the phone's port or echo identifier */
    uint16_t lan_port;    /* the same as the LAN sees it; equal to phone_port in route mode */
    uint8_t protocol;
    uint8_t initiator;    /* cg_side_t */
    uint8_t tcp_state;    /* CG_TCPS_* */
} cg_flow_t;

typedef struct {
    uint32_t source;
    uint32_t destination;
    uint32_t start_ms;
    uint32_t last_ms;     /* when data was last stored */
    uint16_t identification;
    uint16_t total;       /* IP payload length, 0 until the final fragment arrives */
    uint16_t received;    /* payload bytes held */
    uint16_t max_end;
    uint8_t protocol;
    bool in_use;
    uint8_t held[CG_REASM_MAP_BYTES];   /* one bit per 8 byte block held */
    uint8_t starts[CG_REASM_MAP_BYTES]; /* one bit per block at which a fragment begins */
    uint8_t data[CG_MAX_DATAGRAM];      /* header of the first fragment, then the payload */
} cg_reasm_t;

typedef struct {
    uint32_t time_ms[CG_VOICE_QUEUE_DEPTH];
    uint16_t length[CG_VOICE_QUEUE_DEPTH];
    uint16_t sent;        /* payload bytes of the head already output as fragments */
    uint8_t head;
    uint8_t count;
} cg_queue_t;

typedef struct {
    uint8_t voice[CG_VOICE_QUEUE_DEPTH][CG_VOICE_MAX_BYTES];
    uint8_t sip[CG_SIP_QUEUE_DEPTH][CG_MAX_DATAGRAM];
    uint8_t other[CG_OTHER_QUEUE_DEPTH][CG_MAX_DATAGRAM];
} cg_buffers_t;

_Static_assert(CG_SIP_QUEUE_DEPTH <= CG_VOICE_QUEUE_DEPTH, "queue metadata too small");
_Static_assert(CG_OTHER_QUEUE_DEPTH <= CG_VOICE_QUEUE_DEPTH, "queue metadata too small");

struct cg {
    uint32_t magic;
    uint32_t bucket_millitokens;
    uint32_t bucket_ms;
    uint16_t next_identification;
    uint16_t next_nat_port;
    cg_config_t config;
    cg_stats_t stats;
    cg_flow_t flows[CG_MAX_FLOWS];
    cg_queue_t queues[CG_SIDE_COUNT][CG_CLASS_COUNT];
    cg_reasm_t reasm[CG_SIDE_COUNT][CG_REASSEMBLY_PER_SIDE];
    cg_buffers_t buffers[CG_SIDE_COUNT]; /* by output side */
};

_Static_assert(CG_MAX_LAN_FLOWS < CG_MAX_FLOWS, "no flow entry is left for the phone");

_Static_assert(sizeof(struct cg) <= CG_STORAGE_BYTES, "CG_STORAGE_BYTES is too small");

/* A whole datagram with a 20 byte header that has passed steps 1 to 5. */
typedef struct {
    const uint8_t *data;
    uint32_t source;
    uint32_t destination;
    uint16_t total;
    uint16_t source_port;      /* echo identifier for ICMP echo */
    uint16_t destination_port; /* echo identifier for ICMP echo */
    uint8_t protocol;
    uint8_t ttl;
    uint8_t icmp_type;
    uint8_t icmp_code;
    uint8_t tcp_flags;
    cg_side_t side;            /* where it came from */
} cg_packet_t;

static inline uint16_t cg_get16(const uint8_t *p)
{
    return (uint16_t)(((uint32_t)p[0] << 8) | (uint32_t)p[1]);
}

static inline uint32_t cg_get32(const uint8_t *p)
{
    return ((uint32_t)cg_get16(p) << 16) | (uint32_t)cg_get16(p + 2);
}

static inline void cg_put16(uint8_t *p, uint16_t value)
{
    p[0] = (uint8_t)(value >> 8);
    p[1] = (uint8_t)(value & 0xffu);
}

static inline void cg_put32(uint8_t *p, uint32_t value)
{
    cg_put16(p, (uint16_t)(value >> 16));
    cg_put16(p + 2, (uint16_t)(value & 0xffffu));
}

static inline cg_side_t cg_other_side(cg_side_t side)
{
    return (side == CG_SIDE_PHONE) ? CG_SIDE_LAN : CG_SIDE_PHONE;
}

static inline uint16_t cg_side_mtu(const cg_t *gw, cg_side_t side)
{
    return (side == CG_SIDE_PHONE) ? gw->config.phone_mtu : gw->config.lan_mtu;
}

static inline bool cg_is_icmp_error(uint8_t type)
{
    return type == CG_ICMP_UNREACHABLE || type == CG_ICMP_QUENCH || type == CG_ICMP_REDIRECT ||
           type == CG_ICMP_TIME || type == CG_ICMP_PARAMETER;
}

/* cg_flow.c */
void cg_expire(cg_t *gw, uint32_t now_ms);
bool cg_rule_permits(const cg_t *gw, uint32_t address, uint8_t protocol, uint16_t port);
bool cg_rule_names(const cg_t *gw, uint32_t address, uint8_t protocol);
bool cg_forward_to_phone(const cg_t *gw, uint8_t protocol, uint16_t lan_port, uint16_t *phone_port);
cg_flow_t *cg_flow_find(cg_t *gw, const cg_flow_t *key, cg_side_t key_side);
cg_flow_t *cg_flow_free_entry(cg_t *gw, cg_side_t starter);
bool cg_nat_pick(cg_t *gw, const cg_flow_t *flow, uint16_t *lan_port);
void cg_flow_note(cg_flow_t *flow, const cg_packet_t *packet, uint32_t now_ms);

/* cg_reasm.c: true when the datagram is complete (then *datagram, *length and *slot are set), else *verdict. */
bool cg_reassemble(cg_t *gw, cg_side_t side, const uint8_t *packet, size_t total, uint32_t now_ms,
                   cg_reasm_t **slot, cg_verdict_t *verdict);

/* cg_forward.c: steps 7 to 12 */
cg_verdict_t cg_forward_packet(cg_t *gw, const cg_packet_t *packet, uint32_t now_ms);

/* cg_local.c: what the gateway itself sends */
uint16_t cg_transport_checksum(const uint8_t *packet, size_t total);
void cg_put_ip_header(uint8_t *out, uint16_t total, uint16_t identification, uint16_t flags, uint8_t ttl,
                      uint8_t protocol, uint32_t source, uint32_t destination);
cg_verdict_t cg_refuse(cg_t *gw, const cg_packet_t *packet, uint32_t now_ms);
bool cg_send_icmp_error(cg_t *gw, const cg_packet_t *about, uint8_t type, uint8_t code, uint16_t mtu,
                        uint32_t now_ms);
cg_verdict_t cg_reply_echo(cg_t *gw, const cg_packet_t *request, uint32_t now_ms);
cg_verdict_t cg_reply_dns(cg_t *gw, const cg_packet_t *query, uint32_t now_ms);

/* cg_queue.c */
cg_class_t cg_classify(const cg_t *gw, uint8_t protocol, uint16_t port_a, uint16_t port_b, size_t length);
bool cg_queue_has_room(const cg_t *gw, cg_side_t out_side, cg_class_t class_);
uint8_t *cg_queue_reserve(cg_t *gw, cg_side_t out_side, cg_class_t class_);
void cg_queue_commit(cg_t *gw, cg_side_t out_side, cg_class_t class_, uint16_t length, uint32_t now_ms);

#endif
