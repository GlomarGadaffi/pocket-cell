/* SPDX-License-Identifier: AGPL-3.0-or-later */
#ifndef CELL_GATEWAY_H_
#define CELL_GATEWAY_H_

/* An IPv4 gateway between the cell's one phone and a wired LAN. Packet in, packet out: no sockets, no radio, no
 * Ethernet, no ARP, no clock of its own, no heap. The adapter that owns each interface does the link layer and
 * hands whole IPv4 packets (the first byte is the version and header length) to this module.
 *
 * Status: implemented in ../src and tested on a PC. It has never been run on an ESP32-S3, against a radio, a phone, a
 * PBX or an operating system's network stack.
 *
 * Units and byte order
 *   - Lengths are bytes. Times are milliseconds of a caller-supplied monotonic clock, uint32_t, which may wrap;
 *     ages are computed as (uint32_t)(now - then). Time must not go backwards between calls.
 *   - Addresses and ports in this API are numbers in host order: 10.45.0.2 is 0x0A2D0002 (CG_IPV4).
 *   - Packet bytes are in network byte order, as on the wire.
 *
 * Buffers
 *   - An input packet is borrowed for the duration of the call. It is never modified and no pointer to it is kept.
 *   - An output packet is written into the caller's buffer. The module keeps no pointer to it.
 *   - All state lives in the caller's cg_storage_t. The storage must outlive the handle and must not be moved.
 *
 * Threading: not reentrant. One context at a time calls into one instance. Never call from an ISR.
 *
 * Errors: a cg_status_t reports misuse of the API or a bad configuration. What happened to a packet is not an
 * error: it is reported as a cg_verdict_t with CG_OK. No input packet, however malformed, may make a call fail,
 * read outside the given length, or loop without a fixed bound.
 */

#include <stddef.h>
#include <stdint.h>

/* ------------------------------------------------------------------------------------------------ limits */

#define CG_MAX_RULES            8u
#define CG_MAX_DNS_NAMES        4u
#define CG_DNS_NAME_BYTES       64u     /* dotted text including the NUL */
#define CG_MAX_FORWARDS         4u
#define CG_MAX_FLOWS            32u     /* shared by UDP, TCP and ICMP echo */
#define CG_MAX_LAN_FLOWS        24u     /* of those, started from the LAN; the rest stay for the phone's own */
#define CG_ICMP_ERROR_MAX       576u    /* a longer ICMP error is cut to this before it is forwarded */
#define CG_MAX_DATAGRAM         4096u   /* largest IPv4 packet accepted or reassembled, header included */
#define CG_REASSEMBLY_PER_SIDE  2u      /* datagrams in reassembly at once, per input side */
#define CG_REASSEMBLY_IDLE_MS   1000u   /* phone side: a slot idle this long gives way when all are busy */
#define CG_VOICE_QUEUE_DEPTH    8u      /* datagrams per output side */
#define CG_VOICE_MAX_BYTES      640u    /* a larger "voice" datagram is queued as CG_CLASS_OTHER */
#define CG_SIP_QUEUE_DEPTH      4u      /* datagrams per output side, each up to CG_MAX_DATAGRAM */
#define CG_OTHER_QUEUE_DEPTH    4u      /* datagrams per output side, each up to CG_MAX_DATAGRAM */
#define CG_STORAGE_BYTES        (112u * 1024u)

#define CG_IPV4(a, b, c, d) \
    (((uint32_t)(a) << 24) | ((uint32_t)(b) << 16) | ((uint32_t)(c) << 8) | (uint32_t)(d))

#define CG_PROTO_ICMP 1u
#define CG_PROTO_TCP  6u
#define CG_PROTO_UDP  17u

/* ------------------------------------------------------------------------------------------------ types */

typedef enum {
    CG_OK = 0,
    CG_ERR_ARG = 1,      /* NULL pointer, or an enum value out of range */
    CG_ERR_CONFIG = 2,   /* cg_init: a field out of range or inconsistent */
    CG_ERR_BUFFER = 3,   /* cg_output: capacity below that side's MTU; nothing is consumed */
    CG_ERR_STATE = 4     /* the handle was not set up by a successful cg_init */
} cg_status_t;

typedef enum {
    CG_SIDE_PHONE = 0,
    CG_SIDE_LAN = 1,
    CG_SIDE_COUNT = 2
} cg_side_t;

typedef enum {
    CG_MODE_ROUTE = 0,   /* addresses and ports unchanged; the LAN has a route to phone_ip via gw_lan_ip */
    CG_MODE_NAT = 1      /* phone_ip is replaced by gw_lan_ip toward the LAN, ports and echo ids mapped */
} cg_mode_t;

/* One permitted LAN peer endpoint. No rules means nothing is forwarded. */
typedef struct {
    uint32_t address;      /* the LAN peer; bits beyond the prefix are ignored */
    uint8_t prefix_length; /* 0..32 */
    uint8_t protocol;      /* CG_PROTO_* */
    uint16_t port_first;   /* the LAN peer's port range, inclusive. Both 0 for ICMP. */
    uint16_t port_last;
} cg_rule_t;

/* A name the gateway answers itself (A record). Compared without regard to ASCII case. No trailing dot. */
typedef struct {
    char name[CG_DNS_NAME_BYTES];
    uint32_t address;
} cg_dns_name_t;

/* NAT mode only: new packets from a permitted peer to gw_lan_ip:lan_port.. go to phone_ip:phone_port.. */
typedef struct {
    uint8_t protocol;      /* CG_PROTO_UDP or CG_PROTO_TCP */
    uint16_t lan_port;
    uint16_t phone_port;
    uint16_t port_count;   /* 1 or more; neither range may pass 65535 or overlap the NAT port range */
} cg_forward_t;

typedef struct {
    uint32_t phone_ip;      /* the one attached phone. Default 10.45.0.2 */
    uint32_t gw_phone_ip;   /* the gateway toward the phone: DNS server, ping target. Default 10.45.0.1 */
    uint32_t gw_lan_ip;     /* the gateway toward the LAN. No default: must be set */
    cg_mode_t mode;         /* default CG_MODE_ROUTE */
    uint16_t phone_mtu;     /* 68..1500, default 254 (today's tower limit) */
    uint16_t lan_mtu;       /* 576..1500, default 1500 */

    cg_rule_t rules[CG_MAX_RULES];
    uint8_t rule_count;     /* default 0 */
    cg_dns_name_t dns[CG_MAX_DNS_NAMES];
    uint8_t dns_count;      /* default 0 */
    cg_forward_t forwards[CG_MAX_FORWARDS];
    uint8_t forward_count;  /* default 0; must be 0 in route mode */

    uint16_t sip_port;      /* default 5060 */
    uint16_t rtp_port_first; /* default 1024 */
    uint16_t rtp_port_last;  /* default 65535 */

    uint16_t nat_port_first; /* default 49152 */
    uint16_t nat_port_last;  /* default 65535 */

    /* All timeouts are in milliseconds, 1..0x7fffffff. */
    uint32_t udp_timeout_ms;            /* default 300000 (RFC 4787 REQ-5) */
    uint32_t tcp_established_timeout_ms; /* default 7440000 (RFC 5382 REQ-5) */
    uint32_t tcp_transitory_timeout_ms; /* default 240000 (RFC 5382 REQ-5) */
    uint32_t icmp_timeout_ms;           /* default 60000 (RFC 5508) */
    uint32_t reassembly_timeout_ms;     /* default 15000 */
    uint32_t voice_max_age_ms;          /* default 100 */

    uint16_t errors_per_second; /* cap on generated ICMP errors and TCP RSTs, both sides together. Default 10;
                                 * 0 generates none. A token bucket that starts full with this many tokens. */
    uint32_t dns_ttl_s;         /* TTL of an A answer. Default 60 */
} cg_config_t;

typedef enum {
    CG_V_FORWARDED = 0,       /* queued for the other side */
    CG_V_LOCAL_REPLY = 1,     /* the gateway answered it (DNS, echo); the answer is queued */
    CG_V_REFUSED = 2,         /* denied; a TCP RST or ICMP unreachable is queued back to the sender */
    CG_V_FRAGMENT_HELD = 3,   /* a fragment was stored (or was an exact duplicate); nothing queued yet */
    CG_V_DROP_MALFORMED = 4,  /* lengths, header fields or option lengths that do not fit */
    CG_V_DROP_CHECKSUM = 5,
    CG_V_DROP_ADDRESS = 6,    /* source or destination not acceptable on that side */
    CG_V_DROP_UNSUPPORTED = 7, /* IPv6, IPv4 options, a protocol other than ICMP, TCP, UDP */
    CG_V_DROP_FRAGMENT = 8,   /* overlapping fragments; the whole datagram is discarded */
    CG_V_DROP_POLICY = 9,     /* denied silently, or the refusal was suppressed or not allowed */
    CG_V_DROP_TTL = 10,       /* TTL expired; ICMP time exceeded is queued if allowed */
    CG_V_DROP_TOO_BIG = 11,   /* over CG_MAX_DATAGRAM, or DF set and over the output MTU (ICMP 3/4 queued) */
    CG_V_DROP_TABLE_FULL = 12, /* no free flow, NAT port or reassembly slot */
    CG_V_DROP_QUEUE_FULL = 13,
    CG_V_COUNT = 14
} cg_verdict_t;

/* Output order: voice, then SIP, then other. First in, first out within a class. */
typedef enum {
    CG_CLASS_VOICE = 0,  /* UDP, not the SIP port, both ports in rtp_port_first..rtp_port_last (RTP, RTCP) */
    CG_CLASS_SIP = 1,    /* UDP or TCP with either port equal to sip_port */
    CG_CLASS_OTHER = 2
} cg_class_t;

typedef struct {
    uint32_t verdicts[CG_SIDE_COUNT][CG_V_COUNT]; /* by input side */
    uint32_t voice_dropped_oldest[CG_SIDE_COUNT]; /* by output side: a full voice queue */
    uint32_t voice_dropped_stale[CG_SIDE_COUNT];  /* by output side: older than voice_max_age_ms */
    uint32_t errors_suppressed;                   /* ICMP errors and RSTs withheld by the rate cap */
    uint32_t reassembly_evicted;                  /* incomplete phone datagrams given up for a newer one (step 4) */
} cg_stats_t;

typedef struct cg cg_t;

typedef union {
    uint64_t align;
    uint8_t bytes[CG_STORAGE_BYTES];
} cg_storage_t;

/* The implementation must hold _Static_assert(sizeof(struct cg) <= CG_STORAGE_BYTES, ...). It must not place a
 * packet buffer on the stack; no call may need more than 512 bytes of locals in any one frame. */

/* ------------------------------------------------------------------------------------------------ calls */

/* Fill *config with the defaults listed above (gw_lan_ip 0, no rules, no names, no forwards). */
cg_status_t cg_config_default(cg_config_t *config);

/* Set up an instance in *storage. *config is copied. On any error *out_gw is NULL.
 * CG_ERR_CONFIG: a range above is broken; gw_lan_ip is 0; phone_ip, gw_phone_ip and gw_lan_ip are not three
 * different unicast addresses; a count exceeds its array; a rule has an unknown protocol, a prefix over 32,
 * port_first > port_last, or ports on ICMP; a DNS name is empty, unterminated, or has an empty label or a label
 * over 63 bytes; a port range is reversed or starts at 0; the mode is unknown; two forwards of one protocol overlap
 * on either side. */
cg_status_t cg_init(cg_storage_t *storage, const cg_config_t *config, cg_t **out_gw);

/* Process one IPv4 packet that arrived from `side`. *out_verdict is set whenever the result is CG_OK.
 *
 * The checks run in this order; the first that fails decides the verdict.
 *  1. length >= 20 and version 4 (version 6: UNSUPPORTED; other: MALFORMED); IHL 5 (IHL over 5: UNSUPPORTED;
 *     under 5: MALFORMED); total length from 20 up to `length` (bytes past the total length are ignored as
 *     link padding); total length <= CG_MAX_DATAGRAM (TOO_BIG); the reserved flag clear.
 *  2. Header checksum.
 *  3. Addresses. Neither may be 0.0.0.0/8, 127/8 or >= 224.0.0.0. From the phone, the source must be phone_ip.
 *     From the LAN, the source must not be phone_ip, gw_phone_ip or gw_lan_ip; in route mode the destination
 *     must be phone_ip or gw_lan_ip, in NAT mode gw_lan_ip. From the phone, the destination must not be phone_ip or
 *     gw_lan_ip: the latter could reach services of the adapter's host behind the policy.
 *  4. Fragments. From the LAN, a fragment whose source and protocol no rule covers (ports aside) is dropped (POLICY)
 *     before it can take a slot; this includes a fragmented ICMP error from a router that has no ICMP rule. A
 *     non-final fragment's payload is a non-zero multiple of 8, and a final one is not empty (MALFORMED). Fragments
 *     are matched by source, destination, protocol and identification, per input side. An exact duplicate is
 *     ignored (FRAGMENT_HELD). A partial overlap, the same range with different bytes, a second final fragment with
 *     a different end, or data past the end discards the datagram (DROP_FRAGMENT). Over CG_MAX_DATAGRAM: TOO_BIG,
 *     datagram discarded. A slot older than reassembly_timeout_ms is free. When every slot of the phone side is busy
 *     and a new datagram arrives, the one that has stored nothing for longest is discarded to make room, if that is
 *     at least CG_REASSEMBLY_IDLE_MS (an exact duplicate stores nothing), and reassembly_evicted counts it; so lost
 *     fragments do not stall the phone's later datagrams for the whole timeout. The LAN side never discards one early:
 *     its senders are several, and one must not push another out. No free slot: TABLE_FULL. No ICMP is generated for
 *     a timeout or an eviction. Once complete, the whole datagram continues at step 5 and the verdict of this call is
 *     the datagram's. A permitted LAN host, or one spoofing its address, can still fill the LAN slots.
 *  5. Transport. ICMP: at least 8 bytes, checksum right. UDP: length field equal to the IP payload, checksum
 *     right unless 0. TCP: data offset 5 or more and within the segment, checksum right, options well formed.
 *     Any other protocol: UNSUPPORTED.
 *  6. The gateway's own address. From the phone to gw_phone_ip: ICMP echo request gets a reply (LOCAL_REPLY);
 *     UDP port 53 is DNS (below); TCP is refused with RST; other UDP with ICMP port unreachable; other ICMP is
 *     dropped (POLICY). From the LAN to gw_lan_ip: an echo request from a source a rule permits for ICMP gets a
 *     reply; in NAT mode a packet that matches a flow or a permitted forward goes on at step 7 instead; everything
 *     else is POLICY, silently.
 *  7. Policy (default deny). A packet belonging to a live flow is permitted. Otherwise a new flow from the phone
 *     needs a rule matching destination address, protocol and destination port; a new flow from the LAN needs a
 *     rule matching source address, protocol and source port (in NAT mode also a forward). Only an ICMP echo
 *     request starts an ICMP flow (flows are keyed by echo identifier). ICMP errors (types 3, 11, 12) are
 *     permitted only when the packet they quote belongs to a live flow; all other ICMP types are POLICY. No rule
 *     has to name an ICMP error's sender: any source that passes step 3 and knows a live flow's addresses and ports
 *     can send one (a fragmented one still has to pass step 4).
 *     A denied packet from the phone: TCP gets a RST (RFC 9293 3.10.7.1; never in answer to a RST), UDP gets
 *     ICMP 3/3 from gw_phone_ip quoting the IP header and 8 bytes, anything else is silent. A denied packet from
 *     the LAN is always silent.
 *  8. TTL. A packet to be forwarded with TTL <= 1: DROP_TTL, with ICMP 11/0 to the sender.
 *  9. Flow and NAT. A new flow takes a free or expired entry; a live entry is never evicted (TABLE_FULL). A new
 *     flow from the LAN is also TABLE_FULL while CG_MAX_LAN_FLOWS live flows were started from the LAN. The entry
 *     is made or refreshed only when the packet is queued, so a TOO_BIG or QUEUE_FULL drop leaves the table as it
 *     was. In NAT mode a flow the phone starts from a port that a forward delivers to leaves from that forward's
 *     lan_port, so a forward works both ways. Otherwise it keeps the phone's port or echo id when that is free
 *     toward that peer and is not a forward's lan_port. Otherwise, or when the wanted port is taken, it takes one
 *     from nat_port_first..nat_port_last. ICMP errors are translated in both the outer and the quoted headers.
 *     Forwarded TCP and UDP refresh the flow in both directions; echo replies do not refresh an echo flow. A TCP
 *     flow is established once a SYN, a SYN-ACK and an ACK have passed, and transitory before that and after a FIN
 *     from each side or a RST. A flow or slot whose age equals its timeout is still alive; 1 ms older it is
 *     expired, and an expired flow never matches, whether or not cg_tick has run.
 * 10. Rewrite. TTL minus 1; NAT addresses and ports; in a TCP SYN an MSS option larger than
 *     min(phone_mtu, lan_mtu) - 40 is lowered to it. An ICMP error longer than CG_ICMP_ERROR_MAX is cut to that
 *     length (RFC 1812 4.3.2.3: an ICMP error should not exceed 576 bytes). All checksums are updated; a UDP
 *     checksum of 0 stays 0 and a UDP checksum that computes to 0 is written 0xffff.
 * 11. MTU. DF set and the packet larger than the output MTU: DROP_TOO_BIG with ICMP 3/4 carrying that MTU
 *     (RFC 1191). Without DF it is fragmented at output time.
 * 12. Queue. The class comes from the phone's and the peer's port, which NAT does not change. Voice: when full the
 *     oldest is dropped and this one queued (FORWARDED). SIP and other: when full this one is dropped (QUEUE_FULL).
 *     Voice datagrams over CG_VOICE_MAX_BYTES count as other.
 *
 * ICMP errors are never generated about an ICMP error, about a fragment other than a whole reassembled datagram,
 * or beyond errors_per_second (RFC 1122 3.2.2). The error bucket holds at most errors_per_second tokens and refills
 * continuously at errors_per_second per second. Generated packets have TTL 64 and are queued toward their receiver
 * in CG_CLASS_OTHER. When that queue is full, a refusal or ICMP error is not sent (REFUSED becomes DROP_POLICY; DROP_TTL
 * and DROP_TOO_BIG stand) and a local reply becomes DROP_QUEUE_FULL.
 *
 * DNS (from the phone to gw_phone_ip UDP 53): a standard query (QR 0, opcode 0) with one question, class IN,
 * uncompressed name. A configured name with type A: one A record. A configured name with another type: no error,
 * no answer, one SOA. Any other name: NXDOMAIN with one SOA (negative TTL and minimum 600 s). Replies have QR and
 * AA set, RD copied, RA clear, and echo the id and question; additional records in the query are ignored and none
 * but the SOA is returned. Anything else: DROP_MALFORMED. */
cg_status_t cg_input(cg_t *gw, cg_side_t side, const uint8_t *packet, size_t length, uint32_t now_ms,
                     cg_verdict_t *out_verdict);

/* Take the next IPv4 packet to transmit on `side`. *out_length is 0 when nothing waits (still CG_OK). `capacity`
 * must be at least that side's MTU, else CG_ERR_BUFFER. The packet returned is at most the MTU.
 *
 * A datagram larger than the MTU is returned as fragments over successive calls: each non-final one carries
 * ((mtu - 20) / 8) * 8 payload bytes, all keep the identification. A datagram of a higher class may be returned
 * between two fragments of a lower one; within a class one datagram finishes before the next starts.
 *
 * A voice datagram with now_ms - (time of its cg_input) > voice_max_age_ms is discarded and counted, not sent. This
 * includes one already partly sent: its remaining fragments never follow.
 *
 * The order is strict. While voice arrives faster than the caller takes it, SIP and other datagrams are not sent.
 *
 * The caller should call this only when the link can take a packet, so that packets wait here, in priority order,
 * and not in the link's own queue. */
cg_status_t cg_output(cg_t *gw, cg_side_t side, uint32_t now_ms, uint8_t *buffer, size_t capacity,
                      size_t *out_length);

/* Free expired flows and reassembly slots. Call about once a second. Behaviour toward packets does not depend on
 * whether or how often it is called: expiry and the error bucket are also evaluated when they are used. */
cg_status_t cg_tick(cg_t *gw, uint32_t now_ms);

/* Copy the counters. They wrap. */
cg_status_t cg_get_stats(const cg_t *gw, cg_stats_t *out_stats);

#endif
