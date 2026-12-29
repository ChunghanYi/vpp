/* SPDX-License-Identifier: Apache-2.0 */

/*
 * ztna.h — mighty_connect ZTNA engine for VPP mode (docs/
 * ztna_redesign_proposal.md 4.2 - 4.7). It decides which VPN devices may
 * connect to each other, exactly as tc_ztna does in kernel mode
 * (ebpf/tc_ztna/kern/tc_ztna.c): keep the table sizes, constants, verdicts
 * and the order of the checks in step with it, and with the policy
 * compiler in Go (virtserver/access/compiler.go and judge.go).
 *
 *   ztna-ip4-in:  wg0 input, after the ACL (manual-wg0). All traffic between
 *                 VPN devices, and from VPN devices to the box, passes here.
 *   ztna-ip4-out: wg0 output. Records connections the box itself opens, so
 *                 that their replies are let in. Never blocks.
 *
 * The policy tables are changed only by the API (ztna_api.c), whose
 * handlers run with the workers stopped. The flow and fragment tables are
 * written by the workers; the main thread's sweeper removes expired rows.
 */

#ifndef __included_ztna_h__
#define __included_ztna_h__

#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vnet/ip/format.h>
#include <vppinfra/bihash_8_8.h>
#include <vppinfra/bihash_16_8.h>

/* Table sizes: virtserver/access/compiler.go (Max*Rows) and tc_ztna. */
#define ZTNA_MAX_BOX_IPS     16
#define ZTNA_MAX_DEVICES     65536
#define ZTNA_MAX_PAIRS       16384
#define ZTNA_MAX_GROUP_PAIRS 65536
#define ZTNA_MAX_SERVICES    65536
#define ZTNA_MAX_RANGE_ROWS  4096
#define ZTNA_MAX_RANGES      16 /* per rule and protocol */
#define ZTNA_MAX_FLOWS	     262144
#define ZTNA_MAX_FRAGMENTS   8192

/* Seconds. */
#define ZTNA_TIMEOUT_TCP      3600
#define ZTNA_TIMEOUT_ICMP     30
#define ZTNA_TIMEOUT_OTHER    120 /* UDP and the rest */
#define ZTNA_TIMEOUT_FRAGMENT 30
#define ZTNA_SWEEP_INTERVAL   10.0

#define ZTNA_PORT_DNS 53

#define ZTNA_LOG_RING	  4096 /* blocked packets kept for virtserver */
#define ZTNA_LOG_PER_READ 256

/* Device Behavior (virtserver cmd/device_behavior.go): each device counts the
 * different targets (address, protocol, port) it was refused, a target once
 * per ZTNA_TARGET_WINDOW seconds. tc_ztna has the same constants. */
#define ZTNA_TARGET_SLOTS  65536 /* per worker, two ways a slot */
#define ZTNA_TARGET_WINDOW 60

/* The verdicts, which are also the counters' indexes: tc_ztna's enum
 * verdict and ebpfmgr's ztnaVerdictNames. */
typedef enum
{
  ZTNA_ALLOWED_POLICY,	/* a new flow */
  ZTNA_ALLOWED_FLOW,	/* part of an open flow */
  ZTNA_ALLOWED_BOX,	/* box services every device may use */
  ZTNA_DENIED_DEVICE,	/* the source or destination is not registered */
  ZTNA_DENIED_DISABLED, /* the source or destination is disabled */
  ZTNA_DENIED_RULE,	/* no rule between the two */
  ZTNA_DENIED_ONE_WAY,	/* the rule lets only the other side start */
  ZTNA_DENIED_SERVICE,	/* the rule does not include the service */
  ZTNA_DENIED_PACKET,	/* malformed, or a fragment without its first one */
  ZTNA_VERDICTS,
} ztna_verdict_t;

typedef struct
{
  u16 start; /* 0 ends the list */
  u16 end;
} ztna_port_range_t;

typedef struct
{
  ztna_port_range_t r[ZTNA_MAX_RANGES];
} ztna_ranges_t;

typedef struct
{
  u64 seq;
  u32 src; /* network byte order */
  u32 dst;
  u16 sport;
  u16 dport;
  u8 proto;
  u8 verdict;
  u16 rule;
} ztna_event_t;

/* A refused target a worker remembers. port_proto has ZTNA_TARGET_USED set
 * once the slot holds one. */
#define ZTNA_TARGET_USED (1U << 31)

typedef struct
{
  u64 ips; /* src << 32 | dst */
  u32 port_proto;
  u32 seen;
} ztna_target_t;

/* A worker's Device Behavior counts: written only by the worker. */
typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);
  ztna_target_t *targets;     /* ZTNA_TARGET_SLOTS */
  clib_bihash_8_8_t refused; /* source -> targets refused so far */
} ztna_behavior_t;

/*
 * A flow row's value: when it was last seen (whole seconds of
 * vlib_time_now), the policy version it was judged with, which side of the
 * key opened it and whether the box did.
 */
#define ZTNA_FLOW_VERSION_MASK 0x3fffffff
#define ZTNA_FLOW_INITIATOR    (1ULL << 62)
#define ZTNA_FLOW_BY_BOX       (1ULL << 63)

static_always_inline u64
ztna_flow_value (u32 last_seen, u32 version, u8 initiator, u8 by_box)
{
  return (u64) last_seen | ((u64) (version & ZTNA_FLOW_VERSION_MASK) << 32) |
	 (initiator ? ZTNA_FLOW_INITIATOR : 0) | (by_box ? ZTNA_FLOW_BY_BOX : 0);
}

static_always_inline u32
ztna_flow_last_seen (u64 v)
{
  return (u32) v;
}

static_always_inline u32
ztna_flow_version (u64 v)
{
  return (v >> 32) & ZTNA_FLOW_VERSION_MASK;
}

typedef struct
{
  /* Settings. version is raised after a change that revokes a permission. */
  u32 version;
  u8 allow_all;
  u8 log_denied;
  u16 provision_port;
  u16 signal_port;

  /* The interface the nodes are on (wg0), ~0 for none. */
  u32 sw_if_index;

  /* The box's own wg0 addresses, network byte order. */
  u32 box_ips[ZTNA_MAX_BOX_IPS];
  u32 n_box_ips;

  /*
   * Policy tables (keys: see ztna_*_key below).
   *   devices:     ip -> group | disabled << 16
   *   pairs:       (src, dst) -> rule (0 = blocked)
   *   group_pairs: (src group, dst group) -> rule
   *   services:    (rule, proto, port) -> 1
   *   ranges:      (rule, proto) -> index into range_lists
   */
  clib_bihash_8_8_t devices;
  clib_bihash_8_8_t pairs;
  clib_bihash_8_8_t group_pairs;
  clib_bihash_8_8_t services;
  clib_bihash_8_8_t ranges;
  ztna_ranges_t *range_lists; /* pool */
  u32 n_devices, n_pairs, n_group_pairs, n_services, n_ranges;

  /* Open flows: ztna_flow_key -> ztna_flow_value. Both directions share
   * one row. Fragments: (src, dst, id, proto) -> first seen. */
  clib_bihash_16_8_t flows;
  clib_bihash_16_8_t fragments;

  /* counters[thread_index][verdict] */
  u64 (*counters)[ZTNA_VERDICTS];

  /* Device Behavior counts, one per thread. */
  ztna_behavior_t *behavior;

  /* Blocked packets: a ring the workers write without locks. */
  ztna_event_t log[ZTNA_LOG_RING];
  volatile u64 log_seq;

  u16 msg_id_base;
  vlib_main_t *vlib_main;
  vnet_main_t *vnet_main;
} ztna_main_t;

extern ztna_main_t ztna_main;

extern vlib_node_registration_t ztna_ip4_in_node;
extern vlib_node_registration_t ztna_ip4_out_node;

/* The packet fields the decision needs (tc_ztna's struct packet). */
typedef struct
{
  u32 src; /* network byte order */
  u32 dst;
  u16 sport; /* an ICMP echo request has its identifier here, */
  u16 dport; /* an echo reply here */
  u8 proto;
  u8 opens;	 /* a TCP SYN, or a packet of another protocol */
  u8 echo;	 /* an ICMP echo request */
  u8 icmp_error; /* an ICMP error; its offending packet is at inner */
  u16 id;
  u16 frag; /* host byte order */
  u8 *inner;
  u32 inner_len;
} ztna_packet_t;

int ztna_enable_disable (u32 sw_if_index, int enable);
void ztna_flush_tables (void);
void ztna_flows_clear (void);
u32 ztna_count16 (clib_bihash_16_8_t *h);
ztna_verdict_t ztna_judge (u32 src, u32 dst, u8 proto, u16 port, u16 *rule);

/* ---- keys ---------------------------------------------------------------- */

static_always_inline u64
ztna_pair_key (u32 src, u32 dst)
{
  return ((u64) src << 32) | dst;
}

static_always_inline u64
ztna_group_pair_key (u16 src, u16 dst)
{
  return ((u64) src << 16) | dst;
}

static_always_inline u64
ztna_service_key (u16 rule, u8 proto, u16 port)
{
  return ((u64) rule << 24) | ((u64) proto << 16) | port;
}

static_always_inline u64
ztna_range_key (u16 rule, u8 proto)
{
  return ((u64) rule << 8) | proto;
}

static_always_inline int
ztna_lookup8 (clib_bihash_8_8_t *h, u64 key, u64 *value)
{
  clib_bihash_kv_8_8_t kv = { .key = key }, out;
  if (clib_bihash_search_8_8 (h, &kv, &out))
    return 0;
  if (value)
    *value = out.value;
  return 1;
}

static_always_inline int
ztna_is_box_ip (ztna_main_t *zm, u32 ip)
{
  for (u32 i = 0; i < zm->n_box_ips; i++)
    if (zm->box_ips[i] == ip)
      return 1;
  return 0;
}

#endif /* __included_ztna_h__ */
