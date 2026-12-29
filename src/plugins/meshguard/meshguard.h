/* SPDX-License-Identifier: Apache-2.0 */

/*
 * meshguard.h — mighty_connect Smart Guard for VPP mode. It does on the
 * physical ports what xdp_fw's stages 1-3 do in kernel mode
 * (ebpf/xdp_fw/kern/xdp_fw.c): keep the order of the checks, the defaults
 * and the token bucket in step with it.
 *
 *   meshguard-ip4-count: before the ACL (builtin-phys). Only counts the
 *                        packets that arrive, so that the ACL's drops (the
 *                        Zero-Trust Baseline of VPP mode) can be counted.
 *   meshguard-ip4-in:    after the ACL. In this order:
 *     1. a source blocked by the rate limiter is dropped;
 *     2. WireGuard Handshake Protection (on/off): a handshake initiation
 *        from a source over its handshakes per second is dropped and the
 *        source is blocked from the WireGuard port for a while;
 *     3. Rate Limiter (on/off): a source over its packets per second is
 *        dropped and blocked for a while. UDP to the WireGuard port or the
 *        WERP relay port is tunnel data and is not counted.
 *
 * The token buckets are kept per worker, each worker giving a source the
 * whole rate: a source whose packets all reach one worker is limited
 * exactly as in kernel mode, one that spreads its packets over the workers
 * (by changing its source port) gets up to the number of workers times the
 * rate. The bucket tables are direct-mapped: a source takes the slot its
 * address hashes to, so a new source may take the slot of an older one,
 * which then starts again with a full bucket (kernel mode's LRU table
 * forgets an old source the same way when it is full). The blocked sources
 * are shared by every worker. The settings are changed only by the API
 * (meshguard_api.c), whose handlers run with the workers stopped.
 */

#ifndef __included_meshguard_h__
#define __included_meshguard_h__

#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vnet/ip/format.h>
#include <vppinfra/bihash_8_8.h>

/* Table sizes: xdp_fw's rate_limit_map/wg_rate_map and
 * rate_block_map/wg_block_map. A power of two (direct-mapped tables). */
#define MESHGUARD_SOURCES	 65536
#define MESHGUARD_MAX_BLOCKED	 65536
#define MESHGUARD_MAX_INTERFACES 32
#define MESHGUARD_SWEEP_INTERVAL 10.0

/* Defaults when virtserver sent nothing (xdp_fw.c DEFAULT_*). */
#define MESHGUARD_DEFAULT_RATE_PPS	500000
#define MESHGUARD_DEFAULT_BURST		100000
#define MESHGUARD_DEFAULT_BLOCK_SECS	30
#define MESHGUARD_DEFAULT_WG_PORT	51820
#define MESHGUARD_DEFAULT_WG_RATE_PPS	10
#define MESHGUARD_DEFAULT_WG_BLOCK_SECS 60
#define MESHGUARD_DEFAULT_WERP_PORT	51822

#define MESHGUARD_WG_MSG_INIT 1 /* WireGuard handshake initiation */

/* The counters, per worker: xdp_fw's stats and wg_stats. A packet the
 * handshake protection drops counts in RATE_LIMITED or BLOCKED as well as
 * in its WG_ counter, as in xdp_fw. */
#define foreach_meshguard_counter                                             \
  _ (ARRIVED, "arrived (before the ACL)")                                     \
  _ (PASSED, "passed")                                                        \
  _ (RATE_LIMITED, "rate-limited")                                            \
  _ (BLOCKED, "from blocked sources")                                         \
  _ (WG_PASSED, "WireGuard port: passed")                                     \
  _ (WG_RATE_LIMITED, "WireGuard port: handshakes rate-limited")              \
  _ (WG_BLOCKED, "WireGuard port: from blocked sources")

typedef enum
{
#define _(sym, str) MESHGUARD_##sym,
  foreach_meshguard_counter
#undef _
    MESHGUARD_N_COUNTERS,
} meshguard_counter_t;

/* Why a source is blocked. */
typedef enum
{
  MESHGUARD_BLOCK_RATE,	     /* the rate limiter */
  MESHGUARD_BLOCK_HANDSHAKE, /* the handshake protection */
  MESHGUARD_N_BLOCKS,
} meshguard_block_t;

/* One source's token bucket. src 0 is a free slot. */
typedef struct
{
  u32 src; /* network byte order */
  u32 pad;
  f64 tokens;
  f64 last; /* vlib_time_now */
} meshguard_bucket_t;

typedef struct
{
  /* Settings. */
  u8 rate_enabled;
  u8 wg_enabled;
  u16 wg_port;
  u16 werp_port;
  u32 rate_pps;
  u32 burst;
  u32 block_secs;
  u32 wg_rate_pps;
  u32 wg_block_secs;

  /* The interfaces the nodes are on. */
  u32 *sw_if_indexes;

  /* buckets[thread][MESHGUARD_SOURCES], for the rate limiter and the
   * handshake protection. */
  meshguard_bucket_t **rate_buckets;
  meshguard_bucket_t **wg_buckets;

  /* Blocked sources: ip -> until (whole seconds of vlib_time_now), one
   * table per meshguard_block_t. Every worker adds rows (bihash takes
   * concurrent writers); the main thread's sweeper removes expired ones. */
  clib_bihash_8_8_t blocked[MESHGUARD_N_BLOCKS];
  volatile u32 n_blocked[MESHGUARD_N_BLOCKS];

  /* counters[thread][counter] */
  u64 (*counters)[MESHGUARD_N_COUNTERS];

  u16 msg_id_base;
  vlib_main_t *vlib_main;
  vnet_main_t *vnet_main;
} meshguard_main_t;

extern meshguard_main_t meshguard_main;

extern vlib_node_registration_t meshguard_ip4_in_node;
extern vlib_node_registration_t meshguard_ip4_count_node;

int meshguard_enable_disable (u32 sw_if_index, int enable);
void meshguard_flush (meshguard_block_t which);
u64 meshguard_counter (meshguard_counter_t c);

static_always_inline u32
meshguard_slot (u32 src)
{
  /* Fibonacci hashing of the address. */
  return (u32) ((src * 2654435769u) >> 16) & (MESHGUARD_SOURCES - 1);
}

static_always_inline int
meshguard_blocked_until (clib_bihash_8_8_t *h, u32 src, u32 *until)
{
  clib_bihash_kv_8_8_t kv = { .key = src }, out;
  if (clib_bihash_search_8_8 (h, &kv, &out))
    return 0;
  *until = (u32) out.value;
  return 1;
}

#endif /* __included_meshguard_h__ */
