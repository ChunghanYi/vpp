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
 *        source's initiations are blocked for a while. Only initiations:
 *        tunnel data needs the keys, so dropping it protects nothing, and a
 *        sender could block a client by sending initiations under its
 *        address. A connected peer (sg_peers, below) is not limited: after
 *        a restart all the devices behind one NAT address handshake at
 *        once, and the first that passes makes the address a peer;
 *     3. Rate Limiter (on/off): a source over its packets per second is
 *        dropped and blocked for a while. UDP to the WireGuard port or the
 *        WERP relay port is tunnel data and is not counted.
 *     4. SYN Guard (on/off): xdp_fw's stage 4 — see below.
 *   meshguard-ip4-out:   ip4-output of the same ports: learns SYN Guard's
 *                        connected peers from the handshakes the box sends.
 *
 * SYN Guard guards the provision port of the WireGuard endpoint address
 * (sg_target), the one TCP service clients reach before they have a
 * tunnel. Each worker has a SYN bucket refilled at its share of the
 * box-wide rate (sg_rate / sg_n_share, the workers polling the ports' rx
 * queues, from virtserver); a SYN with no token left engages that worker's
 * guard for MESHGUARD_SG_HOLD_SECS, refreshed while still over. While
 * engaged, a SYN passes from a connected peer (sg_peers) or a verified
 * source (sg_verified); any other gets the SYN Reset Challenge: a SYN-ACK
 * whose ack is a cookie placed behind the client's ISN, sent back out the
 * port. The client's RST carrying it verifies the source; any other RST
 * goes on to the box. The cookie is SipHash-2-4 of the 4-tuple and a time
 * slot under a random key: nothing is stored per challenged SYN. Why the
 * placement, why an unmatched RST is passed on, and why the peers are
 * learned from the box's own handshakes only: xdp_fw.c's
 * syn_guard_config_map and syn_peer_map. A peer is an address the box sent
 * a handshake initiation or response to in the last MESHGUARD_SG_PEER_SECS.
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
 *
 * Every new block also goes into a ring (events, MESHGUARD_EVENTS long)
 * with a sequence number, for virtserver's Security Events: it reads what
 * came after the last number it saw, not the whole block tables.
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
/* The ring of new blocks: a power of two. */
#define MESHGUARD_EVENTS 1024

/* Defaults when virtserver sent nothing (xdp_fw.c DEFAULT_*). */
#define MESHGUARD_DEFAULT_RATE_PPS	500000
#define MESHGUARD_DEFAULT_BURST		100000
#define MESHGUARD_DEFAULT_BLOCK_SECS	30
#define MESHGUARD_DEFAULT_WG_PORT	51820
#define MESHGUARD_DEFAULT_WG_RATE_PPS	10
#define MESHGUARD_DEFAULT_WG_BLOCK_SECS 60
#define MESHGUARD_DEFAULT_WERP_PORT	51822

#define MESHGUARD_WG_MSG_INIT	  1 /* WireGuard handshake initiation */
#define MESHGUARD_WG_MSG_RESPONSE 2 /* WireGuard handshake response */

/* SYN Guard (xdp_fw.c's SYN Guard values). */
#define MESHGUARD_DEFAULT_PROVISION_PORT 51820
#define MESHGUARD_SG_BURST_MS		 200
#define MESHGUARD_SG_HOLD_SECS		 5.0
#define MESHGUARD_SG_VERIFIED_SECS	 300
#define MESHGUARD_SG_PEER_SECS		 180
#define MESHGUARD_SG_COOKIE_SLOT_SECS	 8
#define MESHGUARD_SG_MAX_VERIFIED	 65536
#define MESHGUARD_SG_MAX_PEERS		 16384
#define MESHGUARD_SG_COOKIE_FLIP	 0x80000000u

/* SYN Guard counters, per worker: xdp_fw's SG_*. */
#define foreach_meshguard_sg_counter                                          \
  _ (PASSED, "passed (not engaged)")                                          \
  _ (PASSED_PEER, "passed: connected peer")                                   \
  _ (PASSED_VERIFIED, "passed: verified source")                              \
  _ (CHALLENGED, "challenged")                                                \
  _ (VERIFIED, "verified (challenge answered)")                               \
  _ (RST_UNMATCHED, "RST matching no challenge (passed on)")                  \
  _ (DROPPED, "from a source that cannot answer")

typedef enum
{
#define _(sym, str) MESHGUARD_SG_##sym,
  foreach_meshguard_sg_counter
#undef _
    MESHGUARD_SG_N_COUNTERS,
} meshguard_sg_counter_t;

/* One worker's SYN bucket and guard. */
typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);
  f64 tokens;
  f64 last;  /* vlib_time_now */
  f64 until; /* engaged until */
  u64 engaged;
} meshguard_sg_state_t;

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

/* A new block in the ring. seq is written last: a slot whose seq is not
 * the one looked for is being written or was written over. */
typedef struct
{
  u64 seq;
  u32 src;   /* network byte order */
  u32 secs; /* blocked for */
  u8 which; /* meshguard_block_t */
} meshguard_event_t;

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

  /* The ring of new blocks and the last sequence number given (0: none). */
  meshguard_event_t events[MESHGUARD_EVENTS];
  volatile u64 event_seq;

  /* counters[thread][counter] */
  u64 (*counters)[MESHGUARD_N_COUNTERS];

  /* SYN Guard settings: the box-wide SYN rate (0 = off), the address and
   * port guarded, and each worker's share of the rate. */
  u32 sg_rate;
  u32 sg_target; /* network byte order; 0 = off */
  u16 provision_port;
  u32 sg_n_share;
  f64 sg_cpu_rate;
  f64 sg_cpu_burst;

  /* sg_state[thread]; sg_counters[thread][counter]. */
  meshguard_sg_state_t *sg_state;
  u64 (*sg_counters)[MESHGUARD_SG_N_COUNTERS];

  /* The cookie key, random at every start (0 = not set: nothing is
   * challenged). */
  u64 cookie_key[2];
  u8 cookie_key_ready;

  /* Verified sources (src -> until) and connected peers (address -> last
   * handshake sent), whole seconds of vlib_time_now. Workers add rows; the
   * sweeper removes old ones and counts the rest. */
  clib_bihash_8_8_t sg_verified;
  clib_bihash_8_8_t sg_peers;
  u32 sg_n_verified;
  u32 sg_n_peers;

  u16 msg_id_base;
  vlib_main_t *vlib_main;
  vnet_main_t *vnet_main;
} meshguard_main_t;

extern meshguard_main_t meshguard_main;

extern vlib_node_registration_t meshguard_ip4_in_node;
extern vlib_node_registration_t meshguard_ip4_count_node;
extern vlib_node_registration_t meshguard_ip4_out_node;

int meshguard_enable_disable (u32 sw_if_index, int enable);
void meshguard_flush (meshguard_block_t which);
u64 meshguard_counter (meshguard_counter_t c);
u64 meshguard_sg_counter (meshguard_sg_counter_t c);
void meshguard_sg_apply (void);
int meshguard_sg_active (u64 *engaged);

static_always_inline u32
meshguard_slot (u32 src)
{
  /* Fibonacci hashing of the address. */
  return (u32) ((src * 2654435769u) >> 16) & (MESHGUARD_SOURCES - 1);
}

/* meshguard_is_peer: src is a connected peer, one the box sent a
 * handshake to in the last MESHGUARD_SG_PEER_SECS (meshguard-ip4-out). */
static_always_inline int
meshguard_is_peer (meshguard_main_t *mm, u32 src, u32 now_s)
{
  clib_bihash_kv_8_8_t kv = { .key = src }, out;
  return !clib_bihash_search_8_8 (&mm->sg_peers, &kv, &out) &&
	 now_s - (u32) out.value < MESHGUARD_SG_PEER_SECS;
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
