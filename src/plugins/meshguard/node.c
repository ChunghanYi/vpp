/* SPDX-License-Identifier: Apache-2.0 */

/*
 * node.c — the packet path of Smart Guard (VPP mode): xdp_fw's stages 1-3
 * in ebpf/xdp_fw/kern/xdp_fw.c. See meshguard.h. Keep the two in step.
 */

#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vnet/feature/feature.h>
#include <vnet/ip/ip4_packet.h>
#include <vnet/udp/udp_packet.h>
#include <meshguard/meshguard.h>

#define IP_FRAG_OFFSET 0x1fff

typedef enum
{
  MESHGUARD_NEXT_DROP,
  MESHGUARD_N_NEXT,
} meshguard_next_t;

#define foreach_meshguard_error                                               \
  _ (RATE_LIMITED, "rate-limited by Smart Guard")                             \
  _ (BLOCKED, "from a source Smart Guard blocked")

typedef enum
{
#define _(sym, str) MESHGUARD_ERROR_##sym,
  foreach_meshguard_error
#undef _
    MESHGUARD_N_ERROR,
} meshguard_error_t;

static char *meshguard_error_strings[] = {
#define _(sym, string) string,
  foreach_meshguard_error
#undef _
};

/* What happened to a packet (trace). */
enum
{
  MESHGUARD_ACT_PASS,
  MESHGUARD_ACT_RATE_LIMITED,
  MESHGUARD_ACT_BLOCKED,
  MESHGUARD_ACT_HANDSHAKE_LIMITED,
  MESHGUARD_ACT_HANDSHAKE_BLOCKED,
};

static char *meshguard_act_names[] = {
  "pass", "rate-limited", "blocked (rate limit)", "handshake rate-limited",
  "blocked (handshake)",
};

typedef struct
{
  u32 src;
  u16 dport;
  u8 proto;
  u8 act;
} meshguard_trace_t;

static u8 *
format_meshguard_trace (u8 *s, va_list *args)
{
  CLIB_UNUSED (vlib_main_t * vm) = va_arg (*args, vlib_main_t *);
  CLIB_UNUSED (vlib_node_t * node) = va_arg (*args, vlib_node_t *);
  meshguard_trace_t *t = va_arg (*args, meshguard_trace_t *);
  return format (s, "meshguard: from %U proto %u dport %u %s", format_ip4_address, &t->src,
		 t->proto, t->dport, meshguard_act_names[t->act]);
}

/* meshguard_take takes a token from src's bucket: xdp_fw's check_rate_limit
 * and check_wg_rate. A source new to the slot starts with first tokens. */
static_always_inline int
meshguard_take (meshguard_bucket_t *b, u32 src, f64 now, f64 rate, f64 cap, f64 first)
{
  if (b->src != src)
    {
      b->src = src;
      b->tokens = first;
      b->last = now;
      return 1;
    }
  f64 tokens = b->tokens + (now - b->last) * rate;
  if (tokens > cap)
    tokens = cap;
  b->last = now;
  if (tokens < 1.0)
    {
      b->tokens = tokens;
      return 0;
    }
  b->tokens = tokens - 1.0;
  return 1;
}

/* meshguard_is_blocked reports whether src is blocked now. */
static_always_inline int
meshguard_is_blocked (meshguard_main_t *mm, meshguard_block_t which, u32 src, u32 now)
{
  u32 until;
  return mm->n_blocked[which] && meshguard_blocked_until (&mm->blocked[which], src, &until) &&
	 until > now;
}

/* meshguard_block blocks src until secs from now. A full table takes no new
 * source (the packet is dropped all the same). n_blocked is set right by the
 * sweeper, so two workers adding one source at once do no harm. */
static_always_inline void
meshguard_block (meshguard_main_t *mm, meshguard_block_t which, u32 src, u32 now, u32 secs)
{
  u32 until;
  int exists = meshguard_blocked_until (&mm->blocked[which], src, &until);
  if (!exists && mm->n_blocked[which] >= MESHGUARD_MAX_BLOCKED)
    return;
  clib_bihash_kv_8_8_t kv = { .key = src, .value = now + secs };
  if (clib_bihash_add_del_8_8 (&mm->blocked[which], &kv, 1) == 0 && !exists)
    clib_atomic_fetch_add (&mm->n_blocked[which], 1);
}

static_always_inline u8
meshguard_judge (meshguard_main_t *mm, u64 *counters, vlib_buffer_t *b, f64 now, u32 now_s,
		 u32 thread, meshguard_trace_t *t)
{
  ip4_header_t *ip = vlib_buffer_get_current (b);
  u32 len = b->current_length;
  u16 dport = 0;
  u8 proto = 0, is_init = 0;
  u32 src = 0;

  if (len >= sizeof (ip4_header_t))
    {
      u32 ihl = (ip->ip_version_and_header_length & 0xf) * 4;
      src = ip->src_address.as_u32;
      proto = ip->protocol;
      /* A later fragment, or a cut header, has port 0, as in xdp_fw. */
      if (!(clib_net_to_host_u16 (ip->flags_and_fragment_offset) & IP_FRAG_OFFSET) &&
	  ihl >= sizeof (ip4_header_t) && (proto == IP_PROTOCOL_TCP || proto == IP_PROTOCOL_UDP) &&
	  len >= ihl + 4)
	{
	  u8 *l4 = (u8 *) ip + ihl;
	  dport = clib_net_to_host_u16 (*(u16 *) (l4 + 2));
	  if (proto == IP_PROTOCOL_UDP && len >= ihl + sizeof (udp_header_t) + 4)
	    {
	      u8 *msg = l4 + sizeof (udp_header_t);
	      is_init = msg[0] == MESHGUARD_WG_MSG_INIT && msg[1] == 0 && msg[2] == 0 && msg[3] == 0;
	    }
	}
    }
  t->src = src;
  t->dport = dport;
  t->proto = proto;
  int udp = proto == IP_PROTOCOL_UDP;

  /* 1. Sources the rate limiter blocked. */
  if (meshguard_is_blocked (mm, MESHGUARD_BLOCK_RATE, src, now_s))
    {
      counters[MESHGUARD_BLOCKED]++;
      return MESHGUARD_ACT_BLOCKED;
    }

  /* 2. WireGuard Handshake Protection. */
  if (mm->wg_enabled && udp && dport == mm->wg_port)
    {
      if (meshguard_is_blocked (mm, MESHGUARD_BLOCK_HANDSHAKE, src, now_s))
	{
	  counters[MESHGUARD_WG_BLOCKED]++;
	  counters[MESHGUARD_BLOCKED]++;
	  return MESHGUARD_ACT_HANDSHAKE_BLOCKED;
	}
      if (is_init)
	{
	  f64 rate = mm->wg_rate_pps;
	  meshguard_bucket_t *bk = &mm->wg_buckets[thread][meshguard_slot (src)];
	  if (!meshguard_take (bk, src, now, rate, rate * 2, rate - 1))
	    {
	      meshguard_block (mm, MESHGUARD_BLOCK_HANDSHAKE, src, now_s, mm->wg_block_secs);
	      counters[MESHGUARD_WG_RATE_LIMITED]++;
	      counters[MESHGUARD_RATE_LIMITED]++;
	      return MESHGUARD_ACT_HANDSHAKE_LIMITED;
	    }
	}
      counters[MESHGUARD_WG_PASSED]++;
    }

  /* 3. Rate Limiter, not for tunnel data. */
  if (mm->rate_enabled && !(udp && (dport == mm->wg_port || dport == mm->werp_port)))
    {
      meshguard_bucket_t *bk = &mm->rate_buckets[thread][meshguard_slot (src)];
      if (!meshguard_take (bk, src, now, mm->rate_pps, mm->burst, (f64) mm->burst - 1))
	{
	  meshguard_block (mm, MESHGUARD_BLOCK_RATE, src, now_s, mm->block_secs);
	  counters[MESHGUARD_RATE_LIMITED]++;
	  return MESHGUARD_ACT_RATE_LIMITED;
	}
    }

  counters[MESHGUARD_PASSED]++;
  return MESHGUARD_ACT_PASS;
}

VLIB_NODE_FN (meshguard_ip4_in_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  meshguard_main_t *mm = &meshguard_main;
  u32 *from = vlib_frame_vector_args (frame), n_left = frame->n_vectors;
  vlib_buffer_t *bufs[VLIB_FRAME_SIZE], **b = bufs;
  u16 nexts[VLIB_FRAME_SIZE], *next = nexts;
  u32 thread = vm->thread_index;
  u64 *counters = mm->counters[thread];
  f64 now = vlib_time_now (vm);
  u32 now_s = (u32) now;

  vlib_get_buffers (vm, from, bufs, n_left);
  while (n_left > 0)
    {
      meshguard_trace_t t;
      vnet_feature_next_u16 (next, b[0]);
      u8 act = meshguard_judge (mm, counters, b[0], now, now_s, thread, &t);
      if (act != MESHGUARD_ACT_PASS)
	{
	  next[0] = MESHGUARD_NEXT_DROP;
	  b[0]->error = node->errors[act == MESHGUARD_ACT_RATE_LIMITED ||
					 act == MESHGUARD_ACT_HANDSHAKE_LIMITED ?
				       MESHGUARD_ERROR_RATE_LIMITED :
				       MESHGUARD_ERROR_BLOCKED];
	}
      if (PREDICT_FALSE (b[0]->flags & VLIB_BUFFER_IS_TRACED))
	{
	  meshguard_trace_t *tr = vlib_add_trace (vm, node, b[0], sizeof (*tr));
	  *tr = t;
	  tr->act = act;
	}
      b++;
      next++;
      n_left--;
    }
  vlib_buffer_enqueue_to_next (vm, node, from, nexts, frame->n_vectors);
  return frame->n_vectors;
}

/* Counts what arrives, before the ACL drops what the Zero-Trust Baseline
 * does not allow. */
VLIB_NODE_FN (meshguard_ip4_count_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  meshguard_main_t *mm = &meshguard_main;
  u32 *from = vlib_frame_vector_args (frame), n_left = frame->n_vectors;
  vlib_buffer_t *bufs[VLIB_FRAME_SIZE], **b = bufs;
  u16 nexts[VLIB_FRAME_SIZE], *next = nexts;

  mm->counters[vm->thread_index][MESHGUARD_ARRIVED] += n_left;
  vlib_get_buffers (vm, from, bufs, n_left);
  while (n_left > 0)
    {
      vnet_feature_next_u16 (next, b[0]);
      b++;
      next++;
      n_left--;
    }
  vlib_buffer_enqueue_to_next (vm, node, from, nexts, frame->n_vectors);
  return frame->n_vectors;
}

VLIB_REGISTER_NODE (meshguard_ip4_in_node) = {
  .name = "meshguard-ip4-in",
  .vector_size = sizeof (u32),
  .format_trace = format_meshguard_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = MESHGUARD_N_ERROR,
  .error_strings = meshguard_error_strings,
  .n_next_nodes = MESHGUARD_N_NEXT,
  .next_nodes = {
    [MESHGUARD_NEXT_DROP] = "error-drop",
  },
};

VLIB_REGISTER_NODE (meshguard_ip4_count_node) = {
  .name = "meshguard-ip4-count",
  .vector_size = sizeof (u32),
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_next_nodes = MESHGUARD_N_NEXT,
  .next_nodes = {
    [MESHGUARD_NEXT_DROP] = "error-drop",
  },
};

/* Before the ACL: counts every packet that arrives. */
VNET_FEATURE_INIT (meshguard_ip4_count_feature, static) = {
  .arc_name = "ip4-unicast",
  .node_name = "meshguard-ip4-count",
  .runs_before = VNET_FEATURES ("acl-plugin-in-ip4-fa"),
};

/* After the ACL: only what the Zero-Trust Baseline let in is limited. */
VNET_FEATURE_INIT (meshguard_ip4_in_feature, static) = {
  .arc_name = "ip4-unicast",
  .node_name = "meshguard-ip4-in",
  .runs_after = VNET_FEATURES ("acl-plugin-in-ip4-fa"),
};
