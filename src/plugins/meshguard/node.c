/* SPDX-License-Identifier: Apache-2.0 */

/*
 * node.c — the packet path of Smart Guard (VPP mode): xdp_fw's stages 1-4
 * in ebpf/xdp_fw/kern/xdp_fw.c, and SYN Guard's peer learning of its
 * xdp_fw_egress. See meshguard.h. Keep the two in step.
 */

#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vnet/feature/feature.h>
#include <vnet/ip/ip4_packet.h>
#include <vnet/udp/udp_packet.h>
#include <vnet/tcp/tcp_packet.h>
#include <vnet/ip/ip4.h>
#include <vnet/ethernet/ethernet.h>
#include <meshguard/meshguard.h>

#define IP_FRAG_OFFSET 0x1fff

typedef enum
{
  MESHGUARD_NEXT_DROP,
  MESHGUARD_NEXT_REFLECT, /* SYN Guard's challenge, out the port it came in */
  MESHGUARD_N_NEXT,
} meshguard_next_t;

#define foreach_meshguard_error                                               \
  _ (RATE_LIMITED, "rate-limited by Smart Guard")                             \
  _ (BLOCKED, "from a source Smart Guard blocked")                            \
  _ (SG_VERIFIED, "SYN Guard challenge answers")                              \
  _ (SG_DROPPED, "SYN from a source that cannot answer")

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
  MESHGUARD_ACT_SG_CHALLENGED,
  MESHGUARD_ACT_SG_VERIFIED,
  MESHGUARD_ACT_SG_DROPPED,
};

static char *meshguard_act_names[] = {
  "pass", "rate-limited", "blocked (rate limit)", "handshake rate-limited",
  "blocked (handshake)", "SYN Guard challenge", "SYN Guard challenge answered",
  "SYN Guard: source cannot answer",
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

/* meshguard_event puts a new block in the ring (meshguard.h). */
static_always_inline void
meshguard_event (meshguard_main_t *mm, meshguard_block_t which, u32 src, u32 secs)
{
  u64 seq = clib_atomic_add_fetch (&mm->event_seq, 1);
  meshguard_event_t *e = &mm->events[seq & (MESHGUARD_EVENTS - 1)];
  e->seq = 0; /* being written */
  e->src = src;
  e->secs = secs;
  e->which = which;
  clib_atomic_store_rel_n (&e->seq, seq);
}

/* meshguard_block blocks src until secs from now. A full table takes no new
 * source (the packet is dropped all the same). n_blocked is set right by the
 * sweeper, so two workers adding one source at once do no harm. A source
 * not blocked now (none, or an ended block not swept yet) is a new block. */
static_always_inline void
meshguard_block (meshguard_main_t *mm, meshguard_block_t which, u32 src, u32 now, u32 secs)
{
  u32 until;
  int exists = meshguard_blocked_until (&mm->blocked[which], src, &until);
  if (!exists && mm->n_blocked[which] >= MESHGUARD_MAX_BLOCKED)
    return;
  clib_bihash_kv_8_8_t kv = { .key = src, .value = now + secs };
  if (clib_bihash_add_del_8_8 (&mm->blocked[which], &kv, 1) != 0)
    return;
  if (!exists)
    clib_atomic_fetch_add (&mm->n_blocked[which], 1);
  if (!exists || until <= now)
    meshguard_event (mm, which, src, secs);
}

/* ---- SYN Guard (stage 4) -------------------------------------------------- */

#define MESHGUARD_SIP_ROTL(x, b) (((x) << (b)) | ((x) >> (64 - (b))))
#define MESHGUARD_SIP_ROUND(v0, v1, v2, v3)                                   \
  do                                                                          \
    {                                                                         \
      v0 += v1;                                                               \
      v1 = MESHGUARD_SIP_ROTL (v1, 13);                                       \
      v1 ^= v0;                                                               \
      v0 = MESHGUARD_SIP_ROTL (v0, 32);                                       \
      v2 += v3;                                                               \
      v3 = MESHGUARD_SIP_ROTL (v3, 16);                                       \
      v3 ^= v2;                                                               \
      v0 += v3;                                                               \
      v3 = MESHGUARD_SIP_ROTL (v3, 21);                                       \
      v3 ^= v0;                                                               \
      v2 += v1;                                                               \
      v1 = MESHGUARD_SIP_ROTL (v1, 17);                                       \
      v1 ^= v2;                                                               \
      v2 = MESHGUARD_SIP_ROTL (v2, 32);                                       \
    }                                                                         \
  while (0)

/* meshguard_sg_cookie: SipHash-2-4 under the cookie key over {client_ip,
 * box_ip, client_port, box_port, slot} as on the wire, folded to 32 bits —
 * xdp_fw's syn_cookie (and mighty_lb's floodguard_challenge_cookie). */
static_always_inline u32
meshguard_sg_cookie (meshguard_main_t *mm, u32 client_ip, u32 box_ip, u16 client_port,
		     u16 box_port, u32 slot)
{
  u64 v0 = mm->cookie_key[0] ^ 0x736f6d6570736575ULL;
  u64 v1 = mm->cookie_key[1] ^ 0x646f72616e646f6dULL;
  u64 v2 = mm->cookie_key[0] ^ 0x6c7967656e657261ULL;
  u64 v3 = mm->cookie_key[1] ^ 0x7465646279746573ULL;
  u64 m[3] = {
    ((u64) client_ip << 32) | box_ip,
    ((u64) (((u32) client_port << 16) | box_port) << 32) | slot,
    16ULL << 56, /* final block: message length, no tail bytes */
  };
  for (int i = 0; i < 3; i++)
    {
      v3 ^= m[i];
      MESHGUARD_SIP_ROUND (v0, v1, v2, v3);
      MESHGUARD_SIP_ROUND (v0, v1, v2, v3);
      v0 ^= m[i];
    }
  v2 ^= 0xff;
  for (int i = 0; i < 4; i++)
    MESHGUARD_SIP_ROUND (v0, v1, v2, v3);
  u64 h = v0 ^ v1 ^ v2 ^ v3;
  return (u32) (h ^ (h >> 32));
}

/* meshguard_sg_engaged: whether this worker's guard is engaged; a SYN takes
 * a token first, and engages the guard when there is none. */
static_always_inline int
meshguard_sg_engaged (meshguard_main_t *mm, u32 thread, f64 now, int is_syn)
{
  meshguard_sg_state_t *st = &mm->sg_state[thread];
  if (is_syn)
    {
      f64 tokens = st->tokens + (now - st->last) * mm->sg_cpu_rate;
      if (tokens > mm->sg_cpu_burst)
	tokens = mm->sg_cpu_burst;
      st->last = now;
      if (tokens >= 1.0)
	st->tokens = tokens - 1.0;
      else
	{
	  st->tokens = tokens;
	  if (now >= st->until)
	    st->engaged++;
	  st->until = now + MESHGUARD_SG_HOLD_SECS;
	}
    }
  return now < st->until;
}

/* meshguard_sg_known: a connected peer (MESHGUARD_SG_PASSED_PEER) or a
 * verified source (MESHGUARD_SG_PASSED_VERIFIED); -1 for neither. An old
 * row is left for the sweeper. */
static_always_inline int
meshguard_sg_known (meshguard_main_t *mm, u32 src, u32 now_s)
{
  clib_bihash_kv_8_8_t kv = { .key = src }, out;
  if (!clib_bihash_search_8_8 (&mm->sg_peers, &kv, &out) &&
      now_s - (u32) out.value < MESHGUARD_SG_PEER_SECS)
    return MESHGUARD_SG_PASSED_PEER;
  if (!clib_bihash_search_8_8 (&mm->sg_verified, &kv, &out) && (u32) out.value > now_s)
    return MESHGUARD_SG_PASSED_VERIFIED;
  return -1;
}

/* meshguard_sg_reflect rewrites the SYN in place into the challenge SYN-ACK
 * (ack = ack_host) and sends it back out the port it came in on, from its
 * Ethernet header (any VLAN tag kept) — floodguard_challenge_reflect of
 * mighty_lb. */
static_always_inline void
meshguard_sg_reflect (vlib_main_t *vm, vlib_buffer_t *b, u8 *eth, ip4_header_t *ip,
		      tcp_header_t *tcp, u32 ack_host)
{
  u32 client_ip = ip->src_address.as_u32;
  u32 box_ip = ip->dst_address.as_u32;
  u16 client_port = tcp->src_port;
  u16 box_port = tcp->dst_port;
  u8 mac[6];

  vlib_buffer_advance (b, -(word) ((u8 *) vlib_buffer_get_current (b) - eth));
  clib_memcpy_fast (mac, eth, 6);
  clib_memcpy_fast (eth, eth + 6, 6);
  clib_memcpy_fast (eth + 6, mac, 6);

  clib_memset (ip, 0, sizeof (*ip) + sizeof (*tcp));
  tcp = (tcp_header_t *) (ip + 1);
  ip->ip_version_and_header_length = 0x45;
  ip->length = clib_host_to_net_u16 (sizeof (*ip) + sizeof (*tcp));
  ip->ttl = 64;
  ip->protocol = IP_PROTOCOL_TCP;
  ip->src_address.as_u32 = box_ip;
  ip->dst_address.as_u32 = client_ip;
  ip->checksum = ip4_header_checksum (ip);

  tcp->src_port = box_port;
  tcp->dst_port = client_port;
  tcp->ack_number = clib_host_to_net_u32 (ack_host);
  tcp->data_offset_and_reserved = 5 << 4;
  tcp->flags = TCP_FLAG_SYN | TCP_FLAG_ACK;
  tcp->window = clib_host_to_net_u16 (65535);

  b->current_length = ((u8 *) (tcp + 1)) - eth;
  b->flags &= ~VLIB_BUFFER_NEXT_PRESENT;
  b->total_length_not_including_first_buffer = 0;
  tcp->checksum = ip4_tcp_udp_compute_checksum (vm, b, ip);
  vnet_buffer (b)->sw_if_index[VLIB_TX] = vnet_buffer (b)->sw_if_index[VLIB_RX];
}

/* meshguard_sg_judge: stage 4 for a bare SYN or RST to the guarded address
 * and port. */
static_always_inline u8
meshguard_sg_judge (vlib_main_t *vm, meshguard_main_t *mm, vlib_buffer_t *b, ip4_header_t *ip,
		    tcp_header_t *tcp, int is_syn, f64 now, u32 now_s, u32 thread)
{
  u64 *sgc = mm->sg_counters[thread];
  if (!meshguard_sg_engaged (mm, thread, now, is_syn))
    {
      if (is_syn)
	sgc[MESHGUARD_SG_PASSED]++;
      return MESHGUARD_ACT_PASS;
    }
  u32 client_ip = ip->src_address.as_u32;
  int known = meshguard_sg_known (mm, client_ip, now_s);
  if (known >= 0)
    {
      if (is_syn)
	sgc[known]++;
      return MESHGUARD_ACT_PASS;
    }
  if (PREDICT_FALSE (!mm->cookie_key_ready))
    return MESHGUARD_ACT_PASS;

  u32 slot = now_s / MESHGUARD_SG_COOKIE_SLOT_SECS;
  if (!is_syn)
    {
      /* The current or the previous slot. */
      u32 seq = clib_net_to_host_u32 (tcp->seq_number);
      u32 slots[2] = { slot, slot - 1 };
      for (int i = 0; i < 2; i++)
	{
	  u32 c = meshguard_sg_cookie (mm, client_ip, ip->dst_address.as_u32, tcp->src_port,
				       tcp->dst_port, slots[i]);
	  if (seq == c || seq == (c ^ MESHGUARD_SG_COOKIE_FLIP))
	    {
	      clib_bihash_kv_8_8_t kv = { .key = client_ip,
					  .value = now_s + MESHGUARD_SG_VERIFIED_SECS };
	      if (mm->sg_n_verified < MESHGUARD_SG_MAX_VERIFIED)
		clib_bihash_add_del_8_8 (&mm->sg_verified, &kv, 1);
	      sgc[MESHGUARD_SG_VERIFIED]++;
	      return MESHGUARD_ACT_SG_VERIFIED;
	    }
	}
      sgc[MESHGUARD_SG_RST_UNMATCHED]++;
      return MESHGUARD_ACT_PASS;
    }

  u8 *eth = (b->flags & VNET_BUFFER_F_L2_HDR_OFFSET_VALID) ?
	      b->data + vnet_buffer (b)->l2_hdr_offset :
	      (u8 *) ip - sizeof (ethernet_header_t);
  if (eth[0] & 1)
    return MESHGUARD_ACT_PASS;
  u8 first = ((u8 *) &client_ip)[0];
  if (first == 0 || first >= 224)
    {
      sgc[MESHGUARD_SG_DROPPED]++;
      return MESHGUARD_ACT_SG_DROPPED;
    }
  if (b->current_length < sizeof (*ip) + sizeof (*tcp))
    return MESHGUARD_ACT_PASS;

  u32 isn1 = clib_net_to_host_u32 (tcp->seq_number) + 1;
  u32 cookie =
    meshguard_sg_cookie (mm, client_ip, ip->dst_address.as_u32, tcp->src_port, tcp->dst_port, slot);
  /* Behind the ISN (meshguard.h): flip it when it is ahead. */
  u32 ahead = cookie - isn1;
  if (ahead != 0 && (i32) ahead > 0)
    cookie ^= MESHGUARD_SG_COOKIE_FLIP;
  if (cookie == isn1)
    return MESHGUARD_ACT_PASS;
  meshguard_sg_reflect (vm, b, eth, ip, tcp, cookie);
  sgc[MESHGUARD_SG_CHALLENGED]++;
  return MESHGUARD_ACT_SG_CHALLENGED;
}

static_always_inline u8
meshguard_judge (vlib_main_t *vm, meshguard_main_t *mm, u64 *counters, vlib_buffer_t *b, f64 now,
		 u32 now_s, u32 thread, meshguard_trace_t *t)
{
  ip4_header_t *ip = vlib_buffer_get_current (b);
  u32 len = b->current_length;
  u16 dport = 0;
  u8 proto = 0, is_init = 0;
  u32 src = 0;
  tcp_header_t *tcp = 0; /* a whole TCP header */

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
	  if (proto == IP_PROTOCOL_TCP && len >= ihl + sizeof (tcp_header_t))
	    tcp = (tcp_header_t *) l4;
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

  /* 2. WireGuard Handshake Protection: initiations only, not from a
   * connected peer (meshguard.h). */
  if (mm->wg_enabled && udp && dport == mm->wg_port)
    {
      if (is_init && !meshguard_is_peer (mm, src, now_s))
	{
	  if (meshguard_is_blocked (mm, MESHGUARD_BLOCK_HANDSHAKE, src, now_s))
	    {
	      counters[MESHGUARD_WG_BLOCKED]++;
	      counters[MESHGUARD_BLOCKED]++;
	      return MESHGUARD_ACT_HANDSHAKE_BLOCKED;
	    }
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

  /* 4. SYN Guard: a bare SYN or RST to the provision port of the
   * WireGuard endpoint address. Counted as passed above, as in xdp_fw. */
  if (tcp && mm->sg_cpu_rate > 0 && ip->dst_address.as_u32 == mm->sg_target &&
      dport == mm->provision_port)
    {
      u8 f = tcp->flags & (TCP_FLAG_SYN | TCP_FLAG_RST | TCP_FLAG_ACK | TCP_FLAG_FIN);
      if (f == TCP_FLAG_SYN || f == TCP_FLAG_RST)
	return meshguard_sg_judge (vm, mm, b, ip, tcp, f == TCP_FLAG_SYN, now, now_s, thread);
    }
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
      u8 act = meshguard_judge (vm, mm, counters, b[0], now, now_s, thread, &t);
      if (act == MESHGUARD_ACT_SG_CHALLENGED)
	next[0] = MESHGUARD_NEXT_REFLECT;
      else if (act != MESHGUARD_ACT_PASS)
	{
	  next[0] = MESHGUARD_NEXT_DROP;
	  b[0]->error =
	    node->errors[act == MESHGUARD_ACT_RATE_LIMITED || act == MESHGUARD_ACT_HANDSHAKE_LIMITED ?
			   MESHGUARD_ERROR_RATE_LIMITED :
			 act == MESHGUARD_ACT_SG_VERIFIED ? MESHGUARD_ERROR_SG_VERIFIED :
			 act == MESHGUARD_ACT_SG_DROPPED  ? MESHGUARD_ERROR_SG_DROPPED :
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

/* SYN Guard's connected peers: the destination of a WireGuard handshake
 * initiation or response the box sends out a port (meshguard.h). On
 * ip4-output, after the rewrite: the IP header is save_rewrite_length into
 * the buffer. One port compare for everything else. */
VLIB_NODE_FN (meshguard_ip4_out_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  meshguard_main_t *mm = &meshguard_main;
  u32 *from = vlib_frame_vector_args (frame), n_left = frame->n_vectors;
  vlib_buffer_t *bufs[VLIB_FRAME_SIZE], **b = bufs;
  u16 nexts[VLIB_FRAME_SIZE], *next = nexts;
  u16 wg_port = clib_host_to_net_u16 (mm->wg_port);
  u32 now_s = (u32) vlib_time_now (vm);

  vlib_get_buffers (vm, from, bufs, n_left);
  while (n_left > 0)
    {
      vnet_feature_next_u16 (next, b[0]);
      u32 off = vnet_buffer (b[0])->ip.save_rewrite_length;
      ip4_header_t *ip = vlib_buffer_get_current (b[0]) + off;
      u32 ihl = (ip->ip_version_and_header_length & 0xf) * 4;
      if (b[0]->current_length >= off + ihl + sizeof (udp_header_t) + 4 &&
	  ip->protocol == IP_PROTOCOL_UDP && ihl >= sizeof (ip4_header_t) &&
	  !(clib_net_to_host_u16 (ip->flags_and_fragment_offset) & IP_FRAG_OFFSET))
	{
	  udp_header_t *udp = (udp_header_t *) ((u8 *) ip + ihl);
	  u8 *msg = (u8 *) (udp + 1);
	  if (udp->src_port == wg_port &&
	      (msg[0] == MESHGUARD_WG_MSG_INIT || msg[0] == MESHGUARD_WG_MSG_RESPONSE) &&
	      msg[1] == 0 && msg[2] == 0 && msg[3] == 0)
	    {
	      clib_bihash_kv_8_8_t kv = { .key = ip->dst_address.as_u32, .value = now_s };
	      if (mm->sg_n_peers < MESHGUARD_SG_MAX_PEERS)
		clib_bihash_add_del_8_8 (&mm->sg_peers, &kv, 1);
	    }
	}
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
    [MESHGUARD_NEXT_REFLECT] = "interface-output",
  },
};

VLIB_REGISTER_NODE (meshguard_ip4_count_node) = {
  .name = "meshguard-ip4-count",
  .vector_size = sizeof (u32),
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_next_nodes = 1,
  .next_nodes = {
    [MESHGUARD_NEXT_DROP] = "error-drop",
  },
};

VLIB_REGISTER_NODE (meshguard_ip4_out_node) = {
  .name = "meshguard-ip4-out",
  .vector_size = sizeof (u32),
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_next_nodes = 1,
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

/* On ip4-output: learns the connected peers from the handshakes sent. */
VNET_FEATURE_INIT (meshguard_ip4_out_feature, static) = {
  .arc_name = "ip4-output",
  .node_name = "meshguard-ip4-out",
  .runs_before = VNET_FEATURES ("interface-output"),
};
