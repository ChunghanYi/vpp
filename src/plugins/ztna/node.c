/* SPDX-License-Identifier: Apache-2.0 */

/*
 * node.c — the packet path of the ZTNA engine (VPP mode). The same
 * decision as tc_ztna_ingress/tc_ztna_egress in ebpf/tc_ztna/kern/tc_ztna.c;
 * see ztna.h. Keep the two in step.
 */

#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vnet/feature/feature.h>
#include <vnet/ip/ip4_packet.h>
#include <vnet/ip/icmp46_packet.h>
#include <vnet/tcp/tcp_packet.h>
#include <vnet/udp/udp_packet.h>
#include <vppinfra/xxhash.h>
#include <ztna/ztna.h>

#define IP_FRAG_MF     0x2000
#define IP_FRAG_OFFSET 0x1fff

enum
{
  ZTNA_PARSED,
  ZTNA_NOT_IPV4,
  ZTNA_LATER_FRAGMENT,
  ZTNA_MALFORMED,
};

/* parse fills p from the IPv4 packet of len bytes at h. */
static_always_inline int
ztna_parse (u8 *h, u32 len, ztna_packet_t *p)
{
  ip4_header_t *ip = (ip4_header_t *) h;
  if (len < sizeof (*ip))
    return ZTNA_MALFORMED;
  if ((ip->ip_version_and_header_length >> 4) != 4)
    return ZTNA_NOT_IPV4;
  u32 ihl = (ip->ip_version_and_header_length & 0xf) * 4;
  if (ihl < sizeof (*ip))
    return ZTNA_MALFORMED;

  clib_memset (p, 0, sizeof (*p));
  p->src = ip->src_address.as_u32;
  p->dst = ip->dst_address.as_u32;
  p->proto = ip->protocol;
  p->id = ip->fragment_id;
  p->frag = clib_net_to_host_u16 (ip->flags_and_fragment_offset);
  p->opens = 1;
  if (p->frag & IP_FRAG_OFFSET)
    return ZTNA_LATER_FRAGMENT;

  u8 *l4 = h + ihl;
  u32 l4_len = len > ihl ? len - ihl : 0;
  if (p->proto == IP_PROTOCOL_TCP || p->proto == IP_PROTOCOL_UDP)
    {
      if (l4_len < 4)
	return ZTNA_MALFORMED;
      p->sport = clib_net_to_host_u16 (((u16 *) l4)[0]);
      p->dport = clib_net_to_host_u16 (((u16 *) l4)[1]);
      /* Not needed, and not always there, in the packet inside an ICMP
       * error. */
      if (p->proto == IP_PROTOCOL_TCP && l4_len > 13)
	p->opens = (l4[13] & 0x12) == 0x02; /* SYN without ACK */
    }
  else if (p->proto == IP_PROTOCOL_ICMP)
    {
      if (l4_len < 8)
	return ZTNA_MALFORMED;
      u16 ident = clib_net_to_host_u16 (*(u16 *) (l4 + 4));
      switch (l4[0])
	{
	case ICMP4_echo_request:
	  p->echo = 1;
	  p->sport = ident;
	  break;
	case ICMP4_echo_reply:
	  p->dport = ident;
	  break;
	case ICMP4_destination_unreachable:
	case ICMP4_time_exceeded:
	case ICMP4_parameter_problem:
	  p->icmp_error = 1;
	  p->inner = l4 + 8;
	  p->inner_len = l4_len - 8;
	  break;
	}
    }
  return ZTNA_PARSED;
}

/* ---- flows --------------------------------------------------------------- */

/* ztna_flow_key fills k and returns the index of the packet's source in it:
 * the endpoint with the lower (address, port) comes first. */
static_always_inline u8
ztna_flow_key (const ztna_packet_t *p, clib_bihash_kv_16_8_t *k)
{
  u32 src = clib_net_to_host_u32 (p->src), dst = clib_net_to_host_u32 (p->dst);
  u8 s = src > dst || (src == dst && p->sport > p->dport);
  u32 ip0 = s ? p->dst : p->src, ip1 = s ? p->src : p->dst;
  u16 port0 = s ? p->dport : p->sport, port1 = s ? p->sport : p->dport;

  k->key[0] = ((u64) ip0 << 32) | ip1;
  k->key[1] = ((u64) port0 << 32) | ((u64) port1 << 16) | p->proto;
  k->value = 0;
  return s;
}

static_always_inline u32
ztna_flow_timeout (u8 proto)
{
  return proto == IP_PROTOCOL_TCP	? ZTNA_TIMEOUT_TCP :
	 proto == IP_PROTOCOL_ICMP ? ZTNA_TIMEOUT_ICMP :
					   ZTNA_TIMEOUT_OTHER;
}

/*
 * ztna_flow_open reports whether p belongs to an open flow that is still
 * allowed. After a permission was revoked (the version differs) the flow is
 * judged again in the direction in which it was opened, whichever way p
 * goes.
 */
static_always_inline int
ztna_flow_open (ztna_main_t *zm, const ztna_packet_t *p, u32 version, u32 now)
{
  clib_bihash_kv_16_8_t k, f;
  u8 sender = ztna_flow_key (p, &k);
  if (clib_bihash_search_16_8 (&zm->flows, &k, &f))
    return 0;

  u64 v = f.value;
  u32 last = ztna_flow_last_seen (v);
  if (now - last > ztna_flow_timeout (p->proto))
    {
      clib_bihash_add_del_16_8 (&zm->flows, &k, 0);
      return 0;
    }
  int changed = 0;
  version &= ZTNA_FLOW_VERSION_MASK;
  if (ztna_flow_version (v) != version && !(v & ZTNA_FLOW_BY_BOX))
    {
      u8 initiator = (v & ZTNA_FLOW_INITIATOR) != 0;
      u32 src = p->src, dst = p->dst;
      u16 port = p->dport, rule;
      if (initiator != sender)
	{
	  src = p->dst;
	  dst = p->src;
	  port = p->sport;
	}
      if (p->proto == IP_PROTOCOL_ICMP)
	port = 0;
      if (ztna_judge (src, dst, p->proto, port, &rule) != ZTNA_ALLOWED_POLICY)
	{
	  clib_bihash_add_del_16_8 (&zm->flows, &k, 0);
	  return 0;
	}
      v = (v & ~((u64) ZTNA_FLOW_VERSION_MASK << 32)) | ((u64) version << 32);
      changed = 1;
    }
  if (now != last)
    {
      v = (v & ~0xffffffffULL) | now;
      changed = 1;
    }
  if (changed)
    {
      k.value = v;
      clib_bihash_add_del_16_8 (&zm->flows, &k, 1);
    }
  return 1;
}

static int
ztna_flow_is_stale (clib_bihash_kv_16_8_t *kv, void *arg)
{
  u32 now = pointer_to_uword (arg);
  u8 proto = kv->key[1] & 0xff;
  return now - ztna_flow_last_seen (kv->value) > ztna_flow_timeout (proto);
}

static_always_inline void
ztna_flow_record (ztna_main_t *zm, const ztna_packet_t *p, u32 version, u32 now, u8 by_box)
{
  clib_bihash_kv_16_8_t k;
  u8 initiator = ztna_flow_key (p, &k);
  k.value = ztna_flow_value (now, version, initiator, by_box);
  /* A full bucket gives up a flow that timed out; with none, the flow is
   * not recorded and its packets are judged one by one. */
  clib_bihash_add_or_overwrite_stale_16_8 (&zm->flows, &k, ztna_flow_is_stale,
					    uword_to_pointer (now, void *));
}

/* ---- wg0 input ----------------------------------------------------------- */

/* Services of the box that every device may use. Nothing is let through by
 * source port alone: replies to the box's own connections match a flow. */
static_always_inline int
ztna_to_box_service (ztna_main_t *zm, const ztna_packet_t *p)
{
  if (!ztna_is_box_ip (zm, p->dst))
    return 0;
  if (p->proto == IP_PROTOCOL_TCP)
    return p->dport == zm->signal_port || p->dport == zm->provision_port ||
	   p->dport == ZTNA_PORT_DNS;
  if (p->proto == IP_PROTOCOL_UDP)
    return p->dport == ZTNA_PORT_DNS;
  return p->echo;
}

static_always_inline void
ztna_fragment_key (const ztna_packet_t *p, clib_bihash_kv_16_8_t *k)
{
  k->key[0] = ((u64) p->src << 32) | p->dst;
  k->key[1] = ((u64) p->id << 8) | p->proto;
  k->value = 0;
}

static_always_inline ztna_verdict_t
ztna_decide (ztna_main_t *zm, u8 *h, u32 len, ztna_packet_t *p, u32 now, u16 *rule)
{
  /* Read before the tables: a flow recorded while they are being changed
   * then carries the old version and is judged again. */
  u32 version = zm->version;

  int parsed = ztna_parse (h, len, p);
  if (parsed == ZTNA_MALFORMED)
    return ZTNA_DENIED_PACKET;

  clib_bihash_kv_16_8_t fk, first;
  ztna_fragment_key (p, &fk);
  if (parsed == ZTNA_LATER_FRAGMENT)
    {
      if (clib_bihash_search_16_8 (&zm->fragments, &fk, &first))
	return ZTNA_DENIED_PACKET;
      return now - (u32) first.value < ZTNA_TIMEOUT_FRAGMENT ? ZTNA_ALLOWED_FLOW :
								ZTNA_DENIED_PACKET;
    }

  ztna_verdict_t verdict;
  if (ztna_flow_open (zm, p, version, now))
    verdict = ZTNA_ALLOWED_FLOW;
  else if (ztna_to_box_service (zm, p))
    verdict = ZTNA_ALLOWED_BOX;
  else
    {
      if (p->icmp_error)
	{
	  /* An error about an open flow: path MTU discovery needs it. It
	   * goes to the sender of the packet it quotes. */
	  ztna_packet_t in;
	  if (ztna_parse (p->inner, p->inner_len, &in) == ZTNA_PARSED &&
	      in.src == p->dst && !in.icmp_error &&
	      ztna_flow_open (zm, &in, version, now))
	    return ZTNA_ALLOWED_FLOW;
	}
      u16 port = p->proto == IP_PROTOCOL_ICMP ? 0 : p->dport;
      verdict = ztna_judge (p->src, p->dst, p->proto, port, rule);
      /* Other ICMP messages have no identifier to match a reply with. */
      if (verdict == ZTNA_ALLOWED_POLICY &&
	  (p->proto != IP_PROTOCOL_ICMP || p->echo))
	ztna_flow_record (zm, p, version, now, 0);
    }
  if (verdict < ZTNA_DENIED_DEVICE && (p->frag & IP_FRAG_MF))
    {
      fk.value = now;
      clib_bihash_add_del_16_8 (&zm->fragments, &fk, 1);
    }
  return verdict;
}

static_always_inline void
ztna_log_denied (ztna_main_t *zm, const ztna_packet_t *p, ztna_verdict_t verdict, u16 rule)
{
  u64 seq = clib_atomic_fetch_add (&zm->log_seq, 1);
  ztna_event_t *e = &zm->log[seq % ZTNA_LOG_RING];
  e->src = p->src;
  e->dst = p->dst;
  e->sport = p->sport;
  e->dport = p->dport;
  e->proto = p->proto;
  e->verdict = verdict;
  e->rule = rule;
  CLIB_MEMORY_STORE_BARRIER ();
  e->seq = seq;
}

/*
 * ztna_note_refused counts, for Device Behavior, a connection the source was
 * refused by a rule. A target counts once per ZTNA_TARGET_WINDOW: a program
 * that retries one refused connection is not taken for a scan. Only refused
 * packets come here, so allowed traffic does not pay for it.
 */
static_always_inline void
ztna_note_refused (ztna_main_t *zm, u32 thread_index, const ztna_packet_t *p, u32 now)
{
  ztna_behavior_t *b = &zm->behavior[thread_index];
  u16 port = p->proto == IP_PROTOCOL_ICMP ? 0 : p->dport;
  u64 ips = ((u64) p->src << 32) | p->dst;
  u32 port_proto = ZTNA_TARGET_USED | ((u32) port << 8) | p->proto;
  u32 slot = (clib_xxhash (ips ^ ((u64) port_proto << 13)) & (ZTNA_TARGET_SLOTS / 2 - 1)) * 2;
  ztna_target_t *t = b->targets + slot, *use = t;

  for (int w = 0; w < 2; w++)
    {
      if (t[w].ips == ips && t[w].port_proto == port_proto)
	{
	  if (now - t[w].seen < ZTNA_TARGET_WINDOW)
	    return;
	  use = &t[w];
	  goto count;
	}
    }
  /* A free way, or the one seen longer ago. */
  if (!(t[0].port_proto & ZTNA_TARGET_USED))
    use = &t[0];
  else if (!(t[1].port_proto & ZTNA_TARGET_USED) || now - t[1].seen > now - t[0].seen)
    use = &t[1];
  use->ips = ips;
  use->port_proto = port_proto;

count:
  use->seen = now;
  clib_bihash_kv_8_8_t kv = { .key = p->src }, out;
  kv.value = clib_bihash_search_8_8 (&b->refused, &kv, &out) ? 1 : out.value + 1;
  clib_bihash_add_del_8_8 (&b->refused, &kv, 1);
}

typedef enum
{
  ZTNA_NEXT_DROP,
  ZTNA_N_NEXT,
} ztna_next_t;

#define foreach_ztna_error _ (DENIED, "blocked by ZTNA")

typedef enum
{
#define _(sym, str) ZTNA_ERROR_##sym,
  foreach_ztna_error
#undef _
    ZTNA_N_ERROR,
} ztna_error_t;

static char *ztna_error_strings[] = {
#define _(sym, string) string,
  foreach_ztna_error
#undef _
};

typedef struct
{
  u32 src, dst;
  u16 sport, dport;
  u8 proto, verdict;
  u16 rule;
} ztna_trace_t;

static char *ztna_verdict_names[ZTNA_VERDICTS] = {
  "allowed_policy", "allowed_flow",   "allowed_box",	"denied_device",
  "denied_disabled", "denied_rule",   "denied_one_way", "denied_service",
  "denied_packet",
};

static u8 *
format_ztna_trace (u8 *s, va_list *args)
{
  CLIB_UNUSED (vlib_main_t * vm) = va_arg (*args, vlib_main_t *);
  CLIB_UNUSED (vlib_node_t * node) = va_arg (*args, vlib_node_t *);
  ztna_trace_t *t = va_arg (*args, ztna_trace_t *);
  return format (s, "ztna: %U:%u -> %U:%u proto %u %s rule %u",
		 format_ip4_address, &t->src, t->sport, format_ip4_address,
		 &t->dst, t->dport, t->proto,
		 t->verdict < ZTNA_VERDICTS ? ztna_verdict_names[t->verdict] : "-",
		 t->rule);
}

VLIB_NODE_FN (ztna_ip4_in_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  ztna_main_t *zm = &ztna_main;
  u32 *from = vlib_frame_vector_args (frame), n_left = frame->n_vectors;
  vlib_buffer_t *bufs[VLIB_FRAME_SIZE], **b = bufs;
  u16 nexts[VLIB_FRAME_SIZE], *next = nexts;
  u64 *counters = zm->counters[vm->thread_index];
  u32 now = (u32) vlib_time_now (vm);

  vlib_get_buffers (vm, from, bufs, n_left);
  while (n_left > 0)
    {
      vnet_feature_next_u16 (next, b[0]);
      if (!zm->allow_all)
	{
	  ztna_packet_t p;
	  u16 rule = 0;
	  ztna_verdict_t verdict =
	    ztna_decide (zm, vlib_buffer_get_current (b[0]), b[0]->current_length, &p, now, &rule);
	  counters[verdict]++;
	  if (verdict >= ZTNA_DENIED_DEVICE)
	    {
	      next[0] = ZTNA_NEXT_DROP;
	      b[0]->error = node->errors[ZTNA_ERROR_DENIED];
	      if (zm->log_denied)
		ztna_log_denied (zm, &p, verdict, rule);
	      /* Device Behavior: refused by a rule, opening a connection. */
	      if (verdict >= ZTNA_DENIED_RULE && verdict <= ZTNA_DENIED_SERVICE && p.opens &&
		  (p.proto != IP_PROTOCOL_ICMP || p.echo))
		ztna_note_refused (zm, vm->thread_index, &p, now);
	    }
	  if (PREDICT_FALSE (b[0]->flags & VLIB_BUFFER_IS_TRACED))
	    {
	      ztna_trace_t *t = vlib_add_trace (vm, node, b[0], sizeof (*t));
	      t->src = p.src;
	      t->dst = p.dst;
	      t->sport = p.sport;
	      t->dport = p.dport;
	      t->proto = p.proto;
	      t->verdict = verdict;
	      t->rule = rule;
	    }
	}
      b++;
      next++;
      n_left--;
    }
  vlib_buffer_enqueue_to_next (vm, node, from, nexts, frame->n_vectors);
  return frame->n_vectors;
}

/* ---- wg0 output ----------------------------------------------------------- */

VLIB_NODE_FN (ztna_ip4_out_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  ztna_main_t *zm = &ztna_main;
  u32 *from = vlib_frame_vector_args (frame), n_left = frame->n_vectors;
  vlib_buffer_t *bufs[VLIB_FRAME_SIZE], **b = bufs;
  u16 nexts[VLIB_FRAME_SIZE], *next = nexts;
  u32 now = (u32) vlib_time_now (vm);

  vlib_get_buffers (vm, from, bufs, n_left);
  while (n_left > 0)
    {
      vnet_feature_next_u16 (next, b[0]);
      u32 skip = vnet_buffer (b[0])->ip.save_rewrite_length;
      ztna_packet_t p;
      if (!zm->allow_all && b[0]->current_length > skip &&
	  ztna_parse ((u8 *) vlib_buffer_get_current (b[0]) + skip,
		      b[0]->current_length - skip, &p) == ZTNA_PARSED &&
	  p.opens &&
	  (p.proto == IP_PROTOCOL_ICMP ? p.echo :
					  p.proto == IP_PROTOCOL_TCP || p.proto == IP_PROTOCOL_UDP) &&
	  /* Relayed packets leave here too. They were judged on their way in. */
	  ztna_is_box_ip (zm, p.src) &&
	  !(p.proto == IP_PROTOCOL_UDP && p.sport == ZTNA_PORT_DNS) /* Mesh DNS answers */ &&
	  !ztna_flow_open (zm, &p, 0, now))
	ztna_flow_record (zm, &p, 0, now, 1);
      b++;
      next++;
      n_left--;
    }
  vlib_buffer_enqueue_to_next (vm, node, from, nexts, frame->n_vectors);
  return frame->n_vectors;
}

VLIB_REGISTER_NODE (ztna_ip4_in_node) = {
  .name = "ztna-ip4-in",
  .vector_size = sizeof (u32),
  .format_trace = format_ztna_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = ZTNA_N_ERROR,
  .error_strings = ztna_error_strings,
  .n_next_nodes = ZTNA_N_NEXT,
  .next_nodes = {
    [ZTNA_NEXT_DROP] = "error-drop",
  },
};

VLIB_REGISTER_NODE (ztna_ip4_out_node) = {
  .name = "ztna-ip4-out",
  .vector_size = sizeof (u32),
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_next_nodes = ZTNA_N_NEXT,
  .next_nodes = {
    [ZTNA_NEXT_DROP] = "error-drop",
  },
};

/* After the ACL: a Firewall permit (manual-wg0) cannot skip ZTNA. */
VNET_FEATURE_INIT (ztna_ip4_in_feature, static) = {
  .arc_name = "ip4-unicast",
  .node_name = "ztna-ip4-in",
  .runs_after = VNET_FEATURES ("acl-plugin-in-ip4-fa"),
};

VNET_FEATURE_INIT (ztna_ip4_out_feature, static) = {
  .arc_name = "ip4-output",
  .node_name = "ztna-ip4-out",
};
