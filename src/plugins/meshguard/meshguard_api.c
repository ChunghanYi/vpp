/* SPDX-License-Identifier: Apache-2.0 */

/*
 * meshguard_api.c — the binary API of Smart Guard (meshguard.api).
 * virtserver (cmd/meshguard_vpp.go) is its only user. The handlers are not
 * mp-safe, so they run with the workers stopped.
 */

#include <vnet/vnet.h>
#include <vnet/format_fns.h>
#include <vnet/ip/ip_types_api.h>
#include <meshguard/meshguard.h>
#include <meshguard/meshguard.api_enum.h>
#include <meshguard/meshguard.api_types.h>
#include <vlibapi/api.h>
#include <vlibmemory/api.h>

#define REPLY_MSG_ID_BASE mm->msg_id_base
#include <vlibapi/api_helper_macros.h>

static void
vl_api_meshguard_enable_disable_t_handler (vl_api_meshguard_enable_disable_t *mp)
{
  meshguard_main_t *mm = &meshguard_main;
  vl_api_meshguard_enable_disable_reply_t *rmp;
  int rv;

  VALIDATE_SW_IF_INDEX (mp);
  rv = meshguard_enable_disable (ntohl (mp->sw_if_index), mp->enable);
  BAD_SW_IF_INDEX_LABEL;
  REPLY_MACRO (VL_API_MESHGUARD_ENABLE_DISABLE_REPLY);
}

static_always_inline u32
meshguard_or (u32 v, u32 dflt)
{
  return v ? v : dflt;
}

static void
vl_api_meshguard_set_config_t_handler (vl_api_meshguard_set_config_t *mp)
{
  meshguard_main_t *mm = &meshguard_main;
  vl_api_meshguard_set_config_reply_t *rmp;
  int rv = 0;

  mm->rate_enabled = mp->rate_enabled;
  mm->rate_pps = meshguard_or (ntohl (mp->rate_pps), MESHGUARD_DEFAULT_RATE_PPS);
  mm->burst = meshguard_or (ntohl (mp->burst), MESHGUARD_DEFAULT_BURST);
  mm->block_secs = meshguard_or (ntohl (mp->block_secs), MESHGUARD_DEFAULT_BLOCK_SECS);
  mm->wg_enabled = mp->wg_enabled;
  mm->wg_port = meshguard_or (ntohs (mp->wg_port), MESHGUARD_DEFAULT_WG_PORT);
  mm->wg_rate_pps = meshguard_or (ntohl (mp->wg_rate_pps), MESHGUARD_DEFAULT_WG_RATE_PPS);
  mm->wg_block_secs = meshguard_or (ntohl (mp->wg_block_secs), MESHGUARD_DEFAULT_WG_BLOCK_SECS);
  mm->werp_port = meshguard_or (ntohs (mp->werp_port), MESHGUARD_DEFAULT_WERP_PORT);
  REPLY_MACRO (VL_API_MESHGUARD_SET_CONFIG_REPLY);
}

static void
vl_api_meshguard_get_status_t_handler (vl_api_meshguard_get_status_t *mp)
{
  meshguard_main_t *mm = &meshguard_main;
  vl_api_meshguard_get_status_reply_t *rmp;
  int rv = 0;

  REPLY_MACRO2 (VL_API_MESHGUARD_GET_STATUS_REPLY, ({
		  u32 n = clib_min (vec_len (mm->sw_if_indexes), MESHGUARD_MAX_INTERFACES);
		  clib_memset (rmp->interfaces, 0xff, sizeof (rmp->interfaces));
		  for (u32 i = 0; i < n; i++)
		    rmp->interfaces[i] = htonl (mm->sw_if_indexes[i]);
		  rmp->n_interfaces = htonl (n);
		  rmp->rate_enabled = mm->rate_enabled;
		  rmp->rate_pps = htonl (mm->rate_pps);
		  rmp->burst = htonl (mm->burst);
		  rmp->block_secs = htonl (mm->block_secs);
		  rmp->wg_enabled = mm->wg_enabled;
		  rmp->wg_port = htons (mm->wg_port);
		  rmp->wg_rate_pps = htonl (mm->wg_rate_pps);
		  rmp->wg_block_secs = htonl (mm->wg_block_secs);
		  rmp->werp_port = htons (mm->werp_port);
		  rmp->blocked_rate = htonl (mm->n_blocked[MESHGUARD_BLOCK_RATE]);
		  rmp->blocked_handshake = htonl (mm->n_blocked[MESHGUARD_BLOCK_HANDSHAKE]);
		  for (int c = 0; c < MESHGUARD_N_COUNTERS; c++)
		    rmp->counters[c] = clib_host_to_net_u64 (meshguard_counter (c));
		}));
}

typedef struct
{
  clib_bihash_kv_8_8_t *rows;
  u32 now;
  u32 max; /* 0: all */
} meshguard_collect_t;

/* meshguard_collect_blocked keeps the blocks that have not ended (an ended
 * one waits for the sweeper), up to max. */
static int
meshguard_collect_blocked (clib_bihash_kv_8_8_t *kv, void *arg)
{
  meshguard_collect_t *c = arg;
  if ((u32) kv->value > c->now)
    vec_add1 (c->rows, *kv);
  return c->max && vec_len (c->rows) >= c->max ? BIHASH_WALK_STOP : BIHASH_WALK_CONTINUE;
}

static void
vl_api_meshguard_blocked_dump_t_handler (vl_api_meshguard_blocked_dump_t *mp)
{
  meshguard_main_t *mm = &meshguard_main;
  vl_api_meshguard_blocked_details_t *rmp;
  vl_api_registration_t *reg = vl_api_client_index_to_registration (mp->client_index);
  meshguard_collect_t c = { .now = (u32) vlib_time_now (mm->vlib_main), .max = ntohl (mp->max) };
  clib_bihash_kv_8_8_t *kv;
  u8 which = mp->which;
  u32 context = mp->context;

  if (!reg || which >= MESHGUARD_N_BLOCKS)
    return;
  clib_bihash_foreach_key_value_pair_8_8 (&mm->blocked[which], meshguard_collect_blocked, &c);
  vec_foreach (kv, c.rows)
    {
      REPLY_MACRO_DETAILS4 (VL_API_MESHGUARD_BLOCKED_DETAILS, reg, context, ({
			      u32 src = (u32) kv->key;
			      rmp->which = which;
			      clib_memcpy_fast (rmp->src, &src, sizeof (src));
			      rmp->remaining_secs = htonl ((u32) kv->value - c.now);
			    }));
    }
  vec_free (c.rows);
}

/* The new blocks after since (meshguard.h). The workers are stopped, so
 * every slot holds what its seq says. */
static void
vl_api_meshguard_blocked_events_t_handler (vl_api_meshguard_blocked_events_t *mp)
{
  meshguard_main_t *mm = &meshguard_main;
  vl_api_meshguard_blocked_events_reply_t *rmp;
  int rv = 0;
  u64 last = mm->event_seq, since = clib_net_to_host_u64 (mp->since);

  if (since > last)
    since = 0; /* VPP started again since then */
  u64 first = since + 1;
  u32 lost = 0;
  if (last >= MESHGUARD_EVENTS && first <= last - MESHGUARD_EVENTS)
    {
      lost = (u32) clib_min (last - MESHGUARD_EVENTS + 1 - first, (u64) ~0U);
      first = last - MESHGUARD_EVENTS + 1;
    }
  u32 n = last >= first ? (u32) (last - first + 1) : 0;

  REPLY_MACRO3 (VL_API_MESHGUARD_BLOCKED_EVENTS_REPLY, n * sizeof (rmp->blocks[0]), ({
		  u32 k = 0;
		  for (u64 seq = first; seq <= last; seq++)
		    {
		      meshguard_event_t *e = &mm->events[seq & (MESHGUARD_EVENTS - 1)];
		      if (e->seq != seq)
			continue;
		      vl_api_meshguard_block_event_t *o = &rmp->blocks[k++];
		      o->seq = clib_host_to_net_u64 (seq);
		      o->which = e->which;
		      clib_memcpy_fast (o->src, &e->src, sizeof (e->src));
		      o->block_secs = htonl (e->secs);
		    }
		  rmp->last = clib_host_to_net_u64 (last);
		  rmp->lost = htonl (lost + (n - k));
		  rmp->count = htonl (k);
		}));
}

static void
vl_api_meshguard_flush_t_handler (vl_api_meshguard_flush_t *mp)
{
  meshguard_main_t *mm = &meshguard_main;
  vl_api_meshguard_flush_reply_t *rmp;
  int rv = 0;

  if (mp->which == 255)
    for (int b = 0; b < MESHGUARD_N_BLOCKS; b++)
      meshguard_flush (b);
  else if (mp->which < MESHGUARD_N_BLOCKS)
    meshguard_flush (mp->which);
  else
    rv = VNET_API_ERROR_INVALID_VALUE;
  REPLY_MACRO (VL_API_MESHGUARD_FLUSH_REPLY);
}

static void
vl_api_meshguard_syn_guard_set_t_handler (vl_api_meshguard_syn_guard_set_t *mp)
{
  meshguard_main_t *mm = &meshguard_main;
  vl_api_meshguard_syn_guard_set_reply_t *rmp;
  int rv = 0;

  mm->sg_cpu_rate = 0; /* off while it changes */
  mm->sg_rate = ntohl (mp->rate);
  clib_memcpy_fast (&mm->sg_target, mp->target, sizeof (mm->sg_target));
  mm->provision_port = meshguard_or (ntohs (mp->provision_port), MESHGUARD_DEFAULT_PROVISION_PORT);
  meshguard_sg_apply ();
  REPLY_MACRO (VL_API_MESHGUARD_SYN_GUARD_SET_REPLY);
}

static void
vl_api_meshguard_syn_guard_share_t_handler (vl_api_meshguard_syn_guard_share_t *mp)
{
  meshguard_main_t *mm = &meshguard_main;
  vl_api_meshguard_syn_guard_share_reply_t *rmp;
  int rv = 0;
  u32 n = ntohl (mp->n_workers);

  if (n < 1 || n > clib_max (vlib_num_workers (), 1))
    rv = VNET_API_ERROR_INVALID_VALUE;
  else
    {
      mm->sg_n_share = n;
      meshguard_sg_apply ();
    }
  REPLY_MACRO (VL_API_MESHGUARD_SYN_GUARD_SHARE_REPLY);
}

static void
vl_api_meshguard_syn_guard_get_t_handler (vl_api_meshguard_syn_guard_get_t *mp)
{
  meshguard_main_t *mm = &meshguard_main;
  vl_api_meshguard_syn_guard_get_reply_t *rmp;
  int rv = 0;

  REPLY_MACRO2 (VL_API_MESHGUARD_SYN_GUARD_GET_REPLY, ({
		  u64 engaged;
		  rmp->active = meshguard_sg_active (&engaged);
		  rmp->engaged = clib_host_to_net_u64 (engaged);
		  rmp->rate = htonl (mm->sg_rate);
		  clib_memcpy_fast (rmp->target, &mm->sg_target, sizeof (mm->sg_target));
		  rmp->provision_port = htons (mm->provision_port);
		  rmp->n_workers = htonl (mm->sg_n_share);
		  rmp->cookie_key_ready = mm->cookie_key_ready;
		  for (int c = 0; c < MESHGUARD_SG_N_COUNTERS; c++)
		    rmp->counters[c] = clib_host_to_net_u64 (meshguard_sg_counter (c));
		  rmp->peers = htonl (mm->sg_n_peers);
		  rmp->verified = htonl (mm->sg_n_verified);
		}));
}

#include <meshguard/meshguard.api.c>

static clib_error_t *
meshguard_api_hookup (vlib_main_t *vm)
{
  meshguard_main_t *mm = &meshguard_main;
  mm->msg_id_base = setup_message_id_table ();
  return 0;
}

VLIB_API_INIT_FUNCTION (meshguard_api_hookup);
