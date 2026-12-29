/* SPDX-License-Identifier: Apache-2.0 */

/*
 * ztna_api.c — the binary API of the ZTNA engine (ztna.api). virtserver
 * (cmd/ztna_vpp.go) is its only user. The handlers are not mp-safe, so they
 * run with the workers stopped and may change the policy tables freely.
 */

#include <vnet/vnet.h>
#include <vnet/format_fns.h>
#include <vnet/ip/ip_types_api.h>
#include <ztna/ztna.h>
#include <ztna/ztna.api_enum.h>
#include <ztna/ztna.api_types.h>
#include <vlibapi/api.h>
#include <vlibmemory/api.h>

#define REPLY_MSG_ID_BASE zm->msg_id_base
#include <vlibapi/api_helper_macros.h>

/* The rows a table update carries, or -1 when the message is shorter than
 * its count says. */
static_always_inline int
ztna_rows (void *mp, u32 header, u32 count_net, u32 row_size)
{
  u32 count = clib_net_to_host_u32 (count_net);
  if (header + (u64) count * row_size > vl_msg_api_get_msg_length (mp))
    return -1;
  return count;
}

static_always_inline u32
ztna_ip (vl_api_ip4_address_t a)
{
  u32 ip;
  clib_memcpy_fast (&ip, a, sizeof (ip));
  return ip;
}

/* ztna_set8 adds key -> value, or deletes key. A new row is refused when
 * the table is full. */
static int
ztna_set8 (clib_bihash_8_8_t *h, u32 *rows, u32 max, u64 key, u64 value, int is_add)
{
  clib_bihash_kv_8_8_t kv = { .key = key, .value = value };
  int exists = ztna_lookup8 (h, key, 0);
  if (!is_add)
    {
      if (exists && clib_bihash_add_del_8_8 (h, &kv, 0) == 0)
	(*rows)--;
      return 0;
    }
  if (!exists && *rows >= max)
    return VNET_API_ERROR_TABLE_TOO_BIG;
  if (clib_bihash_add_del_8_8 (h, &kv, 1))
    return VNET_API_ERROR_TABLE_TOO_BIG;
  if (!exists)
    (*rows)++;
  return 0;
}

static void
vl_api_ztna_enable_disable_t_handler (vl_api_ztna_enable_disable_t *mp)
{
  ztna_main_t *zm = &ztna_main;
  vl_api_ztna_enable_disable_reply_t *rmp;
  int rv;

  VALIDATE_SW_IF_INDEX (mp);
  rv = ztna_enable_disable (ntohl (mp->sw_if_index), mp->enable);
  BAD_SW_IF_INDEX_LABEL;
  REPLY_MACRO (VL_API_ZTNA_ENABLE_DISABLE_REPLY);
}

static void
vl_api_ztna_set_config_t_handler (vl_api_ztna_set_config_t *mp)
{
  ztna_main_t *zm = &ztna_main;
  vl_api_ztna_set_config_reply_t *rmp;
  int rv = 0;

  zm->allow_all = mp->allow_all;
  zm->log_denied = mp->log_denied;
  zm->provision_port = ntohs (mp->provision_port);
  zm->signal_port = ntohs (mp->signal_port);
  REPLY_MACRO (VL_API_ZTNA_SET_CONFIG_REPLY);
}

static void
vl_api_ztna_set_box_ips_t_handler (vl_api_ztna_set_box_ips_t *mp)
{
  ztna_main_t *zm = &ztna_main;
  vl_api_ztna_set_box_ips_reply_t *rmp;
  int rv = 0;
  u32 n = mp->count;

  if (n > ZTNA_MAX_BOX_IPS ||
      sizeof (*mp) + n * sizeof (mp->ips[0]) > vl_msg_api_get_msg_length (mp))
    rv = VNET_API_ERROR_INVALID_VALUE;
  else
    {
      for (u32 i = 0; i < n; i++)
	zm->box_ips[i] = ztna_ip (mp->ips[i]);
      zm->n_box_ips = n;
    }
  REPLY_MACRO (VL_API_ZTNA_SET_BOX_IPS_REPLY);
}

static void
vl_api_ztna_flush_tables_t_handler (vl_api_ztna_flush_tables_t *mp)
{
  ztna_main_t *zm = &ztna_main;
  vl_api_ztna_flush_tables_reply_t *rmp;
  int rv = 0;

  ztna_flush_tables ();
  REPLY_MACRO (VL_API_ZTNA_FLUSH_TABLES_REPLY);
}

static void
vl_api_ztna_bump_version_t_handler (vl_api_ztna_bump_version_t *mp)
{
  ztna_main_t *zm = &ztna_main;
  vl_api_ztna_bump_version_reply_t *rmp;
  int rv = 0;

  /* 0 is the version of the box's own flows: skip it. */
  zm->version = (zm->version + 1) & ZTNA_FLOW_VERSION_MASK;
  if (zm->version == 0)
    zm->version = 1;
  REPLY_MACRO2 (VL_API_ZTNA_BUMP_VERSION_REPLY, ({ rmp->version = htonl (zm->version); }));
}

static void
vl_api_ztna_devices_update_t_handler (vl_api_ztna_devices_update_t *mp)
{
  ztna_main_t *zm = &ztna_main;
  vl_api_ztna_devices_update_reply_t *rmp;
  int rv = 0;
  int n = ztna_rows (mp, sizeof (*mp), mp->count, sizeof (mp->devices[0]));

  if (n < 0)
    rv = VNET_API_ERROR_INVALID_VALUE;
  for (int i = 0; i < n && rv == 0; i++)
    {
      vl_api_ztna_device_t *d = &mp->devices[i];
      u64 value = ntohs (d->group) | ((u64) (d->disabled != 0) << 16);
      rv = ztna_set8 (&zm->devices, &zm->n_devices, ZTNA_MAX_DEVICES, ztna_ip (d->ip), value,
		      mp->is_add);
    }
  REPLY_MACRO (VL_API_ZTNA_DEVICES_UPDATE_REPLY);
}

static void
vl_api_ztna_pairs_update_t_handler (vl_api_ztna_pairs_update_t *mp)
{
  ztna_main_t *zm = &ztna_main;
  vl_api_ztna_pairs_update_reply_t *rmp;
  int rv = 0;
  int n = ztna_rows (mp, sizeof (*mp), mp->count, sizeof (mp->pairs[0]));

  if (n < 0)
    rv = VNET_API_ERROR_INVALID_VALUE;
  for (int i = 0; i < n && rv == 0; i++)
    {
      vl_api_ztna_pair_t *p = &mp->pairs[i];
      rv = ztna_set8 (&zm->pairs, &zm->n_pairs, ZTNA_MAX_PAIRS,
		      ztna_pair_key (ztna_ip (p->src), ztna_ip (p->dst)), ntohs (p->rule),
		      mp->is_add);
    }
  REPLY_MACRO (VL_API_ZTNA_PAIRS_UPDATE_REPLY);
}

static void
vl_api_ztna_group_pairs_update_t_handler (vl_api_ztna_group_pairs_update_t *mp)
{
  ztna_main_t *zm = &ztna_main;
  vl_api_ztna_group_pairs_update_reply_t *rmp;
  int rv = 0;
  int n = ztna_rows (mp, sizeof (*mp), mp->count, sizeof (mp->pairs[0]));

  if (n < 0)
    rv = VNET_API_ERROR_INVALID_VALUE;
  for (int i = 0; i < n && rv == 0; i++)
    {
      vl_api_ztna_group_pair_t *p = &mp->pairs[i];
      rv = ztna_set8 (&zm->group_pairs, &zm->n_group_pairs, ZTNA_MAX_GROUP_PAIRS,
		      ztna_group_pair_key (ntohs (p->src), ntohs (p->dst)), ntohs (p->rule),
		      mp->is_add);
    }
  REPLY_MACRO (VL_API_ZTNA_GROUP_PAIRS_UPDATE_REPLY);
}

static void
vl_api_ztna_services_update_t_handler (vl_api_ztna_services_update_t *mp)
{
  ztna_main_t *zm = &ztna_main;
  vl_api_ztna_services_update_reply_t *rmp;
  int rv = 0;
  int n = ztna_rows (mp, sizeof (*mp), mp->count, sizeof (mp->services[0]));

  if (n < 0)
    rv = VNET_API_ERROR_INVALID_VALUE;
  for (int i = 0; i < n && rv == 0; i++)
    {
      vl_api_ztna_service_t *s = &mp->services[i];
      rv = ztna_set8 (&zm->services, &zm->n_services, ZTNA_MAX_SERVICES,
		      ztna_service_key (ntohs (s->rule), s->proto, ntohs (s->port)), 1,
		      mp->is_add);
    }
  REPLY_MACRO (VL_API_ZTNA_SERVICES_UPDATE_REPLY);
}

static void
vl_api_ztna_ranges_update_t_handler (vl_api_ztna_ranges_update_t *mp)
{
  ztna_main_t *zm = &ztna_main;
  vl_api_ztna_ranges_update_reply_t *rmp;
  int rv = 0;
  int n = ztna_rows (mp, sizeof (*mp), mp->count, sizeof (mp->rows[0]));

  if (n < 0)
    rv = VNET_API_ERROR_INVALID_VALUE;
  for (int i = 0; i < n && rv == 0; i++)
    {
      vl_api_ztna_ranges_t *row = &mp->rows[i];
      u64 key = ztna_range_key (ntohs (row->rule), row->proto), index;
      int exists = ztna_lookup8 (&zm->ranges, key, &index);

      if (!mp->is_add)
	{
	  if (exists)
	    {
	      ztna_set8 (&zm->ranges, &zm->n_ranges, ZTNA_MAX_RANGE_ROWS, key, 0, 0);
	      pool_put_index (zm->range_lists, index);
	    }
	  continue;
	}
      if (row->count > ZTNA_MAX_RANGES)
	{
	  rv = VNET_API_ERROR_INVALID_VALUE;
	  break;
	}
      ztna_ranges_t *list;
      if (exists)
	list = pool_elt_at_index (zm->range_lists, index);
      else
	{
	  if (zm->n_ranges >= ZTNA_MAX_RANGE_ROWS)
	    {
	      rv = VNET_API_ERROR_TABLE_TOO_BIG;
	      break;
	    }
	  pool_get_zero (zm->range_lists, list);
	  index = list - zm->range_lists;
	}
      clib_memset (list, 0, sizeof (*list));
      for (int r = 0; r < row->count; r++)
	{
	  list->r[r].start = ntohs (row->ranges[r].start);
	  list->r[r].end = ntohs (row->ranges[r].end);
	}
      if (!exists)
	rv = ztna_set8 (&zm->ranges, &zm->n_ranges, ZTNA_MAX_RANGE_ROWS, key, index, 1);
    }
  REPLY_MACRO (VL_API_ZTNA_RANGES_UPDATE_REPLY);
}

static void
vl_api_ztna_get_status_t_handler (vl_api_ztna_get_status_t *mp)
{
  ztna_main_t *zm = &ztna_main;
  vl_api_ztna_get_status_reply_t *rmp;
  int rv = 0;

  REPLY_MACRO2 (VL_API_ZTNA_GET_STATUS_REPLY, ({
		  rmp->enabled = zm->sw_if_index != ~0;
		  rmp->sw_if_index = htonl (zm->sw_if_index);
		  rmp->allow_all = zm->allow_all;
		  rmp->log_denied = zm->log_denied;
		  rmp->provision_port = htons (zm->provision_port);
		  rmp->signal_port = htons (zm->signal_port);
		  rmp->version = htonl (zm->version);
		  rmp->devices = htonl (zm->n_devices);
		  rmp->pairs = htonl (zm->n_pairs);
		  rmp->group_pairs = htonl (zm->n_group_pairs);
		  rmp->services = htonl (zm->n_services);
		  rmp->ranges = htonl (zm->n_ranges);
		  /* The reply is not zeroed: 0 when not counted. */
		  rmp->flows = 0;
		  rmp->fragments = 0;
		  if (mp->count_flows)
		    {
		      rmp->flows = htonl (ztna_count16 (&zm->flows));
		      rmp->fragments = htonl (ztna_count16 (&zm->fragments));
		    }
		  for (int v = 0; v < ZTNA_VERDICTS; v++)
		    {
		      u64 sum = 0;
		      u32 t;
		      vec_foreach_index (t, zm->counters)
			sum += zm->counters[t][v];
		      rmp->verdicts[v] = clib_host_to_net_u64 (sum);
		    }
		}));
}

static void
vl_api_ztna_get_denied_t_handler (vl_api_ztna_get_denied_t *mp)
{
  ztna_main_t *zm = &ztna_main;
  vl_api_ztna_get_denied_reply_t *rmp;
  int rv = 0;
  u64 since = clib_net_to_host_u64 (mp->since), last = zm->log_seq;

  /* The oldest still kept. */
  if (last > ZTNA_LOG_RING && since < last - ZTNA_LOG_RING)
    since = last - ZTNA_LOG_RING;
  if (since > last)
    since = last;
  u32 n = clib_min (last - since, ZTNA_LOG_PER_READ);

  REPLY_MACRO3 (VL_API_ZTNA_GET_DENIED_REPLY, n * sizeof (rmp->entries[0]), ({
		  u32 count = 0;
		  for (u64 seq = since; seq < since + n; seq++)
		    {
		      ztna_event_t *e = &zm->log[seq % ZTNA_LOG_RING];
		      if (e->seq != seq)
			continue; /* overwritten or still being written */
		      vl_api_ztna_denied_t *o = &rmp->entries[count++];
		      clib_memcpy_fast (o->src, &e->src, 4);
		      clib_memcpy_fast (o->dst, &e->dst, 4);
		      o->sport = htons (e->sport);
		      o->dport = htons (e->dport);
		      o->proto = e->proto;
		      o->verdict = e->verdict;
		      o->rule = htons (e->rule);
		    }
		  rmp->count = htonl (count);
		  rmp->next = clib_host_to_net_u64 (since + n);
		}));
}

static void
vl_api_ztna_judge_t_handler (vl_api_ztna_judge_t *mp)
{
  ztna_main_t *zm = &ztna_main;
  vl_api_ztna_judge_reply_t *rmp;
  int rv = 0;
  u16 rule = 0;
  ztna_verdict_t verdict =
    ztna_judge (ztna_ip (mp->src), ztna_ip (mp->dst), mp->proto, ntohs (mp->port), &rule);

  REPLY_MACRO2 (VL_API_ZTNA_JUDGE_REPLY, ({
		  rmp->verdict = verdict;
		  rmp->rule = htons (rule);
		}));
}

static int
ztna_collect_refused (clib_bihash_kv_8_8_t *kv, void *arg)
{
  clib_bihash_kv_8_8_t **rows = arg;
  vec_add1 (*rows, *kv);
  return BIHASH_WALK_CONTINUE;
}

static int
ztna_kv_cmp (void *a, void *b)
{
  u64 x = ((clib_bihash_kv_8_8_t *) a)->key, y = ((clib_bihash_kv_8_8_t *) b)->key;
  return x < y ? -1 : x > y;
}

/* Each worker counts its own; the sum goes out per device. */
static void
vl_api_ztna_refused_dump_t_handler (vl_api_ztna_refused_dump_t *mp)
{
  ztna_main_t *zm = &ztna_main;
  vl_api_ztna_refused_details_t *rmp;
  vl_api_registration_t *reg = vl_api_client_index_to_registration (mp->client_index);
  clib_bihash_kv_8_8_t *rows = 0;
  u32 context = mp->context, i;

  if (!reg)
    return;
  vec_foreach_index (i, zm->behavior)
    clib_bihash_foreach_key_value_pair_8_8 (&zm->behavior[i].refused, ztna_collect_refused,
					    &rows);
  vec_sort_with_function (rows, ztna_kv_cmp);
  for (i = 0; i < vec_len (rows);)
    {
      u32 src = (u32) rows[i].key;
      u64 n = 0;
      for (; i < vec_len (rows) && (u32) rows[i].key == src; i++)
	n += rows[i].value;
      REPLY_MACRO_DETAILS4 (VL_API_ZTNA_REFUSED_DETAILS, reg, context, ({
			      clib_memcpy_fast (rmp->src, &src, sizeof (src));
			      rmp->targets = clib_host_to_net_u64 (n);
			    }));
    }
  vec_free (rows);
}

static void
vl_api_ztna_flows_clear_t_handler (vl_api_ztna_flows_clear_t *mp)
{
  ztna_main_t *zm = &ztna_main;
  vl_api_ztna_flows_clear_reply_t *rmp;
  int rv = 0;

  ztna_flows_clear ();
  REPLY_MACRO (VL_API_ZTNA_FLOWS_CLEAR_REPLY);
}

#include <ztna/ztna.api.c>

static clib_error_t *
ztna_api_hookup (vlib_main_t *vm)
{
  ztna_main_t *zm = &ztna_main;
  zm->msg_id_base = setup_message_id_table ();
  return 0;
}

VLIB_API_INIT_FUNCTION (ztna_api_hookup);
