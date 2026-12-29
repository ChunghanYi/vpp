/* SPDX-License-Identifier: Apache-2.0 */

/*
 * ztna.c — tables, the policy decision, the sweeper of expired flows and
 * the `show ztna` CLI of the ZTNA engine (VPP mode). See ztna.h.
 */

#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vnet/feature/feature.h>
#include <vnet/ip/ip4_packet.h>
#include <vnet/plugin/plugin.h>
#include <vpp/app/version.h>
#include <ztna/ztna.h>

ztna_main_t ztna_main;

/* Bihash buckets: a quarter of the rows (7 rows per 8_8 page, 4 per 16_8).
 * Memory: generous, bihash only maps what it uses. */
#define ZTNA_BUCKETS(rows) ((rows) / 4)
#define ZTNA_MEMORY(rows)  ((uword) (rows) * 64)

static clib_error_t *
ztna_init (vlib_main_t *vm)
{
  ztna_main_t *zm = &ztna_main;
  vlib_thread_main_t *tm = vlib_get_thread_main ();

  zm->vlib_main = vm;
  zm->vnet_main = vnet_get_main ();
  zm->sw_if_index = ~0;
  zm->version = 1;

  clib_bihash_init_8_8 (&zm->devices, "ztna devices", ZTNA_BUCKETS (ZTNA_MAX_DEVICES),
			ZTNA_MEMORY (ZTNA_MAX_DEVICES));
  clib_bihash_init_8_8 (&zm->pairs, "ztna pairs", ZTNA_BUCKETS (ZTNA_MAX_PAIRS),
			ZTNA_MEMORY (ZTNA_MAX_PAIRS));
  clib_bihash_init_8_8 (&zm->group_pairs, "ztna group pairs",
			ZTNA_BUCKETS (ZTNA_MAX_GROUP_PAIRS), ZTNA_MEMORY (ZTNA_MAX_GROUP_PAIRS));
  clib_bihash_init_8_8 (&zm->services, "ztna services", ZTNA_BUCKETS (ZTNA_MAX_SERVICES),
			ZTNA_MEMORY (ZTNA_MAX_SERVICES));
  clib_bihash_init_8_8 (&zm->ranges, "ztna ranges", ZTNA_BUCKETS (ZTNA_MAX_RANGE_ROWS),
			ZTNA_MEMORY (ZTNA_MAX_RANGE_ROWS));
  clib_bihash_init_16_8 (&zm->flows, "ztna flows", ZTNA_BUCKETS (ZTNA_MAX_FLOWS),
			 ZTNA_MEMORY (ZTNA_MAX_FLOWS));
  clib_bihash_init_16_8 (&zm->fragments, "ztna fragments",
			 ZTNA_BUCKETS (ZTNA_MAX_FRAGMENTS), ZTNA_MEMORY (ZTNA_MAX_FRAGMENTS));

  vec_validate_aligned (zm->counters, tm->n_vlib_mains - 1, CLIB_CACHE_LINE_BYTES);
  vec_validate_aligned (zm->behavior, tm->n_vlib_mains - 1, CLIB_CACHE_LINE_BYTES);
  for (u32 t = 0; t < tm->n_vlib_mains; t++)
    {
      ztna_behavior_t *b = &zm->behavior[t];
      uword size = ZTNA_TARGET_SLOTS * sizeof (ztna_target_t);
      b->targets = clib_mem_alloc_aligned (size, CLIB_CACHE_LINE_BYTES);
      clib_memset (b->targets, 0, size);
      /* Only registered devices are counted: at most ZTNA_MAX_DEVICES rows. */
      clib_bihash_init_8_8 (&b->refused, "ztna refused targets",
			    ZTNA_BUCKETS (ZTNA_MAX_DEVICES), ZTNA_MEMORY (ZTNA_MAX_DEVICES));
    }
  return 0;
}

VLIB_INIT_FUNCTION (ztna_init);

VLIB_PLUGIN_REGISTER () = {
  .version = VPP_BUILD_VER,
  .description = "mighty_connect ZTNA engine",
};

/* ---- policy -------------------------------------------------------------- */

static_always_inline int
ztna_has_service (ztna_main_t *zm, u16 rule, u8 proto, u16 port)
{
  return ztna_lookup8 (&zm->services, ztna_service_key (rule, proto, port), 0);
}

/* ztna_rule_allows is Tables.allows in virtserver/access/judge.go. */
static int
ztna_rule_allows (ztna_main_t *zm, u16 rule, u8 proto, u16 port)
{
  if (ztna_has_service (zm, rule, proto, port) || ztna_has_service (zm, rule, proto, 0) ||
      ztna_has_service (zm, rule, 0, 0))
    return 1;

  u64 index;
  if (!ztna_lookup8 (&zm->ranges, ztna_range_key (rule, proto), &index))
    return 0;
  ztna_ranges_t *list = pool_elt_at_index (zm->range_lists, index);
  for (int i = 0; i < ZTNA_MAX_RANGES; i++)
    {
      ztna_port_range_t r = list->r[i];
      if (r.start == 0)
	break;
      if (r.start <= port && port <= r.end)
	return 1;
    }
  return 0;
}

/* ztna_judge says whether src may open a connection to dst, without looking
 * at open flows: tc_ztna's judge(). */
ztna_verdict_t
ztna_judge (u32 src, u32 dst, u8 proto, u16 port, u16 *rule)
{
  ztna_main_t *zm = &ztna_main;
  u64 s, d, r;
  *rule = 0;
  if (!ztna_lookup8 (&zm->devices, src, &s) || !ztna_lookup8 (&zm->devices, dst, &d))
    return ZTNA_DENIED_DEVICE;
  if ((s >> 16) || (d >> 16))
    return ZTNA_DENIED_DISABLED;

  if (!ztna_lookup8 (&zm->pairs, ztna_pair_key (src, dst), &r))
    {
      u16 sg = s & 0xffff, dg = d & 0xffff;
      if (!ztna_lookup8 (&zm->group_pairs, ztna_group_pair_key (sg, dg), &r))
	return ztna_lookup8 (&zm->group_pairs, ztna_group_pair_key (dg, sg), 0) ?
		 ZTNA_DENIED_ONE_WAY :
		 ZTNA_DENIED_RULE;
    }
  if (r == 0)
    return ZTNA_DENIED_ONE_WAY;
  *rule = r;
  return ztna_rule_allows (zm, r, proto, port) ? ZTNA_ALLOWED_POLICY : ZTNA_DENIED_SERVICE;
}

/* ---- tables -------------------------------------------------------------- */

static int
ztna_collect8 (clib_bihash_kv_8_8_t *kv, void *arg)
{
  u64 **keys = arg;
  vec_add1 (*keys, kv->key);
  return BIHASH_WALK_CONTINUE;
}

static void
ztna_clear8 (clib_bihash_8_8_t *h)
{
  u64 *keys = 0;
  u32 i;
  clib_bihash_foreach_key_value_pair_8_8 (h, ztna_collect8, &keys);
  vec_foreach_index (i, keys)
    {
      clib_bihash_kv_8_8_t kv = { .key = keys[i] };
      clib_bihash_add_del_8_8 (h, &kv, 0);
    }
  vec_free (keys);
}

void
ztna_flush_tables (void)
{
  ztna_main_t *zm = &ztna_main;
  ztna_clear8 (&zm->devices);
  ztna_clear8 (&zm->pairs);
  ztna_clear8 (&zm->group_pairs);
  ztna_clear8 (&zm->services);
  ztna_clear8 (&zm->ranges);
  pool_free (zm->range_lists);
  zm->n_devices = zm->n_pairs = zm->n_group_pairs = zm->n_services = zm->n_ranges = 0;
}

typedef struct
{
  clib_bihash_kv_16_8_t *expired;
  u32 now;
  u8 is_flows;
} ztna_sweep_t;

static int
ztna_collect16 (clib_bihash_kv_16_8_t *kv, void *arg)
{
  ztna_sweep_t *s = arg;
  u32 timeout = ZTNA_TIMEOUT_FRAGMENT;
  if (s->is_flows)
    {
      u8 proto = kv->key[1] & 0xff;
      timeout = proto == IP_PROTOCOL_TCP  ? ZTNA_TIMEOUT_TCP :
		proto == IP_PROTOCOL_ICMP ? ZTNA_TIMEOUT_ICMP :
					    ZTNA_TIMEOUT_OTHER;
    }
  if (s->now == ~0 || s->now - (u32) kv->value > timeout)
    vec_add1 (s->expired, *kv);
  return BIHASH_WALK_CONTINUE;
}

/* ztna_sweep removes the rows that timed out, or every row when now is ~0.
 * A bihash delete is safe while the workers search the table. */
static void
ztna_sweep (clib_bihash_16_8_t *h, u32 now, u8 is_flows)
{
  ztna_sweep_t s = { .now = now, .is_flows = is_flows };
  u32 i;
  clib_bihash_foreach_key_value_pair_16_8 (h, ztna_collect16, &s);
  vec_foreach_index (i, s.expired)
    clib_bihash_add_del_16_8 (h, &s.expired[i], 0);
  vec_free (s.expired);
}

static int
ztna_count_one (clib_bihash_kv_16_8_t *kv, void *arg)
{
  (*(u32 *) arg)++;
  return BIHASH_WALK_CONTINUE;
}

/* ztna_count16 counts the rows of a flow or fragment table (status only). */
u32
ztna_count16 (clib_bihash_16_8_t *h)
{
  u32 n = 0;
  clib_bihash_foreach_key_value_pair_16_8 (h, ztna_count_one, &n);
  return n;
}

void
ztna_flows_clear (void)
{
  ztna_main_t *zm = &ztna_main;
  ztna_sweep (&zm->flows, ~0, 1);
  ztna_sweep (&zm->fragments, ~0, 0);
}

static uword
ztna_sweeper (vlib_main_t *vm, vlib_node_runtime_t *rt, vlib_frame_t *f)
{
  ztna_main_t *zm = &ztna_main;
  while (1)
    {
      vlib_process_suspend (vm, ZTNA_SWEEP_INTERVAL);
      u32 now = (u32) vlib_time_now (vm);
      ztna_sweep (&zm->flows, now, 1);
      ztna_sweep (&zm->fragments, now, 0);
    }
  return 0;
}

VLIB_REGISTER_NODE (ztna_sweeper_node) = {
  .function = ztna_sweeper,
  .type = VLIB_NODE_TYPE_PROCESS,
  .name = "ztna-sweeper",
};

/* ---- interface ------------------------------------------------------------- */

int
ztna_enable_disable (u32 sw_if_index, int enable)
{
  ztna_main_t *zm = &ztna_main;
  vnet_main_t *vnm = zm->vnet_main;

  if (pool_is_free_index (vnm->interface_main.sw_interfaces, sw_if_index))
    return VNET_API_ERROR_INVALID_SW_IF_INDEX;

  if (enable)
    {
      /* One interface (wg0): move the nodes when it was created again. */
      if (zm->sw_if_index != ~0 && zm->sw_if_index != sw_if_index)
	ztna_enable_disable (zm->sw_if_index, 0);
      if (zm->sw_if_index == sw_if_index)
	return 0;
    }
  else if (zm->sw_if_index != sw_if_index)
    return 0;

  vnet_feature_enable_disable ("ip4-unicast", "ztna-ip4-in", sw_if_index, enable, 0, 0);
  vnet_feature_enable_disable ("ip4-output", "ztna-ip4-out", sw_if_index, enable, 0, 0);
  zm->sw_if_index = enable ? sw_if_index : ~0;
  return 0;
}

/* Deleting wg0 takes its features with it, and VPP may give the next wg0
 * the same index: forget it, so the engine is turned on again then. */
static clib_error_t *
ztna_sw_interface_add_del (vnet_main_t *vnm, u32 sw_if_index, u32 is_add)
{
  ztna_main_t *zm = &ztna_main;
  if (!is_add && zm->sw_if_index == sw_if_index)
    zm->sw_if_index = ~0;
  return 0;
}

VNET_SW_INTERFACE_ADD_DEL_FUNCTION (ztna_sw_interface_add_del);

/* ---- CLI --------------------------------------------------------------------- */

static clib_error_t *
show_ztna_command_fn (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  ztna_main_t *zm = &ztna_main;
  static char *names[ZTNA_VERDICTS] = {
    "allowed (policy)", "allowed (open flow)", "allowed (box service)",
    "denied (unknown device)", "denied (disabled device)", "denied (no rule)",
    "denied (one-way rule)", "denied (service)", "denied (bad packet)",
  };

  if (zm->sw_if_index == ~0)
    vlib_cli_output (vm, "interface: none");
  else
    vlib_cli_output (vm, "interface: %U", format_vnet_sw_if_index_name, zm->vnet_main,
		     zm->sw_if_index);
  vlib_cli_output (vm, "allow all: %s  log denied: %s  version: %u",
		   zm->allow_all ? "yes" : "no", zm->log_denied ? "yes" : "no", zm->version);
  vlib_cli_output (vm, "provision port: %u  signaling port: %u", zm->provision_port,
		   zm->signal_port);
  for (u32 i = 0; i < zm->n_box_ips; i++)
    vlib_cli_output (vm, "box address: %U", format_ip4_address, &zm->box_ips[i]);
  vlib_cli_output (vm, "devices %u  pairs %u  group pairs %u  services %u  ranges %u",
		   zm->n_devices, zm->n_pairs, zm->n_group_pairs, zm->n_services,
		   zm->n_ranges);
  vlib_cli_output (vm, "flows %u  fragments %u", ztna_count16 (&zm->flows),
		   ztna_count16 (&zm->fragments));
  for (int v = 0; v < ZTNA_VERDICTS; v++)
    {
      u64 n = 0;
      u32 t;
      vec_foreach_index (t, zm->counters)
	n += zm->counters[t][v];
      vlib_cli_output (vm, "  %-26s %llu", names[v], n);
    }
  return 0;
}

VLIB_CLI_COMMAND (show_ztna_command, static) = {
  .path = "show ztna",
  .short_help = "show ztna",
  .function = show_ztna_command_fn,
};
