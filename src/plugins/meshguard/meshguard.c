/* SPDX-License-Identifier: Apache-2.0 */

/*
 * meshguard.c — tables, the interfaces, the sweeper of expired blocks and
 * the `show meshguard` CLI of Smart Guard (VPP mode). See meshguard.h.
 */

#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vnet/feature/feature.h>
#include <vnet/plugin/plugin.h>
#include <vpp/app/version.h>
#include <sys/random.h>
#include <meshguard/meshguard.h>

meshguard_main_t meshguard_main;

/* Bihash buckets and memory, as the ztna plugin sizes its tables. */
#define MESHGUARD_BUCKETS(rows) ((rows) / 4)
#define MESHGUARD_MEMORY(rows)	((uword) (rows) * 64)

static char *meshguard_block_names[MESHGUARD_N_BLOCKS] = { "rate limit", "handshake" };

static clib_error_t *
meshguard_init (vlib_main_t *vm)
{
  meshguard_main_t *mm = &meshguard_main;
  vlib_thread_main_t *tm = vlib_get_thread_main ();
  u32 n_threads = tm->n_vlib_mains;

  mm->vlib_main = vm;
  mm->vnet_main = vnet_get_main ();
  mm->rate_pps = MESHGUARD_DEFAULT_RATE_PPS;
  mm->burst = MESHGUARD_DEFAULT_BURST;
  mm->block_secs = MESHGUARD_DEFAULT_BLOCK_SECS;
  mm->wg_port = MESHGUARD_DEFAULT_WG_PORT;
  mm->wg_rate_pps = MESHGUARD_DEFAULT_WG_RATE_PPS;
  mm->wg_block_secs = MESHGUARD_DEFAULT_WG_BLOCK_SECS;
  mm->werp_port = MESHGUARD_DEFAULT_WERP_PORT;

  vec_validate (mm->rate_buckets, n_threads - 1);
  vec_validate (mm->wg_buckets, n_threads - 1);
  for (u32 t = 0; t < n_threads; t++)
    {
      vec_validate_aligned (mm->rate_buckets[t], MESHGUARD_SOURCES - 1, CLIB_CACHE_LINE_BYTES);
      vec_validate_aligned (mm->wg_buckets[t], MESHGUARD_SOURCES - 1, CLIB_CACHE_LINE_BYTES);
    }

  for (int b = 0; b < MESHGUARD_N_BLOCKS; b++)
    clib_bihash_init_8_8 (&mm->blocked[b], meshguard_block_names[b],
			  MESHGUARD_BUCKETS (MESHGUARD_MAX_BLOCKED),
			  MESHGUARD_MEMORY (MESHGUARD_MAX_BLOCKED));

  vec_validate_aligned (mm->counters, n_threads - 1, CLIB_CACHE_LINE_BYTES);

  /* SYN Guard: off; its rate is split over every worker until virtserver
   * sets the share (the strict side). */
  mm->provision_port = MESHGUARD_DEFAULT_PROVISION_PORT;
  mm->sg_n_share = clib_max (vlib_num_workers (), 1);
  vec_validate_aligned (mm->sg_state, n_threads - 1, CLIB_CACHE_LINE_BYTES);
  vec_validate_aligned (mm->sg_counters, n_threads - 1, CLIB_CACHE_LINE_BYTES);
  clib_bihash_init_8_8 (&mm->sg_verified, "syn guard verified",
			MESHGUARD_BUCKETS (MESHGUARD_SG_MAX_VERIFIED),
			MESHGUARD_MEMORY (MESHGUARD_SG_MAX_VERIFIED));
  clib_bihash_init_8_8 (&mm->sg_peers, "syn guard peers", MESHGUARD_BUCKETS (MESHGUARD_SG_MAX_PEERS),
			MESHGUARD_MEMORY (MESHGUARD_SG_MAX_PEERS));

  /* The cookie key: a fresh secret every start, never shown. Challenges of
   * a previous run just fail their RST check and are made again. */
  {
    u8 *k = (u8 *) mm->cookie_key;
    size_t got = 0;
    while (got < sizeof (mm->cookie_key))
      {
	ssize_t n = getrandom (k + got, sizeof (mm->cookie_key) - got, 0);
	if (n < 0)
	  {
	    if (errno == EINTR)
	      continue;
	    break;
	  }
	got += (size_t) n;
      }
    mm->cookie_key_ready =
      got == sizeof (mm->cookie_key) && (mm->cookie_key[0] | mm->cookie_key[1]) != 0;
    if (!mm->cookie_key_ready)
      clib_warning ("meshguard: SYN Guard cookie key not set: no SYN will be challenged");
  }
  return 0;
}

VLIB_INIT_FUNCTION (meshguard_init);

VLIB_PLUGIN_REGISTER () = {
  .version = VPP_BUILD_VER,
  .description = "mighty_connect Smart Guard",
};

/* ---- counters -------------------------------------------------------------- */

u64
meshguard_counter (meshguard_counter_t c)
{
  meshguard_main_t *mm = &meshguard_main;
  u64 n = 0;
  u32 t;
  vec_foreach_index (t, mm->counters)
    n += mm->counters[t][c];
  return n;
}

/* ---- SYN Guard ------------------------------------------------------------------ */

u64
meshguard_sg_counter (meshguard_sg_counter_t c)
{
  meshguard_main_t *mm = &meshguard_main;
  u64 n = 0;
  u32 t;
  vec_foreach_index (t, mm->sg_counters)
    n += mm->sg_counters[t][c];
  return n;
}

/* meshguard_sg_apply splits the SYN rate over sg_n_share workers. Run with
 * the workers stopped (the API handlers); the rate is written last when
 * the guard is turned on and first when it is turned off, as the workers
 * test it. */
void
meshguard_sg_apply (void)
{
  meshguard_main_t *mm = &meshguard_main;
  u32 n = clib_max (mm->sg_n_share, 1);
  if (!mm->sg_rate || !mm->sg_target)
    {
      mm->sg_cpu_rate = 0;
      return;
    }
  f64 burst = (f64) mm->sg_rate * MESHGUARD_SG_BURST_MS / 1000.0;
  mm->sg_cpu_burst = clib_max (burst / n, 1.0);
  mm->sg_cpu_rate = clib_max ((f64) mm->sg_rate / n, 1.0);
}

/* meshguard_sg_active: whether any worker's guard is engaged; engaged sums
 * the times they engaged it. */
int
meshguard_sg_active (u64 *engaged)
{
  meshguard_main_t *mm = &meshguard_main;
  f64 now = vlib_time_now (mm->vlib_main);
  int active = 0;
  u32 t;
  *engaged = 0;
  vec_foreach_index (t, mm->sg_state)
    {
      if (mm->sg_state[t].until > now)
	active = 1;
      *engaged += mm->sg_state[t].engaged;
    }
  return active;
}

/* ---- blocked sources ----------------------------------------------------------- */

typedef struct
{
  clib_bihash_kv_8_8_t *rows;
  u32 now;
  u32 kept;
} meshguard_sweep_t;

static int
meshguard_collect (clib_bihash_kv_8_8_t *kv, void *arg)
{
  meshguard_sweep_t *s = arg;
  if (s->now == ~0 || (u32) kv->value <= s->now)
    vec_add1 (s->rows, *kv);
  else
    s->kept++;
  return BIHASH_WALK_CONTINUE;
}

/* meshguard_sweep removes the blocks that ended, or all of them when now is
 * ~0, and sets the count right (the workers only add to it). A bihash
 * delete is safe while the workers search and add. */
static void
meshguard_sweep (meshguard_block_t which, u32 now)
{
  meshguard_main_t *mm = &meshguard_main;
  meshguard_sweep_t s = { .now = now };
  u32 i;
  clib_bihash_foreach_key_value_pair_8_8 (&mm->blocked[which], meshguard_collect, &s);
  vec_foreach_index (i, s.rows)
    clib_bihash_add_del_8_8 (&mm->blocked[which], &s.rows[i], 0);
  vec_free (s.rows);
  mm->n_blocked[which] = s.kept;
}

void
meshguard_flush (meshguard_block_t which)
{
  meshguard_sweep (which, ~0);
}

/* meshguard_sweep_table removes the rows whose value is cutoff or less and
 * returns how many are left. */
static u32
meshguard_sweep_table (clib_bihash_8_8_t *h, u32 cutoff)
{
  meshguard_sweep_t s = { .now = cutoff };
  u32 i;
  clib_bihash_foreach_key_value_pair_8_8 (h, meshguard_collect, &s);
  vec_foreach_index (i, s.rows)
    clib_bihash_add_del_8_8 (h, &s.rows[i], 0);
  vec_free (s.rows);
  return s.kept;
}

static uword
meshguard_sweeper (vlib_main_t *vm, vlib_node_runtime_t *rt, vlib_frame_t *f)
{
  meshguard_main_t *mm = &meshguard_main;
  while (1)
    {
      vlib_process_suspend (vm, MESHGUARD_SWEEP_INTERVAL);
      u32 now = (u32) vlib_time_now (vm);
      for (int b = 0; b < MESHGUARD_N_BLOCKS; b++)
	meshguard_sweep (b, now);
      mm->sg_n_verified = meshguard_sweep_table (&mm->sg_verified, now);
      mm->sg_n_peers = meshguard_sweep_table (
	&mm->sg_peers, now > MESHGUARD_SG_PEER_SECS ? now - MESHGUARD_SG_PEER_SECS : 0);
    }
  return 0;
}

VLIB_REGISTER_NODE (meshguard_sweeper_node) = {
  .function = meshguard_sweeper,
  .type = VLIB_NODE_TYPE_PROCESS,
  .name = "meshguard-sweeper",
};

/* ---- interfaces ------------------------------------------------------------- */

int
meshguard_enable_disable (u32 sw_if_index, int enable)
{
  meshguard_main_t *mm = &meshguard_main;
  vnet_main_t *vnm = mm->vnet_main;

  if (pool_is_free_index (vnm->interface_main.sw_interfaces, sw_if_index))
    return VNET_API_ERROR_INVALID_SW_IF_INDEX;

  u32 i = vec_search (mm->sw_if_indexes, sw_if_index);
  if (enable == (i != ~0))
    return 0; /* already so */
  if (enable && vec_len (mm->sw_if_indexes) >= MESHGUARD_MAX_INTERFACES)
    return VNET_API_ERROR_TABLE_TOO_BIG;

  vnet_feature_enable_disable ("ip4-unicast", "meshguard-ip4-count", sw_if_index, enable, 0, 0);
  vnet_feature_enable_disable ("ip4-unicast", "meshguard-ip4-in", sw_if_index, enable, 0, 0);
  vnet_feature_enable_disable ("ip4-output", "meshguard-ip4-out", sw_if_index, enable, 0, 0);
  if (enable)
    vec_add1 (mm->sw_if_indexes, sw_if_index);
  else
    vec_del1 (mm->sw_if_indexes, i);
  return 0;
}

/* A deleted interface takes its features with it, and VPP may give the next
 * interface the same index: forget it, so it is turned on again then. */
static clib_error_t *
meshguard_sw_interface_add_del (vnet_main_t *vnm, u32 sw_if_index, u32 is_add)
{
  meshguard_main_t *mm = &meshguard_main;
  u32 i = vec_search (mm->sw_if_indexes, sw_if_index);
  if (!is_add && i != ~0)
    vec_del1 (mm->sw_if_indexes, i);
  return 0;
}

VNET_SW_INTERFACE_ADD_DEL_FUNCTION (meshguard_sw_interface_add_del);

/* ---- CLI --------------------------------------------------------------------- */

static clib_error_t *
show_meshguard_command_fn (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  meshguard_main_t *mm = &meshguard_main;
  static char *names[MESHGUARD_N_COUNTERS] = {
#define _(sym, str) str,
    foreach_meshguard_counter
#undef _
  };
  u32 *sw_if_index;

  if (vec_len (mm->sw_if_indexes) == 0)
    vlib_cli_output (vm, "interfaces: none");
  vec_foreach (sw_if_index, mm->sw_if_indexes)
    vlib_cli_output (vm, "interface: %U", format_vnet_sw_if_index_name, mm->vnet_main,
		     *sw_if_index);
  vlib_cli_output (vm, "rate limiter: %s  %u pps, burst %u, block %us",
		   mm->rate_enabled ? "on" : "off", mm->rate_pps, mm->burst, mm->block_secs);
  vlib_cli_output (vm, "handshake protection: %s  port %u, %u per second, block %us",
		   mm->wg_enabled ? "on" : "off", mm->wg_port, mm->wg_rate_pps,
		   mm->wg_block_secs);
  vlib_cli_output (vm, "WERP relay port: %u (not counted)", mm->werp_port);
  for (int b = 0; b < MESHGUARD_N_BLOCKS; b++)
    vlib_cli_output (vm, "blocked by %s: %u", meshguard_block_names[b], mm->n_blocked[b]);
  vlib_cli_output (vm, "new blocks so far: %llu", mm->event_seq);
  for (int c = 0; c < MESHGUARD_N_COUNTERS; c++)
    vlib_cli_output (vm, "  %-40s %llu", names[c], meshguard_counter (c));

  static char *sg_names[MESHGUARD_SG_N_COUNTERS] = {
#define _(sym, str) str,
    foreach_meshguard_sg_counter
#undef _
  };
  u64 engaged;
  int active = meshguard_sg_active (&engaged);
  if (mm->sg_cpu_rate > 0)
    vlib_cli_output (vm, "SYN Guard: on  %u SYN/s to %U:%u over %u worker%s, %s, engaged %llu time%s",
		     mm->sg_rate, format_ip4_address, &mm->sg_target, mm->provision_port,
		     mm->sg_n_share, mm->sg_n_share == 1 ? "" : "s", active ? "active" : "idle",
		     engaged, engaged == 1 ? "" : "s");
  else
    vlib_cli_output (vm, "SYN Guard: off");
  vlib_cli_output (vm, "  connected peers %u, verified sources %u%s", mm->sg_n_peers,
		   mm->sg_n_verified, mm->cookie_key_ready ? "" : " (no cookie key)");
  for (int c = 0; c < MESHGUARD_SG_N_COUNTERS; c++)
    vlib_cli_output (vm, "  %-40s %llu", sg_names[c], meshguard_sg_counter (c));
  return 0;
}

VLIB_CLI_COMMAND (show_meshguard_command, static) = {
  .path = "show meshguard",
  .short_help = "show meshguard",
  .function = show_meshguard_command_fn,
};
