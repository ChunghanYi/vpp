# SPDX-License-Identifier: Apache-2.0
# mighty_connect ZTNA engine for VPP mode: the counterpart of tc_ztna
# (ebpf/tc_ztna) — see ztna.h. Driven by virtserver through ztna.api.

add_vpp_plugin(ztna
  SOURCES
  ztna.c
  ztna_api.c
  node.c

  API_FILES
  ztna.api

  INSTALL_HEADERS
  ztna.h
)
