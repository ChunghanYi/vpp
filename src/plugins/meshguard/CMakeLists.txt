# SPDX-License-Identifier: Apache-2.0

add_vpp_plugin(meshguard
  SOURCES
  meshguard.c
  meshguard_api.c
  node.c

  API_FILES
  meshguard.api

  INSTALL_HEADERS
  meshguard.h
)
