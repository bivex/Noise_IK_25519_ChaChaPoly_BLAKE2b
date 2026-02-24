/*
 * noise_mesh - Message Fragmentation for MTU Handling
 *
 * Fragments large messages into smaller chunks compatible with
 * IPv6 MTU (1280 bytes) for IoT mesh networks.
 *
 * Copyright (c) 2026
 * SPDX-License-Identifier: MIT
 */

#ifndef NOISE_MESH_FRAGMENTATION_H
#define NOISE_MESH_FRAGMENTATION_H

#include "noise_mesh/types.h"
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define NOISE_MESH_FRAGMENT_HEADER_SIZE 6
#define NOISE_MESH_MAX_FRAG_DATA \
  (NOISE_MESH_IPV6_MTU - NOISE_MESH_FRAGMENT_HEADER_SIZE)

typedef struct {
  uint32_t message_id;
  uint16_t fragment_index;
  uint16_t fragment_count;
  uint16_t data_len;
  uint8_t data[NOISE_MESH_MAX_FRAG_DATA];
} NoiseMeshFragment;

typedef struct {
  uint32_t message_id;
  uint16_t fragment_count;
  uint16_t fragments_received;
  uint8_t *received_bitmap;
  uint8_t *reassembly_buffer;
  size_t total_size;
} NoiseMeshReassemblyContext;

typedef struct {
  NoiseMeshFragment *fragments;
  size_t fragment_count;
  size_t fragment_capacity;
} NoiseMeshFragmentList;

NoiseMeshResult noise_mesh_fragment_message(
    const uint8_t *message,
    size_t message_len,
    uint32_t message_id,
    NoiseMeshFragmentList *fragments);

void noise_mesh_fragment_list_free(NoiseMeshFragmentList *fragments);

NoiseMeshResult noise_mesh_reassembly_init(
    NoiseMeshReassemblyContext *ctx,
    uint32_t message_id,
    uint16_t fragment_count,
    size_t total_size);

NoiseMeshResult noise_mesh_reassembly_add_fragment(
    NoiseMeshReassemblyContext *ctx,
    const NoiseMeshFragment *fragment);

int noise_mesh_reassembly_is_complete(
    const NoiseMeshReassemblyContext *ctx);

NoiseMeshResult noise_mesh_reassembly_get_message(
    NoiseMeshReassemblyContext *ctx,
    uint8_t **message,
    size_t *message_len);

void noise_mesh_reassembly_free(NoiseMeshReassemblyContext *ctx);

#ifdef __cplusplus
}
#endif

#endif
