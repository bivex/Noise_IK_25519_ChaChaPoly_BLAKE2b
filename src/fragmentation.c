/*
 * noise_mesh - Message Fragmentation Implementation
 *
 * Implements fragmentation and reassembly of large messages to fit within
 * IPv6 MTU (1280 bytes). Uses zero-copy principles where possible.
 *
 * Fragment Format:
 *   [4 bytes: message_id][2 bytes: fragment_index][2 bytes: fragment_count]
 *   [2 bytes: data_len][N bytes: data]
 *
 * Copyright (c) 2026
 * SPDX-License-Identifier: MIT
 */

#include "noise_mesh/fragmentation.h"
#include <stdlib.h>
#include <string.h>

NoiseMeshResult noise_mesh_fragment_message(
    const uint8_t *message,
    size_t message_len,
    uint32_t message_id,
    NoiseMeshFragmentList *fragments)
{
  size_t num_fragments;
  size_t remaining;
  size_t offset;
  size_t chunk_size;
  NoiseMeshFragment *frag_array;

  if (message == NULL || fragments == NULL) {
    return NOISE_MESH_ERR_INVALID_PARAM;
  }

  if (message_len == 0) {
    return NOISE_MESH_ERR_INVALID_PARAM;
  }

  num_fragments = (message_len + NOISE_MESH_MAX_FRAG_DATA - 1) /
                  NOISE_MESH_MAX_FRAG_DATA;

  if (fragments->fragment_capacity < num_fragments) {
    frag_array = (NoiseMeshFragment *)realloc(
        fragments->fragments,
        num_fragments * sizeof(NoiseMeshFragment));
    if (frag_array == NULL) {
      return NOISE_MESH_ERR_NO_MEMORY;
    }
    fragments->fragments = frag_array;
    fragments->fragment_capacity = num_fragments;
  }

  fragments->fragment_count = num_fragments;

  remaining = message_len;
  offset = 0;

  for (size_t i = 0; i < num_fragments; i++) {
    fragments->fragments[i].message_id = message_id;
    fragments->fragments[i].fragment_index = (uint16_t)i;
    fragments->fragments[i].fragment_count = (uint16_t)num_fragments;

    chunk_size = (remaining < NOISE_MESH_MAX_FRAG_DATA) ?
                 remaining : NOISE_MESH_MAX_FRAG_DATA;

    fragments->fragments[i].data_len = (uint16_t)chunk_size;
    memcpy(fragments->fragments[i].data, message + offset, chunk_size);

    remaining -= chunk_size;
    offset += chunk_size;
  }

  return NOISE_MESH_OK;
}

void noise_mesh_fragment_list_free(NoiseMeshFragmentList *fragments)
{
  if (fragments == NULL) {
    return;
  }

  if (fragments->fragments != NULL) {
    free(fragments->fragments);
    fragments->fragments = NULL;
  }

  fragments->fragment_count = 0;
  fragments->fragment_capacity = 0;
}

static size_t bitmap_size(uint16_t fragment_count)
{
  return (fragment_count + 7) / 8;
}

NoiseMeshResult noise_mesh_reassembly_init(
    NoiseMeshReassemblyContext *ctx,
    uint32_t message_id,
    uint16_t fragment_count,
    size_t total_size)
{
  size_t bitmap_bytes;

  if (ctx == NULL || fragment_count == 0) {
    return NOISE_MESH_ERR_INVALID_PARAM;
  }

  ctx->message_id = message_id;
  ctx->fragment_count = fragment_count;
  ctx->fragments_received = 0;
  ctx->total_size = total_size;

  bitmap_bytes = bitmap_size(fragment_count);

  ctx->received_bitmap = (uint8_t *)calloc(1, bitmap_bytes);
  if (ctx->received_bitmap == NULL) {
    return NOISE_MESH_ERR_NO_MEMORY;
  }

  ctx->reassembly_buffer = (uint8_t *)malloc(total_size);
  if (ctx->reassembly_buffer == NULL) {
    free(ctx->received_bitmap);
    ctx->received_bitmap = NULL;
    return NOISE_MESH_ERR_NO_MEMORY;
  }

  return NOISE_MESH_OK;
}

NoiseMeshResult noise_mesh_reassembly_add_fragment(
    NoiseMeshReassemblyContext *ctx,
    const NoiseMeshFragment *fragment)
{
  size_t offset;
  size_t bitmap_index;
  uint8_t bitmap_mask;

  if (ctx == NULL || fragment == NULL) {
    return NOISE_MESH_ERR_INVALID_PARAM;
  }

  if (fragment->message_id != ctx->message_id) {
    return NOISE_MESH_ERR_INVALID_PARAM;
  }

  if (fragment->fragment_index >= ctx->fragment_count) {
    return NOISE_MESH_ERR_INVALID_PARAM;
  }

  bitmap_index = fragment->fragment_index / 8;
  bitmap_mask = 1 << (fragment->fragment_index % 8);

  if (ctx->received_bitmap[bitmap_index] & bitmap_mask) {
    return NOISE_MESH_OK;
  }

  offset = fragment->fragment_index * NOISE_MESH_MAX_FRAG_DATA;
  memcpy(ctx->reassembly_buffer + offset,
         fragment->data,
         fragment->data_len);

  ctx->received_bitmap[bitmap_index] |= bitmap_mask;
  ctx->fragments_received++;

  return NOISE_MESH_OK;
}

int noise_mesh_reassembly_is_complete(
    const NoiseMeshReassemblyContext *ctx)
{
  if (ctx == NULL) {
    return 0;
  }
  return (ctx->fragments_received == ctx->fragment_count);
}

NoiseMeshResult noise_mesh_reassembly_get_message(
    NoiseMeshReassemblyContext *ctx,
    uint8_t **message,
    size_t *message_len)
{
  if (ctx == NULL || message == NULL || message_len == NULL) {
    return NOISE_MESH_ERR_INVALID_PARAM;
  }

  if (!noise_mesh_reassembly_is_complete(ctx)) {
    return NOISE_MESH_ERR_NOT_READY;
  }

  *message = ctx->reassembly_buffer;
  *message_len = ctx->total_size;

  ctx->reassembly_buffer = NULL;
  return NOISE_MESH_OK;
}

void noise_mesh_reassembly_free(NoiseMeshReassemblyContext *ctx)
{
  if (ctx == NULL) {
    return;
  }

  if (ctx->received_bitmap != NULL) {
    free(ctx->received_bitmap);
    ctx->received_bitmap = NULL;
  }

  if (ctx->reassembly_buffer != NULL) {
    free(ctx->reassembly_buffer);
    ctx->reassembly_buffer = NULL;
  }

  ctx->message_id = 0;
  ctx->fragment_count = 0;
  ctx->fragments_received = 0;
  ctx->total_size = 0;
}
