/*
 * noise_mesh - Sliding Window Replay Protection Implementation
 *
 * This implementation uses a sliding window algorithm to detect duplicate
 * or replayed packets based on their nonce values. The algorithm maintains
 * a window of recently seen nonces and checks incoming nonces against it.
 *
 * Window Structure:
 *   - highest_nonce: The highest nonce value seen so far
 *   - window: Bit array tracking which nonces in the window are seen
 *
 * The window covers the range [highest_nonce - WINDOW_SIZE + 1, highest_nonce]
 * with WINDOW_BITS = 256 bits (4 x uint64_t).
 *
 * Copyright (c) 2026
 * SPDX-License-Identifier: MIT
 */

#include "noise_mesh/replay_filter.h"
#include <string.h>

void noise_mesh_replay_filter_init(NoiseMeshReplayFilter *filter)
{
  if (filter == NULL) {
    return;
  }
  memset(filter, 0, sizeof(NoiseMeshReplayFilter));
  filter->initialized = 0;
}

NoiseMeshResult noise_mesh_replay_filter_check(
    NoiseMeshReplayFilter *filter,
    uint64_t nonce)
{
  uint64_t index;
  uint64_t bit_pos;
  uint64_t mask;

  if (filter == NULL) {
    return NOISE_MESH_ERR_INVALID_PARAM;
  }

  if (!filter->initialized) {
    filter->highest_nonce = nonce;
    filter->initialized = 1;
    index = 0;
    bit_pos = 0;
    mask = 1ULL << 0;
    filter->window[0] |= mask;
    return NOISE_MESH_OK;
  }

  if (nonce == filter->highest_nonce) {
    return NOISE_MESH_ERR_REPLAY_DETECTED;
  }

  if (nonce > filter->highest_nonce) {
    uint64_t shift = nonce - filter->highest_nonce;

    if (shift >= REPLAY_WINDOW_BITS) {
      memset(filter->window, 0, sizeof(filter->window));
    } else {
      for (size_t i = 0; i < (REPLAY_WINDOW_BITS / 64); i++) {
        filter->window[i] >>= shift;
        if (i + 1 < (REPLAY_WINDOW_BITS / 64) && shift > 0) {
          filter->window[i] |= (filter->window[i + 1] << (64 - shift));
        }
      }
    }

    filter->highest_nonce = nonce;
    index = 0;
  } else {
    uint64_t distance = filter->highest_nonce - nonce;

    if (distance >= REPLAY_WINDOW_BITS) {
      return NOISE_MESH_ERR_REPLAY_DETECTED;
    }

    index = distance;
  }

  bit_pos = index % 64;
  mask = 1ULL << bit_pos;

  if (filter->window[index / 64] & mask) {
    return NOISE_MESH_ERR_REPLAY_DETECTED;
  }

  filter->window[index / 64] |= mask;
  return NOISE_MESH_OK;
}

void noise_mesh_replay_filter_reset(NoiseMeshReplayFilter *filter)
{
  if (filter == NULL) {
    return;
  }
  noise_mesh_replay_filter_init(filter);
}
