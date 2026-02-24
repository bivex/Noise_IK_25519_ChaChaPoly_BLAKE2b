/*
 * noise_mesh - Sliding Window Replay Protection
 *
 * Implements anti-replay protection using a sliding window algorithm
 * to detect duplicate or out-of-order packets with nonces.
 *
 * Copyright (c) 2026
 * SPDX-License-Identifier: MIT
 */

#ifndef NOISE_MESH_REPLAY_FILTER_H
#define NOISE_MESH_REPLAY_FILTER_H

#include "noise_mesh/types.h"

#ifdef __cplusplus
extern "C" {
#endif

#define REPLAY_WINDOW_BITS 256

typedef struct {
  uint64_t highest_nonce;
  uint64_t window[REPLAY_WINDOW_BITS / 64];
  int initialized;
} NoiseMeshReplayFilter;

void noise_mesh_replay_filter_init(NoiseMeshReplayFilter *filter);

NoiseMeshResult noise_mesh_replay_filter_check(
    NoiseMeshReplayFilter *filter,
    uint64_t nonce);

void noise_mesh_replay_filter_reset(NoiseMeshReplayFilter *filter);

#ifdef __cplusplus
}
#endif

#endif
