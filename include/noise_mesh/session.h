/*
 * noise_mesh - Secure Mesh Link Session Management
 *
 * High-level session API implementing DDD principles with clear
 * separation between domain logic and infrastructure.
 *
 * Copyright (c) 2026
 * SPDX-License-Identifier: MIT
 */

#ifndef NOISE_MESH_SESSION_H
#define NOISE_MESH_SESSION_H

#include "noise_mesh/types.h"
#include "noise_mesh/replay_filter.h"
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct NoiseMeshSession_s NoiseMeshSession;

typedef struct {
  const uint8_t *data;
  size_t len;
} NoiseMeshBuffer;

typedef struct {
  uint8_t *data;
  size_t capacity;
  size_t len;
} NoiseMeshOutputBuffer;

NoiseMeshResult noise_mesh_session_initiator_new(
    NoiseMeshSession **session,
    const NoiseMeshKey *local_static_key,
    const NoiseMeshKey *remote_static_public);

NoiseMeshResult noise_mesh_session_responder_new(
    NoiseMeshSession **session,
    const NoiseMeshKey *local_static_key);

void noise_mesh_session_free(NoiseMeshSession *session);

NoiseMeshResult noise_mesh_session_handshake_write(
    NoiseMeshSession *session,
    NoiseMeshOutputBuffer *output,
    const NoiseMeshBuffer *payload);

NoiseMeshResult noise_mesh_session_handshake_read(
    NoiseMeshSession *session,
    const NoiseMeshBuffer *input,
    NoiseMeshOutputBuffer *payload);

int noise_mesh_session_is_handshake_complete(const NoiseMeshSession *session);

NoiseMeshResult noise_mesh_session_transport_write(
    NoiseMeshSession *session,
    NoiseMeshOutputBuffer *output,
    const NoiseMeshBuffer *plaintext);

NoiseMeshResult noise_mesh_session_transport_read(
    NoiseMeshSession *session,
    const NoiseMeshBuffer *input,
    NoiseMeshOutputBuffer *plaintext);

NoiseMeshResult noise_mesh_session_rekey(NoiseMeshSession *session);

NoiseMeshState noise_mesh_session_get_state(const NoiseMeshSession *session);

const NoiseMeshReplayFilter *noise_mesh_session_get_replay_filter(
    const NoiseMeshSession *session);

void noise_mesh_session_zeroize_sensitive(NoiseMeshSession *session);

int noise_mesh_session_get_next_action(const NoiseMeshSession *session);

#ifdef __cplusplus
}
#endif

#endif
