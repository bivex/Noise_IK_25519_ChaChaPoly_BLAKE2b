/*
 * noise_mesh - Secure Mesh Link using Noise Protocol Framework
 *
 * Copyright (c) 2026
 * SPDX-License-Identifier: MIT
 */

#ifndef NOISE_MESH_TYPES_H
#define NOISE_MESH_TYPES_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define NOISE_MESH_PROTOCOL_NAME "Noise_IK_25519_ChaChaPoly_BLAKE2b"
#define NOISE_MESH_KEY_LEN 32
#define NOISE_MESH_MAC_LEN 16
#define NOISE_MESH_MAX_PAYLOAD 65535
#define NOISE_MESH_IPV6_MTU 1280
#define NOISE_MESH_REKEY_MESSAGES (1ULL << 32)
#define NOISE_MESH_REKEY_SECONDS 3600

typedef enum {
  NOISE_MESH_OK = 0,
  NOISE_MESH_ERR_NO_MEMORY = -1,
  NOISE_MESH_ERR_INVALID_PARAM = -2,
  NOISE_MESH_ERR_CRYPTO_FAILED = -3,
  NOISE_MESH_ERR_REPLAY_DETECTED = -4,
  NOISE_MESH_ERR_NOT_READY = -5,
  NOISE_MESH_ERR_STATE_INVALID = -6,
  NOISE_MESH_ERR_BUFFER_TOO_SMALL = -7,
  NOISE_MESH_ERR_REKEY_NEEDED = -8,
} NoiseMeshResult;

typedef enum {
  NOISE_MESH_ROLE_INITIATOR,
  NOISE_MESH_ROLE_RESPONDER,
} NoiseMeshRole;

typedef enum {
  NOISE_MESH_STATE_INIT,
  NOISE_MESH_STATE_HANDSHAKE_IN_PROGRESS,
  NOISE_MESH_STATE_TRANSPORT,
  NOISE_MESH_STATE_CLOSED,
} NoiseMeshState;

typedef struct {
  uint8_t data[NOISE_MESH_KEY_LEN];
} NoiseMeshKey;

typedef struct {
  uint64_t send_nonce;
  uint64_t recv_nonce;
  uint64_t messages_sent;
  uint64_t messages_recv;
  uint64_t rekey_time;
} NoiseMeshRekeyState;

#ifdef __cplusplus
}
#endif

#endif
