/*
 * noise_mesh - Secure Mesh Link using Noise Protocol Framework
 *
 * A lightweight transport layer with mutual authentication for IoT devices
 * using Noise_IK_25519_ChaChaPoly_BLAKE2b pattern.
 *
 * Architecture:
 *   Domain Layer:     Core business logic (session state, rekeying)
 *   Application Layer: Use cases (handshake, transport, fragmentation)
 *   Infrastructure:    Crypto operations (noise-c library)
 *
 * Features:
 *   - 0-RTT handshake via IK pattern with pre-known server key
 *   - Replay protection via sliding window nonce tracking
 *   - Automatic rekeying after 2^32 messages or 1 hour
 *   - Zero-copy optimization for embedded systems
 *   - MTU-aware fragmentation for IPv6 (1280 bytes)
 *   - Perfect Forward Secrecy via ephemeral key exchange
 *
 * Copyright (c) 2026
 * SPDX-License-Identifier: MIT
 */

#ifndef NOISE_MESH_H
#define NOISE_MESH_H

#include <noise/protocol.h>
#include "noise_mesh/types.h"
#include "noise_mesh/session.h"
#include "noise_mesh/replay_filter.h"
#include "noise_mesh/fragmentation.h"

#endif
