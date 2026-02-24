/*
 * noise_mesh - Noise-C Stubs for Unused Algorithms
 *
 * Provides stub implementations for algorithms not needed by
 * Noise_IK_25519_ChaChaPoly_BLAKE2b pattern.
 *
 * Copyright (c) 2026
 * SPDX-License-Identifier: MIT
 */

#include <noise/protocol.h>

/* Stub for AES-GCM cipher (not needed for ChaChaPoly) */
void *noise_aesgcm_new_ref(void)
{
  return NULL;
}

/* Stub for Curve448 DH (not needed for Curve25519) */
void *noise_curve448_new(void)
{
  return NULL;
}

/* Stub for NewHope DH (post-quantum, not needed) */
void *noise_newhope_new(void)
{
  return NULL;
}
