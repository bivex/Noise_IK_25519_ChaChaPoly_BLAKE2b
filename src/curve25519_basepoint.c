/*
 * noise_mesh - Curve25519 Basepoint Stub
 *
 * Provides curved25519_scalarmult_basepoint using curve25519-donna
 * for noise-c dependency resolution.
 *
 * Copyright (c) 2026
 * SPDX-License-Identifier: MIT
 */

#include <stdint.h>
#include <string.h>

/* Base point for Curve25519 */
static const uint8_t basepoint[32] = {9};

/* External function from curve25519-donna */
extern int curve25519_donna(uint8_t *mypublic,
                            const uint8_t *secret,
                            const uint8_t *basepoint);

void curved25519_scalarmult_basepoint(uint8_t *pk, const uint8_t *e)
{
  curve25519_donna(pk, e, basepoint);
}
