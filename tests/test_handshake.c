/*
 * noise_mesh - Handshake Test
 *
 * Unit tests for the Noise IK handshake implementation.
 *
 * Copyright (c) 2026
 * SPDX-License-Identifier: MIT
 */

#include <noise/protocol.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_MESSAGE_LEN 65535

static uint8_t client_message[MAX_MESSAGE_LEN];
static uint8_t server_message[MAX_MESSAGE_LEN];

int test_handshake_ik_pattern(void)
{
  NoiseHandshakeState *initiator = NULL;
  NoiseHandshakeState *responder = NULL;
  NoiseCipherState *initiator_send = NULL;
  NoiseCipherState *initiator_recv = NULL;
  NoiseCipherState *responder_send = NULL;
  NoiseCipherState *responder_recv = NULL;
  NoiseBuffer mbuf;
  uint8_t client_key[32] = {
    0x89, 0x3e, 0x28, 0xb9, 0xdc, 0x6c, 0xa8, 0xd6,
    0x11, 0xab, 0x66, 0x47, 0x54, 0xb8, 0xce, 0xb7,
    0xba, 0xc5, 0x11, 0x73, 0x49, 0xa4, 0x43, 0x9a,
    0x6b, 0x05, 0x69, 0xda, 0x97, 0x7c, 0x46, 0x4a
  };
  uint8_t server_key[32] = {
    0xbb, 0xdb, 0x4c, 0xdb, 0xd3, 0x09, 0xf1, 0xa1,
    0xf2, 0xe1, 0x45, 0x69, 0x67, 0xfe, 0x28, 0x8c,
    0xad, 0xd6, 0xf7, 0x12, 0xd6, 0x5d, 0xc7, 0xb7,
    0x79, 0x3d, 0x5e, 0x63, 0xda, 0x6b, 0x37, 0x5b
  };
  uint8_t client_pub[32];
  uint8_t server_pub[32];
  int err;
  int action;

  err = noise_init();
  if (err != NOISE_ERROR_NONE) {
    fprintf(stderr, "Failed to initialize Noise library\n");
    return 0;
  }

  err = noise_handshakestate_new_by_name(
      &initiator, "Noise_IK_25519_ChaChaPoly_BLAKE2b", NOISE_ROLE_INITIATOR);
  if (err != NOISE_ERROR_NONE) {
    fprintf(stderr, "Failed to create initiator handshake\n");
    return 0;
  }

  err = noise_handshakestate_new_by_name(
      &responder, "Noise_IK_25519_ChaChaPoly_BLAKE2b", NOISE_ROLE_RESPONDER);
  if (err != NOISE_ERROR_NONE) {
    fprintf(stderr, "Failed to create responder handshake\n");
    noise_handshakestate_free(initiator);
    return 0;
  }

  NoiseDHState *dh;

  dh = noise_handshakestate_get_local_keypair_dh(initiator);
  noise_dhstate_set_keypair_private(dh, client_key, 32);
  dh = noise_handshakestate_get_local_keypair_dh(initiator);
  noise_dhstate_get_public_key(dh, client_pub, 32);

  dh = noise_handshakestate_get_local_keypair_dh(responder);
  noise_dhstate_set_keypair_private(dh, server_key, 32);
  dh = noise_handshakestate_get_local_keypair_dh(responder);
  noise_dhstate_get_public_key(dh, server_pub, 32);

  dh = noise_handshakestate_get_remote_public_key_dh(initiator);
  noise_dhstate_set_public_key(dh, server_pub, 32);

  dh = noise_handshakestate_get_remote_public_key_dh(responder);
  noise_dhstate_set_public_key(dh, client_pub, 32);

  err = noise_handshakestate_start(initiator);
  if (err != NOISE_ERROR_NONE) {
    fprintf(stderr, "Failed to start initiator handshake\n");
    goto cleanup;
  }

  err = noise_handshakestate_start(responder);
  if (err != NOISE_ERROR_NONE) {
    fprintf(stderr, "Failed to start responder handshake\n");
    goto cleanup;
  }

  action = noise_handshakestate_get_action(initiator);
  if (action != NOISE_ACTION_WRITE_MESSAGE) {
    fprintf(stderr, "Initiator expected to write first\n");
    goto cleanup;
  }

  noise_buffer_set_output(mbuf, client_message, sizeof(client_message));
  err = noise_handshakestate_write_message(initiator, &mbuf, NULL);
  if (err != NOISE_ERROR_NONE) {
    fprintf(stderr, "Initiator failed to write message\n");
    goto cleanup;
  }

  size_t client_msg_len = mbuf.size;

  noise_buffer_set_input(mbuf, client_message, client_msg_len);
  err = noise_handshakestate_read_message(responder, &mbuf, NULL);
  if (err != NOISE_ERROR_NONE) {
    fprintf(stderr, "Responder failed to read message\n");
    goto cleanup;
  }

  action = noise_handshakestate_get_action(responder);
  if (action != NOISE_ACTION_WRITE_MESSAGE) {
    fprintf(stderr, "Responder expected to write response\n");
    goto cleanup;
  }

  noise_buffer_set_output(mbuf, server_message, sizeof(server_message));
  err = noise_handshakestate_write_message(responder, &mbuf, NULL);
  if (err != NOISE_ERROR_NONE) {
    fprintf(stderr, "Responder failed to write message\n");
    goto cleanup;
  }

  size_t server_msg_len = mbuf.size;

  action = noise_handshakestate_get_action(responder);
  if (action != NOISE_ACTION_SPLIT) {
    fprintf(stderr, "Responder should be ready to split\n");
    goto cleanup;
  }

  noise_buffer_set_input(mbuf, server_message, server_msg_len);
  err = noise_handshakestate_read_message(initiator, &mbuf, NULL);
  if (err != NOISE_ERROR_NONE) {
    fprintf(stderr, "Initiator failed to read message\n");
    goto cleanup;
  }

  action = noise_handshakestate_get_action(initiator);
  if (action != NOISE_ACTION_SPLIT) {
    fprintf(stderr, "Initiator should be ready to split\n");
    goto cleanup;
  }

  err = noise_handshakestate_split(initiator, &initiator_send, &initiator_recv);
  if (err != NOISE_ERROR_NONE) {
    fprintf(stderr, "Failed to split initiator\n");
    goto cleanup;
  }

  err = noise_handshakestate_split(responder, &responder_send, &responder_recv);
  if (err != NOISE_ERROR_NONE) {
    fprintf(stderr, "Failed to split responder\n");
    goto cleanup;
  }

  uint8_t test_plaintext[] = "Hello, Secure Mesh!";
  uint8_t encrypted[256];
  uint8_t decrypted[256];

  noise_buffer_set_inout(mbuf, encrypted, sizeof(test_plaintext), sizeof(encrypted));
  memcpy(mbuf.data, test_plaintext, sizeof(test_plaintext));
  err = noise_cipherstate_encrypt(initiator_send, &mbuf);
  if (err != NOISE_ERROR_NONE) {
    fprintf(stderr, "Failed to encrypt\n");
    goto cleanup;
  }

  size_t encrypted_len = mbuf.size;

  noise_buffer_set_inout(mbuf, encrypted, encrypted_len, sizeof(encrypted));
  err = noise_cipherstate_decrypt(responder_recv, &mbuf);
  if (err != NOISE_ERROR_NONE) {
    fprintf(stderr, "Failed to decrypt\n");
    goto cleanup;
  }

  if (mbuf.size != sizeof(test_plaintext) ||
      memcmp(mbuf.data, test_plaintext, sizeof(test_plaintext)) != 0) {
    fprintf(stderr, "Decrypted data doesn't match original\n");
    goto cleanup;
  }

  printf("Test passed: Noise_IK_25519_ChaChaPoly_BLAKE2b handshake\n");

cleanup:
  noise_handshakestate_free(initiator);
  noise_handshakestate_free(responder);
  noise_cipherstate_free(initiator_send);
  noise_cipherstate_free(initiator_recv);
  noise_cipherstate_free(responder_send);
  noise_cipherstate_free(responder_recv);

  return 1;
}

int main(void)
{
  int passed = 0;
  int total = 0;

  total++;
  if (test_handshake_ik_pattern()) {
    passed++;
  }

  printf("\nTest summary: %d/%d passed\n", passed, total);
  return (passed == total) ? 0 : 1;
}
