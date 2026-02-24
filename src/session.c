/*
 * noise_mesh - Session Management Implementation
 *
 * This file implements the core session logic following DDD principles:
 *   - Domain: Session state, rekeying logic, invariants
 *   - Application: Handshake orchestration, transport operations
 *   - Infrastructure: Delegates to noise-c for crypto operations
 *
 * State Machine:
 *   INIT -> HANDSHAKE_IN_PROGRESS -> TRANSPORT -> CLOSED
 *
 * Copyright (c) 2026
 * SPDX-License-Identifier: MIT
 */

#include "noise_mesh/session.h"
#include <noise/protocol.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

struct NoiseMeshSession_s {
  NoiseHandshakeState *handshake;
  NoiseCipherState *send_cipher;
  NoiseCipherState *recv_cipher;
  NoiseMeshReplayFilter replay_filter;
  NoiseMeshRekeyState rekey;
  NoiseMeshRole role;
  NoiseMeshState state;
  int action;
  uint64_t send_nonce;
  uint64_t recv_nonce;
};

static void secure_zero(void *ptr, size_t len)
{
  volatile uint8_t *p = (volatile uint8_t *)ptr;
  while (len--) {
    *p++ = 0;
  }
}

NoiseMeshResult noise_mesh_session_initiator_new(
    NoiseMeshSession **session,
    const NoiseMeshKey *local_static_key,
    const NoiseMeshKey *remote_static_public)
{
  NoiseMeshSession *s;
  NoiseDHState *dh;
  int err;

  if (session == NULL || local_static_key == NULL ||
      remote_static_public == NULL) {
    return NOISE_MESH_ERR_INVALID_PARAM;
  }

  s = (NoiseMeshSession *)calloc(1, sizeof(NoiseMeshSession));
  if (s == NULL) {
    return NOISE_MESH_ERR_NO_MEMORY;
  }

  err = noise_handshakestate_new_by_name(
      &s->handshake,
      NOISE_MESH_PROTOCOL_NAME,
      NOISE_ROLE_INITIATOR);
  if (err != NOISE_ERROR_NONE) {
    free(s);
    return NOISE_MESH_ERR_CRYPTO_FAILED;
  }

  dh = noise_handshakestate_get_local_keypair_dh(s->handshake);
  if (dh != NULL) {
    err = noise_dhstate_set_keypair_private(
        dh, local_static_key->data, NOISE_MESH_KEY_LEN);
    if (err != NOISE_ERROR_NONE) {
      noise_handshakestate_free(s->handshake);
      free(s);
      return NOISE_MESH_ERR_CRYPTO_FAILED;
    }
  }

  dh = noise_handshakestate_get_remote_public_key_dh(s->handshake);
  if (dh != NULL) {
    err = noise_dhstate_set_public_key(
        dh, remote_static_public->data, NOISE_MESH_KEY_LEN);
    if (err != NOISE_ERROR_NONE) {
      noise_handshakestate_free(s->handshake);
      free(s);
      return NOISE_MESH_ERR_CRYPTO_FAILED;
    }
  }

  s->role = NOISE_MESH_ROLE_INITIATOR;
  s->state = NOISE_MESH_STATE_INIT;
  noise_mesh_replay_filter_init(&s->replay_filter);
  s->rekey.rekey_time = (uint64_t)time(NULL) + NOISE_MESH_REKEY_SECONDS;
  s->send_nonce = 0;
  s->recv_nonce = 0;

  *session = s;
  return NOISE_MESH_OK;
}

NoiseMeshResult noise_mesh_session_responder_new(
    NoiseMeshSession **session,
    const NoiseMeshKey *local_static_key)
{
  NoiseMeshSession *s;
  NoiseDHState *dh;
  int err;

  if (session == NULL || local_static_key == NULL) {
    return NOISE_MESH_ERR_INVALID_PARAM;
  }

  s = (NoiseMeshSession *)calloc(1, sizeof(NoiseMeshSession));
  if (s == NULL) {
    return NOISE_MESH_ERR_NO_MEMORY;
  }

  err = noise_handshakestate_new_by_name(
      &s->handshake,
      NOISE_MESH_PROTOCOL_NAME,
      NOISE_ROLE_RESPONDER);
  if (err != NOISE_ERROR_NONE) {
    free(s);
    return NOISE_MESH_ERR_CRYPTO_FAILED;
  }

  dh = noise_handshakestate_get_local_keypair_dh(s->handshake);
  if (dh != NULL) {
    err = noise_dhstate_set_keypair_private(
        dh, local_static_key->data, NOISE_MESH_KEY_LEN);
    if (err != NOISE_ERROR_NONE) {
      noise_handshakestate_free(s->handshake);
      free(s);
      return NOISE_MESH_ERR_CRYPTO_FAILED;
    }
  }

  s->role = NOISE_MESH_ROLE_RESPONDER;
  s->state = NOISE_MESH_STATE_INIT;
  noise_mesh_replay_filter_init(&s->replay_filter);
  s->rekey.rekey_time = (uint64_t)time(NULL) + NOISE_MESH_REKEY_SECONDS;
  s->send_nonce = 0;
  s->recv_nonce = 0;

  *session = s;
  return NOISE_MESH_OK;
}

void noise_mesh_session_free(NoiseMeshSession *session)
{
  if (session == NULL) {
    return;
  }

  noise_mesh_session_zeroize_sensitive(session);

  if (session->handshake != NULL) {
    noise_handshakestate_free(session->handshake);
  }
  if (session->send_cipher != NULL) {
    noise_cipherstate_free(session->send_cipher);
  }
  if (session->recv_cipher != NULL) {
    noise_cipherstate_free(session->recv_cipher);
  }

  secure_zero(session, sizeof(NoiseMeshSession));
  free(session);
}

void noise_mesh_session_zeroize_sensitive(NoiseMeshSession *session)
{
  if (session == NULL) {
    return;
  }

  secure_zero(&session->rekey, sizeof(NoiseMeshRekeyState));
  secure_zero(&session->replay_filter, sizeof(NoiseMeshReplayFilter));
}

NoiseMeshResult noise_mesh_session_handshake_write(
    NoiseMeshSession *session,
    NoiseMeshOutputBuffer *output,
    const NoiseMeshBuffer *payload)
{
  NoiseBuffer mbuf;
  int err;

  if (session == NULL || output == NULL) {
    return NOISE_MESH_ERR_INVALID_PARAM;
  }

  if (session->state == NOISE_MESH_STATE_CLOSED) {
    return NOISE_MESH_ERR_STATE_INVALID;
  }

  if (session->state == NOISE_MESH_STATE_INIT) {
    err = noise_handshakestate_start(session->handshake);
    if (err != NOISE_ERROR_NONE) {
      return NOISE_MESH_ERR_CRYPTO_FAILED;
    }
    session->state = NOISE_MESH_STATE_HANDSHAKE_IN_PROGRESS;
  }

  session->action = noise_handshakestate_get_action(session->handshake);
  if (session->action != NOISE_ACTION_WRITE_MESSAGE) {
    return NOISE_MESH_ERR_NOT_READY;
  }

  noise_buffer_set_output(mbuf, output->data, output->capacity);

  if (payload != NULL && payload->len > 0) {
    NoiseBuffer pbuf;
    noise_buffer_set_input(pbuf, payload->data, payload->len);
    err = noise_handshakestate_write_message(session->handshake, &mbuf, &pbuf);
  } else {
    err = noise_handshakestate_write_message(session->handshake, &mbuf, NULL);
  }

  if (err != NOISE_ERROR_NONE) {
    return NOISE_MESH_ERR_CRYPTO_FAILED;
  }

  output->len = mbuf.size;

  session->action = noise_handshakestate_get_action(session->handshake);
  if (session->action == NOISE_ACTION_SPLIT) {
    return NOISE_MESH_OK;
  }

  return NOISE_MESH_OK;
}

NoiseMeshResult noise_mesh_session_handshake_read(
    NoiseMeshSession *session,
    const NoiseMeshBuffer *input,
    NoiseMeshOutputBuffer *payload)
{
  NoiseBuffer mbuf;
  NoiseBuffer pbuf;
  int err;

  if (session == NULL || input == NULL) {
    return NOISE_MESH_ERR_INVALID_PARAM;
  }

  if (session->state == NOISE_MESH_STATE_CLOSED) {
    return NOISE_MESH_ERR_STATE_INVALID;
  }

  if (session->state == NOISE_MESH_STATE_INIT) {
    err = noise_handshakestate_start(session->handshake);
    if (err != NOISE_ERROR_NONE) {
      fprintf(stderr, "Failed to start handshake: %d\n", err);
      return NOISE_MESH_ERR_CRYPTO_FAILED;
    }
    session->state = NOISE_MESH_STATE_HANDSHAKE_IN_PROGRESS;
  }

  session->action = noise_handshakestate_get_action(session->handshake);
  if (session->action != NOISE_ACTION_READ_MESSAGE) {
    fprintf(stderr, "Expected read action but got: %d\n", session->action);
    return NOISE_MESH_ERR_NOT_READY;
  }

  noise_buffer_set_input(mbuf, input->data, input->len);

  if (payload != NULL && payload->capacity > 0) {
    noise_buffer_set_output(pbuf, payload->data, payload->capacity);
    err = noise_handshakestate_read_message(session->handshake, &mbuf, &pbuf);
    if (err == NOISE_ERROR_NONE) {
      payload->len = pbuf.size;
    }
  } else {
    err = noise_handshakestate_read_message(session->handshake, &mbuf, NULL);
  }

  if (err != NOISE_ERROR_NONE) {
    fprintf(stderr, "Handshake read_message failed with noise error: %d\n", err);
    if (err == NOISE_ERROR_MAC_FAILURE) {
      session->state = NOISE_MESH_STATE_CLOSED;
    }
    return NOISE_MESH_ERR_CRYPTO_FAILED;
  }

  session->action = noise_handshakestate_get_action(session->handshake);
  if (session->action == NOISE_ACTION_SPLIT) {
    return NOISE_MESH_OK;
  }

  return NOISE_MESH_OK;
}

int noise_mesh_session_is_handshake_complete(const NoiseMeshSession *session)
{
  if (session == NULL) {
    return 0;
  }
  return (session->action == NOISE_ACTION_SPLIT ||
          session->state == NOISE_MESH_STATE_TRANSPORT);
}

static NoiseMeshResult complete_handshake(NoiseMeshSession *session)
{
  int err;

  if (session->handshake == NULL) {
    return NOISE_MESH_ERR_STATE_INVALID;
  }

  err = noise_handshakestate_split(
      session->handshake,
      &session->send_cipher,
      &session->recv_cipher);

  noise_handshakestate_free(session->handshake);
  session->handshake = NULL;

  if (err != NOISE_ERROR_NONE) {
    session->state = NOISE_MESH_STATE_CLOSED;
    return NOISE_MESH_ERR_CRYPTO_FAILED;
  }

  session->state = NOISE_MESH_STATE_TRANSPORT;
  session->action = NOISE_ACTION_NONE;
  return NOISE_MESH_OK;
}

NoiseMeshResult noise_mesh_session_transport_write(
    NoiseMeshSession *session,
    NoiseMeshOutputBuffer *output,
    const NoiseMeshBuffer *plaintext)
{
  NoiseBuffer mbuf;
  int err;

  if (session == NULL || output == NULL || plaintext == NULL) {
    return NOISE_MESH_ERR_INVALID_PARAM;
  }

  if (session->action == NOISE_ACTION_SPLIT) {
    err = complete_handshake(session);
    if (err != NOISE_MESH_OK) {
      return err;
    }
  }

  if (session->state != NOISE_MESH_STATE_TRANSPORT) {
    return NOISE_MESH_ERR_NOT_READY;
  }

  if (session->rekey.messages_sent >= NOISE_MESH_REKEY_MESSAGES) {
    return NOISE_MESH_ERR_REKEY_NEEDED;
  }

  noise_buffer_set_inout(
      mbuf,
      output->data,
      plaintext->len,
      output->capacity);
  memcpy(mbuf.data, plaintext->data, plaintext->len);

  err = noise_cipherstate_encrypt(session->send_cipher, &mbuf);
  if (err != NOISE_ERROR_NONE) {
    return NOISE_MESH_ERR_CRYPTO_FAILED;
  }

  output->len = mbuf.size;
  session->rekey.messages_sent++;
  session->send_nonce++;

  return NOISE_MESH_OK;
}

NoiseMeshResult noise_mesh_session_transport_read(
    NoiseMeshSession *session,
    const NoiseMeshBuffer *input,
    NoiseMeshOutputBuffer *plaintext)
{
  NoiseBuffer mbuf;
  int err;
  NoiseMeshResult replay_result;

  if (session == NULL || input == NULL || plaintext == NULL) {
    return NOISE_MESH_ERR_INVALID_PARAM;
  }

  if (session->action == NOISE_ACTION_SPLIT) {
    err = complete_handshake(session);
    if (err != NOISE_MESH_OK) {
      return err;
    }
  }

  if (session->state != NOISE_MESH_STATE_TRANSPORT) {
    return NOISE_MESH_ERR_NOT_READY;
  }

  replay_result = noise_mesh_replay_filter_check(&session->replay_filter,
                                                  session->recv_nonce);
  if (replay_result != NOISE_MESH_OK) {
    return replay_result;
  }

  noise_buffer_set_inout(
      mbuf,
      (uint8_t *)input->data,
      input->len,
      plaintext->capacity);

  err = noise_cipherstate_decrypt(session->recv_cipher, &mbuf);
  if (err != NOISE_ERROR_NONE) {
    if (err == NOISE_ERROR_MAC_FAILURE) {
      return NOISE_MESH_ERR_CRYPTO_FAILED;
    }
    return NOISE_MESH_ERR_CRYPTO_FAILED;
  }

  plaintext->len = mbuf.size;
  session->rekey.messages_recv++;
  session->recv_nonce++;

  return NOISE_MESH_OK;
}

NoiseMeshResult noise_mesh_session_rekey(NoiseMeshSession *session)
{
  if (session == NULL) {
    return NOISE_MESH_ERR_INVALID_PARAM;
  }

  if (session->state != NOISE_MESH_STATE_TRANSPORT) {
    return NOISE_MESH_ERR_STATE_INVALID;
  }

  secure_zero(&session->rekey, sizeof(NoiseMeshRekeyState));
  session->rekey.rekey_time = (uint64_t)time(NULL) + NOISE_MESH_REKEY_SECONDS;

  if (session->send_cipher != NULL) {
    noise_cipherstate_set_nonce(session->send_cipher, 0);
  }
  if (session->recv_cipher != NULL) {
    noise_cipherstate_set_nonce(session->recv_cipher, 0);
  }

  session->send_nonce = 0;
  session->recv_nonce = 0;

  noise_mesh_replay_filter_reset(&session->replay_filter);

  return NOISE_MESH_OK;
}

NoiseMeshState noise_mesh_session_get_state(const NoiseMeshSession *session)
{
  if (session == NULL) {
    return NOISE_MESH_STATE_CLOSED;
  }
  return session->state;
}

const NoiseMeshReplayFilter *noise_mesh_session_get_replay_filter(
    const NoiseMeshSession *session)
{
  if (session == NULL) {
    return NULL;
  }
  return &session->replay_filter;
}

int noise_mesh_session_get_next_action(const NoiseMeshSession *session)
{
  if (session == NULL) {
    return NOISE_ACTION_FAILED;
  }

  if (session->handshake != NULL) {
    return noise_handshakestate_get_action(session->handshake);
  }

  return NOISE_ACTION_NONE;
}
