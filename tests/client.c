/*
 * noise_mesh - Mesh Network Client Example
 *
 * Demonstrates client-side usage of the Noise Mesh library.
 * This client initiates a connection to a server using the IK pattern.
 *
 * Copyright (c) 2026
 * SPDX-License-Identifier: MIT
 */

#include <noise_mesh.h>
#include "test_keys.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

static const char *default_host = "127.0.0.1";
static int default_port = 7000;

static int connect_to_server(const char *host, int port)
{
  int fd;
  struct sockaddr_in addr;

  fd = socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) {
    perror("socket");
    return -1;
  }

  memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_port = htons(port);

  if (inet_pton(AF_INET, host, &addr.sin_addr) <= 0) {
    perror("inet_pton");
    close(fd);
    return -1;
  }

  if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
    perror("connect");
    close(fd);
    return -1;
  }

  return fd;
}

static int send_message(int fd, const uint8_t *data, size_t len)
{
  uint8_t header[2];
  ssize_t sent;

  header[0] = (uint8_t)(len >> 8);
  header[1] = (uint8_t)len;

  sent = send(fd, (const char *)header, 2, 0);
  if (sent != 2) {
    return -1;
  }

  sent = send(fd, (const char *)data, len, 0);
  if (sent != (ssize_t)len) {
    return -1;
  }

  return 0;
}

static int recv_message(int fd, uint8_t *data, size_t *len)
{
  uint8_t header[2];
  ssize_t received;
  uint16_t msg_len;

  received = recv(fd, (char *)header, 2, MSG_WAITALL);
  if (received != 2) {
    return -1;
  }

  msg_len = ((uint16_t)header[0] << 8) | header[1];

  if (msg_len > *len) {
    return -1;
  }

  received = recv(fd, (char *)data, msg_len, MSG_WAITALL);
  if (received != (ssize_t)msg_len) {
    return -1;
  }

  *len = msg_len;
  return 0;
}

int main(int argc, char *argv[])
{
  NoiseMeshSession *session = NULL;
  NoiseMeshKey client_key;
  NoiseMeshKey server_pub;
  NoiseMeshResult result;
  uint8_t buffer[65536];
  size_t buffer_len;
  int fd;
  const char *host = default_host;
  int port = default_port;

  if (noise_init() != NOISE_ERROR_NONE) {
    fprintf(stderr, "Failed to initialize Noise library\n");
    return 1;
  }

  if (argc > 1) {
    host = argv[1];
  }
  if (argc > 2) {
    port = atoi(argv[2]);
  }

  printf("Connecting to %s:%d\n", host, port);

  memcpy(client_key.data, client_private_key, NOISE_MESH_KEY_LEN);
  memcpy(server_pub.data, server_public_key, NOISE_MESH_KEY_LEN);

  result = noise_mesh_session_initiator_new(&session, &client_key, &server_pub);
  if (result != NOISE_MESH_OK) {
    fprintf(stderr, "Failed to create initiator session: %d\n", result);
    return 1;
  }

  fd = connect_to_server(host, port);
  if (fd < 0) {
    fprintf(stderr, "Failed to connect to server\n");
    noise_mesh_session_free(session);
    return 1;
  }

  printf("Connected. Starting handshake...\n");

  while (!noise_mesh_session_is_handshake_complete(session)) {
    NoiseMeshOutputBuffer output;
    NoiseMeshBuffer input;

    output.data = buffer;
    output.capacity = sizeof(buffer);
    output.len = 0;

    result = noise_mesh_session_handshake_write(session, &output, NULL);
    if (result == NOISE_MESH_OK) {
      if (send_message(fd, buffer, output.len) < 0) {
        fprintf(stderr, "Failed to send handshake message\n");
        break;
      }
      printf("Sent handshake message (%zu bytes)\n", output.len);
    }

    input.data = buffer;
    input.len = sizeof(buffer);
    buffer_len = sizeof(buffer);

    if (recv_message(fd, buffer, &buffer_len) < 0) {
      fprintf(stderr, "Failed to receive handshake message\n");
      break;
    }

    input.len = buffer_len;

    NoiseMeshOutputBuffer payload = {buffer, sizeof(buffer), 0};
    result = noise_mesh_session_handshake_read(session, &input, &payload);
    if (result != NOISE_MESH_OK && result != NOISE_MESH_ERR_NOT_READY) {
      fprintf(stderr, "Handshake read failed: %d\n", result);
      break;
    }
    printf("Received handshake message (%zu bytes)\n", buffer_len);
  }

  if (noise_mesh_session_is_handshake_complete(session)) {
    printf("Handshake complete!\n");

    const char *test_message = "Hello from Noise Mesh Client!";
    NoiseMeshBuffer plaintext;
    NoiseMeshOutputBuffer output;

    plaintext.data = (const uint8_t *)test_message;
    plaintext.len = strlen(test_message);

    output.data = buffer;
    output.capacity = sizeof(buffer);
    output.len = 0;

    result = noise_mesh_session_transport_write(session, &output, &plaintext);
    if (result == NOISE_MESH_OK) {
      if (send_message(fd, buffer, output.len) < 0) {
        fprintf(stderr, "Failed to send message\n");
      } else {
        printf("Sent encrypted message\n");

        buffer_len = sizeof(buffer);
        if (recv_message(fd, buffer, &buffer_len) < 0) {
          fprintf(stderr, "Failed to receive response\n");
        } else {
          NoiseMeshBuffer encrypted;
          NoiseMeshOutputBuffer decrypted;

          encrypted.data = buffer;
          encrypted.len = buffer_len;

          decrypted.data = buffer;
          decrypted.capacity = sizeof(buffer);
          decrypted.len = 0;

          result = noise_mesh_session_transport_read(
              session, &encrypted, &decrypted);
          if (result == NOISE_MESH_OK) {
            printf("Received: %.*s\n",
                   (int)decrypted.len, decrypted.data);
          }
        }
      }
    }
  }

  noise_mesh_session_free(session);
  close(fd);

  return 0;
}
