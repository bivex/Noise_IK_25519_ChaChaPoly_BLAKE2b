/*
 * noise_mesh - Mesh Network Server Example
 *
 * Demonstrates server-side usage of the Noise Mesh library.
 * This server accepts connections using the IK pattern.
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

static int default_port = 7000;

static int bind_and_listen(int port)
{
  int fd;
  struct sockaddr_in addr;
  int opt = 1;

  fd = socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) {
    perror("socket");
    return -1;
  }

  setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

  memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = INADDR_ANY;
  addr.sin_port = htons(port);

  if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
    perror("bind");
    close(fd);
    return -1;
  }

  if (listen(fd, 1) < 0) {
    perror("listen");
    close(fd);
    return -1;
  }

  return fd;
}

static int accept_connection(int server_fd)
{
  int fd;
  struct sockaddr_in addr;
  socklen_t addr_len = sizeof(addr);

  fd = accept(server_fd, (struct sockaddr *)&addr, &addr_len);
  if (fd < 0) {
    perror("accept");
    return -1;
  }

  printf("Connection from %s:%d\n",
         inet_ntoa(addr.sin_addr), ntohs(addr.sin_port));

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

static int handle_client(int client_fd)
{
  NoiseMeshSession *session = NULL;
  NoiseMeshKey server_key;
  NoiseMeshResult result;
  uint8_t buffer[65536];
  size_t buffer_len;

  memcpy(server_key.data, server_private_key, NOISE_MESH_KEY_LEN);

  result = noise_mesh_session_responder_new(&session, &server_key);
  if (result != NOISE_MESH_OK) {
    fprintf(stderr, "Failed to create responder session: %d\n", result);
    return -1;
  }

  printf("Starting handshake...\n");
  fflush(stdout);

  while (!noise_mesh_session_is_handshake_complete(session)) {
    NoiseMeshBuffer input;
    NoiseMeshOutputBuffer output;

    printf("Waiting to receive message...\n");
    fflush(stdout);

    buffer_len = sizeof(buffer);
    if (recv_message(client_fd, buffer, &buffer_len) < 0) {
      fprintf(stderr, "Failed to receive handshake message\n");
      break;
    }

    printf("Received %zu bytes from network\n", buffer_len);
    fflush(stdout);

    input.data = buffer;
    input.len = buffer_len;

    NoiseMeshOutputBuffer payload = {buffer, sizeof(buffer), 0};
    result = noise_mesh_session_handshake_read(session, &input, &payload);
    if (result != NOISE_MESH_OK && result != NOISE_MESH_ERR_NOT_READY) {
      fprintf(stderr, "Handshake read failed: %d\n", result);
      break;
    }
    printf("Processed handshake message\n");

    if (noise_mesh_session_is_handshake_complete(session)) {
      break;
    }

    output.data = buffer;
    output.capacity = sizeof(buffer);
    output.len = 0;

    result = noise_mesh_session_handshake_write(session, &output, NULL);
    if (result == NOISE_MESH_OK) {
      if (send_message(client_fd, buffer, output.len) < 0) {
        fprintf(stderr, "Failed to send handshake message\n");
        break;
      }
      printf("Sent handshake message (%zu bytes)\n", output.len);
    }

    if (noise_mesh_session_is_handshake_complete(session)) {
      break;
    }
  }

  if (noise_mesh_session_is_handshake_complete(session)) {
    printf("Handshake complete!\n");
    fflush(stdout);

    buffer_len = sizeof(buffer);
    printf("Waiting for encrypted message from client...\n");
    fflush(stdout);
    if (recv_message(client_fd, buffer, &buffer_len) < 0) {
      fprintf(stderr, "Failed to receive message\n");
    } else {
      printf("Received %zu bytes from network\n", buffer_len);
      fflush(stdout);

      NoiseMeshBuffer encrypted;
      NoiseMeshOutputBuffer decrypted;

      encrypted.data = buffer;
      encrypted.len = buffer_len;

      decrypted.data = buffer;
      decrypted.capacity = sizeof(buffer);
      decrypted.len = 0;

      result = noise_mesh_session_transport_read(session, &encrypted, &decrypted);
      if (result == NOISE_MESH_OK) {
        printf("Decrypted %zu bytes\n", decrypted.len);
        printf("Received: %.*s\n", (int)decrypted.len, decrypted.data);

        const char *response = "Echo from Noise Mesh Server!";
        NoiseMeshBuffer plaintext;
        NoiseMeshOutputBuffer output;

        plaintext.data = (const uint8_t *)response;
        plaintext.len = strlen(response);

        output.data = buffer;
        output.capacity = sizeof(buffer);
        output.len = 0;

        result = noise_mesh_session_transport_write(session, &output, &plaintext);
        if (result == NOISE_MESH_OK) {
          printf("Sending %zu bytes response\n", output.len);
          send_message(client_fd, buffer, output.len);
          printf("Response sent\n");
        } else {
          fprintf(stderr, "Failed to encrypt response: %d\n", result);
        }
      } else {
        fprintf(stderr, "Failed to decrypt message: %d\n", result);
      }
    }
  }

  noise_mesh_session_free(session);
  return 0;
}

int main(int argc, char *argv[])
{
  int server_fd;
  int client_fd;
  int port = default_port;

  if (noise_init() != NOISE_ERROR_NONE) {
    fprintf(stderr, "Failed to initialize Noise library\n");
    return 1;
  }

  if (argc > 1) {
    port = atoi(argv[1]);
  }

  printf("Noise Mesh Server listening on port %d\n", port);

  server_fd = bind_and_listen(port);
  if (server_fd < 0) {
    return 1;
  }

  client_fd = accept_connection(server_fd);
  if (client_fd < 0) {
    close(server_fd);
    return 1;
  }

  handle_client(client_fd);

  close(client_fd);
  close(server_fd);

  return 0;
}
