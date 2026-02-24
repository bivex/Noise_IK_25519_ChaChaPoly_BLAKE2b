# Noise Mesh - Secure Mesh Link

A lightweight transport layer with mutual authentication for IoT devices using the Noise Protocol Framework.

## Overview

This project implements a secure mesh link layer based on the **Noise_IK_25519_ChaChaPoly_BLAKE2b** pattern, providing:

- **0-RTT handshake** via IK pattern with pre-known server key
- **Replay protection** via sliding window nonce tracking
- **Automatic rekeying** after 2^32 messages or 1 hour
- **Zero-copy optimization** for embedded systems
- **MTU-aware fragmentation** for IPv6 (1280 bytes)
- **Perfect Forward Secrecy** via ephemeral key exchange

## Architecture

The codebase follows Domain-Driven Design (DDD) principles with clear layer separation:

```
include/noise_mesh/
├── types.h          # Core domain types and constants
├── session.h        # Application layer: session management
├── replay_filter.h  # Domain: anti-replay protection
└── fragmentation.h  # Application: MTU handling

src/
├── session.c        # Session state machine
├── replay_filter.c  # Sliding window algorithm
└── fragmentation.c  # Message fragmentation
```

## Building

```bash
# Clone with submodules
git clone --recursive https://github.com/your/repo.git
cd Noise_IK_25519_ChaChaPoly_BLAKE2b

# Build
mkdir build && cd build
cmake ..
make

# Run tests
./test_handshake

# Run server
./mesh_server 7000

# Run client (in another terminal)
./mesh_client 127.0.0.1 7000
```

## Protocol Details

### Noise_IK Pattern

The IK pattern provides:
- **I**nitiator knows **K** (responder's static public key)
- 0-RTT encryption capability
- Vulnerable to Key Compromise Impersonation (KCI)

Message flow:
```
Initiator                                   Responder
--------                                   ---------
e, s
                                  e, ee, se
s, es
```

### Rekeying Strategy

- **Message-based**: After 2^32 messages (nonce overflow protection)
- **Time-based**: After 1 hour (forward secrecy)
- **Manual**: Via `noise_mesh_session_rekey()`

### Replay Protection

256-bit sliding window tracks received nonces:
- Detects duplicate packets
- Handles limited out-of-order delivery
- O(1) memory, O(1) time complexity

## Security Considerations

### Key Compromise Impersonation (KCI)

The IK pattern is vulnerable to KCI attacks. If the responder's static private key is compromised, an attacker can impersonate any initiator to that responder.

To mitigate, consider switching to **XX** pattern for mutual KCI protection.

### Memory Safety

- All sensitive data is zeroized using `secure_zero()`
- `volatile` qualifier prevents compiler optimization
- Keys are cleared on session termination

### Constant-Time Operations

The underlying noise-c library uses constant-time implementations for:
- X25519 key exchange
- ChaCha20-Poly1305 encryption
- BLAKE2b hashing

## Code Style

The project uses Google C++ style with 2-space indentation:

```bash
# Format code
make format

# Or use clang-format directly
clang-format -i --style=Google src/*.c include/*.h
```

## License

MIT License - See LICENSE file for details.

## References

- [Noise Protocol Framework](https://noiseprotocol.org/)
- [noise-c](https://github.com/rweather/noise-c) - C implementation
- RFC 7539 - ChaCha20 and Poly1305
- RFC 7693 - BLAKE2 Cryptographic Hash Function
