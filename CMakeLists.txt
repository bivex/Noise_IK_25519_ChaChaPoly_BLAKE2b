cmake_minimum_required(VERSION 3.15)
project(noise_mesh
    VERSION 1.0.0
    DESCRIPTION "Secure Mesh Link using Noise Protocol Framework"
    LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -Wall -Wextra -pedantic")
set(CMAKE_C_FLAGS_DEBUG "${CMAKE_C_FLAGS_DEBUG} -g -O0 -DDEBUG")
set(CMAKE_C_FLAGS_RELEASE "${CMAKE_C_FLAGS_RELEASE} -O3 -DNDEBUG")

include_directories(
    ${CMAKE_SOURCE_DIR}/include
    ${CMAKE_SOURCE_DIR}/external/noise-c/include
    ${CMAKE_SOURCE_DIR}/external/noise-c/src
    ${CMAKE_SOURCE_DIR}/external/noise-c/src/protocol
)

set(NOISE_PROTOCOL_SOURCES
    external/noise-c/src/protocol/cipherstate.c
    external/noise-c/src/protocol/dhstate.c
    external/noise-c/src/protocol/handshakestate.c
    external/noise-c/src/protocol/hashstate.c
    external/noise-c/src/protocol/names.c
    external/noise-c/src/protocol/patterns.c
    external/noise-c/src/protocol/randstate.c
    external/noise-c/src/protocol/symmetricstate.c
    external/noise-c/src/protocol/util.c
    external/noise-c/src/protocol/errors.c
    external/noise-c/src/protocol/internal.c
    external/noise-c/src/protocol/rand_os.c
)

set(NOISE_CRYPTO_SOURCES
    external/noise-c/src/crypto/donna/curve25519-donna.c
    external/noise-c/src/crypto/donna/curve25519-donna-c64.c
    external/noise-c/src/crypto/donna/poly1305-donna.c
    external/noise-c/src/crypto/chacha/chacha.c
    external/noise-c/src/crypto/blake2/blake2b.c
    external/noise-c/src/crypto/blake2/blake2s.c
    external/noise-c/src/crypto/sha2/sha256.c
    external/noise-c/src/crypto/sha2/sha512.c
    external/noise-c/src/crypto/aes/rijndael-alg-fst.c
    external/noise-c/src/crypto/ghash/ghash.c
)

set(NOISE_BACKEND_SOURCES
    external/noise-c/src/backend/ref/cipher-chachapoly.c
    external/noise-c/src/backend/ref/dh-curve25519.c
    external/noise-c/src/backend/ref/hash-blake2b.c
    external/noise-c/src/backend/ref/hash-blake2s.c
    external/noise-c/src/backend/ref/hash-sha256.c
    external/noise-c/src/backend/ref/hash-sha512.c
)

add_library(noise STATIC
    ${NOISE_PROTOCOL_SOURCES}
    ${NOISE_CRYPTO_SOURCES}
    ${NOISE_BACKEND_SOURCES}
)

file(GLOB_RECURSE MESH_SOURCES "src/*.c")
file(GLOB_RECURSE MESH_HEADERS "include/*.h")

add_library(noise_mesh STATIC
    ${MESH_SOURCES}
    ${MESH_HEADERS}
    src/curve25519_basepoint.c
    src/noise_stubs.c
)
target_link_libraries(noise_mesh noise)

add_executable(mesh_server tests/server.c)
target_link_libraries(mesh_server noise_mesh)

add_executable(mesh_client tests/client.c)
target_link_libraries(mesh_client noise_mesh)

add_executable(test_handshake tests/test_handshake.c)
target_link_libraries(test_handshake noise_mesh)

enable_testing()
add_test(NAME handshake_test COMMAND test_handshake)

find_program(ASTYLE_EXECUTABLE astyle)
if(ASTYLE_EXECUTABLE)
  add_custom_target(format
    COMMAND ${ASTYLE_EXECUTABLE}
      --style=google
      --indent=spaces=2
      --convert-tabs
      --align-pointer=type
      --align-reference=type
      --max-code-length=80
      --break-after-logical
      --attach-namespaces
      --attach-classes
      --pad-header
      --pad-oper
      ${MESH_SOURCES} ${MESH_HEADERS}
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
    COMMENT "Formatting code with astyle (Google style)"
  )
endif()

find_program(CLANG_FORMAT_EXECUTABLE clang-format)
if(CLANG_FORMAT_EXECUTABLE)
  add_custom_target(format-clang
    COMMAND ${CLANG_FORMAT_EXECUTABLE}
      -i
      --style=file
      ${MESH_SOURCES} ${MESH_HEADERS}
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
    COMMENT "Formatting code with clang-format"
  )
endif()
