#pragma once

#include "textcipher/kdf.hpp"
#include "textcipher/types.hpp"

#include <cstddef>
#include <cstdint>
#include <string_view>

namespace textcipher {

// Self-describing encrypted container, version 1. All integers are unsigned
// and big-endian. See FORMAT.md for the full specification.
//
//   offset  size  field
//   0       4     magic "TCIF" (54 43 49 46)
//   4       1     format version (1)
//   5       1     KDF identifier (1 = PBKDF2-HMAC-SHA256)
//   6       1     AEAD identifier (1 = AES-256-GCM)
//   7       1     flags (must be 0)
//   8       4     PBKDF2 iteration count
//   12      1     salt length (16)
//   13      1     nonce length (12)
//   14      1     tag length (16)
//   15      1     reserved (must be 0)
//   16      16    salt
//   32      12    nonce
//   44      n     ciphertext (same length as the plaintext)
//   44+n    16    GCM authentication tag
//
// The whole 44-byte header is authenticated as GCM associated data, so
// changing the iteration count, salt, nonce or any other header field is
// detected even though those fields are not encrypted.
constexpr std::size_t container_header_size = 44;
constexpr std::size_t container_salt_size = 16;
constexpr std::size_t container_nonce_size = 12;
constexpr std::size_t container_tag_size = 16;
constexpr std::uint8_t container_version = 1;
constexpr std::uint8_t container_kdf_pbkdf2_sha256 = 1;
constexpr std::uint8_t container_aead_aes256_gcm = 1;

struct SealOptions {
    std::uint32_t iterations = kdf_default_iterations;

    // Leave empty for fresh random values. The fixed-size overrides exist so
    // that tests and reproducible builds can pin salt and nonce; never reuse
    // a (key, nonce) pair in real use.
    Bytes salt;
    Bytes nonce;
};

// Structural information about a container, obtained without a passphrase.
struct ContainerInfo {
    std::uint32_t iterations = 0;
    Bytes salt;
    Bytes nonce;
    std::size_t ciphertext_size = 0;
    std::size_t tag_size = 0;
};

// Validates the header fields and sizes of a binary container and returns
// them. No key is derived and no authentication is performed, so a
// structurally valid header is not proof that the container is authentic.
//
// Throws FormatError for a short, malformed or unsupported container.
ContainerInfo inspect_container(const Bytes &container);

// Derives a key from the passphrase, encrypts the plaintext with AES-256-GCM
// and returns the complete container. Random salt and nonce are drawn for
// every call unless SealOptions overrides them.
//
// Throws InvalidArgument for an unusable passphrase, iteration count,
// salt/nonce override size or oversize plaintext; CryptoError for OpenSSL
// failures. The derived key is zeroized before returning or throwing.
Bytes encrypt_container(const Bytes &plaintext, std::string_view passphrase,
                        const SealOptions &options = {});

// Parses and authenticates a container and returns its plaintext.
//
// Throws FormatError for a structurally invalid container, InvalidArgument
// for an empty passphrase, AuthenticationError when the passphrase is wrong
// or any authenticated byte was modified, and CryptoError for OpenSSL
// failures. The derived key is zeroized before returning or throwing.
Bytes decrypt_container(const Bytes &container, std::string_view passphrase);

} // namespace textcipher
