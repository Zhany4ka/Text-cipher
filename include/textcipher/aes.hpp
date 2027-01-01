#pragma once

#include "textcipher/types.hpp"

#include <cstddef>

namespace textcipher {

constexpr std::size_t aes_block_size = 16;

// AES in CBC mode with PKCS#7 padding. The mode provides confidentiality
// only: it does not detect modified ciphertext. Prefer AES-GCM for new data.
enum class BlockCipher {
    aes128_cbc,
    aes256_cbc
};

// Key length in bytes required by encrypt_cbc/decrypt_cbc for `cipher`.
std::size_t key_size(BlockCipher cipher);

// Encryption always pads, so the result is a multiple of aes_block_size and
// at least one block long, even for an empty plaintext.
//
// Throws InvalidArgument for an unsupported cipher, a key or IV of the wrong
// size, or a plaintext too large for the EVP API; CryptoError on an OpenSSL
// failure.
Bytes encrypt_cbc(BlockCipher cipher, const Bytes &key, const Bytes &iv,
                  const Bytes &plaintext);

// The ciphertext must be a non-empty multiple of aes_block_size.
//
// Throws InvalidArgument for a malformed argument, AuthenticationError when
// the PKCS#7 padding is invalid (wrong key or IV, or corrupted data) and
// CryptoError on any other OpenSSL failure.
Bytes decrypt_cbc(BlockCipher cipher, const Bytes &key, const Bytes &iv,
                  const Bytes &ciphertext);

} // namespace textcipher
