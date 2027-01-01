#pragma once

#include "textcipher/types.hpp"

#include <array>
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

// AES in Galois/Counter Mode with a 128-bit authentication tag.
//
// This is the recommended mode for new data: decryption verifies the
// ciphertext and the associated data and fails if either was modified. The
// nonce must be unique for every encryption performed with the same key; a
// nonce is not secret but reusing one breaks both confidentiality and
// authenticity.
constexpr std::size_t gcm_nonce_size = 12;
constexpr std::size_t gcm_tag_size = 16;

enum class AeadCipher {
    aes128_gcm,
    aes256_gcm
};

// Key length in bytes required by encrypt_gcm/decrypt_gcm for `cipher`.
std::size_t gcm_key_size(AeadCipher cipher);

// Result of encrypt_gcm: the ciphertext has the same length as the plaintext.
struct Sealed {
    Bytes ciphertext;
    std::array<std::uint8_t, gcm_tag_size> tag{};
};

// The associated data is authenticated but not encrypted. It may be empty.
// Throws InvalidArgument for an unsupported cipher, an unexpected key or
// nonce length, or an input too large for the EVP API; CryptoError on an
// OpenSSL failure.
Sealed encrypt_gcm(AeadCipher cipher, const Bytes &key, const Bytes &nonce,
                   const Bytes &plaintext, const Bytes &aad = {});

// Verifies the tag before returning any plaintext. Throws AuthenticationError
// when the tag, ciphertext, nonce or associated data does not match the key;
// the plaintext buffer is not returned in that case.
Bytes decrypt_gcm(AeadCipher cipher, const Bytes &key, const Bytes &nonce,
                  const Sealed &sealed, const Bytes &aad = {});

} // namespace textcipher
