#include "test_framework.hpp"
#include "textcipher/aes.hpp"
#include "textcipher/container.hpp"

#include <cstdint>

using namespace textcipher;

namespace {

constexpr std::size_t kLargeSize = 1024 * 1024;

Bytes large_plaintext()
{
    Bytes data(kLargeSize);
    for (std::size_t i = 0; i < data.size(); ++i) {
        data[i] = static_cast<std::uint8_t>((i * 131 + 17) & 0xff);
    }
    return data;
}

} // namespace

TEST_CASE(gcm_round_trips_a_one_mebibyte_message)
{
    const Bytes plaintext = large_plaintext();
    const Bytes key(32, 0x5a);
    const Bytes nonce(12, 0xa5);
    const Bytes aad{'l', 'a', 'r', 'g', 'e'};

    const Sealed sealed =
        encrypt_gcm(AeadCipher::aes256_gcm, key, nonce, plaintext, aad);
    CHECK_EQ(sealed.ciphertext.size(), kLargeSize);
    CHECK(decrypt_gcm(AeadCipher::aes256_gcm, key, nonce, sealed, aad) ==
          plaintext);

    Sealed modified = sealed;
    modified.ciphertext[kLargeSize / 2] ^= 0x01;
    CHECK_THROWS(decrypt_gcm(AeadCipher::aes256_gcm, key, nonce, modified, aad),
                 AuthenticationError);
}

TEST_CASE(cbc_round_trips_a_one_mebibyte_message)
{
    const Bytes plaintext = large_plaintext();
    const Bytes key(32, 0x3c);
    const Bytes iv(16, 0xc3);

    const Bytes ciphertext =
        encrypt_cbc(BlockCipher::aes256_cbc, key, iv, plaintext);
    // One MiB is a multiple of the block size, so PKCS#7 adds a full block.
    CHECK_EQ(ciphertext.size(), kLargeSize + aes_block_size);
    CHECK(decrypt_cbc(BlockCipher::aes256_cbc, key, iv, ciphertext) ==
          plaintext);
}

TEST_CASE(container_round_trips_a_one_mebibyte_plaintext)
{
    const Bytes plaintext = large_plaintext();
    SealOptions options;
    options.iterations = 1;
    options.salt = Bytes(container_salt_size, 0x77);
    options.nonce = Bytes(container_nonce_size, 0x88);

    const Bytes container =
        encrypt_container(plaintext, "large example", options);
    CHECK_EQ(container.size(),
             container_header_size + kLargeSize + container_tag_size);
    CHECK_EQ(inspect_container(container).ciphertext_size, kLargeSize);
    CHECK(decrypt_container(container, "large example") == plaintext);

    Bytes modified = container;
    modified[container_header_size + kLargeSize - 1] ^= 0x80;
    CHECK_THROWS(decrypt_container(modified, "large example"),
                 AuthenticationError);
}
