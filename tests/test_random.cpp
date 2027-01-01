#include "test_framework.hpp"
#include "textcipher/aes.hpp"
#include "textcipher/random.hpp"

#include <cstdint>
#include <set>

using namespace textcipher;

TEST_CASE(random_returns_an_empty_buffer_for_a_zero_length_request)
{
    CHECK(random_bytes(0).empty());
}

TEST_CASE(random_returns_the_requested_number_of_bytes)
{
    for (std::size_t count : {std::size_t{1}, std::size_t{2}, std::size_t{15},
                              std::size_t{16}, std::size_t{31}, std::size_t{32},
                              std::size_t{64}, std::size_t{257}}) {
        CHECK_EQ(random_bytes(count).size(), count);
    }
}

TEST_CASE(random_draws_are_not_repeated)
{
    const Bytes first = random_bytes(32);
    const Bytes second = random_bytes(32);
    CHECK(first != second);
    CHECK(!(first == Bytes(32, 0)));

    // A single 256-byte draw should contain many distinct byte values. The
    // chance of fewer than 16 distinct values is negligible for a working
    // generator, while a stuck or trivial generator fails immediately.
    const Bytes sample = random_bytes(256);
    std::set<std::uint8_t> distinct(sample.begin(), sample.end());
    CHECK(distinct.size() >= 16);
}

TEST_CASE(random_bytes_can_key_aead_encryption)
{
    const Bytes key = random_bytes(gcm_key_size(AeadCipher::aes256_gcm));
    const Bytes nonce = random_bytes(gcm_nonce_size);
    const Bytes plaintext{'s', 'e', 'c', 'r', 'e', 't'};

    const Sealed sealed =
        encrypt_gcm(AeadCipher::aes256_gcm, key, nonce, plaintext);
    CHECK(decrypt_gcm(AeadCipher::aes256_gcm, key, nonce, sealed) == plaintext);
}
