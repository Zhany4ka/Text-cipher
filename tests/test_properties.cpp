#include "test_framework.hpp"
#include "textcipher/aes.hpp"
#include "textcipher/container.hpp"
#include "textcipher/hex.hpp"
#include "textcipher/kdf.hpp"

#include <cstddef>
#include <cstdint>
#include <string>

using namespace textcipher;

namespace {

// Small deterministic xorshift64* generator. The tests must be reproducible,
// so they use their own generator instead of random_bytes().
struct Rng {
    std::uint64_t state;

    explicit Rng(std::uint64_t seed) : state(seed == 0 ? 1 : seed) {}

    std::uint64_t next()
    {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        return state * 2685821657736338717ULL;
    }

    std::uint8_t byte()
    {
        return static_cast<std::uint8_t>(next() >> 56);
    }

    std::size_t range(std::size_t low, std::size_t high)
    {
        return low + static_cast<std::size_t>(next() % (high - low + 1));
    }

    Bytes bytes(std::size_t length)
    {
        Bytes out(length);
        for (std::uint8_t &value : out) {
            value = byte();
        }
        return out;
    }

    std::string passphrase()
    {
        static constexpr char alphabet[] =
            "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
            "0123456789 !@#$%^&*()-_=+[]{};:',.<>?/|~`";
        const std::size_t length = range(1, 32);
        std::string out;
        out.reserve(length);
        for (std::size_t i = 0; i < length; ++i) {
            out.push_back(alphabet[next() % (sizeof alphabet - 1)]);
        }
        return out;
    }
};

} // namespace

TEST_CASE(container_round_trips_random_plaintexts_and_passphrases)
{
    Rng rng(0x9e3779b97f4a7c15ULL);
    for (int case_index = 0; case_index < 80; ++case_index) {
        const Bytes plaintext = rng.bytes(rng.range(0, 2048));
        const std::string passphrase = rng.passphrase();

        SealOptions options;
        options.iterations = static_cast<std::uint32_t>(rng.range(1, 5));
        options.salt = rng.bytes(container_salt_size);
        options.nonce = rng.bytes(container_nonce_size);

        const Bytes container =
            encrypt_container(plaintext, passphrase, options);
        CHECK_EQ(container.size(), container_header_size + plaintext.size() +
                                       container_tag_size);
        CHECK(decrypt_container(container, passphrase) == plaintext);

        std::string wrong = passphrase;
        wrong[0] = wrong[0] == 'a' ? 'b' : 'a';
        CHECK_THROWS(decrypt_container(container, wrong), AuthenticationError);
    }
}

TEST_CASE(gcm_round_trips_random_messages_and_associated_data)
{
    Rng rng(0x0123456789abcdefULL);
    for (int case_index = 0; case_index < 150; ++case_index) {
        const AeadCipher cipher = case_index % 2 == 0
                                      ? AeadCipher::aes128_gcm
                                      : AeadCipher::aes256_gcm;
        const Bytes key = rng.bytes(gcm_key_size(cipher));
        const Bytes nonce = rng.bytes(gcm_nonce_size);
        const Bytes plaintext = rng.bytes(rng.range(0, 600));
        const Bytes aad = rng.bytes(rng.range(0, 64));

        const Sealed sealed =
            encrypt_gcm(cipher, key, nonce, plaintext, aad);
        CHECK_EQ(sealed.ciphertext.size(), plaintext.size());
        CHECK(decrypt_gcm(cipher, key, nonce, sealed, aad) == plaintext);

        if (!sealed.ciphertext.empty()) {
            Sealed modified = sealed;
            modified.ciphertext[rng.range(0, sealed.ciphertext.size() - 1)] ^=
                static_cast<std::uint8_t>(rng.byte() | 0x01);
            CHECK_THROWS(decrypt_gcm(cipher, key, nonce, modified, aad),
                         AuthenticationError);
        }
    }
}

TEST_CASE(cbc_round_trips_random_messages)
{
    Rng rng(0xfedcba9876543210ULL);
    for (int case_index = 0; case_index < 120; ++case_index) {
        const BlockCipher cipher = case_index % 2 == 0
                                       ? BlockCipher::aes128_cbc
                                       : BlockCipher::aes256_cbc;
        const Bytes key = rng.bytes(key_size(cipher));
        const Bytes iv = rng.bytes(aes_block_size);
        const Bytes plaintext = rng.bytes(rng.range(0, 1500));

        const Bytes ciphertext = encrypt_cbc(cipher, key, iv, plaintext);
        CHECK_EQ(ciphertext.size() % aes_block_size, std::size_t{0});
        CHECK(ciphertext.size() > plaintext.size());
        CHECK(decrypt_cbc(cipher, key, iv, ciphertext) == plaintext);
    }
}

TEST_CASE(hex_round_trips_random_buffers)
{
    Rng rng(0xdeadbeefcafebabeULL);
    for (int case_index = 0; case_index < 120; ++case_index) {
        const Bytes bytes = rng.bytes(rng.range(0, 64));
        const std::string encoded = to_hex(bytes);
        CHECK_EQ(encoded.size(), bytes.size() * 2);
        const auto decoded = from_hex(encoded);
        CHECK(decoded.has_value());
        CHECK(*decoded == bytes);
    }
}

TEST_CASE(kdf_is_deterministic_for_random_parameters)
{
    Rng rng(0x5555aaaa3333ccccULL);
    for (int case_index = 0; case_index < 20; ++case_index) {
        const std::string passphrase = rng.passphrase();
        const Bytes salt = rng.bytes(rng.range(1, 64));
        const std::uint32_t iterations =
            static_cast<std::uint32_t>(rng.range(1, 5));
        const std::size_t length = rng.range(1, 64);

        const Bytes first =
            derive_key(passphrase, salt, iterations, length);
        const Bytes second =
            derive_key(passphrase, salt, iterations, length);
        CHECK_EQ(first.size(), length);
        CHECK(first == second);

        std::string wrong = passphrase;
        wrong[0] = wrong[0] == 'a' ? 'b' : 'a';
        CHECK(derive_key(wrong, salt, iterations, length) != first);
    }
}
