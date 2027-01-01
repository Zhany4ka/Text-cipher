#include "test_framework.hpp"
#include "textcipher/aes.hpp"
#include "textcipher/hex.hpp"

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

using namespace textcipher;

namespace {

Bytes hex(std::string_view text)
{
    auto decoded = from_hex(text);
    CHECK(decoded.has_value());
    return *decoded;
}

// Vectors from NIST SP 800-38A, appendix F.2.1 (AES-128-CBC) and F.2.5
// (AES-256-CBC). They are decoded lazily: a malformed literal must fail
// inside a test, not during static initialization of the test binary.
const Bytes &key128()
{
    static const Bytes value = hex("2b7e151628aed2a6abf7158809cf4f3c");
    return value;
}

const Bytes &key256()
{
    static const Bytes value = hex("603deb1015ca71be2b73aef0857d7781"
                                   "1f352c073b6108d72d9810a30914dff4");
    return value;
}

const Bytes &iv()
{
    static const Bytes value = hex("000102030405060708090a0b0c0d0e0f");
    return value;
}

const Bytes &nistPlaintext()
{
    static const Bytes value = hex("6bc1bee22e409f96e93d7e117393172a"
                                   "ae2d8a571e03ac9c9eb76fac45af8e51"
                                   "30c81c46a35ce411e5fbc1191a0a52ef"
                                   "f69f2445df4f9b17ad2b417be66c3710");
    return value;
}

const Bytes &nistCiphertext128()
{
    static const Bytes value = hex("7649abac8119b246cee98e9b12e9197d"
                                   "5086cb9b507219ee95db113a917678b2"
                                   "73bed6b8e3c1743b7116e69e22229516"
                                   "3ff1caa1681fac09120eca307586e1a7");
    return value;
}

const Bytes &nistCiphertext256()
{
    static const Bytes value = hex("f58c4c04d6e5f1ba779eabfb5f7bfbd6"
                                   "9cfc4e967edb808d679f777bc6702c7d"
                                   "39f23369a9d9bacfa530e26304231461"
                                   "b2eb05e2c39be9fcda6c19078c6a9d1b");
    return value;
}

} // namespace

TEST_CASE(cbc_aes128_prefix_matches_nist_sp800_38a_f2_1)
{
    const Bytes ciphertext =
        encrypt_cbc(BlockCipher::aes128_cbc, key128(), iv(), nistPlaintext());

    // PKCS#7 appends one full block to the four blocks of the NIST example;
    // the leading 64 bytes must match the published ciphertext exactly.
    CHECK_EQ(ciphertext.size(), std::size_t{80});
    CHECK_EQ(Bytes(ciphertext.begin(), ciphertext.begin() + 64),
             nistCiphertext128());
    CHECK(decrypt_cbc(BlockCipher::aes128_cbc, key128(), iv(), ciphertext) ==
          nistPlaintext());
}

TEST_CASE(cbc_aes256_prefix_matches_nist_sp800_38a_f2_5)
{
    const Bytes ciphertext =
        encrypt_cbc(BlockCipher::aes256_cbc, key256(), iv(), nistPlaintext());

    CHECK_EQ(ciphertext.size(), std::size_t{80});
    CHECK_EQ(Bytes(ciphertext.begin(), ciphertext.begin() + 64),
             nistCiphertext256());
    CHECK(decrypt_cbc(BlockCipher::aes256_cbc, key256(), iv(), ciphertext) ==
          nistPlaintext());
}

TEST_CASE(cbc_encrypts_empty_plaintext_to_one_padding_block)
{
    const Bytes ciphertext =
        encrypt_cbc(BlockCipher::aes128_cbc, key128(), iv(), Bytes{});
    CHECK_EQ(ciphertext.size(), std::size_t{16});
    CHECK(decrypt_cbc(BlockCipher::aes128_cbc, key128(), iv(), ciphertext)
              .empty());
}

TEST_CASE(cbc_adds_a_full_block_when_plaintext_is_aligned)
{
    const Bytes plaintext(16, 0x5a);
    for (BlockCipher cipher : {BlockCipher::aes128_cbc, BlockCipher::aes256_cbc}) {
        const Bytes &key = cipher == BlockCipher::aes128_cbc ? key128() : key256();
        const Bytes ciphertext = encrypt_cbc(cipher, key, iv(), plaintext);
        CHECK_EQ(ciphertext.size(), std::size_t{32});
        CHECK(decrypt_cbc(cipher, key, iv(), ciphertext) == plaintext);
    }
}

TEST_CASE(cbc_round_trips_messages_of_many_lengths)
{
    for (std::size_t length = 0; length <= 200; ++length) {
        Bytes plaintext(length);
        for (std::size_t i = 0; i < length; ++i) {
            plaintext[i] = static_cast<std::uint8_t>((i * 37 + 11) & 0xff);
        }
        const Bytes ciphertext =
            encrypt_cbc(BlockCipher::aes256_cbc, key256(), iv(), plaintext);
        CHECK_EQ(ciphertext.size(), (length / 16 + 1) * 16);
        CHECK(decrypt_cbc(BlockCipher::aes256_cbc, key256(), iv(), ciphertext) ==
              plaintext);
    }
}

TEST_CASE(key_size_reports_the_expected_key_lengths)
{
    CHECK_EQ(key_size(BlockCipher::aes128_cbc), std::size_t{16});
    CHECK_EQ(key_size(BlockCipher::aes256_cbc), std::size_t{32});
}

TEST_CASE(cbc_rejects_keys_of_the_wrong_length)
{
    for (std::size_t length : {std::size_t{0}, std::size_t{15}, std::size_t{17},
                               std::size_t{31}, std::size_t{33}}) {
        CHECK_THROWS(
            encrypt_cbc(BlockCipher::aes128_cbc, Bytes(length, 0), iv(), Bytes(1)),
            InvalidArgument);
        CHECK_THROWS(
            decrypt_cbc(BlockCipher::aes256_cbc, Bytes(length, 0), iv(), Bytes(16)),
            InvalidArgument);
    }
}

TEST_CASE(cbc_rejects_ivs_of_the_wrong_length)
{
    for (std::size_t length : {std::size_t{0}, std::size_t{12}, std::size_t{15},
                               std::size_t{17}, std::size_t{32}}) {
        CHECK_THROWS(
            encrypt_cbc(BlockCipher::aes128_cbc, key128(), Bytes(length, 0),
                        Bytes(1)),
            InvalidArgument);
    }
}

TEST_CASE(cbc_rejects_ciphertext_that_is_not_block_aligned)
{
    for (std::size_t length : {std::size_t{0}, std::size_t{1}, std::size_t{15},
                               std::size_t{17}, std::size_t{31}}) {
        CHECK_THROWS(
            decrypt_cbc(BlockCipher::aes128_cbc, key128(), iv(),
                        Bytes(length, 0)),
            InvalidArgument);
    }
}

TEST_CASE(cbc_decrypt_reports_corrupted_padding_as_authentication_failure)
{
    const Bytes plaintext(16, 'A');
    Bytes ciphertext =
        encrypt_cbc(BlockCipher::aes128_cbc, key128(), iv(), plaintext);
    CHECK_EQ(ciphertext.size(), std::size_t{32});

    // The last plaintext block is sixteen 0x10 padding bytes. Flipping the
    // last byte of the previous ciphertext block changes exactly that byte
    // of the decrypted block through CBC's XOR: 0x10 becomes 0x00, which is
    // never valid PKCS#7 padding.
    ciphertext[15] ^= 0x10;
    CHECK_THROWS(
        decrypt_cbc(BlockCipher::aes128_cbc, key128(), iv(), ciphertext),
        AuthenticationError);
}

TEST_CASE(cbc_without_integrity_protection_is_malleable)
{
    // This test documents a property of CBC, not a bug in the wrapper: plain
    // CBC cannot detect a modified ciphertext block. Use AES-GCM when
    // tampering must be rejected.
    const Bytes plaintext(32, 'A');
    Bytes ciphertext =
        encrypt_cbc(BlockCipher::aes128_cbc, key128(), iv(), plaintext);

    ciphertext[0] ^= 0x01; // touches the first ciphertext block only
    const Bytes recovered =
        decrypt_cbc(BlockCipher::aes128_cbc, key128(), iv(), ciphertext);

    CHECK_EQ(recovered.size(), plaintext.size());
    CHECK(recovered != plaintext);
    // CBC's damage is predictable: flipping a ciphertext byte corrupts the
    // whole corresponding plaintext block, and flips the same bit in the
    // following plaintext block. The padding block is intact, so decryption
    // succeeds without any integrity error.
    CHECK_EQ(recovered[16], static_cast<std::uint8_t>(plaintext[16] ^ 0x01));
    CHECK_EQ(Bytes(recovered.begin() + 17, recovered.end()),
             Bytes(plaintext.begin() + 17, plaintext.end()));
}
