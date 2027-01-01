#include "test_framework.hpp"
#include "textcipher/aes.hpp"
#include "textcipher/hex.hpp"

#include <cstdint>
#include <string>
#include <string_view>

using namespace textcipher;

namespace {

Bytes hex(std::string_view text)
{
    auto decoded = from_hex(text);
    CHECK(decoded.has_value());
    return *decoded;
}

std::string hex_of(const std::array<std::uint8_t, gcm_tag_size> &tag)
{
    return to_hex(tag.data(), tag.size());
}

struct GcmVector {
    const char *name;
    AeadCipher cipher;
    const char *key;
    const char *nonce;
    const char *plaintext;
    const char *aad;
    const char *ciphertext;
    const char *tag;
};

// The first four are the GCM specification's worked examples (McGrew & Viega,
// "The Galois/Counter Mode of Operation (GCM)", appendix B). The rest are the
// first vectors of the NIST CAVP GCM AES test files gcmEncryptExtIV128.rsp
// and gcmEncryptExtIV256.rsp for 96-bit IVs and 128-bit tags.
const GcmVector kVectors[] = {
    {"spec test case 1: empty message",
     AeadCipher::aes128_gcm,
     "00000000000000000000000000000000",
     "000000000000000000000000",
     "",
     "",
     "",
     "58e2fccefa7e3061367f1d57a4e7455a"},
    {"spec test case 2: one all-zero block",
     AeadCipher::aes128_gcm,
     "00000000000000000000000000000000",
     "000000000000000000000000",
     "00000000000000000000000000000000",
     "",
     "0388dace60b6a392f328c2b971b2fe78",
     "ab6e47d42cec13bdf53a67b21257bddf"},
    {"spec test case 3: 64-byte message, no associated data",
     AeadCipher::aes128_gcm,
     "feffe9928665731c6d6a8f9467308308",
     "cafebabefacedbaddecaf888",
     "d9313225f88406e5a55909c5aff5269a"
     "86a7a9531534f7da2e4c303d8a318a72"
     "1c3c0c95956809532fcf0e2449a6b525"
     "b16aedf5aa0de657ba637b391aafd255",
     "",
     "42831ec2217774244b7221b784d0d49c"
     "e3aa212f2c02a4e035c17e2329aca12e"
     "21d514b25466931c7d8f6a5aac84aa05"
     "1ba30b396a0aac973d58e091473f5985",
     "4d5c2af327cd64a62cf35abd2ba6fab4"},
    {"spec test case 4: 60-byte message with associated data",
     AeadCipher::aes128_gcm,
     "feffe9928665731c6d6a8f9467308308",
     "cafebabefacedbaddecaf888",
     "d9313225f88406e5a55909c5aff5269a"
     "86a7a9531534f7da2e4c303d8a318a72"
     "1c3c0c95956809532fcf0e2449a6b525"
     "b16aedf5aa0de657ba637b39",
     "feedfacedeadbeeffeedfacedeadbeefabaddad2",
     "42831ec2217774244b7221b784d0d49c"
     "e3aa212f2c02a4e035c17e2329aca12e"
     "21d514b25466931c7d8f6a5aac84aa05"
     "1ba30b396a0aac973d58e091",
     "5bc94fbc3221a5db94fae95ae7121a47"},
    {"NIST CAVP AES-128: empty message",
     AeadCipher::aes128_gcm,
     "11754cd72aec309bf52f7687212e8957",
     "3c819d9a9bed087615030b65",
     "",
     "",
     "",
     "250327c674aaf477aef2675748cf6971"},
    {"NIST CAVP AES-128: 16-byte message",
     AeadCipher::aes128_gcm,
     "7fddb57453c241d03efbed3ac44e371c",
     "ee283a3fc75575e33efd4887",
     "d5de42b461646c255c87bd2962d3b9a2",
     "",
     "2ccda4a5415cb91e135c2a0f78c9b2fd",
     "b36d1df9b9d5e596f83e8b7f52971cb3"},
    {"NIST CAVP AES-128: 16-byte message with associated data",
     AeadCipher::aes128_gcm,
     "c939cc13397c1d37de6ae0e1cb7c423c",
     "b3d8cc017cbb89b39e0f67e2",
     "c3b3c41f113a31b73d9a5cd432103069",
     "24825602bd12a984e0092d3e448eda5f",
     "93fe7d9e9bfd10348a5606e5cafa7354",
     "0032a1dc85f1c9786925a2e71d8272dd"},
    {"NIST CAVP AES-128: 32-byte message with associated data",
     AeadCipher::aes128_gcm,
     "298efa1ccf29cf62ae6824bfc19557fc",
     "6f58a93fe1d207fae4ed2f6d",
     "cc38bccd6bc536ad919b1395f5d63801f99f8068d65ca5ac63872daf16b93901",
     "021fafd238463973ffe80256e5b1c6b1",
     "dfce4e9cd291103d7fe4e63351d9e79d3dfd391e3267104658212da96521b7db",
     "542465ef599316f73a7a560509a2d9f2"},
    {"NIST CAVP AES-256: empty message",
     AeadCipher::aes256_gcm,
     "b52c505a37d78eda5dd34f20c22540ea1b58963cf8e5bf8ffa85f9f2492505b4",
     "516c33929df5a3284ff463d7",
     "",
     "",
     "",
     "bdc1ac884d332457a1d2664f168c76f0"},
    {"NIST CAVP AES-256: 16-byte message",
     AeadCipher::aes256_gcm,
     "31bdadd96698c204aa9ce1448ea94ae1fb4a9a0b3c9d773b51bb1822666b8f22",
     "0d18e06c7c725ac9e362e1ce",
     "2db5168e932556f8089a0622981d017d",
     "",
     "fa4362189661d163fcd6a56d8bf0405a",
     "d636ac1bbedd5cc3ee727dc2ab4a9489"},
    {"NIST CAVP AES-256: 16-byte message with associated data",
     AeadCipher::aes256_gcm,
     "92e11dcdaa866f5ce790fd24501f92509aacf4cb8b1339d50c9c1240935dd08b",
     "ac93a1a6145299bde902f21a",
     "2d71bcfa914e4ac045b2aa60955fad24",
     "1e0889016f67601c8ebea4943bc23ad6",
     "8995ae2e6df3dbf96fac7b7137bae67f",
     "eca5aa77d51d4a0a14d9c51e1da474ab"},
    {"NIST CAVP AES-256: 32-byte message with associated data",
     AeadCipher::aes256_gcm,
     "37ccdba1d929d6436c16bba5b5ff34deec88ed7df3d15d0f4ddf80c0c731ee1f",
     "5c1b21c8998ed6299006d3f9",
     "ad4260e3cdc76bcc10c7b2c06b80b3be948258e5ef20c508a81f51e96a518388",
     "22ed235946235a85a45bc5fad7140bfa",
     "3b335f8b08d33ccdcad228a74700f1007542a4d1e7fc1ebe3f447fe71af29816",
     "1fbf49cc46f458bf6e88f6370975e6d4"},
};

Bytes make_key(AeadCipher cipher, std::uint8_t seed)
{
    Bytes key(gcm_key_size(cipher));
    for (std::size_t i = 0; i < key.size(); ++i) {
        key[i] = static_cast<std::uint8_t>(seed + i * 17);
    }
    return key;
}

Bytes make_nonce(std::uint8_t seed)
{
    Bytes nonce(gcm_nonce_size);
    for (std::size_t i = 0; i < nonce.size(); ++i) {
        nonce[i] = static_cast<std::uint8_t>(seed + i * 29);
    }
    return nonce;
}

} // namespace

TEST_CASE(gcm_matches_spec_and_nist_known_answer_vectors)
{
    for (const GcmVector &vector : kVectors) {
        try {
            const Bytes key = hex(vector.key);
            const Bytes nonce = hex(vector.nonce);
            const Bytes plaintext = hex(vector.plaintext);
            const Bytes aad = hex(vector.aad);
            const Bytes expected_ciphertext = hex(vector.ciphertext);
            const Bytes expected_tag = hex(vector.tag);

            const Sealed sealed =
                encrypt_gcm(vector.cipher, key, nonce, plaintext, aad);
            CHECK(sealed.ciphertext == expected_ciphertext);
            CHECK_EQ(hex_of(sealed.tag), to_hex(expected_tag));
            CHECK(decrypt_gcm(vector.cipher, key, nonce, sealed, aad) ==
                  plaintext);
        } catch (const std::exception &error) {
            throw std::runtime_error(std::string(vector.name) + ": " +
                                     error.what());
        }
    }
}

TEST_CASE(gcm_key_size_reports_the_expected_lengths)
{
    CHECK_EQ(gcm_key_size(AeadCipher::aes128_gcm), std::size_t{16});
    CHECK_EQ(gcm_key_size(AeadCipher::aes256_gcm), std::size_t{32});
}

TEST_CASE(gcm_round_trips_messages_of_many_lengths)
{
    for (AeadCipher cipher : {AeadCipher::aes128_gcm, AeadCipher::aes256_gcm}) {
        const Bytes key = make_key(cipher, 3);
        const Bytes nonce = make_nonce(7);
        for (std::size_t length = 0; length <= 300; ++length) {
            Bytes plaintext(length);
            for (std::size_t i = 0; i < length; ++i) {
                plaintext[i] = static_cast<std::uint8_t>((i * 31 + 5) & 0xff);
            }
            for (std::size_t aad_length : {std::size_t{0}, std::size_t{13}}) {
                Bytes aad(aad_length, 0xa5);
                const Sealed sealed =
                    encrypt_gcm(cipher, key, nonce, plaintext, aad);
                CHECK_EQ(sealed.ciphertext.size(), plaintext.size());
                CHECK(decrypt_gcm(cipher, key, nonce, sealed, aad) == plaintext);
            }
        }
    }
}

TEST_CASE(gcm_rejects_keys_of_the_wrong_length)
{
    const Bytes nonce = make_nonce(1);
    for (std::size_t length : {std::size_t{0}, std::size_t{15}, std::size_t{17},
                               std::size_t{31}, std::size_t{33}}) {
        const Bytes key(length, 0);
        CHECK_THROWS(encrypt_gcm(AeadCipher::aes128_gcm, key, nonce, Bytes(1)),
                     InvalidArgument);
        CHECK_THROWS(encrypt_gcm(AeadCipher::aes256_gcm, key, nonce, Bytes(1)),
                     InvalidArgument);
    }
}

TEST_CASE(gcm_rejects_nonces_of_the_wrong_length)
{
    const Bytes key = make_key(AeadCipher::aes256_gcm, 2);
    for (std::size_t length : {std::size_t{0}, std::size_t{1}, std::size_t{8},
                               std::size_t{11}, std::size_t{13}, std::size_t{16}}) {
        const Bytes nonce(length, 0);
        CHECK_THROWS(encrypt_gcm(AeadCipher::aes256_gcm, key, nonce, Bytes(1)),
                     InvalidArgument);
    }
}

TEST_CASE(gcm_detects_every_single_bit_flip_in_the_tag)
{
    const Bytes key = make_key(AeadCipher::aes128_gcm, 9);
    const Bytes nonce = make_nonce(4);
    const Bytes plaintext = hex("61747461636b206174206461776e");
    Sealed sealed = encrypt_gcm(AeadCipher::aes128_gcm, key, nonce, plaintext);

    for (std::size_t byte = 0; byte < sealed.tag.size(); ++byte) {
        for (int bit = 0; bit < 8; ++bit) {
            Sealed modified = sealed;
            modified.tag[byte] ^= static_cast<std::uint8_t>(1u << bit);
            CHECK_THROWS(
                decrypt_gcm(AeadCipher::aes128_gcm, key, nonce, modified),
                AuthenticationError);
        }
    }
    CHECK(decrypt_gcm(AeadCipher::aes128_gcm, key, nonce, sealed) == plaintext);
}

TEST_CASE(gcm_detects_a_modified_ciphertext_byte)
{
    const Bytes key = make_key(AeadCipher::aes256_gcm, 11);
    const Bytes nonce = make_nonce(5);
    Bytes plaintext(40, 0x33);
    const Sealed sealed =
        encrypt_gcm(AeadCipher::aes256_gcm, key, nonce, plaintext);

    for (std::size_t position = 0; position < sealed.ciphertext.size();
         ++position) {
        Sealed modified = sealed;
        modified.ciphertext[position] ^= 0x80;
        CHECK_THROWS(
            decrypt_gcm(AeadCipher::aes256_gcm, key, nonce, modified),
            AuthenticationError);
    }
}

TEST_CASE(gcm_binds_associated_data_to_the_tag)
{
    const Bytes key = make_key(AeadCipher::aes256_gcm, 13);
    const Bytes nonce = make_nonce(6);
    const Bytes plaintext = hex("736563726574");
    const Bytes aad = hex("686561646572");

    const Sealed sealed =
        encrypt_gcm(AeadCipher::aes256_gcm, key, nonce, plaintext, aad);

    Bytes changed = aad;
    changed[0] ^= 0x01;
    CHECK_THROWS(
        decrypt_gcm(AeadCipher::aes256_gcm, key, nonce, sealed, changed),
        AuthenticationError);
    CHECK_THROWS(
        decrypt_gcm(AeadCipher::aes256_gcm, key, nonce, sealed),
        AuthenticationError);
    CHECK(decrypt_gcm(AeadCipher::aes256_gcm, key, nonce, sealed, aad) ==
          plaintext);
}

TEST_CASE(gcm_rejects_a_different_nonce_or_truncated_ciphertext)
{
    const Bytes key = make_key(AeadCipher::aes128_gcm, 17);
    const Bytes nonce = make_nonce(8);
    const Bytes plaintext(24, 0x7e);
    const Sealed sealed =
        encrypt_gcm(AeadCipher::aes128_gcm, key, nonce, plaintext);

    Bytes other_nonce = nonce;
    other_nonce[nonce.size() - 1] ^= 0x01;
    CHECK_THROWS(
        decrypt_gcm(AeadCipher::aes128_gcm, key, other_nonce, sealed),
        AuthenticationError);

    Sealed truncated = sealed;
    truncated.ciphertext.pop_back();
    CHECK_THROWS(
        decrypt_gcm(AeadCipher::aes128_gcm, key, nonce, truncated),
        AuthenticationError);

    Sealed extended = sealed;
    extended.ciphertext.push_back(0);
    CHECK_THROWS(
        decrypt_gcm(AeadCipher::aes128_gcm, key, nonce, extended),
        AuthenticationError);
}

TEST_CASE(gcm_nonce_reuse_exposes_the_xor_of_two_plaintexts)
{
    // Documents why a nonce must never be reused with the same key: GCM
    // turns into a stream cipher with a repeated keystream.
    const Bytes key = make_key(AeadCipher::aes128_gcm, 19);
    const Bytes nonce = make_nonce(9);
    const Bytes first = hex("00112233445566778899aabbccddeeff");
    const Bytes second = hex("ffeeddccbbaa99887766554433221100");

    const Sealed sealed_first =
        encrypt_gcm(AeadCipher::aes128_gcm, key, nonce, first);
    const Sealed sealed_second =
        encrypt_gcm(AeadCipher::aes128_gcm, key, nonce, second);

    CHECK(sealed_first.ciphertext != sealed_second.ciphertext);
    for (std::size_t i = 0; i < first.size(); ++i) {
        CHECK_EQ(static_cast<std::uint8_t>(
                     sealed_first.ciphertext[i] ^ sealed_second.ciphertext[i]),
                 static_cast<std::uint8_t>(first[i] ^ second[i]));
    }
}
