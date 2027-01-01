#include "test_framework.hpp"
#include "textcipher/aes.hpp"
#include "textcipher/container.hpp"
#include "textcipher/hex.hpp"
#include "textcipher/kdf.hpp"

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

Bytes ascii(std::string_view text)
{
    return Bytes(text.begin(), text.end());
}

SealOptions fixed_options(std::uint32_t iterations = 10)
{
    SealOptions options;
    options.iterations = iterations;
    options.salt = hex("000102030405060708090a0b0c0d0e0f");
    options.nonce = hex("a0a1a2a3a4a5a6a7a8a9aaab");
    return options;
}

std::uint32_t read_iterations(const Bytes &container)
{
    CHECK(container.size() >= container_header_size);
    return (static_cast<std::uint32_t>(container[8]) << 24) |
           (static_cast<std::uint32_t>(container[9]) << 16) |
           (static_cast<std::uint32_t>(container[10]) << 8) |
           static_cast<std::uint32_t>(container[11]);
}

Bytes fixed_plaintext()
{
    return hex("000102030405060708090a0b0c0d0e0f1011121314151617");
}

} // namespace

TEST_CASE(container_writes_the_documented_header)
{
    const SealOptions options = fixed_options(10);
    const Bytes plaintext = fixed_plaintext();
    const Bytes container =
        encrypt_container(plaintext, "passphrase", options);

    CHECK_EQ(container.size(), container_header_size + plaintext.size() +
                                   container_tag_size);
    CHECK_EQ(to_hex(container.data(), 4), std::string("54434946")); // "TCIF"
    CHECK_EQ(static_cast<int>(container[4]), 1);                   // version
    CHECK_EQ(static_cast<int>(container[5]), 1);                   // PBKDF2
    CHECK_EQ(static_cast<int>(container[6]), 1);                   // AES-256-GCM
    CHECK_EQ(static_cast<int>(container[7]), 0);                   // flags
    CHECK_EQ(read_iterations(container), std::uint32_t{10});
    CHECK_EQ(static_cast<int>(container[12]), 16); // salt length
    CHECK_EQ(static_cast<int>(container[13]), 12); // nonce length
    CHECK_EQ(static_cast<int>(container[14]), 16); // tag length
    CHECK_EQ(static_cast<int>(container[15]), 0);  // reserved
    CHECK_EQ(to_hex(container.data() + 16, 16), to_hex(options.salt));
    CHECK_EQ(to_hex(container.data() + 32, 12), to_hex(options.nonce));
    CHECK(decrypt_container(container, "passphrase") == plaintext);
}

TEST_CASE(container_is_deterministic_with_fixed_salt_and_nonce)
{
    const SealOptions options = fixed_options(7);
    const Bytes first =
        encrypt_container(ascii("same input"), "passphrase", options);
    const Bytes second =
        encrypt_container(ascii("same input"), "passphrase", options);
    CHECK(first == second);

    const Bytes different_plaintext =
        encrypt_container(ascii("other input"), "passphrase", options);
    CHECK(different_plaintext != first);

    SealOptions other = options;
    other.nonce = hex("b0b1b2b3b4b5b6b7b8b9babb");
    const Bytes other_nonce =
        encrypt_container(ascii("same input"), "passphrase", other);
    CHECK(other_nonce != first);
}

TEST_CASE(container_ciphertext_matches_direct_aes256_gcm_with_header_as_aad)
{
    const SealOptions options = fixed_options(5);
    const Bytes plaintext = fixed_plaintext();
    const Bytes container =
        encrypt_container(plaintext, "passphrase", options);

    const Bytes key =
        derive_key("passphrase", options.salt, options.iterations, 32);
    const Bytes header(container.begin(),
                       container.begin() + container_header_size);
    const Sealed sealed =
        encrypt_gcm(AeadCipher::aes256_gcm, key, options.nonce, plaintext,
                    header);

    CHECK_EQ(Bytes(container.begin() + container_header_size,
                   container.begin() + container_header_size +
                       plaintext.size()),
             sealed.ciphertext);
    CHECK_EQ(to_hex(container.data() + container.size() - container_tag_size,
                    container_tag_size),
             to_hex(sealed.tag.data(), sealed.tag.size()));
}

TEST_CASE(container_round_trips_plaintexts_of_many_sizes)
{
    for (std::size_t length :
         {std::size_t{0}, std::size_t{1}, std::size_t{15}, std::size_t{16},
          std::size_t{17}, std::size_t{31}, std::size_t{32}, std::size_t{63},
          std::size_t{64}, std::size_t{100}, std::size_t{255},
          std::size_t{256}, std::size_t{1000}, std::size_t{4096}}) {
        Bytes plaintext(length);
        for (std::size_t i = 0; i < length; ++i) {
            plaintext[i] = static_cast<std::uint8_t>((i * 13 + 7) & 0xff);
        }
        const SealOptions options = fixed_options(3);
        const Bytes container =
            encrypt_container(plaintext, "passphrase", options);
        CHECK_EQ(container.size(), container_header_size + length +
                                       container_tag_size);
        CHECK(decrypt_container(container, "passphrase") == plaintext);
    }
}

TEST_CASE(container_default_options_use_random_salt_and_nonce)
{
    const Bytes plaintext = ascii("top secret");
    const Bytes first = encrypt_container(plaintext, "passphrase");
    const Bytes second = encrypt_container(plaintext, "passphrase");

    CHECK(first != second);
    CHECK_EQ(first.size(), container_header_size + plaintext.size() +
                               container_tag_size);
    CHECK_EQ(read_iterations(first), kdf_default_iterations);
    CHECK_EQ(static_cast<int>(first[12]), 16);
    CHECK_EQ(static_cast<int>(first[13]), 12);
    CHECK(decrypt_container(first, "passphrase") == plaintext);
}

TEST_CASE(container_rejects_malformed_headers)
{
    const Bytes valid =
        encrypt_container(ascii("payload"), "passphrase", fixed_options(10));

    auto expect_format_error = [&](const Bytes &bad) {
        CHECK_THROWS(decrypt_container(bad, "passphrase"), FormatError);
    };

    { Bytes bad = valid; bad[0] ^= 0x01; expect_format_error(bad); }   // magic
    { Bytes bad = valid; bad[4] = 0; expect_format_error(bad); }       // version
    { Bytes bad = valid; bad[4] = 2; expect_format_error(bad); }
    { Bytes bad = valid; bad[5] = 0; expect_format_error(bad); }       // KDF id
    { Bytes bad = valid; bad[5] = 2; expect_format_error(bad); }
    { Bytes bad = valid; bad[6] = 0; expect_format_error(bad); }       // AEAD id
    { Bytes bad = valid; bad[6] = 2; expect_format_error(bad); }
    { Bytes bad = valid; bad[7] = 1; expect_format_error(bad); }       // flags
    { Bytes bad = valid; bad[7] = 0x80; expect_format_error(bad); }
    { Bytes bad = valid; bad[12] = 15; expect_format_error(bad); }     // salt length
    { Bytes bad = valid; bad[12] = 17; expect_format_error(bad); }
    { Bytes bad = valid; bad[13] = 11; expect_format_error(bad); }     // nonce length
    { Bytes bad = valid; bad[13] = 13; expect_format_error(bad); }
    { Bytes bad = valid; bad[14] = 15; expect_format_error(bad); }     // tag length
    { Bytes bad = valid; bad[14] = 17; expect_format_error(bad); }
    { Bytes bad = valid; bad[15] = 1; expect_format_error(bad); }      // reserved

    {
        Bytes bad = valid;
        bad[8] = bad[9] = bad[10] = bad[11] = 0; // zero iterations
        expect_format_error(bad);
    }
    {
        // 10,000,001 iterations: one above kdf_max_iterations.
        Bytes bad = valid;
        bad[8] = 0x00;
        bad[9] = 0x98;
        bad[10] = 0x96;
        bad[11] = 0x81;
        expect_format_error(bad);
    }
    {
        Bytes bad = valid;
        bad[8] = bad[9] = bad[10] = bad[11] = 0xff; // 4,294,967,295 iterations
        expect_format_error(bad);
    }

    expect_format_error(Bytes{});
    expect_format_error(Bytes(valid.begin(), valid.begin() + 59));
    expect_format_error(Bytes(59, 0x00));
    expect_format_error(Bytes(valid.begin(), valid.begin() + 10));
}

TEST_CASE(container_format_errors_describe_the_problem)
{
    const Bytes valid =
        encrypt_container(ascii("payload"), "passphrase", fixed_options(10));

    auto message_of = [&](const Bytes &bad) {
        try {
            (void)decrypt_container(bad, "passphrase");
        } catch (const FormatError &error) {
            return std::string(error.what());
        }
        CHECK(false);
        return std::string();
    };

    Bytes bad_magic = valid;
    bad_magic[0] = 'X';
    CHECK(message_of(bad_magic).find("magic") != std::string::npos);

    Bytes bad_version = valid;
    bad_version[4] = 9;
    const std::string version_message = message_of(bad_version);
    CHECK(version_message.find("version") != std::string::npos);
    CHECK(version_message.find('9') != std::string::npos);

    Bytes bad_iterations = valid;
    bad_iterations[8] = bad_iterations[9] = bad_iterations[10] =
        bad_iterations[11] = 0;
    CHECK(message_of(bad_iterations).find("iteration") != std::string::npos);

    Bytes too_short = valid;
    too_short.resize(59);
    CHECK(message_of(too_short).find("too short") != std::string::npos);
}

TEST_CASE(container_detects_tampering_of_authenticated_bytes)
{
    const Bytes plaintext(64, 0x5a);
    const Bytes valid =
        encrypt_container(plaintext, "passphrase", fixed_options(10));

    auto expect_auth_error = [&](const Bytes &bad) {
        CHECK_THROWS(decrypt_container(bad, "passphrase"), AuthenticationError);
    };

    { Bytes bad = valid; bad[16] ^= 0x01; expect_auth_error(bad); } // salt byte
    { Bytes bad = valid; bad[32] ^= 0x01; expect_auth_error(bad); } // nonce byte
    {
        // 10 -> 11 iterations: still in range, so the header parses but the
        // derived key differs and the tag no longer verifies.
        Bytes bad = valid;
        bad[11] = 11;
        expect_auth_error(bad);
    }
    { Bytes bad = valid; bad[44] ^= 0x01; expect_auth_error(bad); }
    {
        Bytes bad = valid;
        bad[44 + plaintext.size() - 1] ^= 0x01;
        expect_auth_error(bad);
    }
    { Bytes bad = valid; bad[bad.size() - 1] ^= 0x01; expect_auth_error(bad); }
    { Bytes bad = valid; bad.push_back(0x00); expect_auth_error(bad); }
    {
        Bytes bad = valid;
        bad.pop_back(); // the tag moves one byte earlier
        expect_auth_error(bad);
    }
    CHECK_THROWS(decrypt_container(valid, "wrong passphrase"),
                 AuthenticationError);

    // The untouched container still opens.
    CHECK(decrypt_container(valid, "passphrase") == plaintext);
}

TEST_CASE(container_rejects_invalid_encryption_options)
{
    const Bytes plaintext = ascii("x");

    SealOptions options = fixed_options();
    options.iterations = 0;
    CHECK_THROWS(encrypt_container(plaintext, "passphrase", options),
                 InvalidArgument);

    options = fixed_options();
    options.iterations = kdf_max_iterations + 1;
    CHECK_THROWS(encrypt_container(plaintext, "passphrase", options),
                 InvalidArgument);

    options = fixed_options();
    options.salt.pop_back();
    CHECK_THROWS(encrypt_container(plaintext, "passphrase", options),
                 InvalidArgument);

    options = fixed_options();
    options.nonce.push_back(0);
    CHECK_THROWS(encrypt_container(plaintext, "passphrase", options),
                 InvalidArgument);

    CHECK_THROWS(encrypt_container(plaintext, "", fixed_options()),
                 InvalidArgument);

    const Bytes valid = encrypt_container(plaintext, "passphrase", fixed_options());
    CHECK_THROWS(decrypt_container(valid, ""), InvalidArgument);
}

TEST_CASE(inspect_container_reports_header_fields_without_a_passphrase)
{
    const SealOptions options = fixed_options(12);
    const Bytes plaintext(100, 0x7a);
    const Bytes container =
        encrypt_container(plaintext, "passphrase", options);

    const ContainerInfo info = inspect_container(container);
    CHECK_EQ(info.iterations, std::uint32_t{12});
    CHECK_EQ(to_hex(info.salt), to_hex(options.salt));
    CHECK_EQ(to_hex(info.nonce), to_hex(options.nonce));
    CHECK_EQ(info.ciphertext_size, plaintext.size());
    CHECK_EQ(info.tag_size, container_tag_size);
    CHECK_EQ(info.salt.size(), container_salt_size);
    CHECK_EQ(info.nonce.size(), container_nonce_size);
}

TEST_CASE(inspect_container_handles_empty_plaintext_and_structural_damage)
{
    const Bytes empty_container =
        encrypt_container(Bytes{}, "passphrase", fixed_options(1));
    const ContainerInfo info = inspect_container(empty_container);
    CHECK_EQ(info.ciphertext_size, std::size_t{0});
    CHECK_EQ(empty_container.size(),
             container_header_size + container_tag_size);
    CHECK_EQ(info.iterations, std::uint32_t{1});

    Bytes bad_magic = empty_container;
    bad_magic[0] = 'X';
    CHECK_THROWS(inspect_container(bad_magic), FormatError);

    Bytes bad_iterations = empty_container;
    bad_iterations[8] = bad_iterations[9] = bad_iterations[10] =
        bad_iterations[11] = 0;
    CHECK_THROWS(inspect_container(bad_iterations), FormatError);

    CHECK_THROWS(inspect_container(Bytes(59, 0)), FormatError);

    // inspect_container checks structure only. A changed salt still parses,
    // and only decryption (which derives the key and verifies the tag)
    // reports the damage.
    Bytes tampered = empty_container;
    tampered[16] ^= 0x01;
    CHECK_EQ(static_cast<int>(inspect_container(tampered).salt[0]), 1);
    CHECK_THROWS(decrypt_container(tampered, "passphrase"),
                 AuthenticationError);
}

TEST_CASE(container_matches_independent_reference_vectors)
{
    // These bytes were produced with Python's hashlib.pbkdf2_hmac and
    // cryptography's AESGCM, independently of this implementation:
    //   passphrase "example-passphrase", salt 00..0f, nonce a0..ab,
    //   1000 iterations, AES-256-GCM with the 44-byte header as AAD.
    const std::string passphrase = "example-passphrase";
    const Bytes salt = hex("000102030405060708090a0b0c0d0e0f");
    const Bytes nonce = hex("a0a1a2a3a4a5a6a7a8a9aaab");
    const Bytes plaintext = hex(
        "546578742d63697068657220636f6e7461696e657220666f726d617420763120"
        "6578616d706c650a");
    const Bytes expected = hex(
        "5443494601010100000003e8100c1000000102030405060708090a0b0c0d0e0f"
        "a0a1a2a3a4a5a6a7a8a9aaab"
        "7a2971ed4304e2e1fbbbb1902e1652eda6be29ff53d61a59304962c34f70744f"
        "4b1180fe23931dd5"
        "9ef244b1a849fcefdf017507afba2f2d");

    SealOptions options;
    options.iterations = 1000;
    options.salt = salt;
    options.nonce = nonce;

    const Bytes container = encrypt_container(plaintext, passphrase, options);
    CHECK_EQ(to_hex(container), to_hex(expected));
    CHECK(decrypt_container(expected, passphrase) == plaintext);

    const ContainerInfo info = inspect_container(expected);
    CHECK_EQ(info.iterations, std::uint32_t{1000});
    CHECK_EQ(to_hex(info.salt), to_hex(salt));
    CHECK_EQ(to_hex(info.nonce), to_hex(nonce));
    CHECK_EQ(info.ciphertext_size, plaintext.size());
    CHECK_EQ(info.tag_size, container_tag_size);

    // The same parameters with an empty plaintext give a 60-byte container.
    const Bytes empty_expected = hex(
        "5443494601010100000003e8100c1000000102030405060708090a0b0c0d0e0f"
        "a0a1a2a3a4a5a6a7a8a9aaab"
        "1580fc3c0a69d1a00f808788a9c3be9f");
    const Bytes empty_container =
        encrypt_container(Bytes{}, passphrase, options);
    CHECK_EQ(to_hex(empty_container), to_hex(empty_expected));
    CHECK(decrypt_container(empty_expected, passphrase).empty());
}
