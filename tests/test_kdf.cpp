#include "test_framework.hpp"
#include "textcipher/hex.hpp"
#include "textcipher/kdf.hpp"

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

Bytes ascii(std::string_view text)
{
    return Bytes(text.begin(), text.end());
}

} // namespace

TEST_CASE(kdf_matches_rfc_7914_pbkdf2_hmac_sha256_vectors)
{
    // RFC 7914, section 11.
    CHECK_EQ(to_hex(derive_key("passwd", ascii("salt"), 1, 64)),
             std::string("55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57"
                         "c20dacbc49ca9cccf179b645991664b39d77ef317c71b845b1e30bd"
                         "509112041d3a19783"));

    CHECK_EQ(to_hex(derive_key("Password", ascii("NaCl"), 80000, 64)),
             std::string("4ddcd8f60b98be21830cee5ef22701f9641a4418d04c0414aeff0887"
                         "6b34ab56a1d425a1225833549adb841b51c9b3176a272bdebba1d07"
                         "8478f62b397f33c8d"));
}

TEST_CASE(kdf_matches_vectors_cross_checked_with_python_hashlib)
{
    CHECK_EQ(to_hex(derive_key("passwd", ascii("salt"), 2, 64)),
             std::string("2d412f896e76685e30df569f0a740634e31f031f749d607d9e44210b"
                         "ffb91a6ab670f500c78862001959f7d7b9f96afb3605700298acb14"
                         "427e0239463c66f20"));
    CHECK_EQ(to_hex(derive_key("passwd", ascii("salt"), 4096, 64)),
             std::string("21943fd5b7a10905c38fad60157ff498e1e81df1e03254325682a74d"
                         "ca3b2be8f3ab1ccb49d0a5095e69792ba334c6fdaf55d266a9922c"
                         "760d3c5f5c3ec22c52"));
    CHECK_EQ(to_hex(derive_key("passwd", ascii("salt"), 80000, 64)),
             std::string("f5425a9368edddad5cf28116d61d66a3a7b69d63e204f6eadbc0a38e"
                         "d87e35e6629eab836190e52bf183fea1deeb7f2ab1be3dd214d1cf"
                         "15a5e887e4deada47c"));
    CHECK_EQ(to_hex(derive_key("password", ascii("password"), 1, 32)),
             std::string("b2807b7bfb7e475cbffd8141e9869b39e6b942765679a71ed2bdd75c"
                         "fe65b84d"));
    CHECK_EQ(to_hex(derive_key("password", ascii("password"), 4096, 32)),
             std::string("9446e2c5ca10e6da1894b7266fea28fa5695ec3485acb77ecf35efb4"
                         "a01248d5"));
}

TEST_CASE(kdf_longer_outputs_extend_shorter_ones)
{
    // PBKDF2 is defined so that a shorter derived key is a prefix of a longer
    // one for the same inputs.
    const Bytes short_key = derive_key("correct horse", ascii("salt-1234"), 100, 16);
    const Bytes long_key = derive_key("correct horse", ascii("salt-1234"), 100, 64);
    CHECK_EQ(Bytes(long_key.begin(), long_key.begin() + 16), short_key);
}

TEST_CASE(kdf_changes_with_every_input)
{
    const Bytes salt = ascii("0123456789abcdef");
    const Bytes base = derive_key("passphrase", salt, 10, 32);
    CHECK(derive_key("passphrasf", salt, 10, 32) != base);
    CHECK(derive_key("passphrase", ascii("0123456789abcdeg"), 10, 32) != base);
    CHECK(derive_key("passphrase", salt, 11, 32) != base);
    CHECK(derive_key("passphrase", salt, 10, 16) != base);
    CHECK(base.size() == 32);
}

TEST_CASE(kdf_accepts_binary_salts_and_long_passphrases)
{
    const Bytes salt{0x00, 0xff, 0x10, 0x80, 0x00, 0x7f, 0x01, 0xfe};
    const Bytes first = derive_key("passphrase", salt, 5, 32);
    const Bytes second = derive_key("passphrase", salt, 5, 32);
    CHECK(first == second);
    CHECK_EQ(first.size(), std::size_t{32});

    const std::string long_passphrase(10000, 'x');
    CHECK_EQ(derive_key(long_passphrase, salt, 1, 16).size(), std::size_t{16});
}

TEST_CASE(kdf_rejects_invalid_parameters)
{
    const Bytes salt = ascii("salt-1234");
    CHECK_THROWS(derive_key("", salt, 1, 32), InvalidArgument);
    CHECK_THROWS(derive_key("passphrase", Bytes{}, 1, 32), InvalidArgument);
    CHECK_THROWS(derive_key("passphrase", Bytes(kdf_max_salt_size + 1, 0), 1, 32),
                 InvalidArgument);
    CHECK_THROWS(derive_key("passphrase", salt, 0, 32), InvalidArgument);
    CHECK_THROWS(derive_key("passphrase", salt, kdf_max_iterations + 1, 32),
                 InvalidArgument);
    CHECK_THROWS(derive_key("passphrase", salt, 1, 0), InvalidArgument);
    CHECK_THROWS(derive_key("passphrase", salt, 1, kdf_max_key_size + 1),
                 InvalidArgument);
}

TEST_CASE(kdf_accepts_the_documented_size_limits)
{
    const Bytes largest_salt(kdf_max_salt_size, 0x5a);
    CHECK_EQ(derive_key("p", largest_salt, 1, kdf_max_key_size).size(),
             kdf_max_key_size);
    CHECK_EQ(derive_key("p", Bytes(1, 0x00), 1, 1).size(), std::size_t{1});
}

TEST_CASE(kdf_recommendation_threshold_is_the_documented_default)
{
    CHECK(!kdf_iterations_below_recommendation(kdf_default_iterations));
    CHECK(!kdf_iterations_below_recommendation(kdf_max_iterations));
    CHECK(kdf_iterations_below_recommendation(kdf_default_iterations - 1));
    CHECK(kdf_iterations_below_recommendation(1));
    CHECK(kdf_iterations_below_recommendation(0));
    CHECK_EQ(kdf_default_iterations, std::uint32_t{600000});
    CHECK_EQ(kdf_max_iterations, std::uint32_t{10000000});
}
