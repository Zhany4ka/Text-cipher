#include "test_framework.hpp"
#include "textcipher/container.hpp"
#include "textcipher/types.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

using namespace textcipher;

namespace {

Bytes ascii(std::string_view text)
{
    return Bytes(text.begin(), text.end());
}

SealOptions fast_options()
{
    SealOptions options;
    options.iterations = 1;
    options.salt = Bytes(container_salt_size, 0x11);
    options.nonce = Bytes(container_nonce_size, 0x22);
    return options;
}

// Decrypts `candidate` and returns 'F' for FormatError, 'A' for
// AuthenticationError, 'S' for unexpected success and '?' for any other
// exception type.
char classify(const Bytes &candidate)
{
    try {
        (void)decrypt_container(candidate, "passphrase");
        return 'S';
    } catch (const FormatError &) {
        return 'F';
    } catch (const AuthenticationError &) {
        return 'A';
    } catch (...) {
        return '?';
    }
}

} // namespace

TEST_CASE(every_single_bit_change_in_the_header_is_rejected_cleanly)
{
    const Bytes plaintext(32, 0x42);
    const Bytes valid =
        encrypt_container(plaintext, "passphrase", fast_options());

    for (std::size_t offset = 0; offset < container_header_size; ++offset) {
        for (int bit = 0; bit < 8; ++bit) {
            Bytes mutated = valid;
            mutated[offset] ^= static_cast<std::uint8_t>(1u << bit);
            const char result = classify(mutated);
            CHECK(result == 'F' || result == 'A');
        }
    }
}

TEST_CASE(every_truncation_and_short_append_is_rejected_cleanly)
{
    const Bytes plaintext = ascii("truncation robustness payload");
    const Bytes valid =
        encrypt_container(plaintext, "passphrase", fast_options());

    for (std::size_t length = 0; length < valid.size(); ++length) {
        const Bytes truncated(valid.begin(), valid.begin() +
                                                  static_cast<std::ptrdiff_t>(length));
        const char result = classify(truncated);
        CHECK(result == 'F' || result == 'A');
    }

    for (std::size_t extra = 1; extra <= 16; ++extra) {
        Bytes extended = valid;
        extended.insert(extended.end(), extra, 0x00);
        const char result = classify(extended);
        CHECK(result == 'A');
    }
}

TEST_CASE(random_buffers_with_a_valid_magic_only_raise_library_errors)
{
    // Deterministic xorshift64* so failures are reproducible.
    std::uint64_t state = 0x1234abcd5678ef90ULL;
    auto next = [&state]() {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        return state * 2685821657736338717ULL;
    };

    for (int case_index = 0; case_index < 300; ++case_index) {
        const std::size_t length =
            container_header_size + container_tag_size +
            static_cast<std::size_t>(next() % 33);
        Bytes candidate(length);
        for (std::uint8_t &value : candidate) {
            value = static_cast<std::uint8_t>(next() >> 56);
        }
        // Force the magic so that parsing continues past the first check.
        candidate[0] = 'T';
        candidate[1] = 'C';
        candidate[2] = 'I';
        candidate[3] = 'F';
        const char result = classify(candidate);
        CHECK(result == 'F' || result == 'A');
    }
}
