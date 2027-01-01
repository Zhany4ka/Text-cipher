#include "textcipher/container.hpp"

#include "textcipher/aes.hpp"
#include "textcipher/random.hpp"
#include "openssl_util.hpp"

#include <algorithm>
#include <string>

namespace textcipher {
namespace {

constexpr std::uint8_t kMagic[4] = {'T', 'C', 'I', 'F'};

constexpr std::size_t kOffsetVersion = 4;
constexpr std::size_t kOffsetKdf = 5;
constexpr std::size_t kOffsetAead = 6;
constexpr std::size_t kOffsetFlags = 7;
constexpr std::size_t kOffsetIterations = 8;
constexpr std::size_t kOffsetSaltLength = 12;
constexpr std::size_t kOffsetNonceLength = 13;
constexpr std::size_t kOffsetTagLength = 14;
constexpr std::size_t kOffsetReserved = 15;
constexpr std::size_t kOffsetSalt = 16;
constexpr std::size_t kOffsetNonce = 32;

static_assert(kOffsetSalt + container_salt_size == kOffsetNonce,
              "salt must be followed by the nonce");
static_assert(kOffsetNonce + container_nonce_size == container_header_size,
              "header layout mismatch");

void write_u32_be(std::uint8_t *out, std::uint32_t value)
{
    out[0] = static_cast<std::uint8_t>((value >> 24) & 0xff);
    out[1] = static_cast<std::uint8_t>((value >> 16) & 0xff);
    out[2] = static_cast<std::uint8_t>((value >> 8) & 0xff);
    out[3] = static_cast<std::uint8_t>(value & 0xff);
}

std::uint32_t read_u32_be(const std::uint8_t *in)
{
    return (static_cast<std::uint32_t>(in[0]) << 24) |
           (static_cast<std::uint32_t>(in[1]) << 16) |
           (static_cast<std::uint32_t>(in[2]) << 8) |
           static_cast<std::uint32_t>(in[3]);
}

std::string decimal(std::uint8_t value)
{
    return std::to_string(static_cast<unsigned int>(value));
}

} // namespace

ContainerInfo inspect_container(const Bytes &container)
{
    if (container.size() < container_header_size + container_tag_size) {
        throw FormatError("container is too short: at least " +
                          std::to_string(container_header_size +
                                         container_tag_size) +
                          " bytes are required");
    }

    const std::uint8_t *const data = container.data();
    if (!std::equal(kMagic, kMagic + sizeof kMagic, data)) {
        throw FormatError("not a Text-cipher container: bad magic");
    }
    if (data[kOffsetVersion] != container_version) {
        throw FormatError("unsupported container version: " +
                          decimal(data[kOffsetVersion]));
    }
    if (data[kOffsetKdf] != container_kdf_pbkdf2_sha256) {
        throw FormatError("unsupported key derivation function id: " +
                          decimal(data[kOffsetKdf]));
    }
    if (data[kOffsetAead] != container_aead_aes256_gcm) {
        throw FormatError("unsupported AEAD algorithm id: " +
                          decimal(data[kOffsetAead]));
    }
    if (data[kOffsetFlags] != 0) {
        throw FormatError("unsupported container flags: " +
                          decimal(data[kOffsetFlags]));
    }

    const std::uint32_t iterations = read_u32_be(data + kOffsetIterations);
    if (iterations == 0 || iterations > kdf_max_iterations) {
        throw FormatError("iteration count out of range: " +
                          std::to_string(iterations));
    }
    if (data[kOffsetSaltLength] != container_salt_size) {
        throw FormatError("unexpected salt length: " +
                          decimal(data[kOffsetSaltLength]));
    }
    if (data[kOffsetNonceLength] != container_nonce_size) {
        throw FormatError("unexpected nonce length: " +
                          decimal(data[kOffsetNonceLength]));
    }
    if (data[kOffsetTagLength] != container_tag_size) {
        throw FormatError("unexpected tag length: " +
                          decimal(data[kOffsetTagLength]));
    }
    if (data[kOffsetReserved] != 0) {
        throw FormatError("reserved header byte is not zero");
    }

    ContainerInfo info;
    info.iterations = iterations;
    info.salt.assign(data + kOffsetSalt,
                     data + kOffsetSalt + container_salt_size);
    info.nonce.assign(data + kOffsetNonce,
                      data + kOffsetNonce + container_nonce_size);
    info.ciphertext_size =
        container.size() - container_header_size - container_tag_size;
    info.tag_size = container_tag_size;
    return info;
}

Bytes encrypt_container(const Bytes &plaintext, std::string_view passphrase,
                        const SealOptions &options)
{
    if (options.iterations == 0 || options.iterations > kdf_max_iterations) {
        throw InvalidArgument("PBKDF2 iteration count must be between 1 and " +
                              std::to_string(kdf_max_iterations));
    }
    if (!options.salt.empty() && options.salt.size() != container_salt_size) {
        throw InvalidArgument("salt override must be exactly " +
                              std::to_string(container_salt_size) + " bytes");
    }
    if (!options.nonce.empty() &&
        options.nonce.size() != container_nonce_size) {
        throw InvalidArgument("nonce override must be exactly " +
                              std::to_string(container_nonce_size) + " bytes");
    }

    const Bytes salt = options.salt.empty()
                           ? random_bytes(container_salt_size)
                           : options.salt;
    const Bytes nonce = options.nonce.empty()
                            ? random_bytes(container_nonce_size)
                            : options.nonce;

    Bytes key = derive_key(passphrase, salt, options.iterations, 32);
    detail::CleanseOnExit key_guard(key);

    Bytes header(container_header_size, 0);
    std::copy(kMagic, kMagic + sizeof kMagic, header.begin());
    header[kOffsetVersion] = container_version;
    header[kOffsetKdf] = container_kdf_pbkdf2_sha256;
    header[kOffsetAead] = container_aead_aes256_gcm;
    header[kOffsetFlags] = 0;
    write_u32_be(header.data() + kOffsetIterations, options.iterations);
    header[kOffsetSaltLength] = static_cast<std::uint8_t>(container_salt_size);
    header[kOffsetNonceLength] =
        static_cast<std::uint8_t>(container_nonce_size);
    header[kOffsetTagLength] = static_cast<std::uint8_t>(container_tag_size);
    header[kOffsetReserved] = 0;
    std::copy(salt.begin(), salt.end(), header.begin() + kOffsetSalt);
    std::copy(nonce.begin(), nonce.end(), header.begin() + kOffsetNonce);

    const Sealed sealed = encrypt_gcm(AeadCipher::aes256_gcm, key, nonce,
                                      plaintext, header);

    Bytes container;
    container.reserve(header.size() + sealed.ciphertext.size() +
                      sealed.tag.size());
    container.insert(container.end(), header.begin(), header.end());
    container.insert(container.end(), sealed.ciphertext.begin(),
                     sealed.ciphertext.end());
    container.insert(container.end(), sealed.tag.begin(), sealed.tag.end());
    return container;
}

Bytes decrypt_container(const Bytes &container, std::string_view passphrase)
{
    const ContainerInfo info = inspect_container(container);
    const std::uint8_t *const data = container.data();
    const Bytes aad(data, data + container_header_size);

    Sealed sealed;
    sealed.ciphertext.assign(
        data + container_header_size,
        data + container_header_size + info.ciphertext_size);
    std::copy(data + container.size() - container_tag_size,
              data + container.size(), sealed.tag.begin());

    Bytes key = derive_key(passphrase, info.salt, info.iterations, 32);
    detail::CleanseOnExit key_guard(key);
    return decrypt_gcm(AeadCipher::aes256_gcm, key, info.nonce, sealed, aad);
}

} // namespace textcipher
