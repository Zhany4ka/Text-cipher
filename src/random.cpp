#include "textcipher/random.hpp"

#include "openssl_util.hpp"

#include <climits>

#include <openssl/rand.h>

namespace textcipher {

Bytes random_bytes(std::size_t count)
{
    if (count == 0) {
        return Bytes{};
    }
    if (count > static_cast<std::size_t>(INT_MAX)) {
        throw InvalidArgument(
            "random byte request is too large for RAND_bytes");
    }
    Bytes out(count);
    detail::require(RAND_bytes(out.data(), static_cast<int>(count)),
                    "RAND_bytes");
    return out;
}

} // namespace textcipher
