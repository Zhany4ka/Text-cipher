#pragma once

// A deliberately small test harness: tests register themselves at start-up
// and main() runs every registered test, reporting the first failure.

#include <exception>
#include <functional>
#include <cstdint>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace testfw {

struct TestCase {
    std::string name;
    void (*function)();
};

inline std::vector<TestCase> &registry()
{
    static std::vector<TestCase> tests;
    return tests;
}

struct Registrar {
    Registrar(const char *name, void (*function)())
    {
        registry().push_back(TestCase{name, function});
    }
};

inline std::string location(const char *file, int line)
{
    return std::string(file) + ":" + std::to_string(line);
}

inline void fail(const char *file, int line, const std::string &message)
{
    throw std::runtime_error(location(file, line) + ": " + message);
}

template <typename T>
std::string display(const T &value)
{
    std::ostringstream stream;
    stream << value;
    return stream.str();
}

inline std::string display(const std::vector<std::uint8_t> &value)
{
    std::ostringstream stream;
    stream << '[' << value.size() << " bytes:";
    static constexpr char digits[] = "0123456789abcdef";
    for (std::uint8_t byte : value) {
        stream << ' ' << digits[byte >> 4] << digits[byte & 0x0f];
    }
    stream << ']';
    return stream.str();
}

} // namespace testfw

#define TEST_CASE(name)                                                        \
    static void name();                                                        \
    static ::testfw::Registrar name##_registrar(#name, &name);                 \
    static void name()

#define CHECK(condition)                                                       \
    do {                                                                       \
        if (!(condition)) {                                                    \
            ::testfw::fail(__FILE__, __LINE__, "CHECK failed: " #condition);   \
        }                                                                      \
    } while (false)

#define CHECK_EQ(actual, expected)                                             \
    do {                                                                       \
        const auto actual_value = (actual);                                    \
        const auto expected_value = (expected);                                \
        if (!(actual_value == expected_value)) {                               \
            ::testfw::fail(__FILE__, __LINE__,                                 \
                           std::string("CHECK_EQ failed: " #actual " == " #expected "\n  actual:   ") + \
                               ::testfw::display(actual_value) +               \
                               "\n  expected: " +                              \
                               ::testfw::display(expected_value));             \
        }                                                                      \
    } while (false)

#define CHECK_THROWS(expression, exception_type)                               \
    do {                                                                       \
        bool caught = false;                                                   \
        try {                                                                  \
            (void)(expression);                                                \
        } catch (const exception_type &) {                                     \
            caught = true;                                                     \
        }                                                                      \
        if (!caught) {                                                         \
            ::testfw::fail(__FILE__, __LINE__,                                 \
                           "expected " #exception_type " from " #expression);  \
        }                                                                      \
    } while (false)
