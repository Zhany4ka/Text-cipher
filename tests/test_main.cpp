#include "test_framework.hpp"

#include <cstring>
#include <exception>
#include <iostream>

int main(int argc, char **argv)
{
    const char *filter = argc > 1 ? argv[1] : nullptr;
    int passed = 0;
    int failed = 0;

    for (const auto &test : testfw::registry()) {
        if (filter != nullptr && std::strstr(test.name.c_str(), filter) == nullptr) {
            continue;
        }
        try {
            test.function();
            ++passed;
            std::cout << "ok   " << test.name << '\n';
        } catch (const std::exception &error) {
            ++failed;
            std::cout << "FAIL " << test.name << "\n     " << error.what() << '\n';
        }
    }

    std::cout << (failed == 0 ? "PASS" : "FAIL") << ": " << passed
              << " passed, " << failed << " failed\n";
    if (passed == 0 && failed == 0) {
        std::cout << "no tests matched\n";
        return 1;
    }
    return failed == 0 ? 0 : 1;
}
