// Command-line front end for the Text-cipher library.
//
// Exit codes:
//   0  success
//   1  usage error (unknown option, missing value, missing passphrase)
//   2  input/output error
//   3  authentication failure (wrong passphrase or modified data)
//   4  malformed container
//   5  any other cryptographic or library failure

#include "textcipher/aes.hpp"
#include "textcipher/armor.hpp"
#include "textcipher/container.hpp"
#include "textcipher/hex.hpp"
#include "textcipher/kdf.hpp"
#include "textcipher/random.hpp"
#include "textcipher/types.hpp"

#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <stdexcept>
#include <string>
#include <string_view>

#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/opensslv.h>

#if defined(_WIN32)
#include <fcntl.h>
#include <io.h>
#endif

namespace {

constexpr const char *kVersion = "1.0.0";

struct UsageError : std::runtime_error {
    using std::runtime_error::runtime_error;
};

struct IoError : std::runtime_error {
    using std::runtime_error::runtime_error;
};

struct Options {
    std::string command;
    std::string input;
    std::string output;
    std::string passphrase_env;
    std::string passphrase_file;
    std::uint32_t iterations = textcipher::kdf_default_iterations;
    bool force = false;
    bool armor = false;
};

void print_usage(std::ostream &out)
{
    out << "Usage: text-cipher-cli <command> [options]\n"
           "\n"
           "Encrypt and decrypt files with a password. The encrypted format is\n"
           "the TCIF container: PBKDF2-HMAC-SHA256, AES-256-GCM and a random\n"
           "16-byte salt and 12-byte nonce for every encryption.\n"
           "\n"
           "Commands:\n"
           "  encrypt              encrypt input into a container\n"
           "  decrypt              decrypt a container back into plaintext\n"
           "  inspect              print the public header fields and sizes of a\n"
           "                       container (no passphrase is needed)\n"
           "  selftest             run built-in known-answer tests\n"
           "  version              print program and OpenSSL versions\n"
           "  help                 show this help\n"
           "\n"
           "Options:\n"
           "  -i, --input PATH     input file (default: stdin; '-' also means stdin)\n"
           "  -o, --output PATH    output file (default: stdout; '-' also means stdout)\n"
           "  -p, --passphrase-env VAR\n"
           "                       read the passphrase from environment variable VAR\n"
           "      --passphrase-file PATH\n"
           "                       read the passphrase from the first line of PATH\n"
           "      --iterations N   PBKDF2 iterations for encrypt (default 600000,\n"
           "                       allowed range 1..10000000)\n"
           "  -f, --force          overwrite an existing output file\n"
           "      --armor          write encrypt output as ASCII armor (decrypt\n"
           "                       detects armored input automatically)\n"
           "  -h, --help           show this help\n"
           "\n"
           "The passphrase is required for encrypt and decrypt and must be given\n"
           "exactly once, either through --passphrase-env or --passphrase-file.\n"
           "Prefer the file form: environment variables are visible to other\n"
           "processes of the same user on many systems.\n"
           "\n"
           "Exit codes: 0 success, 1 usage, 2 I/O, 3 authentication failure,\n"
           "4 malformed container, 5 other library failure.\n";
}

std::uint32_t parse_iterations(const std::string &text)
{
    if (text.empty()) {
        throw UsageError("--iterations needs a value");
    }
    std::uint64_t value = 0;
    for (char character : text) {
        if (character < '0' || character > '9') {
            throw UsageError("--iterations must be a decimal number");
        }
        value = value * 10 + static_cast<std::uint64_t>(character - '0');
        if (value > 0xffffffffULL) {
            throw UsageError("--iterations is too large");
        }
    }
    if (value == 0 || value > textcipher::kdf_max_iterations) {
        throw UsageError("--iterations must be between 1 and " +
                         std::to_string(textcipher::kdf_max_iterations));
    }
    return static_cast<std::uint32_t>(value);
}

Options parse_options(int argc, char **argv)
{
    Options options;
    if (argc < 2) {
        throw UsageError("missing command");
    }
    options.command = argv[1];
    if (options.command == "--help" || options.command == "-h") {
        options.command = "help";
        return options;
    }
    if (options.command == "--version" || options.command == "-V") {
        options.command = "version";
        return options;
    }

    auto value_after = [&](int &index, const std::string &option) {
        if (index + 1 >= argc) {
            throw UsageError(option + " needs a value");
        }
        return std::string(argv[++index]);
    };

    for (int index = 2; index < argc; ++index) {
        const std::string argument = argv[index];
        if (argument == "-h" || argument == "--help") {
            options.command = "help";
        } else if (argument == "-i" || argument == "--input") {
            options.input = value_after(index, argument);
        } else if (argument == "-o" || argument == "--output") {
            options.output = value_after(index, argument);
        } else if (argument == "-p" || argument == "--passphrase-env") {
            options.passphrase_env = value_after(index, argument);
        } else if (argument == "--passphrase-file") {
            options.passphrase_file = value_after(index, argument);
        } else if (argument == "--iterations") {
            options.iterations = parse_iterations(value_after(index, argument));
        } else if (argument == "-f" || argument == "--force") {
            options.force = true;
        } else if (argument == "--armor") {
            options.armor = true;
        } else if (!argument.empty() && argument[0] == '-') {
            throw UsageError("unknown option: " + argument);
        } else {
            throw UsageError("unexpected argument: " + argument);
        }
    }
    return options;
}

void set_binary_console()
{
#if defined(_WIN32)
    _setmode(_fileno(stdin), _O_BINARY);
    _setmode(_fileno(stdout), _O_BINARY);
#endif
}

textcipher::Bytes read_all(const std::string &path)
{
    if (path.empty() || path == "-") {
        std::string data((std::istreambuf_iterator<char>(std::cin)),
                         std::istreambuf_iterator<char>());
        if (std::cin.bad()) {
            throw IoError("failed to read standard input");
        }
        return textcipher::Bytes(data.begin(), data.end());
    }
    std::ifstream input(path, std::ios::binary);
    if (!input) {
        throw IoError("cannot open input file: " + path);
    }
    std::string data((std::istreambuf_iterator<char>(input)),
                     std::istreambuf_iterator<char>());
    if (input.bad()) {
        throw IoError("failed to read input file: " + path);
    }
    return textcipher::Bytes(data.begin(), data.end());
}

struct TempFileGuard {
    std::filesystem::path path;
    bool active = true;
    ~TempFileGuard()
    {
        if (active) {
            std::error_code ignored;
            std::filesystem::remove(path, ignored);
        }
    }
};

void write_all(const std::string &path, const textcipher::Bytes &data,
               bool force)
{
    const char *bytes = reinterpret_cast<const char *>(data.data());
    const std::streamsize size = static_cast<std::streamsize>(data.size());
    if (path.empty() || path == "-") {
        std::cout.write(bytes, size);
        std::cout.flush();
        if (!std::cout) {
            throw IoError("failed to write standard output");
        }
        return;
    }

    // Write to a temporary file next to the destination and rename it into
    // place once it is complete, so a failed or interrupted write never
    // leaves a truncated output file behind.
    const std::filesystem::path destination(path);
    std::filesystem::path temporary = destination;
    temporary += ".tmp-" + textcipher::to_hex(textcipher::random_bytes(8));
    TempFileGuard cleanup{temporary};

    std::ofstream output(temporary, std::ios::binary | std::ios::trunc);
    if (!output) {
        throw IoError("cannot create temporary output file next to: " + path);
    }
    output.write(bytes, size);
    output.flush();
    if (!output) {
        throw IoError("failed to write output file: " + path);
    }
    output.close();
    if (!output) {
        throw IoError("failed to close output file: " + path);
    }

    std::error_code rename_error;
    std::filesystem::rename(temporary, destination, rename_error);
    if (rename_error && force) {
        // Windows does not replace an existing file with rename(); remove the
        // destination first when the caller explicitly allowed overwriting.
        std::error_code remove_error;
        std::filesystem::remove(destination, remove_error);
        if (!remove_error) {
            rename_error.clear();
            std::filesystem::rename(temporary, destination, rename_error);
        }
    }
    if (rename_error) {
        throw IoError("cannot move the completed file into place: " + path +
                      ": " + rename_error.message());
    }
    cleanup.active = false;
}

std::string read_passphrase_from_file(const std::string &path)
{
    std::ifstream input(path, std::ios::binary);
    if (!input) {
        throw IoError("cannot open passphrase file: " + path);
    }
    std::string line;
    if (!std::getline(input, line)) {
        if (input.bad()) {
            throw IoError("failed to read passphrase file: " + path);
        }
        throw UsageError("passphrase file is empty: " + path);
    }
    if (!line.empty() && line.back() == '\r') {
        line.pop_back();
    }
    if (line.empty()) {
        throw UsageError("passphrase file contains an empty line: " + path);
    }
    return line;
}

void cleanse(std::string &secret)
{
    if (!secret.empty()) {
        OPENSSL_cleanse(&secret[0], secret.size());
    }
    secret.clear();
}

void ensure_output_available(const Options &options)
{
    if (options.force || options.output.empty() || options.output == "-") {
        return;
    }
    std::error_code error;
    const bool exists = std::filesystem::exists(options.output, error);
    if (error) {
        throw IoError("cannot inspect output path " + options.output + ": " +
                      error.message());
    }
    if (exists) {
        throw UsageError("output file already exists: " + options.output +
                         " (use --force to overwrite)");
    }
}

std::string obtain_passphrase(const Options &options)
{
    const bool from_env = !options.passphrase_env.empty();
    const bool from_file = !options.passphrase_file.empty();
    if (from_env == from_file) {
        throw UsageError(
            "exactly one of --passphrase-env and --passphrase-file is required");
    }
    std::string passphrase;
    if (from_env) {
        const char *value = std::getenv(options.passphrase_env.c_str());
        if (value == nullptr) {
            throw UsageError("environment variable " + options.passphrase_env +
                             " is not set");
        }
        passphrase = value;
    } else {
        passphrase = read_passphrase_from_file(options.passphrase_file);
    }
    if (passphrase.empty()) {
        cleanse(passphrase);
        throw UsageError("the passphrase must not be empty");
    }
    return passphrase;
}

int run_selftest()
{
    int checks = 0;
    auto check = [&](bool condition, const char *name) {
        ++checks;
        if (!condition) {
            throw std::runtime_error(std::string("self-test failed: ") + name);
        }
    };

    // NIST SP 800-38A F.2.1: first AES-128-CBC block.
    {
        const auto key = textcipher::from_hex("2b7e151628aed2a6abf7158809cf4f3c");
        const auto iv =
            textcipher::from_hex("000102030405060708090a0b0c0d0e0f");
        const auto plaintext =
            textcipher::from_hex("6bc1bee22e409f96e93d7e117393172a");
        if (!key || !iv || !plaintext) {
            throw std::runtime_error("self-test vector is malformed");
        }
        const textcipher::Bytes ciphertext = textcipher::encrypt_cbc(
            textcipher::BlockCipher::aes128_cbc, *key, *iv, *plaintext);
        check(textcipher::to_hex(ciphertext.data(), 16) ==
                  "7649abac8119b246cee98e9b12e9197d",
              "AES-128-CBC NIST vector");
        check(textcipher::decrypt_cbc(textcipher::BlockCipher::aes128_cbc,
                                      *key, *iv, ciphertext) == *plaintext,
              "AES-128-CBC round trip");
    }

    // GCM specification test case 2.
    {
        const auto key = textcipher::from_hex("00000000000000000000000000000000");
        const auto nonce = textcipher::from_hex("000000000000000000000000");
        const auto plaintext =
            textcipher::from_hex("00000000000000000000000000000000");
        if (!key || !nonce || !plaintext) {
            throw std::runtime_error("self-test vector is malformed");
        }
        const textcipher::Sealed sealed = textcipher::encrypt_gcm(
            textcipher::AeadCipher::aes128_gcm, *key, *nonce, *plaintext);
        check(textcipher::to_hex(sealed.tag.data(), sealed.tag.size()) ==
                  "ab6e47d42cec13bdf53a67b21257bddf",
              "AES-128-GCM tag");
        check(textcipher::decrypt_gcm(textcipher::AeadCipher::aes128_gcm, *key,
                                      *nonce, sealed) == *plaintext,
              "AES-128-GCM round trip");
    }

    // RFC 7914 section 11, first PBKDF2-HMAC-SHA256 vector.
    {
        const textcipher::Bytes salt{'s', 'a', 'l', 't'};
        check(textcipher::to_hex(textcipher::derive_key("passwd", salt, 1, 64)) ==
                  "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacb"
                  "c49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a197"
                  "83",
              "PBKDF2-HMAC-SHA256 RFC 7914 vector");
    }

    // Container round trip with pinned salt and nonce.
    {
        textcipher::SealOptions options;
        options.iterations = 2;
        options.salt = textcipher::Bytes(16, 0x11);
        options.nonce = textcipher::Bytes(12, 0x22);
        const textcipher::Bytes plaintext{'s', 'e', 'l', 'f', '-', 't', 'e',
                                          's', 't'};
        const textcipher::Bytes container =
            textcipher::encrypt_container(plaintext, "selftest", options);
        check(textcipher::to_hex(container.data(), 4) == "54434946",
              "container magic");
        check(textcipher::decrypt_container(container, "selftest") == plaintext,
              "container round trip");
    }

    std::cout << "selftest: " << checks << " checks passed\n";
    return 0;
}

int run(int argc, char **argv)
{
    const Options options = parse_options(argc, argv);
    if (options.command == "help") {
        print_usage(std::cout);
        return 0;
    }
    if (options.command == "version") {
        std::cout << "text-cipher " << kVersion << "\n";
        std::cout << "compiled against " << OPENSSL_VERSION_TEXT << "\n";
        std::cout << "running with " << OpenSSL_version(OPENSSL_VERSION) << "\n";
        return 0;
    }
    if (options.command == "selftest") {
        return run_selftest();
    }
    if (options.command != "encrypt" && options.command != "decrypt" &&
        options.command != "inspect") {
        throw UsageError("unknown command: " + options.command);
    }
    ensure_output_available(options);

    if (options.command != "encrypt" &&
        options.iterations != textcipher::kdf_default_iterations) {
        throw UsageError("--iterations only applies to encrypt");
    }
    if (options.command != "encrypt" && options.armor) {
        throw UsageError("--armor only applies to encrypt; decrypt detects "
                         "armored input automatically");
    }

    if (options.command == "inspect") {
        const textcipher::Bytes input = read_all(options.input);
        const textcipher::Bytes container =
            textcipher::looks_armored(input)
                ? textcipher::dearmor_container(input)
                : input;
        const textcipher::ContainerInfo info =
            textcipher::inspect_container(container);
        std::cout << "format: TCIF version "
                  << static_cast<int>(textcipher::container_version) << "\n";
        std::cout << "kdf: PBKDF2-HMAC-SHA256\n";
        std::cout << "aead: AES-256-GCM\n";
        std::cout << "iterations: " << info.iterations << "\n";
        std::cout << "salt: " << textcipher::to_hex(info.salt) << "\n";
        std::cout << "nonce: " << textcipher::to_hex(info.nonce) << "\n";
        std::cout << "ciphertext: " << info.ciphertext_size << " bytes\n";
        std::cout << "tag: " << info.tag_size << " bytes\n";
        return 0;
    }

    std::string passphrase = obtain_passphrase(options);
    struct PassphraseGuard {
        std::string &value;
        ~PassphraseGuard() { cleanse(value); }
    } guard{passphrase};

    const textcipher::Bytes input = read_all(options.input);
    if (options.command == "encrypt") {
        if (textcipher::kdf_iterations_below_recommendation(options.iterations)) {
            std::cerr << "warning: " << options.iterations
                      << " PBKDF2 iterations is below the recommended "
                      << textcipher::kdf_default_iterations << '\n';
        }
        textcipher::SealOptions seal_options;
        seal_options.iterations = options.iterations;
        textcipher::Bytes container =
            textcipher::encrypt_container(input, passphrase, seal_options);
        if (options.armor) {
            container = textcipher::armor_container(container);
        }
        write_all(options.output, container, options.force);
    } else {
        const textcipher::Bytes container =
            textcipher::looks_armored(input)
                ? textcipher::dearmor_container(input)
                : input;
        const textcipher::Bytes plaintext =
            textcipher::decrypt_container(container, passphrase);
        write_all(options.output, plaintext, options.force);
    }
    return 0;
}

} // namespace

int main(int argc, char **argv)
{
    set_binary_console();
    try {
        return run(argc, argv);
    } catch (const UsageError &error) {
        std::cerr << "error: " << error.what() << '\n'
                  << "Run 'text-cipher-cli --help' for usage.\n";
        return 1;
    } catch (const IoError &error) {
        std::cerr << "I/O error: " << error.what() << '\n';
        return 2;
    } catch (const textcipher::FormatError &error) {
        std::cerr << "format error: " << error.what() << '\n';
        return 4;
    } catch (const textcipher::AuthenticationError &error) {
        std::cerr << "decryption failed: " << error.what() << '\n';
        return 3;
    } catch (const textcipher::Error &error) {
        std::cerr << "error: " << error.what() << '\n';
        ERR_print_errors_fp(stderr);
        return 5;
    } catch (const std::exception &error) {
        std::cerr << "error: " << error.what() << '\n';
        return 5;
    }
}
