# Build rules for the Text-cipher example and library.
#
# OpenSSL is located with the usual flags. Override CXX, CPPFLAGS or LDLIBS
# to point the build at a non-default toolchain or OpenSSL installation, e.g.
#   make CXX=cc CPPFLAGS=-I/opt/openssl/include LDLIBS=-L/opt/openssl/lib -lcrypto

CXX ?= c++
CXXFLAGS ?= -std=c++17 -O2 -Wall -Wextra -Wpedantic
CPPFLAGS ?=
LDFLAGS ?=
LDLIBS ?= -lcrypto

# Windows toolchains (MinGW, Zig) do not append the executable suffix on
# their own when -o names a file without an extension.
ifeq ($(OS),Windows_NT)
EXE := .exe
PYTHON ?= python
else
EXE :=
PYTHON ?= python3
endif

DEMO := text-cipher$(EXE)
CLI := text-cipher-cli$(EXE)
BENCH := bench-text-cipher$(EXE)

SOURCES := Main.cpp
LIB_SOURCES := src/hex.cpp src/aes.cpp src/random.cpp src/kdf.cpp src/container.cpp src/base64.cpp src/armor.cpp
TEST_TARGET := text-cipher-tests$(EXE)
TEST_SOURCES := tests/test_main.cpp tests/test_hex.cpp tests/test_aes_cbc.cpp tests/test_aes_gcm.cpp tests/test_random.cpp tests/test_kdf.cpp tests/test_container.cpp tests/test_properties.cpp tests/test_robustness.cpp tests/test_base64.cpp tests/test_armor.cpp tests/test_large.cpp

.PHONY: all demo cli test interop check bench clean
all: demo cli

demo: $(DEMO)

cli: $(CLI)

$(DEMO): $(SOURCES) $(LIB_SOURCES)
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -Iinclude $(LDFLAGS) -o $@ $(SOURCES) $(LIB_SOURCES) $(LDLIBS)

$(CLI): tools/cli.cpp $(LIB_SOURCES)
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -Iinclude $(LDFLAGS) -o $@ tools/cli.cpp $(LIB_SOURCES) $(LDLIBS)

test: $(TEST_TARGET) $(CLI)
	./$(TEST_TARGET)
	$(PYTHON) tests/test_cli.py ./$(CLI)

interop: $(CLI)
	$(PYTHON) tests/interop_check.py ./$(CLI)

check: test interop
	./$(CLI) selftest

bench: $(BENCH)
	./$(BENCH)

$(BENCH): tools/bench.cpp $(LIB_SOURCES)
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -Iinclude $(LDFLAGS) -o $@ tools/bench.cpp $(LIB_SOURCES) $(LDLIBS)

$(TEST_TARGET): $(TEST_SOURCES) $(LIB_SOURCES)
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -Iinclude $(LDFLAGS) -o $@ $(TEST_SOURCES) $(LIB_SOURCES) $(LDLIBS)

clean:
	$(RM) $(DEMO) $(CLI) $(TEST_TARGET) $(BENCH) text-cipher.pdb text-cipher-cli.pdb text-cipher-tests.pdb bench-text-cipher.pdb
