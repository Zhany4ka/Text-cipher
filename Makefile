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
else
EXE :=
endif

DEMO := text-cipher$(EXE)

SOURCES := Main.cpp

.PHONY: all demo clean
all: demo

demo: $(DEMO)

$(DEMO): $(SOURCES)
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) $(LDFLAGS) -o $@ $(SOURCES) $(LDLIBS)

clean:
	$(RM) $(DEMO) text-cipher.pdb
