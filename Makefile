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

SOURCES := Main.cpp

.PHONY: all demo clean
all: demo

demo: text-cipher

text-cipher: $(SOURCES)
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) $(LDFLAGS) -o $@ $(SOURCES) $(LDLIBS)

clean:
	$(RM) text-cipher
