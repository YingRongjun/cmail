# cmail - mail server (SMTP/POP3/IMAP) in plain C
CC      ?= gcc
# N-1 hardening: stack canaries + fortify (snprintf/memcpy bounds checking)
# Size flags (2026-12 review): -Os instead of -O2, per-function/-data
# sections with --gc-sections to drop unused code, and -s to strip the
# symbol table. Together with the dynamic OpenSSL link (note below) this
# takes both binaries from ~6 MB to well under 200 KB; the daemon is
# I/O-bound, so -O2 vs -Os does not show up in the test suites.
# `make CFLAGS="-O2 -g ..."` restores a debuggable/perf build; the asan
# target overrides CFLAGS entirely and keeps -g.
CFLAGS  ?= -Os -Wall -Wextra -Wshadow -std=c99 \
           -D_POSIX_C_SOURCE=200809L -D_DEFAULT_SOURCE \
           -fstack-protector-strong -D_FORTIFY_SOURCE=2 \
           -ffunction-sections -fdata-sections -Wl,--gc-sections -s

# OpenSSL headers/libs: system libssl-dev when present, else the
# no-root vendored copy extracted from the libssl-dev .deb at
# ~/toolchain/ssl-dev (see README).
SSL_DEV ?= $(HOME)/toolchain/ssl-dev
# Debian/Ubuntu keep the generated opensslconf.h in the triplet dir
SSL_INC := $(if $(wildcard /usr/include/openssl/ssl.h),,-I$(SSL_DEV)/usr/include -I$(SSL_DEV)/usr/include/x86_64-linux-gnu)
SSL_LDFLAGS := $(if $(wildcard /usr/include/openssl/ssl.h),,-L$(SSL_DEV)/usr/lib/x86_64-linux-gnu)
SSL_LIBS := -lssl -lcrypto
# The .deb copy in SSL_DEV ships broken libssl.so symlinks — the versioned
# libs were never extracted — so -lssl silently falls back to libssl.a and
# bakes all of OpenSSL (aes-gcm-avx512, nistz256, …) into both binaries:
# ~6 MB each instead of ~200 KB. Fix once on the machine:
#   cp /usr/lib/x86_64-linux-gnu/libssl.so.3 \
#      /usr/lib/x86_64-linux-gnu/libcrypto.so.3 \
#      ~/toolchain/ssl-dev/usr/lib/x86_64-linux-gnu/
# After that -lssl resolves to the shared object, and the SONAME
# (libssl.so.3) resolves from the system library dir at runtime.
ifeq ($(wildcard /usr/include/openssl/ssl.h),)
ifeq ($(wildcard $(SSL_DEV)/usr/lib/x86_64-linux-gnu/libssl.so.3),)
$(warning libssl.so.3 missing from the vendored ssl-dev lib dir: OpenSSL will link statically and the binaries stay large (see the Makefile note))
endif
endif

# include paths live in CPPFLAGS, not CFLAGS: `make CFLAGS=...` (sanitizer
# builds) must not silently drop them
CPPFLAGS += -Ithird_party/cjson $(SSL_INC)

SMTP_PORT ?= 2525
POP3_PORT ?= 1110
IMAP_PORT ?= 1143
# TLS-only by default: the daemon refuses plaintext ports
SMTPS_PORT ?= 465
POP3S_PORT ?= 995
IMAPS_PORT ?= 993

ALL_SRC := $(wildcard src/*.c)
DAEMON_SRC := $(filter-out src/cmailctl.c,$(ALL_SRC)) third_party/cjson/cJSON.c
CTL_SRC := src/cmailctl.c src/util.c src/config.c src/log.c src/tls.c \
           src/sha256.c src/auth.c src/dkim.c src/greylist.c third_party/cjson/cJSON.c

all: cmaild cmailctl

cmaild: $(DAEMON_SRC) src/common.h src/sha256.h third_party/cjson/cJSON.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -o $@ $(DAEMON_SRC) $(SSL_LDFLAGS) $(SSL_LIBS)

cmailctl: $(CTL_SRC) src/common.h src/sha256.h third_party/cjson/cJSON.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -o $@ $(CTL_SRC) $(SSL_LDFLAGS) $(SSL_LIBS)

test: all
	python3 tests/test_suite.py 127.0.0.1 $(SMTPS_PORT) $(POP3S_PORT) $(IMAPS_PORT) tls

# AddressSanitizer + LeakSanitizer build. Run the test suites against such a
# build with tests/asan_run.sh (it works in a scratch copy, so production is
# not disturbed).
ASAN_CFLAGS = -O1 -g -fsanitize=address -fno-omit-frame-pointer -std=c99 \
              -D_POSIX_C_SOURCE=200809L -D_DEFAULT_SOURCE
asan:
	$(MAKE) CFLAGS="$(ASAN_CFLAGS)" all

clean:
	rm -f cmaild cmailctl

.PHONY: all asan clean test
