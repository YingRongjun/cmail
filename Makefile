# cmail - mail server (SMTP/POP3/IMAP) in plain C
CC      ?= gcc
# N-1 hardening: stack canaries + fortify (snprintf/memcpy bounds checking)
CFLAGS  ?= -O2 -Wall -Wextra -Wshadow -std=c99 \
           -D_POSIX_C_SOURCE=200809L -D_DEFAULT_SOURCE \
           -fstack-protector-strong -D_FORTIFY_SOURCE=2

# OpenSSL headers/libs: system libssl-dev when present, else the
# no-root vendored copy extracted from the libssl-dev .deb at
# ~/toolchain/ssl-dev (see README).
SSL_DEV ?= $(HOME)/toolchain/ssl-dev
# Debian/Ubuntu keep the generated opensslconf.h in the triplet dir
SSL_INC := $(if $(wildcard /usr/include/openssl/ssl.h),,-I$(SSL_DEV)/usr/include -I$(SSL_DEV)/usr/include/x86_64-linux-gnu)
SSL_LDFLAGS := $(if $(wildcard /usr/include/openssl/ssl.h),,-L$(SSL_DEV)/usr/lib/x86_64-linux-gnu)
SSL_LIBS := -lssl -lcrypto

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
