/* sha256.h - minimal SHA-256 (FIPS 180-4) */
#ifndef CMAIL_SHA256_H
#define CMAIL_SHA256_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint32_t h[8];
    uint64_t len;
    unsigned char buf[64];
    size_t buflen;
} CMAIL_SHA256_CTX;

void sha256_init(CMAIL_SHA256_CTX *c);
void sha256_update(CMAIL_SHA256_CTX *c, const void *data, size_t len);
void sha256_final(CMAIL_SHA256_CTX *c, unsigned char out[32]);
void sha256(const void *data, size_t len, unsigned char out[32]);
void sha256_hex(const void *data, size_t len, char out[65]);

#endif
