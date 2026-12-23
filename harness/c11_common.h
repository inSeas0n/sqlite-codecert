#ifndef SQLITE_CODECERT_C11_COMMON_H
#define SQLITE_CODECERT_C11_COMMON_H

#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Verbatim sentinel decoding matching harness/c11_parity_runner.py */
static inline const char *sq_decode_opt_str(const char *tok) {
    if (tok == NULL || strcmp(tok, "__NULL__") == 0)
        return NULL;
    if (strcmp(tok, "__EMPTY__") == 0)
        return "";
    return tok;
}

static inline int sq_hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Decodes hex string (or "-" for empty) into out; returns byte count or -1. */
static inline int sq_decode_hex(const char *tok, unsigned char *out, size_t cap) {
    if (tok == NULL || strcmp(tok, "-") == 0)
        return 0;
    size_t len = strlen(tok);
    if ((len % 2) != 0 || (len / 2) > cap)
        return -1;
    for (size_t i = 0; i < len / 2; i++) {
        int hi = sq_hex_nibble(tok[2 * i]);
        int lo = sq_hex_nibble(tok[2 * i + 1]);
        if (hi < 0 || lo < 0)
            return -1;
        out[i] = (unsigned char)((hi << 4) | lo);
    }
    return (int)(len / 2);
}

static inline void sq_emit_result(const char *vid, const char *cid, int bit) {
    printf("RESULT %s %s %d\n", vid, cid, bit);
}

#endif /* SQLITE_CODECERT_C11_COMMON_H */
