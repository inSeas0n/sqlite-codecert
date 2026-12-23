/*
 * c11_slot1_core.c — Live WSL2 clang-18 ASan+UBSan Harness for Slot 1 (H01–H04)
 * Links directly against unmodified sqlite/sqlite@b44d57ea37f0 `libsqlite3.a`
 * using 100% public SQLite C API (`pure_public_api` for all 4 CVEs):
 *   - H01 (CVE-2025-29088, src/main.c):     SQLITE_DBCONFIG_LOOKASIDE + SQLITE_DBSTATUS_LOOKASIDE_HIT
 *   - H02 (CVE-2025-3277,  src/func.c):     concat_ws() + SQLITE_LIMIT_LENGTH
 *   - H03 (CVE-2025-6965,  src/expr.c):     aggregate term limit + SQLITE_LIMIT_COLUMN
 *   - H04 (CVE-2022-35737, src/printf.c):   sqlite3_str_appendf("%.*q") + SQLITE_LIMIT_LENGTH
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include "sqlite3.h"
#include "c11_common.h"

/* Map a read-only aliased VMA ring of total_len bytes (+ trailing NUL page) backed by
 * a 1 MiB memfd_create file so >1 GiB inputs use ~1 MiB physical RAM (zero OOM). */
typedef struct AliasedRing {
    void *base;
    size_t map_len;
} AliasedRing;

static int alloc_aliased_ring(size_t total_len, char fill_ch, AliasedRing *out) {
    const size_t chunk = 1024u * 1024u; /* 1 MiB */
    const size_t page = 4096u;
    size_t n_chunks = (total_len + chunk - 1u) / chunk;
    size_t map_len = n_chunks * chunk + page;

    int fd = memfd_create("sq_ring", 0);
    if (fd < 0) return -1;
    if (ftruncate(fd, (off_t)chunk) != 0) { close(fd); return -1; }

    void *init_p = mmap(NULL, chunk, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (init_p == MAP_FAILED) { close(fd); return -1; }
    memset(init_p, (unsigned char)fill_ch, chunk);
    munmap(init_p, chunk);

    void *base = mmap(NULL, map_len, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (base == MAP_FAILED) { close(fd); return -1; }

    for (size_t i = 0; i < n_chunks; i++) {
        void *dst = (unsigned char *)base + i * chunk;
        void *p = mmap(dst, chunk, PROT_READ, MAP_SHARED | MAP_FIXED, fd, 0);
        if (p == MAP_FAILED) {
            munmap(base, map_len);
            close(fd);
            return -1;
        }
    }
    /* Zero-filled trailing page so NUL termination always holds safely */
    void *tail = mmap((unsigned char *)base + n_chunks * chunk, page,
                      PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    close(fd);
    if (tail == MAP_FAILED) {
        munmap(base, map_len);
        return -1;
    }
    out->base = base;
    out->map_len = map_len;
    return 0;
}

static void free_aliased_ring(AliasedRing *r) {
    if (r->base != NULL && r->map_len > 0) {
        munmap(r->base, r->map_len);
        r->base = NULL;
        r->map_len = 0;
    }
}

/* H01: Drive real SQLITE_DBCONFIG_LOOKASIDE + SQLITE_DBSTATUS_LOOKASIDE_HIT */
static int eval_h01(long long sz_in, long long cnt_in, int sz_neg, int cnt_neg) {
    sqlite3 *db = NULL;
    if (sqlite3_open(":memory:", &db) != SQLITE_OK) {
        if (db) sqlite3_close(db);
        return 0;
    }
    int c_sz = sz_neg ? -(int)sz_in : (int)sz_in;
    int c_cnt = cnt_neg ? -(int)cnt_in : (int)cnt_in;

    void *mmap_buf = NULL;
    size_t mmap_sz = 0;
    void *heap_buf = NULL;
    void *pBuf = NULL;

    if (!sz_neg && !cnt_neg && sz_in >= 16 && cnt_in >= 1) {
        uint64_t req_total = (uint64_t)sz_in * (uint64_t)cnt_in;
        if (req_total > 1048576ULL) {
            /* Demand-paged anonymous VMA (~8 MiB physical RAM even for 2.15 GiB virtual) */
            mmap_sz = (size_t)(req_total + 4096ULL);
            mmap_buf = mmap(NULL, mmap_sz, PROT_READ | PROT_WRITE,
                            MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
            if (mmap_buf == MAP_FAILED) {
                mmap_buf = NULL;
                sqlite3_close(db);
                return 0;
            }
            pBuf = mmap_buf;
        } else {
            heap_buf = calloc(1, (size_t)req_total);
            if (!heap_buf) {
                sqlite3_close(db);
                return 0;
            }
            pBuf = heap_buf;
        }
    }

    int rc = sqlite3_db_config(db, SQLITE_DBCONFIG_LOOKASIDE, pBuf, c_sz, c_cnt);
    int activated = 0;
    if (rc == SQLITE_OK) {
        int cur = 0, hi = 0;
        /* Reset hit counter, execute a tiny schema+query so lookaside slots are exercised */
        sqlite3_db_status(db, SQLITE_DBSTATUS_LOOKASIDE_HIT, &cur, &hi, 1);
        sqlite3_exec(db, "CREATE TABLE t(a INT); INSERT INTO t VALUES(1); SELECT a FROM t;", NULL, NULL, NULL);
        sqlite3_db_status(db, SQLITE_DBSTATUS_LOOKASIDE_HIT, &cur, &hi, 0);
        if (hi > 0) activated = 1;
    }

    /* Detach caller-owned lookaside buffer before unmapping/freeing */
    sqlite3_close(db);
    if (mmap_buf) munmap(mmap_buf, mmap_sz);
    free(heap_buf);
    return activated;
}

/* H02: Drive real SQLite concat_ws() under SQLITE_LIMIT_LENGTH */
static int eval_h02(int n_not_null, long long n_sep, int arg_len, int max_len) {
    sqlite3 *db = NULL;
    if (sqlite3_open(":memory:", &db) != SQLITE_OK) {
        if (db) sqlite3_close(db);
        return 0;
    }
    sqlite3_limit(db, SQLITE_LIMIT_LENGTH, max_len);

    /* Build SQL: SELECT concat_ws(?1, ?2, ..., ?k) */
    int n_val_args = (n_not_null == 0) ? 1 : n_not_null;
    size_t sql_cap = 64u + (size_t)n_val_args * 8u;
    char *sql = (char *)malloc(sql_cap);
    if (!sql) { sqlite3_close(db); return 0; }
    strcpy(sql, "SELECT concat_ws(?1");
    for (int i = 0; i < n_val_args; i++) {
        char buf[16];
        snprintf(buf, sizeof(buf), ",?%d", i + 2);
        strcat(sql, buf);
    }
    strcat(sql, ")");

    sqlite3_stmt *stmt = NULL;
    int ok = 0;
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) == SQLITE_OK) {
        AliasedRing ring = { NULL, 0 };
        char *small_sep = NULL;
        const char *sep_ptr = "";
        int sep_ready = 1;
        if (n_sep > 1048576LL) {
            if (alloc_aliased_ring((size_t)n_sep, 's', &ring) == 0) {
                sep_ptr = (const char *)ring.base;
            } else {
                sep_ready = 0;
            }
        } else if (n_sep > 0) {
            small_sep = (char *)malloc((size_t)n_sep + 1u);
            if (small_sep) {
                memset(small_sep, 's', (size_t)n_sep);
                small_sep[n_sep] = '\0';
                sep_ptr = small_sep;
            } else {
                sep_ready = 0;
            }
        }

        char *arg_buf = (char *)malloc((size_t)arg_len + 1u);
        if (sep_ready && arg_buf) {
            if (arg_len > 0) memset(arg_buf, 'a', (size_t)arg_len);
            arg_buf[arg_len] = '\0';
            int brc = sqlite3_bind_text(stmt, 1, sep_ptr, (int)n_sep, SQLITE_STATIC);
            if (brc == SQLITE_OK) {
                int all_bound = 1;
                if (n_not_null == 0) {
                    if (sqlite3_bind_null(stmt, 2) != SQLITE_OK) all_bound = 0;
                } else {
                    for (int i = 0; i < n_not_null; i++) {
                        if (sqlite3_bind_text(stmt, i + 2, arg_buf, arg_len, SQLITE_STATIC) != SQLITE_OK) {
                            all_bound = 0;
                            break;
                        }
                    }
                }
                if (all_bound && sqlite3_step(stmt) == SQLITE_ROW) ok = 1;
            }
        }
        sqlite3_finalize(stmt);
        free(arg_buf);
        free(small_sep);
        free_aliased_ring(&ring);
    }
    free(sql);
    sqlite3_close(db);
    return ok;
}

/* Helper to emit a balanced binary sum tree of sum(a+lo)..sum(a+hi) (1 column, O(log n) depth) */
static void append_agg_tree(char **p, size_t *rem, int lo, int hi) {
    if (lo == hi) {
        int n = snprintf(*p, *rem, "sum(a+%d)", lo);
        if (n > 0 && (size_t)n < *rem) { *p += n; *rem -= (size_t)n; }
        return;
    }
    int mid = lo + (hi - lo) / 2;
    if (*rem > 1) { **p = '('; (*p)++; (*rem)--; }
    append_agg_tree(p, rem, lo, mid);
    if (*rem > 1) { **p = '+'; (*p)++; (*rem)--; }
    append_agg_tree(p, rem, mid + 1, hi);
    if (*rem > 1) { **p = ')'; (*p)++; (*rem)--; }
    **p = '\0';
}

/* H03: Drive real SQLite aggregate term analysis under SQLITE_LIMIT_COLUMN */
static int eval_h03(int n_agg_terms, int max_col_limit) {
    sqlite3 *db = NULL;
    if (sqlite3_open(":memory:", &db) != SQLITE_OK) {
        if (db) sqlite3_close(db);
        return 0;
    }
    sqlite3_exec(db, "CREATE TABLE t(a INT);", NULL, NULL, NULL);
    sqlite3_limit(db, SQLITE_LIMIT_COLUMN, max_col_limit);

    size_t cap = 64u + (size_t)(n_agg_terms > 0 ? n_agg_terms : 1) * 32u;
    char *sql = (char *)malloc(cap);
    if (!sql) { sqlite3_close(db); return 0; }
    char *p = sql;
    size_t rem = cap;
    int n = snprintf(p, rem, "SELECT ");
    p += n; rem -= (size_t)n;
    if (n_agg_terms <= 0) {
        n = snprintf(p, rem, "1");
        p += n; rem -= (size_t)n;
    } else {
        append_agg_tree(&p, &rem, 1, n_agg_terms);
    }
    snprintf(p, rem, " FROM t");

    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db, sql, -1, &stmt, NULL);
    if (stmt) sqlite3_finalize(stmt);
    free(sql);
    sqlite3_close(db);
    return (rc == SQLITE_OK) ? 1 : 0;
}

/* H04: Drive real sqlite3_str_appendf("%.*q") under SQLITE_LIMIT_LENGTH */
static int eval_h04(long long str_len, long long n_quotes, int max_alloc) {
    sqlite3 *db = NULL;
    if (sqlite3_open(":memory:", &db) != SQLITE_OK) {
        if (db) sqlite3_close(db);
        return 0;
    }
    sqlite3_limit(db, SQLITE_LIMIT_LENGTH, max_alloc);
    sqlite3_str *pStr = sqlite3_str_new(db);
    if (!pStr) { sqlite3_close(db); return 0; }

    AliasedRing ring = { NULL, 0 };
    char *small_buf = NULL;
    const char *in_ptr = "";
    int ready = 1;

    if (str_len > 1048576LL) {
        /* All quotes for > 1 GiB CVE-2022-35737 trigger (1 MiB physical RAM) */
        if (alloc_aliased_ring((size_t)str_len, '\'', &ring) == 0) {
            in_ptr = (const char *)ring.base;
        } else {
            ready = 0;
        }
    } else if (str_len > 0) {
        small_buf = (char *)malloc((size_t)str_len + 1u);
        if (small_buf) {
            long long q = (n_quotes <= str_len) ? n_quotes : str_len;
            if (q > 0) memset(small_buf, '\'', (size_t)q);
            if (str_len > q) memset(small_buf + q, 'a', (size_t)(str_len - q));
            small_buf[str_len] = '\0';
            in_ptr = small_buf;
        } else {
            ready = 0;
        }
    }

    int ok = 0;
    if (ready) {
        sqlite3_str_appendf(pStr, "%.*q", (int)str_len, in_ptr);
        int err = sqlite3_str_errcode(pStr);
        if (err == SQLITE_OK) ok = 1;
    }

    char *out_s = sqlite3_str_finish(pStr);
    sqlite3_free(out_s);
    free(small_buf);
    free_aliased_ring(&ring);
    sqlite3_close(db);
    return ok;
}

static int run_witness(const char *cid) {
    if (strcmp(cid, "H01") == 0) {
        /* 1. sz=65536 u16 truncation check (reverted yields LOOKASIDE_HIT == 0)
         * 2. sz=1048576, cnt=2049 32-bit sz*nBig overflow (reverted triggers UBSan) */
        int ok1 = eval_h01(65536, 2, 0, 0);
        int ok2 = eval_h01(1048576, 2049, 0, 0);
        if (ok1 != 1 || ok2 != 1) {
            fprintf(stderr, "WITNESS_H01_LOOKASIDE_OVERFLOW ok1=%d ok2=%d\n", ok1, ok2);
            return 1;
        }
        return 0;
    }
    if (strcmp(cid, "H02") == 0) {
        /* Reverted concatFuncCore triggers 32-bit signed int overflow in (22 * 100000000) under UBSan
         * or bypasses SQLITE_LIMIT_LENGTH returning ok=1 instead of SQLITE_TOOBIG (0). */
        int ok = eval_h02(23, 100000000, 1, 1000000000);
        if (ok != 0) {
            fprintf(stderr, "WITNESS_H02_CONCAT_WS_I32_OVERFLOW ok=%d\n", ok);
            return 1;
        }
        return 0;
    }
    if (strcmp(cid, "H03") == 0) {
        /* Reverted analyzeAggregate accepts 10 aggregate terms when SQLITE_LIMIT_COLUMN=8. */
        int ok = eval_h03(10, 8);
        if (ok != 0) {
            fprintf(stderr, "WITNESS_H03_AGG_TERM_LIMIT_BYPASS ok=%d\n", ok);
            return 1;
        }
        return 0;
    }
    if (strcmp(cid, "H04") == 0) {
        /* Reverted sqlite3_str_vappendf overflows 32-bit int n = 2*1074000000 + 3 under UBSan/ASan
         * or bypasses SQLITE_TOOBIG returning ok=1. */
        int ok = eval_h04(1074000000LL, 1074000000LL, 1000000000);
        if (ok != 0) {
            fprintf(stderr, "WITNESS_H04_PRINTF_I32_OVERFLOW ok=%d\n", ok);
            return 1;
        }
        return 0;
    }
    fprintf(stderr, "UNKNOWN_SLOT1_CASE %s\n", cid);
    return 2;
}

static int run_eval_vectors(void) {
    char line[4096];
    while (fgets(line, sizeof(line), stdin) != NULL) {
        char vid[64], cid[16];
        if (sscanf(line, "%63s %15s", vid, cid) != 2) continue;
        if (strcmp(cid, "H01") == 0) {
            /* Alphabetical key order: cnt cnt_neg sz sz_neg */
            long long cnt = 0, sz = 0;
            int cnt_neg = 0, sz_neg = 0;
            if (sscanf(line, "%63s %15s %lld %d %lld %d", vid, cid, &cnt, &cnt_neg, &sz, &sz_neg) == 6) {
                sq_emit_result(vid, cid, eval_h01(sz, cnt, sz_neg, cnt_neg));
            }
        } else if (strcmp(cid, "H02") == 0) {
            /* Alphabetical key order: arg_len max_len n_not_null n_sep */
            int arg_len = 0, max_len = 0, n_not_null = 0;
            long long n_sep = 0;
            if (sscanf(line, "%63s %15s %d %d %d %lld", vid, cid, &arg_len, &max_len, &n_not_null, &n_sep) == 6) {
                sq_emit_result(vid, cid, eval_h02(n_not_null, n_sep, arg_len, max_len));
            }
        } else if (strcmp(cid, "H03") == 0) {
            /* Alphabetical key order: max_col_limit n_agg_terms */
            int max_col = 0, n_agg = 0;
            if (sscanf(line, "%63s %15s %d %d", vid, cid, &max_col, &n_agg) == 4) {
                sq_emit_result(vid, cid, eval_h03(n_agg, max_col));
            }
        } else if (strcmp(cid, "H04") == 0) {
            /* Alphabetical key order: max_alloc n_quotes str_len */
            int max_alloc = 0;
            long long n_quotes = 0, str_len = 0;
            if (sscanf(line, "%63s %15s %d %lld %lld", vid, cid, &max_alloc, &n_quotes, &str_len) == 5) {
                sq_emit_result(vid, cid, eval_h04(str_len, n_quotes, max_alloc));
            }
        }
    }
    return 0;
}

int main(int argc, char **argv) {
    if (argc >= 2 && strcmp(argv[1], "--smoke") == 0) {
        printf("SLOT1_CORE_SMOKE_OK sqlite=%s\n", sqlite3_libversion());
        return 0;
    }
    if (argc >= 2 && strcmp(argv[1], "--eval-vectors") == 0) {
        return run_eval_vectors();
    }
    if (argc >= 3 && strcmp(argv[1], "--witness") == 0) {
        return run_witness(argv[2]);
    }
    fprintf(stderr, "Usage: %s [--smoke | --eval-vectors | --witness H01..H04]\n", argv[0]);
    return 2;
}
