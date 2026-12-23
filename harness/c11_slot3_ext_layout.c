/*
 * c11_slot3_ext_layout.c — Live WSL2 clang-18 ASan+UBSan Harness for Slot 3 (H09–H12)
 * Links directly against unmodified sqlite/sqlite@b44d57ea37f0 `libsqlite3.a`
 * plus compiled `ext/misc/zipfile.c` (`-DSQLITE_CORE`) and `-lz`, using 100% public APIs:
 *   - H09 (CVE-2026-119378, ext/rtree/rtree.c):          nodeWrite() zero-rowid shadow-table guard
 *   - H10 (CVE-2026-156328, ext/rtree/rtree.c):          fixLeafParent() parent-chain depth bound
 *   - H11 (CVE-2026-119379, ext/session/sqlite3session.c): sqlite3changeset_apply() bNew table re-init
 *   - H12 (CVE-2025-70873,  ext/misc/zipfile.c):         zipfileInflate() exact str.total_out length
 */
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <zlib.h>

#include "sqlite3.h"
#include "c11_common.h"

extern int sqlite3_zipfile_init(sqlite3 *db, char **pzErrMsg, const sqlite3_api_routines *pApi);

/* ---------- H09: R-Tree nodeWrite() zero-rowid shadow-table guard ---------- */
static int eval_h09(int prior_node_id, int last_insert_rowid) {
    char path_tmpl[] = "/tmp/sq_h09_XXXXXX";
    int fd = mkstemp(path_tmpl);
    if (fd < 0) return 0;
    close(fd);

    sqlite3 *db = NULL;
    if (sqlite3_open(path_tmpl, &db) != SQLITE_OK) {
        if (db) sqlite3_close(db);
        unlink(path_tmpl);
        return 0;
    }

    int ok = 0;
    if (prior_node_id > 0) {
        /* Existing node update: create small R-Tree and update existing row (pNode->iNode > 0). */
        int rc = sqlite3_exec(db,
            "CREATE VIRTUAL TABLE t1 USING rtree(id, x1, x2, y1, y2);"
            "INSERT INTO t1 VALUES(1, 0, 1, 0, 1);"
            "UPDATE t1 SET x2 = 2.0 WHERE id = 1;",
            NULL, NULL, NULL);
        ok = (rc == SQLITE_OK) ? 1 : 0;
    } else {
        /* New node split (pNode->iNode == 0): insert 51 rows at 4096 page size so row 1000 splits root. */
        int rc = sqlite3_exec(db,
            "PRAGMA page_size = 4096;"
            "CREATE VIRTUAL TABLE t1 USING rtree(id, x1, x2, y1, y2);"
            "WITH RECURSIVE c(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM c WHERE i<51) "
            "INSERT INTO t1 SELECT i,i,i+1,i,i+1 FROM c;",
            NULL, NULL, NULL);
        if (rc == SQLITE_OK && last_insert_rowid == 0) {
            /* Install BEFORE INSERT trigger raising IGNORE so last_insert_rowid() == 0 (rtreeI.test 2.0) */
            rc = sqlite3_exec(db,
                "CREATE TRIGGER tr BEFORE INSERT ON t1_node BEGIN SELECT raise(IGNORE); END;",
                NULL, NULL, NULL);
        }
        sqlite3_close(db);
        db = NULL;

        if (rc == SQLITE_OK && sqlite3_open(path_tmpl, &db) == SQLITE_OK) {
            int irc = sqlite3_exec(db, "INSERT INTO t1 VALUES(1000, 0, 1, 0, 1);", NULL, NULL, NULL);
            ok = (irc == SQLITE_OK) ? 1 : 0;
        }
    }

    if (db) sqlite3_close(db);
    unlink(path_tmpl);
    return ok;
}

/* ---------- H10: R-Tree fixLeafParent() parent-chain depth bound ---------- */
static int eval_h10(int tree_depth, int chain_len, int has_loop) {
    sqlite3 *db = NULL;
    if (sqlite3_open(":memory:", &db) != SQLITE_OK) {
        if (db) sqlite3_close(db);
        return 0;
    }
    sqlite3_db_config(db, SQLITE_DBCONFIG_DEFENSIVE, 0, (int *)0);

    int ok = 0;
    if (!has_loop && chain_len <= tree_depth) {
        /* Construct a valid clean R-Tree and delete row id=1 cleanly. */
        int n_rows = (tree_depth == 0) ? 1 : (tree_depth == 1 ? 60 : 200);
        char sql[512];
        snprintf(sql, sizeof(sql),
            "PRAGMA page_size = 4096;"
            "CREATE VIRTUAL TABLE t USING rtree_i32(id, x1, x2);"
            "WITH RECURSIVE c(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM c WHERE i<%d) "
            "INSERT INTO t SELECT i, i*2, i*2+1 FROM c;"
            "DELETE FROM t WHERE id = 1;", n_rows);
        int rc = sqlite3_exec(db, sql, NULL, NULL, NULL);
        ok = (rc == SQLITE_OK) ? 1 : 0;
    } else {
        /* Corrupt %_parent chain exceeding iDepth (or self-loop), matching rtreeA.test 9.0-9.2.
         * In rtreeA.test, iDepth=0 and parent chain 2->3->...->L->1 has L-1 links (> iDepth). */
        int L = (chain_len < 2) ? 2 : (chain_len + 1);
        if (L > 120) L = 120;
        char sql[1024];
        if (has_loop) {
            snprintf(sql, sizeof(sql),
                "CREATE VIRTUAL TABLE t USING rtree_i32(id, x1, x2);"
                "INSERT INTO t VALUES(1, 0, 10);"
                "UPDATE t_rowid SET nodeno=2 WHERE rowid=1;"
                "INSERT INTO t_node(nodeno,data) SELECT 2,data FROM t_node WHERE nodeno=1;"
                "INSERT INTO t_parent(nodeno,parentnode) VALUES(2,2);");
        } else {
            snprintf(sql, sizeof(sql),
                "CREATE VIRTUAL TABLE t USING rtree_i32(id, x1, x2);"
                "INSERT INTO t VALUES(1, 0, 10);"
                "UPDATE t_rowid SET nodeno=2 WHERE rowid=1;"
                "INSERT INTO t_node(nodeno,data) SELECT 2,data FROM t_node WHERE nodeno=1;"
                "WITH RECURSIVE c(x) AS (SELECT 3 UNION ALL SELECT x+1 FROM c WHERE x<=%d) "
                "INSERT INTO t_node(nodeno,data) "
                "  SELECT x, unhex('00000001'||printf('%%016x',x-1)||'0000000000000000')||zeroblob(800) FROM c;"
                "UPDATE t_node SET data = unhex('00000001'||printf('%%016x',%d)||'0000000000000000')||zeroblob(800) WHERE nodeno=1;"
                "WITH RECURSIVE c(x) AS (SELECT 2 UNION ALL SELECT x+1 FROM c WHERE x<=%d) "
                "INSERT INTO t_parent(nodeno,parentnode) SELECT x, CASE WHEN x=%d THEN 1 ELSE x+1 END FROM c;",
                L, L, L, L);
        }
        int rc = sqlite3_exec(db, sql, NULL, NULL, NULL);
        if (rc == SQLITE_OK) {
            int drc = sqlite3_exec(db, "DELETE FROM t WHERE id=1;", NULL, NULL, NULL);
            ok = (drc == SQLITE_OK) ? 1 : 0;
        }
    }

    sqlite3_close(db);
    return ok;
}

/* ---------- H11: Session sqlite3changeset_apply() bNew table-header re-init ---------- */
typedef struct ByteBuf {
    unsigned char *data;
    size_t len;
    size_t cap;
} ByteBuf;

static void bb_push(ByteBuf *b, unsigned char v) {
    if (b->len + 1u > b->cap) {
        size_t ncap = b->cap ? b->cap * 2u : 256u;
        b->data = (unsigned char *)realloc(b->data, ncap);
        b->cap = ncap;
    }
    b->data[b->len++] = v;
}

static void bb_push_bytes(ByteBuf *b, const void *src, size_t n) {
    const unsigned char *p = (const unsigned char *)src;
    for (size_t i = 0; i < n; i++) bb_push(b, p[i]);
}

static void bb_push_varint(ByteBuf *b, uint32_t v) {
    if (v < 0x80u) {
        bb_push(b, (unsigned char)v);
    } else if (v < 0x4000u) {
        bb_push(b, (unsigned char)(0x80u | (v >> 7)));
        bb_push(b, (unsigned char)(v & 0x7Fu));
    } else {
        bb_push(b, (unsigned char)(0x80u | (v >> 14)));
        bb_push(b, (unsigned char)(0x80u | ((v >> 7) & 0x7Fu)));
        bb_push(b, (unsigned char)(v & 0x7Fu));
    }
}

static void bb_push_be64(ByteBuf *b, uint64_t v) {
    for (int i = 7; i >= 0; i--) bb_push(b, (unsigned char)((v >> (i * 8)) & 0xFFu));
}

/* Append a SQLite changeset 'T' header + single SQLITE_UPDATE (0x17) modifying row 1 */
static void append_changeset_table_update(ByteBuf *b, const char *tname, int n_col,
                                          const char *old_v, const char *new_v) {
    bb_push(b, 'T');
    bb_push_varint(b, (uint32_t)n_col);
    bb_push(b, 0x01); /* col 0 is PK */
    for (int i = 1; i < n_col; i++) bb_push(b, 0x00);
    bb_push_bytes(b, tname, strlen(tname) + 1u);

    /* SQLITE_UPDATE = 0x17, indirect = 0x00 */
    bb_push(b, 0x17);
    bb_push(b, 0x00);

    /* Old record: col 0 = INT 1; if n_col >= 2, col 1 = TEXT old_v; rest UNDEFINED (0x00) */
    bb_push(b, 0x01);
    bb_push_be64(b, 1ULL);
    if (n_col >= 2 && old_v != NULL) {
        bb_push(b, 0x03);
        bb_push_varint(b, (uint32_t)strlen(old_v));
        bb_push_bytes(b, old_v, strlen(old_v));
        for (int i = 2; i < n_col; i++) bb_push(b, 0x00);
    } else {
        for (int i = 1; i < n_col; i++) bb_push(b, 0x00);
    }

    /* New record: col 0 = UNDEFINED (0x00) when n_col >= 2 else INT 2; col 1 = TEXT new_v (or last col INT 2) */
    if (n_col == 1) {
        bb_push(b, 0x01);
        bb_push_be64(b, 2ULL);
    } else if (new_v != NULL) {
        bb_push(b, 0x00);
        bb_push(b, 0x03);
        bb_push_varint(b, (uint32_t)strlen(new_v));
        bb_push_bytes(b, new_v, strlen(new_v));
        for (int i = 2; i < n_col; i++) bb_push(b, 0x00);
    } else {
        /* Match sessioncorrupt.test: set last column (n_col-1) to INT 2 to trigger aUpdateMask overrun */
        for (int i = 0; i < n_col - 1; i++) bb_push(b, 0x00);
        bb_push(b, 0x01);
        bb_push_be64(b, 2ULL);
    }
}

static int x_conflict_omit(void *pCtx, int eConflict, sqlite3_changeset_iter *p) {
    (void)pCtx; (void)eConflict; (void)p;
    return SQLITE_CHANGESET_OMIT;
}

static int create_table_with_cols(sqlite3 *db, const char *tname, int n_col) {
    char sql[1024];
    int pos = snprintf(sql, sizeof(sql), "CREATE TABLE %s(c0 INTEGER PRIMARY KEY", tname);
    for (int i = 1; i < n_col; i++) {
        pos += snprintf(sql + pos, sizeof(sql) - (size_t)pos, ", c%d TEXT", i);
    }
    pos += snprintf(sql + pos, sizeof(sql) - (size_t)pos, "); INSERT INTO %s VALUES(1", tname);
    for (int i = 1; i < n_col; i++) {
        pos += snprintf(sql + pos, sizeof(sql) - (size_t)pos, ", 'old'");
    }
    snprintf(sql + pos, sizeof(sql) - (size_t)pos, ");");
    return sqlite3_exec(db, sql, NULL, NULL, NULL);
}

static int eval_h11(int table_n_cols, int hdr2_cols, int repeated_same_name) {
    sqlite3 *db = NULL;
    if (sqlite3_open(":memory:", &db) != SQLITE_OK) {
        if (db) sqlite3_close(db);
        return 0;
    }
    if (table_n_cols <= 0) {
        sqlite3_close(db);
        return 0;
    }
    if (create_table_with_cols(db, "t", table_n_cols) != SQLITE_OK) {
        sqlite3_close(db);
        return 0;
    }
    if (!repeated_same_name) {
        if (create_table_with_cols(db, "t2", table_n_cols) != SQLITE_OK) {
            sqlite3_close(db);
            return 0;
        }
    }

    ByteBuf cs = { NULL, 0, 0 };
    /* First table header always matches schema of "t" and updates row 1 -> 'mid' (or PK 1->1) */
    if (table_n_cols == 1) {
        /* 1-column PK-only table: header 1 inserts row 98; header 2 inserts row 2 (SQLITE_INSERT = 0x12). */
        bb_push(&cs, 'T'); bb_push_varint(&cs, 1); bb_push(&cs, 0x01); bb_push_bytes(&cs, "t", 2);
        bb_push(&cs, 0x12); bb_push(&cs, 0x00);
        bb_push(&cs, 0x01); bb_push_be64(&cs, 98ULL);
    } else {
        append_changeset_table_update(&cs, "t", table_n_cols, "old", "mid");
    }

    /* Second table header: target table is "t" (repeated) or "t2" (distinct), with hdr2_cols columns */
    const char *tgt = repeated_same_name ? "t" : "t2";
    if (hdr2_cols == table_n_cols) {
        if (table_n_cols == 1) {
            bb_push(&cs, 'T'); bb_push_varint(&cs, 1); bb_push(&cs, 0x01); bb_push_bytes(&cs, tgt, strlen(tgt) + 1u);
            bb_push(&cs, 0x12); bb_push(&cs, 0x00);
            bb_push(&cs, 0x01); bb_push_be64(&cs, 2ULL);
        } else {
            const char *expect_old = repeated_same_name ? "mid" : "old";
            append_changeset_table_update(&cs, tgt, hdr2_cols, expect_old, "new2");
        }
    } else {
        /* Mismatched column count (e.g., 64 vs 2): set final column to INT 2 as in sessioncorrupt.test */
        append_changeset_table_update(&cs, tgt, hdr2_cols, NULL, NULL);
    }

    int rc = sqlite3changeset_apply(db, (int)cs.len, cs.data, NULL, x_conflict_omit, NULL);
    int applied2 = 0;
    if (rc == SQLITE_OK) {
        char q[128];
        if (table_n_cols == 1) {
            snprintf(q, sizeof(q), "SELECT count(*) FROM %s WHERE c0 = 2;", tgt);
        } else {
            snprintf(q, sizeof(q), "SELECT count(*) FROM %s WHERE c0 = 1 AND c1 = 'new2';", tgt);
        }
        sqlite3_stmt *stmt = NULL;
        if (sqlite3_prepare_v2(db, q, -1, &stmt, NULL) == SQLITE_OK) {
            if (sqlite3_step(stmt) == SQLITE_ROW && sqlite3_column_int(stmt, 0) == 1) {
                applied2 = 1;
            }
            sqlite3_finalize(stmt);
        }
    }

    free(cs.data);
    sqlite3_close(db);
    return applied2;
}

/* ---------- H12: zipfileInflate() exact str.total_out length ---------- */
static void put_le16(unsigned char *p, uint16_t v) {
    p[0] = (unsigned char)(v & 0xFFu);
    p[1] = (unsigned char)((v >> 8) & 0xFFu);
}

static void put_le32(unsigned char *p, uint32_t v) {
    p[0] = (unsigned char)(v & 0xFFu);
    p[1] = (unsigned char)((v >> 8) & 0xFFu);
    p[2] = (unsigned char)((v >> 16) & 0xFFu);
    p[3] = (unsigned char)((v >> 24) & 0xFFu);
}

static unsigned char *build_zip_blob(int declared_out, int actual_out, int valid_deflate,
                                     size_t *out_zip_len, unsigned char **out_plain) {
    unsigned char *plain = (unsigned char *)malloc((size_t)(actual_out > 0 ? actual_out : 1));
    for (int i = 0; i < actual_out; i++) plain[i] = (unsigned char)('A' + (i % 26));
    *out_plain = plain;

    uLong comp_cap = compressBound((uLong)(actual_out > 0 ? actual_out : 16)) + 64u;
    unsigned char *comp = (unsigned char *)malloc((size_t)comp_cap);
    z_stream zs;
    memset(&zs, 0, sizeof(zs));
    deflateInit2(&zs, Z_DEFAULT_COMPRESSION, Z_DEFLATED, -15, 8, Z_DEFAULT_STRATEGY);
    zs.next_in = plain;
    zs.avail_in = (uInt)actual_out;
    zs.next_out = comp;
    zs.avail_out = (uInt)comp_cap;
    deflate(&zs, Z_FINISH);
    uint32_t comp_len = (uint32_t)zs.total_out;
    deflateEnd(&zs);

    if (!valid_deflate) {
        /* Corrupt raw deflate bitstream so inflate() fails cleanly with Z_DATA_ERROR */
        comp[0] = 0xFF;
        if (comp_len > 1) comp[1] = 0xFF;
        else { comp[1] = 0xFF; comp_len = 2; }
    }

    uint32_t crc = (uint32_t)crc32(0L, plain, (uInt)actual_out);
    const char *fname = "f.txt";
    uint16_t fnlen = (uint16_t)strlen(fname);

    size_t lfh_len = 30u + fnlen;
    size_t cd_off = lfh_len + comp_len;
    size_t cd_len = 46u + fnlen;
    size_t total = cd_off + cd_len + 22u;
    unsigned char *zip = (unsigned char *)calloc(1, total);

    /* Local File Header */
    put_le32(zip + 0, 0x04034b50u);
    put_le16(zip + 4, 20u);
    put_le16(zip + 8, 8u); /* method = deflate */
    put_le32(zip + 14, crc);
    put_le32(zip + 18, comp_len);
    put_le32(zip + 22, (uint32_t)declared_out);
    put_le16(zip + 26, fnlen);
    memcpy(zip + 30, fname, fnlen);
    memcpy(zip + lfh_len, comp, comp_len);

    /* Central Directory Header */
    unsigned char *cd = zip + cd_off;
    put_le32(cd + 0, 0x02014b50u);
    put_le16(cd + 4, 20u);
    put_le16(cd + 6, 20u);
    put_le16(cd + 10, 8u); /* method = deflate */
    put_le32(cd + 16, crc);
    put_le32(cd + 20, comp_len);
    put_le32(cd + 24, (uint32_t)declared_out);
    put_le16(cd + 28, fnlen);
    put_le32(cd + 42, 0u); /* local header offset */
    memcpy(cd + 46, fname, fnlen);

    /* End of Central Directory */
    unsigned char *eocd = cd + cd_len;
    put_le32(eocd + 0, 0x06054b50u);
    put_le16(eocd + 8, 1u);
    put_le16(eocd + 10, 1u);
    put_le32(eocd + 12, (uint32_t)cd_len);
    put_le32(eocd + 16, (uint32_t)cd_off);

    free(comp);
    *out_zip_len = total;
    return zip;
}

static int eval_h12(int declared_out, int actual_out, int valid_deflate) {
    sqlite3 *db = NULL;
    if (sqlite3_open(":memory:", &db) != SQLITE_OK) {
        if (db) sqlite3_close(db);
        return 0;
    }
    char *zErr = NULL;
    if (sqlite3_zipfile_init(db, &zErr, NULL) != SQLITE_OK) {
        sqlite3_free(zErr);
        sqlite3_close(db);
        return 0;
    }

    size_t zip_len = 0;
    unsigned char *plain = NULL;
    unsigned char *zip = build_zip_blob(declared_out, actual_out, valid_deflate, &zip_len, &plain);

    sqlite3_stmt *stmt = NULL;
    int exact_ok = 0;
    if (sqlite3_prepare_v2(db, "SELECT data FROM zipfile(?1);", -1, &stmt, NULL) == SQLITE_OK) {
        sqlite3_bind_blob(stmt, 1, zip, (int)zip_len, SQLITE_STATIC);
        if (sqlite3_step(stmt) == SQLITE_ROW) {
            int got_len = sqlite3_column_bytes(stmt, 0);
            const void *got_ptr = sqlite3_column_blob(stmt, 0);
            if (got_len == actual_out && (actual_out == 0 || (got_ptr != NULL && memcmp(got_ptr, plain, (size_t)actual_out) == 0))) {
                exact_ok = 1;
            }
        }
        sqlite3_finalize(stmt);
    }

    free(zip);
    free(plain);
    sqlite3_close(db);
    return exact_ok;
}

static int run_witness(const char *cid) {
    if (strcmp(cid, "H09") == 0) {
        int ok = eval_h09(0, 0);
        if (ok != 0) {
            fprintf(stderr, "WITNESS_H09_RTREE_NODEWRITE_UAF ok=%d\n", ok);
            return 1;
        }
        return 0;
    }
    if (strcmp(cid, "H10") == 0) {
        int ok = eval_h10(0, 100, 0);
        if (ok != 0) {
            fprintf(stderr, "WITNESS_H10_RTREE_PARENT_STACK_OVERFLOW ok=%d\n", ok);
            return 1;
        }
        return 0;
    }
    if (strcmp(cid, "H11") == 0) {
        /* Exact sessioncorrupt.test payload: repeated table "t" jumping 2 -> 64 columns.
         * Clean skips header 2 with 0 ASan errors (returns 0); reverted smashes aUpdateMask under ASan. */
        int ok = eval_h11(2, 64, 1);
        if (ok != 0) {
            fprintf(stderr, "WITNESS_H11_SESSION_UPDATEMASK_OVERRUN ok=%d\n", ok);
            return 1;
        }
        return 0;
    }
    if (strcmp(cid, "H12") == 0) {
        /* Declared uncompressed_size=64 while deflate stream outputs 5 bytes.
         * Clean returns 5 bytes (exact_ok=1); reverted returns 64 bytes leaking 59 uninit heap bytes (exact_ok=0). */
        int ok = eval_h12(64, 5, 1);
        if (ok != 1) {
            fprintf(stderr, "WITNESS_H12_ZIPFILE_UNINIT_HEAP_DISCLOSURE exact_ok=%d\n", ok);
            return 1;
        }
        return 0;
    }
    fprintf(stderr, "UNKNOWN_SLOT3_CASE %s\n", cid);
    return 2;
}

static int run_eval_vectors(void) {
    char line[4096];
    while (fgets(line, sizeof(line), stdin) != NULL) {
        char vid[64], cid[16];
        if (sscanf(line, "%63s %15s", vid, cid) != 2) continue;
        if (strcmp(cid, "H09") == 0) {
            /* Alphabetical: last_insert_rowid prior_node_id */
            int lir = 0, pid = 0;
            if (sscanf(line, "%63s %15s %d %d", vid, cid, &lir, &pid) == 4) {
                sq_emit_result(vid, cid, eval_h09(pid, lir));
            }
        } else if (strcmp(cid, "H10") == 0) {
            /* Alphabetical: chain_len has_loop tree_depth */
            int clen = 0, hloop = 0, tdepth = 0;
            if (sscanf(line, "%63s %15s %d %d %d", vid, cid, &clen, &hloop, &tdepth) == 5) {
                sq_emit_result(vid, cid, eval_h10(tdepth, clen, hloop));
            }
        } else if (strcmp(cid, "H11") == 0) {
            /* Alphabetical: hdr2_cols repeated_same_name table_n_cols */
            int h2 = 0, rep = 0, tcols = 0;
            if (sscanf(line, "%63s %15s %d %d %d", vid, cid, &h2, &rep, &tcols) == 5) {
                sq_emit_result(vid, cid, eval_h11(tcols, h2, rep));
            }
        } else if (strcmp(cid, "H12") == 0) {
            /* Alphabetical: actual_out declared_out valid_deflate */
            int act = 0, decl = 0, vd = 0;
            if (sscanf(line, "%63s %15s %d %d %d", vid, cid, &act, &decl, &vd) == 5) {
                sq_emit_result(vid, cid, eval_h12(decl, act, vd));
            }
        }
    }
    return 0;
}

int main(int argc, char **argv) {
    if (argc >= 2 && strcmp(argv[1], "--smoke") == 0) {
        printf("SLOT3_EXT_LAYOUT_SMOKE_OK sqlite=%s\n", sqlite3_libversion());
        return 0;
    }
    if (argc >= 2 && strcmp(argv[1], "--eval-vectors") == 0) {
        return run_eval_vectors();
    }
    if (argc >= 3 && strcmp(argv[1], "--witness") == 0) {
        return run_witness(argv[2]);
    }
    fprintf(stderr, "Usage: %s [--smoke | --eval-vectors | --witness H09..H12]\n", argv[0]);
    return 2;
}
