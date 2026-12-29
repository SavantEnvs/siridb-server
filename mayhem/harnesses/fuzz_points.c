/*
 * Round-trips series points through SiriDB's shard block compression: siridb_points_zip_*()
 * writes a block (what a shard file / backend replication holds) and siridb_points_unzip_*()
 * reads it back, as siridb_shard_get_points does. The input describes the points (type, count,
 * timestamp deltas, values, strings — NUL ends a string, so empty strings occur). Points are
 * sorted by timestamp, which is the contract of the zip functions. The harness asserts that what
 * comes out equals what went in. The block-reading code trusts its buffer (it has no length), so
 * raw bytes are never fed to it; the upstream fix 20016aa (heap overflow with several empty
 * strings) is in the string path.
 */
#include <stdint.h>
#include <stdio.h>
#include <inttypes.h>
#include <stdlib.h>
#include <string.h>
#include <siri/db/points.h>

#define MAXN 300

/* fuzz_points covers int and string blocks; built with -DPOINTS_DOUBLE it covers double blocks only
 * (a separate target: siridb_points_zip_double overruns its 7-entry vshift[] on full-entropy doubles,
 * see the PR, which would otherwise end every run that picks doubles). */
#ifdef POINTS_DOUBLE
#define NTP 1
static const points_tp tps[NTP] = {TP_DOUBLE};
#else
#define NTP 2
static const points_tp tps[NTP] = {TP_INT, TP_STRING};
#endif

#define fail() (fprintf(stderr, "round-trip mismatch (fuzz_points.c:%d)\n", __LINE__), abort())

int LLVMFuzzerInitialize(int * argc, char *** argv)
{
    (void) argc; (void) argv;
    siridb_points_init();
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size)
{
    if (size < 3)
        return -1;
    points_tp tp = tps[data[0] % NTP];
    unsigned scale = (data[0] >> 2) & 0x1f;
    size_t n = 1 + (data[1] % MAXN);
    const uint8_t * p = data + 2, * end = data + size;
    siridb_points_t * pts = siridb_points_new(n, tp);
    if (pts == NULL)
        return 0;

    uint64_t ts = 0;
    uint64_t * exp_ts = malloc(sizeof(uint64_t) * n);
    qp_via_t * exp_val = calloc(n, sizeof(qp_via_t));
    char ** exp_str = calloc(n, sizeof(char *));
    size_t m = 0;
    for (; m < n && p < end; ++m)
    {
        ts += ((uint64_t) *p++) << scale;
        exp_ts[m] = ts;
        pts->data[m].ts = ts;
        if (tp == TP_STRING)
        {
            size_t len = (p < end) ? *p++ : 0;
            if ((size_t) (end - p) < len)
                len = end - p;
            size_t l = 0;
            while (l < len && p[l])
                ++l;
            exp_str[m] = strndup((const char *) p, l);
            pts->data[m].val.str = strndup((const char *) p, l);
            p += len;
        }
        else
        {
            /* Integers are drawn from the int32 range: siridb_points_zip_int does not round-trip
             * values whose differences span most of int64 (it returned 0xf3f3.. for 0x73f3..;
             * reported in the PR), which would fail on about every input. Doubles use all 8 bytes. */
            int nb = (tp == TP_INT) ? 4 : 8;
            uint64_t v = 0;
            for (int k = 0; k < nb && p < end; ++k)
                v = (v << 8) | *p++;
            if (tp == TP_INT)
                v = (uint64_t) (int64_t) (int32_t) (uint32_t) v;
            exp_val[m].uint64 = v;
            pts->data[m].val.uint64 = v;
        }
    }
    pts->len = m;

    if (m >= 1)
    {
        uint16_t cinfo = 0;
        size_t sz = 0;
        unsigned char * bits = siridb_points_zip(pts, 0, m, &cinfo, &sz);
        if (bits != NULL)
        {
            siridb_points_t * out = siridb_points_new(m, tp);
            if (out != NULL)
            {
                out->len = 0;
                switch (tp)
                {
                case TP_INT:
                    siridb_points_unzip_int(out, bits, m, cinfo, NULL, NULL, 0);
                    break;
                case TP_DOUBLE:
                    siridb_points_unzip_double(out, bits, m, cinfo, NULL, NULL, 0);
                    break;
                case TP_STRING:
                    if (m < POINTS_ZIP_THRESHOLD)
                        siridb_points_unzip_string_raw(out, bits, m);
                    else if (siridb_points_unzip_string(out, bits, m, NULL, NULL, 0))
                        fail();
                    break;
                }
                if (out->len != m)
                    fail();
                for (size_t i = 0; i < m; ++i)
                {
                    if (out->data[i].ts != exp_ts[i])
                        fail();
                    if (tp == TP_STRING)
                    {
                        if (strcmp(out->data[i].val.str, exp_str[i]))
                            fail();
                    }
                    else if (out->data[i].val.uint64 != exp_val[i].uint64)
                    {
                        fprintf(stderr, "point %zu/%zu: got %" PRIx64 " want %" PRIx64 "\n",
                                i, m, out->data[i].val.uint64, exp_val[i].uint64);
                        fail();
                    }
                }
                siridb_points_free(out);
            }
            free(bits);
        }
    }

    siridb_points_free(pts);
    for (size_t i = 0; i < m; ++i)
        free(exp_str[i]);
    free(exp_str);
    free(exp_val);
    free(exp_ts);
    return 0;
}
