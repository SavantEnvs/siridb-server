/*
 * Fuzzes the ISO 8601 date parser used by queries,
 * and the integer expression parser used for query time expressions (expr_parse).
 *
 * iso8601_tz() (time-zone name lookup) is not fuzzed: it declares `char buf[strlen(name)]`, so the empty
 * name is UB (iso8601.c:519) and would end every run on the first empty string.
 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <iso8601/iso8601.h>
#include <expr/expr.h>

int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size)
{
    if (size < 1)
        return -1;
    uint8_t mode = data[0] % 2;
    char * s = malloc(size);
    if (s == NULL)
        return 0;
    memcpy(s, data + 1, size - 1);
    s[size - 1] = '\0';

    if (mode == 0)
    {
        iso8601_tz_t tz = iso8601_tz("Europe/Amsterdam");
        (void) iso8601_parse_date(s, tz);
    }
    else
    {
        int64_t result;
        (void) expr_parse(&result, s);
    }
    free(s);
    return 0;
}
