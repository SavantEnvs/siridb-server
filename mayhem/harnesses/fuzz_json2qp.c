/*
 * Fuzzes the HTTP API body conversion JSON -> QPack (qpjson_json_to_qp, api.c), then decodes the
 * produced QPack the way the API does and converts it back to JSON.
 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <qpack/qpack.h>
#include <qpjson/qpjson.h>

int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size)
{
    char * dst = NULL;
    size_t dst_n = 0;
    if (qpjson_json_to_qp(data, size, &dst, &dst_n))
        return 0;

    qp_unpacker_t up;
    qp_obj_t obj;
    qp_unpacker_init(&up, (unsigned char *) dst, dst_n);
    for (qp_types_t tp = qp_next(&up, &obj); tp != QP_END && tp != QP_ERR; tp = qp_next(&up, &obj))
        ;

    unsigned char * json = NULL;
    size_t json_n = 0;
    if (qpjson_qp_to_json(dst, dst_n, &json, &json_n, 0) == 0)
        free(json);
    free(dst);
    return 0;
}
