/*
 * Fuzzes the QPack decoder (qp_next / qp_skip_next over a byte buffer, as the client/backend
 * protocol and the HTTP API use it) and the QPack -> JSON conversion (qpjson_qp_to_json).
 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <qpack/qpack.h>
#include <qpjson/qpjson.h>

int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size)
{
    if (size < 1)
        return -1;
    uint8_t mode = data[0];
    ++data; --size;

    unsigned char * buf = malloc(size ? size : 1);
    if (buf == NULL)
        return 0;
    memcpy(buf, data, size);

    if (mode & 1)
    {
        unsigned char * dst = NULL;
        size_t dst_n = 0;
        if (qpjson_qp_to_json(buf, size, &dst, &dst_n, (mode >> 1) & 3) == 0)
            free(dst);
    }
    else
    {
        qp_unpacker_t up;
        qp_obj_t obj;
        qp_unpacker_init(&up, buf, size);
        qp_types_t tp;
        int n = 0;
        while (n++ < 100000)
        {
            tp = (mode & 2) ? qp_skip_next(&up) : qp_next(&up, &obj);
            if (tp == QP_END || tp == QP_ERR)
                break;
        }
    }
    free(buf);
    return 0;
}
