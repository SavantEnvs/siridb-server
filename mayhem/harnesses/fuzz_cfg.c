/*
 * Fuzzes the INI parser behind siridb.conf (cfgparser_read). It only takes a file name, so the
 * input is written to a fresh temporary file per exec.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <cfgparser/cfgparser.h>

int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size)
{
    const char * dir = getenv("TMPDIR");
    char fn[4096];
    snprintf(fn, sizeof(fn), "%s/siridb-cfg-XXXXXX", (dir && *dir) ? dir : "/tmp");
    int fd = mkstemp(fn);
    if (fd < 0)
        return 0;
    if (write(fd, data, size) != (ssize_t) size)
    {
        close(fd);
        unlink(fn);
        return 0;
    }
    close(fd);

    cfgparser_t * cfg = cfgparser_new();
    if (cfg != NULL)
    {
        cfgparser_return_t rc = cfgparser_read(cfg, fn);
        if (rc == CFGPARSER_SUCCESS)
        {
            cfgparser_option_t * opt;
            (void) cfgparser_get_option(&opt, cfg, "siridb", "listen_client_port");
        }
        cfgparser_free(cfg);
    }
    unlink(fn);
    return 0;
}
