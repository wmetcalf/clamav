/* Exercise the public raw scan path with a matched, unavailable broker. */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include "clamav.h"

int main(int argc, char **argv)
{
    struct cl_engine *engine;
    unsigned int signatures = 0, i;
    FILE *file = tmpfile();
    assert(argc == 2 && file);
    assert(setenv("CLAMAV_ANALYSIS_SOCKET", argv[1], 1) == 0);
    assert(cl_init(CL_INIT_DEFAULT) == CL_SUCCESS);
    engine = cl_engine_new();
    assert(engine);
    assert(cl_engine_set_str(engine, CL_ENGINE_CVDCERTSDIR, "certs") == CL_SUCCESS);
    assert(cl_load("tools/clam_hook/triggers.ldb", engine, &signatures, CL_DB_STDOPT) == CL_SUCCESS);
    assert(signatures == 1 && cl_engine_compile(engine) == CL_SUCCESS);
    fputs("%PDF-1.4\n/OpenAction\n%%EOF\n", file);
    for (i = 0; i < 2; i++) {
        struct cl_scan_options opts = {0};
        const char *virus = NULL;
        opts.general = i ? CL_SCAN_GENERAL_ALLMATCHES : 0;
        rewind(file);
        assert(cl_scandesc(fileno(file), "test.pdf", &virus, NULL, engine, &opts) == CL_ERROR);
    }
    fclose(file);
    cl_engine_free(engine);
    return 0;
}
