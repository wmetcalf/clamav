"""Compile the actual scanner-side helper against narrow libclamav test doubles."""
from pathlib import Path
import subprocess
import tempfile
import unittest

LIB = Path(__file__).resolve().parents[2]/'libclamav'

STUBS = r'''
#include <sys/time.h>
#include <unistd.h>
#include <stdbool.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <stdio.h>
#include <assert.h>
#include "analysis_hook.h"
typedef int cl_error_t;
enum { CL_SUCCESS, CL_VIRUS, CL_EMAXFILES, CL_EMAXSIZE, CL_ETIMEOUT,
       CL_EMAP, CL_EMAXREC, CL_ERROR, CL_VERIFIED, CL_BREAK };
typedef struct { size_t len; } fmap_t;
typedef struct {
    struct analysis_budget *analysis;
    fmap_t *fmap;
    struct timeval time_limit;
    unsigned recursion_level, recursion_stack_size;
    void *this_layer_metadata_json;
} cli_ctx;
#define SCAN_COLLECT_METADATA 1
#define LAYER_ATTRIBUTES_NONE 0
static unsigned hits, children, buffers;
static int mode;
static int64_t clock_ms = 10;
int64_t ah_now(void) { return clock_ms; }
int ah_connect(const char *p, int64_t end) {
    assert(p && end == 760);
    return dup(1);
}
static const uint8_t input[] = "only-slice";
static const uint8_t *fmap_need_off_once(fmap_t *m, size_t at, size_t n) {
    assert(!at && n == m->len);
    return input;
}
int ah_exchange(int fd, uint8_t action, const uint8_t *p, uint32_t n, unsigned depth, unsigned files,
                uint32_t bytes, int64_t end, struct ah_result *out) {
    assert(action == AH_REDTUSK && fd >= 0 && p == input && n == 10 && depth == 1 && files == 8 && bytes == AH_MAX_BYTES && end == 760);
    out->nhits=2; out->hits[0]=1; out->hits[1]=3;
    out->nbuffers=1; out->buffers[0].kind=1; out->buffers[0].length=4;
    out->nfiles=1; out->files[0].kind=16; out->files[0].data=input; out->files[0].length=10;
    clock_ms = mode == 2 ? 760 : 20;
    return mode == 3 ? AH_ERROR : AH_OK;
}
static int cli_jsonstr(void *p, const char *k, const char *v) {
    assert(p && !strcmp(k, "BlastboxTextSHA256") && strlen(v)==64);
    buffers++;
    return 0;
}
static int cli_checktimelimit(cli_ctx *ctx) { assert(ctx); return 0; }
static int cli_checklimits(const char *name, cli_ctx *ctx, int len, int x, int y) {
    assert(name && ctx && len==10 && !x && !y);
    return mode == 4 ? CL_EMAXSIZE : 0;
}
static int cli_append_virus(cli_ctx *ctx, const char *name) {
    assert(ctx && strstr(name, hits ? "Blastbox." : "Argon."));
    hits++;
    return mode == 1 ? CL_VIRUS : CL_SUCCESS;
}
static int cli_magic_scan_buff(const void *, size_t, cli_ctx *, const char *, unsigned);
'''

MAIN = r'''
static int cli_magic_scan_buff(const void *p, size_t n, cli_ctx *ctx, const char *name, unsigned flags) {
    assert(p==input && n==10 && ctx->analysis->in_child && !strcmp(name,"embedded.bin") && !flags);
    children++;
    return mode == 5 ? CL_VIRUS : CL_SUCCESS;
}
int main(void) {
    assert(analysis_ms("AH_TEST_UNKNOWN", 750, 60000) == 750);
    assert(analysis_ms("AH_TEST_CALL", 750, 60000) == 5000);
    assert(!analysis_ms("AH_TEST_BAD", 750, 60000));
    assert(!analysis_ms("AH_TEST_CALL", 750, 4999));
    int expected[] = {CL_SUCCESS, CL_VIRUS, CL_ETIMEOUT, CL_ERROR, CL_EMAXSIZE, CL_VIRUS};
    for (mode=0; mode<6; mode++) {
        hits=children=buffers=0;
        clock_ms=10;
        struct analysis_budget budget={.path="/test",.files=8,.bytes=AH_MAX_BYTES,.call_ms=750,.remaining=2000};
        fmap_t map={10};
        cli_ctx ctx={.analysis=&budget,.fmap=&map,.recursion_level=1,
                     .recursion_stack_size=4,.this_layer_metadata_json=&map};
        assert(analyze_layer(&ctx, AH_REDTUSK)==expected[mode]);
        assert(!budget.in_child && budget.calls==1);
        assert(hits==((mode==2||mode==3)?0:mode==1?1:2));
        assert(buffers==((mode==2||mode==3)?0:1));
        assert(children==(mode==0||mode==5));
        if (mode==0) assert(budget.bytes==AH_MAX_BYTES-14 && budget.files==7 && budget.remaining==1990);
    }
}
'''


class Scanner(unittest.TestCase):
    def test_layer(self):
        source = (LIB/'scanners.c').read_text()
        helper = source[source.index('struct analysis_budget {'):]
        helper = helper[:helper.index('\n#endif')]
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp)/'check'
            subprocess.run(['cc','-std=c11','-Wall','-Wextra','-Werror','-I',str(LIB),
                            '-x','c','-','-o',str(binary)],input=STUBS+helper+MAIN,text=True,check=True)
            subprocess.run([binary],check=True,env={'AH_TEST_CALL':'5000','AH_TEST_BAD':'-100'})
