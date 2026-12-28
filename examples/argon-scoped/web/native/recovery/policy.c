// Isolate Rust policy CPU from the HTTP stack, scanner and load generator.
#include "../argon.h"
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static uint64_t now(void)
{
    struct timespec t;
    if (clock_gettime(CLOCK_THREAD_CPUTIME_ID, &t))
        abort();
    return t.tv_sec * 1000000000ull + t.tv_nsec;
}

#define HEADER(k, v) \
    if (ar_header(tx, k, sizeof(k) - 1, v, sizeof(v) - 1)) abort()

int main(void)
{
    int (*init)(void) = dlsym(RTLD_DEFAULT, "ar_init");
    if (init && init()) return 1;
    const char body[] = "{\"message\":\"benign example\"}";
    const char uri[]  = "/ordinary?item=pair";
    const int count   = 100000;
    uint64_t start    = 0;
    for (int i = -1000; i < count; i++) {
        if (!i) start = now();
        ar_tx *tx = ar_new();
        HEADER("Host", "127.0.0.1:8182");
        HEADER("Accept-Encoding", "identity");
        HEADER("Content-Length", "28");
        HEADER("Content-Type", "application/json");
        HEADER("X-Context", "example");
        if (ar_add(tx, body, sizeof(body) - 1) ||
            ar_request(tx, "POST", 4, uri, sizeof(uri) - 1)) abort();
        ar_reset(tx);
        HEADER("Server", "BaseHTTP");
        HEADER("Date", "Tue, 01 Jan 2030 00:00:00 GMT");
        if (ar_response(tx, 204)) abort();
        ar_free(tx);
    }
    printf("%.1f\n", (now() - start) / (double)count);
}
