#ifndef CLAMAV_ANALYSIS_HOOK_H
#define CLAMAV_ANALYSIS_HOOK_H
#include <stdint.h>
#include <stddef.h>

#define AH_MAX_BYTES (8u * 1024u * 1024u)
#define AH_MAX_ITEMS 8
#define AH_MAX_BUFFERS 4
#define AH_MAX_HITS 32
#define AH_PREFIX 52
#define AH_REQUEST 64
#define AH_RESPONSE 60

/* BBH2 adds one action byte immediately after the BBH1 fixed header. */
enum ah_action {
    AH_TITAN = 1, AH_REDTUSK = 2, AH_WILLIAM = 4, AH_ARGON = 8, AH_NATIVE = 16, AH_PDF = 128
};

enum ah_status { AH_OK, AH_TIMEOUT, AH_ERROR, AH_LIMIT };
struct ah_item {
    uint8_t kind;
    uint32_t length;
    const uint8_t *data;
    uint8_t digest[32];
};
struct ah_result {
    uint8_t hits[AH_MAX_HITS];
    unsigned nhits, nbuffers, nfiles;
    struct ah_item buffers[AH_MAX_BUFFERS], files[AH_MAX_ITEMS];
    uint8_t *storage; /* owned by caller, free even on error */
};

int64_t ah_now(void);
int ah_connect(const char *path, int64_t end);
int ah_exchange(int fd, uint8_t action, const uint8_t *input, uint32_t length, unsigned depth,
                unsigned files, uint32_t bytes, int64_t end, struct ah_result *out);
#endif
