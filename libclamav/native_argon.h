#ifndef CLAMAV_NATIVE_ARGON_H
#define CLAMAV_NATIVE_ARGON_H
#include <stdint.h>
#include <stddef.h>

struct ca_database;
struct ca_view {
    size_t nhits, nfiles, left, called, local_hits;
    const char *hits[32]; /* borrowed until final engine release */
    const uint8_t *files[8];
    size_t lengths[8];
    void *owner; /* owns child bytes until ca_result_free */
};

int ca_load(struct ca_database **handle, const uint8_t *data, size_t len, uint32_t *count);
int ca_scan(const struct ca_database *db, const uint8_t *data, size_t len,
            int pdf, int allow_enrichment, uint32_t ms, size_t calls,
            size_t bytes, size_t files, struct ca_view *out);
void ca_result_free(struct ca_view *out);
void ca_free(struct ca_database *db);
#endif
