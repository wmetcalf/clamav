/* GPL-2.0-only. Experimental Vectorscan miss gate for ClamAV's byte PCREs. */
#ifndef CLAMAV_ARGON_PCRE_VECTORSCAN_H
#define CLAMAV_ARGON_PCRE_VECTORSCAN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct cli_argon_pcre_vectorscan;
struct hs_database;
struct hs_scratch;

enum { CLI_ARGON_PCRE_VECTORSCAN_MAX_SLOTS = 65536 };

/* Compile eligible slots. A NULL expression, unsupported option, or
 * expression-specific compile failure leaves its slot always possible.
 * Deduplication shares an identical expression and its flags across slots.
 * PCRE2 must use its default byte tables and default extra compile options.
 */
struct cli_argon_pcre_vectorscan *cli_argon_pcre_vectorscan_compile(
    const char *const *expressions, const uint32_t *pcre_options,
    const uint32_t *newlines, size_t count, bool deduplicate, size_t *covered);

/* Only zero in a successful result proves a miss. Supply the native subject
 * or a buffer that contains it as a byte slice. Certified expressions have
 * no subject-relative assertions. PCRE2 resolves candidate offsets and errors.
 * Supply exclusive scratch prepared for this database, or NULL to allocate
 * it for the invocation. The compiled gate can be shared.
 */
int cli_argon_pcre_vectorscan_candidates(const struct cli_argon_pcre_vectorscan *gate,
                                        const uint8_t *subject, size_t length,
                                        uint8_t *slots, size_t count, struct hs_scratch *scratch);

/* Return the batch database only when it can rule out this slot. */
const struct hs_database *cli_argon_pcre_vectorscan_database(const struct cli_argon_pcre_vectorscan *gate, size_t slot);

void cli_argon_pcre_vectorscan_free(struct cli_argon_pcre_vectorscan *gate);

#endif
