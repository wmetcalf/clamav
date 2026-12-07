/* GPL-2.0-only. Experimental Vectorscan miss gate for ClamAV's byte PCREs. */
#include "argon_pcre_vectorscan.h"

#include <limits.h>
#include <stdlib.h>
#include <string.h>

#define PCRE2_CODE_UNIT_WIDTH 8
#include <pcre2.h>
#include <hs/hs.h>

#include "argon_match.h"

enum { MAX_COMPILE_RETRIES = 16 };

struct regex_entry {
    const char *expression;
    unsigned flags, slot;
};

struct regex_alias {
    unsigned slot, representative;
};

struct cli_argon_pcre_vectorscan {
    hs_database_t *database;
    size_t count;
    struct regex_alias *aliases;
    size_t alias_count;
    uint8_t initial_slots[];
};

static int compare_expressions(const void *left, const void *right)
{
    const struct regex_entry *a = left, *b = right;
    if (a->flags != b->flags)
        return a->flags < b->flags ? -1 : 1;
    return strcmp(a->expression, b->expression);
}

void cli_argon_pcre_vectorscan_free(struct cli_argon_pcre_vectorscan *gate)
{
    if (gate) {
        if (gate->database)
            hs_free_database(gate->database);
        free(gate->aliases);
        free(gate);
    }
}

static unsigned compile_batch(struct cli_argon_pcre_vectorscan *gate, const char **patterns,
                              unsigned *flags, unsigned *ids, unsigned count)
{
    unsigned retries = 0;
    while (count) {
        hs_compile_error_t *error = NULL;
        hs_error_t status = hs_compile_multi(patterns, flags, ids, count, HS_MODE_BLOCK,
                                             NULL, &gate->database, &error);
        int failed = error ? error->expression : -1;
        if (error)
            hs_free_compile_error(error);
        if (status == HS_SUCCESS)
            return gate->database ? count : 0;
        if (gate->database) {
            hs_free_database(gate->database);
            gate->database = NULL;
        }
        /* A global database error cannot identify a slot to remove. Limit
         * recompilation for expensive or unsupported expression sets. */
        if (failed < 0 || (unsigned)failed >= count || retries == MAX_COMPILE_RETRIES)
            return 0;
        ++retries;
        --count;
        patterns[failed] = patterns[count];
        flags[failed] = flags[count];
        ids[failed] = ids[count];
    }
    return 0;
}

struct cli_argon_pcre_vectorscan *cli_argon_pcre_vectorscan_compile(
    const char *const *expressions, const uint32_t *pcre_options,
    const uint32_t *newlines, size_t count, bool deduplicate, size_t *covered)
{
    const uint32_t supported = PCRE2_CASELESS | PCRE2_DOTALL;
    struct cli_argon_pcre_vectorscan *gate = NULL;
    unsigned admitted = 0;
    size_t slot;

    if (covered)
        *covered = 0;
    if (!expressions || !pcre_options || !newlines || !count || count > CLI_ARGON_PCRE_VECTORSCAN_MAX_SLOTS)
        return NULL;

    const char **patterns = calloc(count, sizeof(*patterns));
    unsigned *flags = calloc(count, sizeof(*flags));
    unsigned *ids = calloc(count, sizeof(*ids));
    struct regex_entry *entries = deduplicate ? calloc(count, sizeof(*entries)) : NULL;
    if (!patterns || !flags || !ids)
        goto done;

    for (slot = 0; slot < count; ++slot) {
        uint32_t options = pcre_options[slot];
        int caseless = (options & PCRE2_CASELESS) != 0;
        if (!expressions[slot] || (options & ~supported) || newlines[slot] != PCRE2_NEWLINE_LF ||
            !argon_matrix_pcre_vectorscan_syntax(expressions[slot], caseless))
            continue;
        unsigned entry_flags = HS_FLAG_SINGLEMATCH;
        if (caseless)
            entry_flags |= HS_FLAG_CASELESS;
        if (options & PCRE2_DOTALL)
            entry_flags |= HS_FLAG_DOTALL;
        if (entries) {
            entries[admitted] = (struct regex_entry){expressions[slot], entry_flags, (unsigned)slot};
        } else {
            patterns[admitted] = expressions[slot];
            flags[admitted] = entry_flags;
            ids[admitted] = (unsigned)slot;
        }
        ++admitted;
    }
    if (!admitted)
        goto done;

    gate = calloc(1, sizeof(*gate) + count);
    if (!gate)
        goto done;
    unsigned unique = admitted;
    if (entries) {
        gate->aliases = calloc(admitted, sizeof(*gate->aliases));
        if (gate->aliases)
            qsort(entries, admitted, sizeof(*entries), compare_expressions);
        unique = 0;
        for (slot = 0; slot < admitted; ++slot) {
            const struct regex_entry *entry = &entries[slot];
            if (gate->aliases && slot && compare_expressions(entry - 1, entry) == 0) {
                struct regex_alias *alias = &gate->aliases[gate->alias_count++];
                alias->slot = entry->slot;
                alias->representative = ids[unique - 1];
            } else {
                patterns[unique] = entry->expression;
                flags[unique] = entry->flags;
                ids[unique++] = entry->slot;
            }
        }
        if (!gate->alias_count) {
            free(gate->aliases);
            gate->aliases = NULL;
        }
    }
    unsigned compiled = compile_batch(gate, patterns, flags, ids, unique);
    if (!compiled) {
        cli_argon_pcre_vectorscan_free(gate);
        gate = NULL;
        goto done;
    }
    gate->count = count;
    memset(gate->initial_slots, 1, count);
    for (slot = 0; slot < compiled; ++slot)
        gate->initial_slots[ids[slot]] = 0;
    size_t covered_slots = compiled;
    for (slot = 0; slot < gate->alias_count; ++slot) {
        const struct regex_alias *alias = &gate->aliases[slot];
        gate->initial_slots[alias->slot] = gate->initial_slots[alias->representative];
        covered_slots += !gate->initial_slots[alias->slot];
    }
    if (covered)
        *covered = covered_slots;

done:
    free(entries);
    free(ids);
    free(flags);
    free(patterns);
    return gate;
}

struct candidate_output {
    uint8_t *slots;
    size_t count;
};

static int HS_CDECL mark_candidate(unsigned id, unsigned long long from, unsigned long long to,
                                   unsigned flags, void *context)
{
    struct candidate_output *output = context;
    (void)from;
    (void)to;
    (void)flags;
    if (id >= output->count)
        return 1;
    output->slots[id] = 1;
    return 0;
}

int cli_argon_pcre_vectorscan_candidates(const struct cli_argon_pcre_vectorscan *gate,
                                        const uint8_t *subject, size_t length,
                                        uint8_t *slots, size_t count, hs_scratch_t *scratch)
{
    if (!slots)
        return -1;
    if (!gate || count != gate->count || length > UINT_MAX || (!subject && length)) {
        memset(slots, 1, count);
        return -1;
    }

    hs_scratch_t *owned_scratch = NULL;
    hs_error_t status = scratch ? HS_SUCCESS : hs_alloc_scratch(gate->database, &owned_scratch);
    if (status == HS_SUCCESS) {
        const char *bytes = subject ? (const char *)subject : "";
        struct candidate_output output = {slots, count};
        memcpy(slots, gate->initial_slots, count);
        status = hs_scan(gate->database, bytes, (unsigned)length, 0,
                         scratch ? scratch : owned_scratch, mark_candidate, &output);
    }
    if (owned_scratch)
        hs_free_scratch(owned_scratch);
    if (status != HS_SUCCESS) {
        memset(slots, 1, count);
        return -1;
    }
    size_t i;
    for (i = 0; i < gate->alias_count; ++i) {
        const struct regex_alias *alias = &gate->aliases[i];
        slots[alias->slot] = slots[alias->representative];
    }
    return 0;
}

const struct hs_database *cli_argon_pcre_vectorscan_database(const struct cli_argon_pcre_vectorscan *gate, size_t slot)
{
    if (slot >= gate->count || gate->initial_slots[slot])
        return NULL;
    return gate->database;
}
