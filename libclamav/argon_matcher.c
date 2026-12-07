/* GPL-2.0-only. Experimental integration with the Argon Matrix C matching API. */
#include "clamav-config.h"
#include "others.h"
#include "matcher-ac.h"
#include "regex_pcre.h"
#include "argon_matcher.h"
#include <ctype.h>
#include <stdlib.h>
#include <string.h>
#ifdef HAVE_ARGON_VECTORSCAN
#include <hs/hs.h>
#endif

bool cli_argon_enabled(const char *name)
{
    const char *setting = getenv(name);
    return setting && strcmp(setting, "1") == 0;
}

#ifdef HAVE_ARGON_VECTORSCAN
struct hs_scratch *cli_argon_vectorscan_scratch(const struct hs_database *database,
                                               const struct cli_matcher *root,
                                               struct cli_ctx_tag *ctx)
{
    if (!root->extra || !root->extra->argon_reuse_scratch || !ctx || !ctx->argon_owns_scan_scratch ||
        !ctx->engine || !ctx->engine->root ||
        root->type >= CLI_MTARGETS || root->type >= 32 || ctx->engine->root[root->type] != root)
        return NULL;

    /* Each matcher target contributes at most one regex database per scan. */
    uint64_t group = UINT64_C(1) << root->type;
    if (!(ctx->argon_scratch_groups & group)) {
        if (hs_alloc_scratch(database, &ctx->argon_scan_scratch) != HS_SUCCESS) {
            ctx->argon_scratch_groups = 0;
            return NULL;
        }
        ctx->argon_scratch_groups |= group;
    }
    return ctx->argon_scan_scratch;
}
#endif

void cli_argon_free_scan_scratch(struct cli_ctx_tag *ctx)
{
#ifdef HAVE_ARGON_VECTORSCAN
    if (ctx->argon_scan_scratch) {
        hs_free_scratch(ctx->argon_scan_scratch);
        ctx->argon_scan_scratch = NULL;
        ctx->argon_scratch_groups = 0;
    }
#else
    (void)ctx;
#endif
}

bool cli_argon_miss(const ArgonMatrixLiteralSet *set, const unsigned char *bytes,
                    size_t len, const char *lane, bool trace)
{
    if (!set || argon_matrix_literal_set_is_match(set, bytes, len) != 0)
        return false;
    if (trace)
        cli_warnmsg("Argon %s gate skipped native scan\n", lane);
    return true;
}

static bool letter_or_digit(unsigned char ch)
{
    return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9');
}

/* Admit fixed-width concatenations of ASCII literals and positive ASCII
 * classes. A fixed repeat on a single token preserves the first match span.
 * Other syntax goes through ClamAV's existing PCRE path. */
static bool portable_regex(const char *pattern, bool known_dot_newline)
{
    if (!pattern || !*pattern || strlen(pattern) > 256)
        return false;
    const unsigned char *p = (const unsigned char *)pattern;
    unsigned int width    = 0;
    while (*p) {
        if (*p == '[') {
            ++p;
            if (!letter_or_digit(*p))
                return false;
            while (letter_or_digit(*p)) {
                unsigned char first = *p++;
                if (*p == '-') {
                    ++p;
                    /* Restrict ranges to a single ASCII letter or digit class. */
                    if (!letter_or_digit(*p) || first > *p ||
                        (first <= '9' ? *p > '9' : first <= 'Z' ? *p > 'Z' : *p > 'z'))
                        return false;
                    ++p;
                }
            }
            if (*p++ != ']')
                return false;
        } else if (*p == '\\') {
            ++p;
            if (!*p || !strchr(".[](){}*+?|^$\\-#/", *p))
                return false;
            ++p;
        } else {
            if (!letter_or_digit(*p) && !strchr("_- =:", *p) && (*p != '.' || !known_dot_newline))
                return false;
            ++p;
        }
        unsigned int repeat = 1;
        if (*p == '{') {
            ++p;
            if (*p < '1' || *p > '9')
                return false;
            repeat = 0;
            while (*p >= '0' && *p <= '9') {
                repeat = repeat * 10 + (*p++ - '0');
                if (repeat > 64)
                    return false;
            }
            if (*p++ != '}')
                return false;
        }
        width += repeat;
        if (width > 64)
            return false;
    }
    return true;
}

ArgonMatrixByteRegex *cli_argon_compile_regex(const char *pattern, uint32_t options,
                                             uint32_t newline, uint32_t match_limit, uint32_t depth_limit,
                                             const char *backend)
{
    if (!backend || (options & ~(PCRE2_CASELESS | PCRE2_DOTALL)) ||
        !portable_regex(pattern, (options & PCRE2_DOTALL) || newline == PCRE2_NEWLINE_LF))
        return NULL;

    /* The grammar admits only ASCII literals and classes. In byte mode these
     * case folds agree, and dot uses LF unless the native pattern enables s. */
    char flagged[263];
    const char *prefix = options == (PCRE2_CASELESS | PCRE2_DOTALL) ? "(?is)" :
                         options == PCRE2_CASELESS ? "(?i)" : options == PCRE2_DOTALL ? "(?s)" : "";
    snprintf(flagged, sizeof(flagged), "%s%s", prefix, pattern);
    static const char *const engines[] = {"linear", "re2", "pcre2-jit", "pcre2-interpreter", "fancy"};
    size_t i;
    for (i = 0; i < sizeof(engines) / sizeof(engines[0]); ++i) {
        if (strcmp(backend, engines[i]) == 0)
            return argon_matrix_byte_regex_compile(flagged, (int)i, match_limit, depth_limit);
    }
    return NULL;
}
