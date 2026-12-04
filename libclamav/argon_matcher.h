#ifndef CLAMAV_ARGON_MATCHER_H
#define CLAMAV_ARGON_MATCHER_H

#include "argon_match.h"
#include "clamav.h"
#include <stdbool.h>

struct cli_matcher;
struct cli_ctx_tag;
bool cli_argon_enabled(const char *name);
void cli_argon_free_scan_scratch(struct cli_ctx_tag *ctx);
#ifdef HAVE_ARGON_VECTORSCAN
struct hs_database;
struct hs_scratch *cli_argon_vectorscan_scratch(const struct hs_database *database,
                                               const struct cli_matcher *root,
                                               struct cli_ctx_tag *ctx);
#endif
bool cli_argon_miss(const ArgonMatrixLiteralSet *set, const unsigned char *bytes,
                    size_t len, const char *lane, bool trace);
ArgonMatrixByteRegex *cli_argon_compile_regex(const char *pattern, uint32_t options, uint32_t newline,
                                             uint32_t match_limit,
                                             uint32_t depth_limit);

#endif
