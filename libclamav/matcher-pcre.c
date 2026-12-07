/*
 *  Support for matcher using PCRE
 *
 *  Copyright (C) 2013-2026 Cisco Systems, Inc. and/or its affiliates. All rights reserved.
 *  Copyright (C) 2007-2013 Sourcefire, Inc.
 *
 *  Authors: Kevin Lin
 *
 *  This program is free software; you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License version 2 as
 *  published by the Free Software Foundation.
 *
 *  This program is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License
 *  along with this program; if not, write to the Free Software
 *  Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston,
 *  MA 02110-1301, USA.
 */

#if HAVE_CONFIG_H
#include "clamav-config.h"
#endif

#include "clamav.h"
#include "dconf.h"
#include "events.h"
#include "others.h"
#include "matcher.h"
#include "matcher-ac.h"
#include "matcher-pcre.h"
#include "mpool.h"
#include "readdb.h"
#include "regex_pcre.h"
#include "str.h"
#ifdef HAVE_ARGON_MATCHER
#include "argon_matcher.h"
#include "default.h"
#endif
#ifdef HAVE_ARGON_VECTORSCAN
#include "argon_pcre_vectorscan.h"
#endif

#define PCRE2_CODE_UNIT_WIDTH 8
#include <pcre2.h>
#ifndef PCRE2_INFO_DEPTHLIMIT
#define PCRE2_INFO_DEPTHLIMIT PCRE2_INFO_RECURSIONLIMIT
#endif

/* DEBUGGING */
// #define MATCHER_PCRE_DEBUG
#ifdef MATCHER_PCRE_DEBUG
#define pm_dbgmsg(...) cli_dbgmsg(__VA_ARGS__)
#else
#define pm_dbgmsg(...)
#endif
#undef MATCHER_PCRE_DEBUG

#ifdef HAVE_ARGON_MATCHER
struct cli_argon_pcre_slot {
    struct ArgonMatrixByteRegex *regex;
    bool jit_gate;
};
#define CLI_PCRE_ARGON_SMALL_JIT UINT32_C(0x40000000)
#define ARGON_SMALL_JIT_MAX_BYTES (64u * 1024)
#define ARGON_SMALL_JIT_MATCH_LIMIT 2048u
#endif

/* PERFORMANCE MACROS AND FUNCTIONS */
#ifndef MAX_TRACKED_PCRE
#define MAX_TRACKED_PCRE 64
#endif
#define PCRE_EVENTS_PER_SIG 2
#define MAX_PCRE_SIGEVENT_ID MAX_TRACKED_PCRE *PCRE_EVENTS_PER_SIG

cli_events_t *p_sigevents = NULL;
unsigned int p_sigid      = 0;

static void pcre_perf_events_init(struct cli_pcre_meta *pm, const char *virname)
{
    int ret;
    size_t namelen;

    if (!p_sigevents) {
        p_sigevents = cli_events_new(MAX_PCRE_SIGEVENT_ID);
        if (!p_sigevents) {
            cli_errmsg("pcre_perf: no memory for events table\n");
            return;
        }
    }

    if (p_sigid > MAX_PCRE_SIGEVENT_ID - PCRE_EVENTS_PER_SIG - 1) {
        cli_errmsg("pcre_perf: events table full. Increase MAX_TRACKED_PCRE\n");
        return;
    }

    if (!virname) {
        virname = "(null)";
        namelen = 7;
    } else {
        namelen = strlen(virname) + strlen(pm->pdata.expression) + 3;
    }

    /* set the name */
    pm->statname = (char *)calloc(1, namelen);
    if (!pm->statname) {
        return;
    }
    snprintf(pm->statname, namelen, "%s/%s/", virname, pm->pdata.expression);

    pm_dbgmsg("pcre_perf: adding sig ids starting %u for %s\n", p_sigid, pm->statname);

    /* register time event */
    pm->sigtime_id = p_sigid;
    ret            = cli_event_define(p_sigevents, p_sigid++, pm->statname, ev_time, multiple_sum);
    if (ret) {
        cli_errmsg("pcre_perf: cli_event_define() error for time event id %d\n", pm->sigtime_id);
        pm->sigtime_id = MAX_PCRE_SIGEVENT_ID + 1;
        return;
    }

    /* register match count */
    pm->sigmatch_id = p_sigid;
    ret             = cli_event_define(p_sigevents, p_sigid++, pm->statname, ev_int, multiple_sum);
    if (ret) {
        cli_errmsg("pcre_perf: cli_event_define() error for matches event id %d\n", pm->sigmatch_id);
        pm->sigmatch_id = MAX_PCRE_SIGEVENT_ID + 1;
        return;
    }
}

struct sigperf_elem {
    const char *name;
    uint64_t usecs;
    unsigned long run_count;
    unsigned long match_count;
};

static int sigelem_comp(const void *a, const void *b)
{
    const struct sigperf_elem *ela = (const struct sigperf_elem *)a;
    const struct sigperf_elem *elb = (const struct sigperf_elem *)b;
    return elb->usecs / elb->run_count - ela->usecs / ela->run_count;
}

void cli_pcre_perf_print()
{
    struct sigperf_elem stats[MAX_TRACKED_PCRE], *elem = stats;
    int i, elems = 0, max_name_len = 0, name_len;

    if (!p_sigid || !p_sigevents) {
        cli_warnmsg("cli_pcre_perf_print: statistics requested but no PCREs were loaded!\n");
        return;
    }

    memset(stats, 0, sizeof(stats));
    for (i = 0; i < MAX_TRACKED_PCRE; i++) {
        union ev_val val;
        uint32_t count;
        const char *name = cli_event_get_name(p_sigevents, i * PCRE_EVENTS_PER_SIG);
        cli_event_get(p_sigevents, i * PCRE_EVENTS_PER_SIG, &val, &count);
        if (!count) {
            if (name)
                cli_dbgmsg("No event triggered for %s\n", name);
            continue;
        }
        if (name)
            name_len = (int)strlen(name);
        else
            name_len = 0;
        if (name_len > max_name_len)
            max_name_len = name_len;
        elem->name      = name ? name : "\"noname\"";
        elem->usecs     = val.v_int;
        elem->run_count = count;
        cli_event_get(p_sigevents, i * PCRE_EVENTS_PER_SIG + 1, &val, &count);
        elem->match_count = count;
        elem++;
        elems++;
    }
    if (max_name_len < (int)strlen("PCRE Expression"))
        max_name_len = (int)strlen("PCRE Expression");

    cli_qsort(stats, elems, sizeof(struct sigperf_elem), sigelem_comp);

    elem = stats;
    /* name runs matches microsecs avg */
    cli_infomsg(NULL, "%-*s %*s %*s %*s %*s\n", max_name_len, "PCRE Expression",
                8, "#runs", 8, "#matches", 12, "usecs total", 9, "usecs avg");
    cli_infomsg(NULL, "%-*s %*s %*s %*s %*s\n", max_name_len, "===============",
                8, "=====", 8, "========", 12, "===========", 9, "=========");
    while (elem->run_count) {
        cli_infomsg(NULL, "%-*s %*lu %*lu %*llu %*.2f\n", max_name_len, elem->name,
                    8, elem->run_count, 8, elem->match_count,
                    12, (long long unsigned)elem->usecs, 9, (double)elem->usecs / elem->run_count);
        elem++;
    }
}

void cli_pcre_perf_events_destroy()
{
    cli_events_free(p_sigevents);
    p_sigid = 0;
}

/* PCRE MATCHER FUNCTIONS */

cl_error_t cli_pcre_addpatt(struct cli_matcher *root, const char *virname, const char *trigger, const char *pattern, const char *cflags, const char *offset, const uint32_t *lsigid, unsigned int options)
{
    struct cli_pcre_meta **newmetatable = NULL, *pm = NULL;
    uint32_t pcre_count;
    const char *opt;
    int ret = CL_SUCCESS, rssigs;

    if (!root || !trigger || !pattern || !offset) {
        cli_errmsg("cli_pcre_addpatt: NULL root or NULL trigger or NULL pattern or NULL offset\n");
        return CL_ENULLARG;
    }

    /* TODO: trigger and regex checking (backreference limitations?) (control pattern limitations?) */
    /* cli_ac_chklsig will fail an empty trigger; empty patterns can cause an infinite loop */
    if (*trigger == '\0' || *pattern == '\0') {
        cli_errmsg("cli_pcre_addpatt: trigger or pattern cannot be an empty string\n");
        return CL_EMALFDB;
    }
    if (cflags && *cflags == '\0') {
        cflags = NULL;
    }

    if (lsigid) {
        pm_dbgmsg("cli_pcre_addpatt: Adding /%s/%s%s triggered on (%s) as subsig %d for lsigid %d\n",
                  pattern, cflags ? " with flags " : "", cflags ? cflags : "", trigger, lsigid[1], lsigid[0]);
    } else {
        pm_dbgmsg("cli_pcre_addpatt: Adding /%s/%s%s triggered on (%s) [no lsigid]\n",
                  pattern, cflags ? " with flags " : "", cflags ? cflags : "", trigger);
    }

#ifdef PCRE_BYPASS
    /* check for trigger bypass */
    if (strcmp(trigger, PCRE_BYPASS)) {
#endif
        /* validate the lsig trigger */
        rssigs = cli_ac_chklsig(trigger, trigger + strlen(trigger), NULL, NULL, NULL, 1);
        if (rssigs == -1) {
            cli_errmsg("cli_pcre_addpatt: regex subsig /%s/ is missing a valid logical trigger\n", pattern);
            return CL_EMALFDB;
        }

        if (lsigid) {
            if ((uint32_t)rssigs > lsigid[1]) {
                cli_errmsg("cli_pcre_addpatt: regex subsig %d logical trigger refers to subsequent subsig %d\n", lsigid[1], rssigs);
                return CL_EMALFDB;
            }
            if ((uint32_t)rssigs == lsigid[1]) {
                cli_errmsg("cli_pcre_addpatt: regex subsig %d logical trigger is self-referential\n", lsigid[1]);
                return CL_EMALFDB;
            }
        } else {
            cli_dbgmsg("cli_pcre_addpatt: regex subsig is missing lsigid data\n");
        }
#ifdef PCRE_BYPASS
    }
#endif

    /* allocating entries */
    pm = (struct cli_pcre_meta *)MPOOL_CALLOC(root->mempool, 1, sizeof(*pm));
    if (!pm) {
        cli_errmsg("cli_pcre_addpatt: Unable to allocate memory for new pcre meta\n");
        return CL_EMEM;
    }

    pm->trigger = CLI_MPOOL_STRDUP(root->mempool, trigger);
    if (!pm->trigger) {
        cli_errmsg("cli_pcre_addpatt: Unable to allocate memory for trigger string\n");
        cli_pcre_freemeta(root, pm);
        MPOOL_FREE(root->mempool, pm);
        return CL_EMEM;
    }

    if (lsigid) {
        pm->lsigid[0] = 1;
        pm->lsigid[1] = lsigid[0];
        pm->lsigid[2] = lsigid[1];
    } else {
        /* sigtool */
        pm->lsigid[0] = 0;
    }

    pm->pdata.expression = strdup(pattern);
    if (!pm->pdata.expression) {
        cli_errmsg("cli_pcre_addpatt: Unable to allocate memory for expression\n");
        cli_pcre_freemeta(root, pm);
        MPOOL_FREE(root->mempool, pm);
        return CL_EMEM;
    }

    /* offset parsing and usage, similar to cli_ac_addsig */
    /* relative and type-specific offsets handled during scan */
    ret = cli_caloff(offset, NULL, root->type, pm->offdata, &(pm->offset_min), &(pm->offset_max));
    if (ret != CL_SUCCESS) {
        cli_errmsg("cli_pcre_addpatt: cannot calculate offset data: %s for pattern: %s\n", offset, pattern);
        cli_pcre_freemeta(root, pm);
        MPOOL_FREE(root->mempool, pm);
        return ret;
    }
    if (pm->offdata[0] != CLI_OFF_ANY) {
        if (pm->offdata[0] == CLI_OFF_ABSOLUTE)
            root->pcre_absoff_num++;
        else
            root->pcre_reloff_num++;
    }

    /* parse and add options, also totally not from snort */
    if (cflags) {
        opt = cflags;

        /* cli_pcre_addoptions handles pcre specific options */
        while (cli_pcre_addoptions(&(pm->pdata), &opt, 0) != CL_SUCCESS) {
            /* it will return here to handle any matcher specific options */
            switch (*opt) {
                case 'g':
                    pm->flags |= CLI_PCRE_GLOBAL;
                    break;
                case 'r':
                    pm->flags |= CLI_PCRE_ROLLING;
                    break;
                case 'e':
                    pm->flags |= CLI_PCRE_ENCOMPASS;
                    break;
                default:
                    cli_errmsg("cli_pcre_addpatt: unknown/extra pcre option encountered %c\n", *opt);
                    cli_pcre_freemeta(root, pm);
                    MPOOL_FREE(root->mempool, pm);
                    return CL_EMALFDB;
            }
            opt++;
        }

        if (pm->flags) {
            pm_dbgmsg("Matcher:  %s%s%s\n",
                      pm->flags & CLI_PCRE_GLOBAL ? "CLAMAV_GLOBAL " : "",
                      pm->flags & CLI_PCRE_ROLLING ? "CLAMAV_ROLLING " : "",
                      pm->flags & CLI_PCRE_ENCOMPASS ? "CLAMAV_ENCOMPASS " : "");
        } else {
            pm_dbgmsg("Matcher:  NONE\n");
        }

        if (pm->pdata.options) {
            pm_dbgmsg("Compiler: %s%s%s%s%s%s%s\n",
                      pm->pdata.options & PCRE2_CASELESS ? "PCRE2_CASELESS " : "",
                      pm->pdata.options & PCRE2_DOTALL ? "PCRE2_DOTALL " : "",
                      pm->pdata.options & PCRE2_MULTILINE ? "PCRE2_MULTILINE " : "",
                      pm->pdata.options & PCRE2_EXTENDED ? "PCRE2_EXTENDED " : "",

                      pm->pdata.options & PCRE2_ANCHORED ? "PCRE2_ANCHORED " : "",
                      pm->pdata.options & PCRE2_DOLLAR_ENDONLY ? "PCRE2_DOLLAR_ENDONLY " : "",
                      pm->pdata.options & PCRE2_UNGREEDY ? "PCRE2_UNGREEDY " : "");
        } else {
            pm_dbgmsg("Compiler: NONE\n");
        }
    }

    /* add metadata to the performance tracker */
    if (options & CL_DB_PCRE_STATS)
        pcre_perf_events_init(pm, virname);

    /* add pcre data to root after reallocation */
    pcre_count   = root->pcre_metas + 1;
    newmetatable = (struct cli_pcre_meta **)MPOOL_REALLOC(root->mempool, root->pcre_metatable,
                                                          pcre_count * sizeof(struct cli_pcre_meta *));
    if (!newmetatable) {
        cli_errmsg("cli_pcre_addpatt: Unable to allocate memory for new pcre meta table\n");
        cli_pcre_freemeta(root, pm);
        MPOOL_FREE(root->mempool, pm);
        return CL_EMEM;
    }

    newmetatable[pcre_count - 1] = pm;
    root->pcre_metatable         = newmetatable;

    root->pcre_metas = pcre_count;

    return CL_SUCCESS;
}

#ifdef HAVE_ARGON_MATCHER
static bool pcre_has_embedded_limits(const pcre2_code *code)
{
    uint32_t limit;
    if (pcre2_pattern_info(code, PCRE2_INFO_MATCHLIMIT, &limit) != PCRE2_ERROR_UNSET ||
        pcre2_pattern_info(code, PCRE2_INFO_DEPTHLIMIT, &limit) != PCRE2_ERROR_UNSET)
        return true;
#ifdef PCRE2_INFO_HEAPLIMIT
    if (pcre2_pattern_info(code, PCRE2_INFO_HEAPLIMIT, &limit) != PCRE2_ERROR_UNSET)
        return true;
#endif
    return false;
}

static void build_pcre_atom_gate(struct cli_matcher *root)
{
    if (!root->pcre_metas || !cli_argon_enabled("CLAMAV_ARGON_PCRE_ATOMS") ||
        !cli_matcher_extra_ensure(root) || root->extra->argon_pcre_atoms)
        return;

    const char **expressions = cli_max_calloc(root->pcre_metas, sizeof(*expressions));
    if (!expressions)
        return;

    unsigned int i;
    for (i = 0; i < root->pcre_metas; ++i) {
        const struct cli_pcre_data *pd = &root->pcre_metatable[i]->pdata;
        uint32_t options;
        if (pd->re && pcre2_pattern_info(pd->re, PCRE2_INFO_ALLOPTIONS, &options) == 0 &&
            !(options & ~(PCRE2_CASELESS | PCRE2_DOTALL)))
            expressions[i] = pd->expression;
    }
    size_t covered = 0;
    root->extra->argon_pcre_atoms = argon_matrix_pcre_atom_gate_compile(expressions, root->pcre_metas, &covered);
    if (root->extra->argon_pcre_atoms && cli_argon_enabled("CLAMAV_ARGON_TRACE"))
        cli_warnmsg("Argon PCRE atom gate covers %zu of %u regexes\n", covered, root->pcre_metas);
    free(expressions);
}

static const uint32_t *pcre_container_type(const struct cli_matcher *root, const struct cli_pcre_meta *pm)
{
    if (!pm->lsigid[0] || pm->lsigid[1] >= root->ac_lsigs)
        return NULL;

    const struct cli_ac_lsig *sig = root->ac_lsigtable[pm->lsigid[1]];
    return sig && sig->type == CLI_LSIG_NORMAL ? sig->tdb.container : NULL;
}

static bool pcre_container_miss(const struct cli_matcher *root, const struct cli_pcre_meta *pm, cli_file_t container)
{
    const uint32_t *type = pcre_container_type(root, pm);
    return type && *type != container;
}
#endif

#ifdef HAVE_ARGON_VECTORSCAN
static void build_pcre_vectorscan_gate(struct cli_matcher *root, bool optimized, bool legacy)
{
    size_t count = root->pcre_metas;
    bool slices = optimized || (legacy && cli_argon_enabled("CLAMAV_ARGON_PCRE_VECTORSCAN_SLICES"));
    bool deduplicate = legacy && cli_argon_enabled("CLAMAV_ARGON_PCRE_VECTORSCAN_DEDUP");
    bool generic_only = legacy && cli_argon_enabled("CLAMAV_ARGON_PCRE_CONTAINER_GROUP");
    bool limit_width = optimized || (legacy && cli_argon_enabled("CLAMAV_ARGON_PCRE_VECTORSCAN_WIDTH_GUARD"));
    if (!count || count > CLI_ARGON_PCRE_VECTORSCAN_MAX_SLOTS ||
        (!slices && !(legacy && cli_argon_enabled("CLAMAV_ARGON_PCRE_VECTORSCAN"))) ||
        !cli_matcher_extra_ensure(root) || root->extra->argon_pcre_vectorscan)
        return;

    const char **expressions = cli_max_calloc(count, sizeof(*expressions));
    uint32_t *options = cli_max_calloc(count, sizeof(*options));
    uint32_t *newlines = cli_max_calloc(count, sizeof(*newlines));
    if (expressions && options && newlines) {
        size_t i, covered = 0, wide = 0;
        for (i = 0; i < count; ++i) {
            const struct cli_pcre_meta *pm = root->pcre_metatable[i];
            const struct cli_pcre_data *pd = &pm->pdata;
            if (!pd->re || (pm->flags & CLI_PCRE_DISABLED))
                continue;
            /* Only the optional Vectorscan compilation is skipped. The
             * already compiled PCRE keeps the ordinary verification path. */
            uint32_t minimum = 0;
            if (limit_width && pcre2_pattern_info(pd->re, PCRE2_INFO_MINLENGTH, &minimum) == 0 &&
                minimum > 8192) {
                wide++;
                continue;
            }
            if ((!generic_only || !pcre_container_type(root, pm)) &&
                (slices || pm->offdata[0] == CLI_OFF_ANY) &&
                pcre2_pattern_info(pd->re, PCRE2_INFO_ALLOPTIONS, &options[i]) == 0 &&
                pcre2_pattern_info(pd->re, PCRE2_INFO_NEWLINE, &newlines[i]) == 0)
                expressions[i] = pd->expression;
        }
        root->extra->argon_pcre_vectorscan = cli_argon_pcre_vectorscan_compile(expressions, options,
                                                                      newlines, count, deduplicate, &covered);
        root->extra->argon_pcre_vectorscan_slices = slices;
        root->extra->argon_reuse_scratch = optimized || (legacy && cli_argon_enabled("CLAMAV_ARGON_VECTORSCAN_REUSE_SCRATCH"));
        if (root->extra->argon_pcre_vectorscan && cli_argon_enabled("CLAMAV_ARGON_TRACE")) {
            cli_warnmsg("Argon Vectorscan PCRE gate covers %zu of %zu regexes\n", covered, count);
            if (wide)
                cli_warnmsg("Argon Vectorscan PCRE width screen excluded %zu wide expressions\n", wide);
        }
    }
    free(newlines);
    free(options);
    free(expressions);
}
#endif

cl_error_t cli_pcre_build_with_options(struct cli_matcher *root, long long unsigned match_limit,
                                       long long unsigned recmatch_limit, const struct cli_dconf *dconf,
                                       uint64_t engine_options)
{
    unsigned int i;
    cl_error_t ret;
    struct cli_pcre_meta *pm = NULL;
    int disable_all          = 0;

    if (dconf && !(dconf->pcre & PCRE_CONF_SUPPORT))
        disable_all = 1;

#ifdef HAVE_ARGON_MATCHER
    const bool optimized = (engine_options & ENGINE_OPTIONS_ARGON_MATCHER) != 0;
    const bool legacy = !(engine_options & ENGINE_OPTIONS_ARGON_CONFIGURED);
    const char *regex_backend = optimized ? "re2" : (legacy ? getenv("CLAMAV_ARGON_REGEX") : NULL);
    const bool use_jit_gate = optimized || (legacy && cli_argon_enabled("CLAMAV_ARGON_PCRE_JIT_GATE"));
    const bool small_input_probe = optimized || (legacy && cli_argon_enabled("CLAMAV_ARGON_PCRE_JIT_SMALL_INPUT_PROBE"));
    if (!disable_all && root->pcre_metas && (regex_backend || use_jit_gate) &&
        cli_matcher_extra_ensure(root) && !root->extra->argon_pcre_slots) {
        root->extra->argon_pcre_slots = cli_max_calloc(root->pcre_metas, sizeof(*root->extra->argon_pcre_slots));
        if (root->extra->argon_pcre_slots)
            root->extra->argon_pcre_slot_count = root->pcre_metas;
    }
#else
    (void)engine_options;
#endif

    for (i = 0; i < root->pcre_metas; ++i) {
        pm = root->pcre_metatable[i];
        if (!pm) {
            cli_errmsg("cli_pcre_build: metadata for pcre %d is missing\n", i);
            return CL_ENULLARG;
        }

        /* for safety, disable all pcre */
        if (disable_all) {
            pm->flags |= CLI_PCRE_DISABLED;
            continue;
        }

        if (pm->flags & CLI_PCRE_DISABLED) {
            cli_dbgmsg("cli_pcre_build: Skip compiling regex: %s (disabled)\n", pm->pdata.expression);
            continue;
        }

        /* disable global */
        if (dconf && !(dconf->pcre & PCRE_CONF_GLOBAL)) {
            cli_dbgmsg("cli_pcre_build: disabling global option for regex /%s/\n", pm->pdata.expression);
            pm->flags &= ~(CLI_PCRE_GLOBAL);
        }

#ifdef HAVE_ARGON_MATCHER
        pm->flags &= ~CLI_PCRE_ARGON_SMALL_JIT;
#endif
        /* options override through metadata manipulation */
        // pm->pdata.options |= PCRE2_NEVER_UTF; /* disables (?UTF*) potential security vuln */
        // pm->pdata.options |= PCRE2_UCP;
        // pm->pdata.options |= PCRE2_AUTO_CALLOUT; /* used with CALLOUT(-BACK) function */

        if (dconf && (dconf->pcre & PCRE_CONF_OPTIONS)) {
            /* compile the regex, no options override *wink* */
            pm_dbgmsg("cli_pcre_build: Compiling regex: /%s/\n", pm->pdata.expression);
            ret = cli_pcre_compile(&(pm->pdata), match_limit, recmatch_limit, 0, 0);
        } else {
            /* compile the regex, options overridden and disabled */
            pm_dbgmsg("cli_pcre_build: Compiling regex: /%s/ (without options)\n", pm->pdata.expression);
            ret = cli_pcre_compile(&(pm->pdata), match_limit, recmatch_limit, 0, 1);
        }
        if (ret != CL_SUCCESS) {
            cli_errmsg("cli_pcre_build: failed to build pcre regex\n");
            pm->flags |= CLI_PCRE_DISABLED; /* disable the pcre, currently will terminate execution */
            return ret;
        }
#ifdef HAVE_ARGON_MATCHER
        struct cli_argon_pcre_slot *slot = root->extra && i < root->extra->argon_pcre_slot_count
                                              ? &root->extra->argon_pcre_slots[i] : NULL;
        uint32_t actual_options, newline;
        if (slot && pcre2_pattern_info(pm->pdata.re, PCRE2_INFO_ALLOPTIONS, &actual_options) == 0) {
            if (match_limit == CLI_DEFAULT_PCRE_MATCH_LIMIT &&
                recmatch_limit == CLI_DEFAULT_PCRE_RECMATCH_LIMIT &&
                pcre2_pattern_info(pm->pdata.re, PCRE2_INFO_NEWLINE, &newline) == 0) {
                slot->regex = cli_argon_compile_regex(pm->pdata.expression, actual_options, newline,
                                                         match_limit, recmatch_limit, regex_backend);
            }
            /* The low-level JIT entry point assumes a valid subject. In 8-bit
             * non-UTF mode every byte is valid. Preserve interpreter errors
             * from rule-authored resource limits even on a JIT miss. */
            if (!slot->regex && !(actual_options & PCRE2_UTF) &&
                use_jit_gate &&
                !pcre_has_embedded_limits(pm->pdata.re) &&
                pcre2_jit_compile(pm->pdata.re, PCRE2_JIT_COMPLETE) == 0) {
                size_t jit_size;
                slot->jit_gate = pcre2_pattern_info(pm->pdata.re, PCRE2_INFO_JITSIZE, &jit_size) == 0 &&
                                     jit_size > 0;
                /* Use the limit installed in the compiled match context.
                 * Public engine settings can change after compilation. */
                if (slot->jit_gate &&
                    match_limit <= UINT32_MAX && match_limit > ARGON_SMALL_JIT_MATCH_LIMIT &&
                    small_input_probe)
                    pm->flags |= CLI_PCRE_ARGON_SMALL_JIT;
            }
        }
#endif
    }
#ifdef HAVE_ARGON_MATCHER
    if (!disable_all && legacy)
        build_pcre_atom_gate(root);
#endif
#ifdef HAVE_ARGON_VECTORSCAN
    if (!disable_all && (optimized || legacy))
        build_pcre_vectorscan_gate(root, optimized, legacy);
#endif

    return CL_SUCCESS;
}

cl_error_t cli_pcre_build(struct cli_matcher *root, long long unsigned match_limit,
                          long long unsigned recmatch_limit, const struct cli_dconf *dconf)
{
    return cli_pcre_build_with_options(root, match_limit, recmatch_limit, dconf, 0);
}

/* TODO - handle VI and Macro offset types */
cl_error_t cli_pcre_recaloff(struct cli_matcher *root, struct cli_pcre_off *data, struct cli_target_info *info, cli_ctx *ctx)
{
    /* TANGENT: maintain relative offset data in cli_ac_data? */
    cl_error_t ret;
    unsigned int i;
    struct cli_pcre_meta *pm;
    uint32_t endoff;

    if (!data) {
        return CL_ENULLARG;
    }

    if (!root || !root->pcre_metatable || !info || (ctx && ctx->dconf && !(ctx->dconf->pcre & PCRE_CONF_SUPPORT))) {
        data->shift  = NULL;
        data->offset = NULL;
        return CL_SUCCESS;
    }

    /* allocate data structures */
    data->shift = (uint32_t *)calloc(root->pcre_metas, sizeof(uint32_t));
    if (!data->shift) {
        cli_errmsg("cli_pcre_initoff: cannot allocate memory for data->shift\n");
        return CL_EMEM;
    }
    data->offset = (uint32_t *)calloc(root->pcre_metas, sizeof(uint32_t));
    if (!data->offset) {
        cli_errmsg("cli_pcre_initoff: cannot allocate memory for data->offset\n");
        free(data->shift);
        return CL_EMEM;
    }

    pm_dbgmsg("CLI_OFF_NONE: %u\n", CLI_OFF_NONE);
    pm_dbgmsg("CLI_OFF_ANY: %u\n", CLI_OFF_ANY);

    /* iterate across all pcre metadata and recalc offsets */
    for (i = 0; i < root->pcre_metas; ++i) {
        pm = root->pcre_metatable[i];

        /* skip broken pcres, not getting executed anyways */
        if (pm->flags & CLI_PCRE_DISABLED) {
            data->offset[i] = CLI_OFF_NONE;
            data->shift[i]  = 0;
            continue;
        }

        if (pm->offdata[0] == CLI_OFF_ANY) {
            data->offset[i] = CLI_OFF_ANY;
            data->shift[i]  = 0;
        } else if (pm->offdata[0] == CLI_OFF_NONE) {
            data->offset[i] = CLI_OFF_NONE;
            data->shift[i]  = 0;
        } else if (pm->offdata[0] == CLI_OFF_ABSOLUTE) {
            data->offset[i] = pm->offdata[1];
            data->shift[i]  = pm->offdata[2];
        } else {
            ret = cli_caloff(NULL, info, root->type, pm->offdata, &data->offset[i], &endoff);
            if (ret != CL_SUCCESS) {
                cli_errmsg("cli_pcre_recaloff: cannot recalculate relative offset for signature\n");
                free(data->shift);
                free(data->offset);
                return ret;
            }
            /* CLI_OFF_NONE gets passed down, CLI_OFF_ANY gets reinterpreted */
            /* TODO - CLI_OFF_VERSION is interpreted as CLI_OFF_ANY(?) */
            if (data->offset[i] == CLI_OFF_ANY) {
                data->offset[i] = CLI_OFF_ANY;
                data->shift[i]  = 0;
            } else {
                data->shift[i] = endoff - (data->offset[i]);
            }
        }

        pm_dbgmsg("%u: %u %u->%u(+%u)\n", i, pm->offdata[0], data->offset[i],
                  data->offset[i] + data->shift[i], data->shift[i]);
    }

    return CL_SUCCESS;
}

void cli_pcre_freeoff(struct cli_pcre_off *data)
{
    if (data) {
        free(data->offset);
        data->offset = NULL;
        free(data->shift);
        data->shift = NULL;
    }
}

#ifdef HAVE_ARGON_MATCHER
static bool pcre_small_jit_input(cli_ctx *ctx)
{
    if (!ctx || !ctx->recursion_stack || !ctx->recursion_stack_size)
        return false;
    const size_t input = cli_recursion_stack_get_size(ctx, 0);
    return input && input <= ARGON_SMALL_JIT_MAX_BYTES;
}
#endif

int cli_pcre_qoff(struct cli_pcre_meta *pm, uint32_t length, uint32_t *adjbuffer, uint32_t *adjshift)
{
    if (!pm)
        return CL_ENULLARG;

    /* default to scanning whole buffer but try to use existing offdata */
    if (pm->offdata[0] == CLI_OFF_NONE) {
        return CL_BREAK;
    } else if (pm->offdata[0] == CLI_OFF_ANY) {
        *adjbuffer = CLI_OFF_ANY;
        *adjshift  = 0;
    } else if (pm->offdata[0] == CLI_OFF_ABSOLUTE) {
        *adjbuffer = pm->offdata[1];
        *adjshift  = pm->offdata[2];
    } else if (pm->offdata[0] == CLI_OFF_EOF_MINUS) {
        *adjbuffer = length - pm->offdata[1];
        *adjshift  = pm->offdata[2];
    } else {
        /* all relative offsets */
        /* TODO - check if relative offsets apply for normal hex substrs */
        *adjbuffer = 0;
        *adjshift  = 0;
    }

    return CL_SUCCESS;
}

cl_error_t cli_pcre_scanbuf(const unsigned char *buffer, uint32_t length, const char **virname, struct cli_ac_result **res, const struct cli_matcher *root, struct cli_ac_data *mdata, const struct cli_pcre_off *data, cli_ctx *ctx)
{
    cl_error_t ret = CL_SUCCESS;

    struct cli_pcre_meta *pm = NULL;
    struct cli_pcre_data *pd;
    struct cli_pcre_results p_res;
    struct cli_ac_result *newres;
    uint32_t adjbuffer, adjshift, adjlength;
    unsigned int i, evalcnt = 0;
    uint64_t evalids = 0;
    uint32_t global, encompass, rolling;
    int rc          = 0;
    int options     = 0;
    uint32_t offset = 0;

    if ((root->pcre_metas == 0) || (!root->pcre_metatable) || (ctx && ctx->dconf && !(ctx->dconf->pcre & PCRE_CONF_SUPPORT)))
        return CL_SUCCESS;

    memset(&p_res, 0, sizeof(p_res));
#ifdef HAVE_ARGON_VECTORSCAN
    uint8_t *vectorscan_candidates = NULL;
    bool vectorscan_attempted = false;
#endif
#ifdef HAVE_ARGON_MATCHER
    pcre2_match_data *jit_data = NULL;
    pcre2_match_context *jit_probe_context = NULL;
    const bool trace = cli_argon_enabled("CLAMAV_ARGON_TRACE");
    const bool small_input = pcre_small_jit_input(ctx);
    const uint64_t engine_options = ctx && ctx->engine ? ctx->engine->engine_options : 0;
    const bool optimized = (engine_options & ENGINE_OPTIONS_ARGON_MATCHER) != 0;
    const bool legacy = !(engine_options & ENGINE_OPTIONS_ARGON_CONFIGURED);
    bool jit_data_attempted = false, jit_probe_attempted = false;
    uint8_t *atom_candidates = NULL;
    bool atom_candidates_attempted = false;
    /* Only the full-fmap caller uses this offset table. Buffer-based scanners
     * can add a layer between regex matching and logical signature evaluation. */
    bool container_known = data && ctx && ctx->engine && !cli_debug_flag &&
                           (ctx->engine->engine_options & ENGINE_OPTIONS_DISABLE_CACHE);
    bool early_container_gate = container_known && legacy &&
                                (cli_argon_enabled("CLAMAV_ARGON_PCRE_CONTAINER_EARLY") ||
                                 cli_argon_enabled("CLAMAV_ARGON_PCRE_CONTAINER_GROUP"));
    bool container_gate = container_known &&
                          (optimized || early_container_gate ||
                           (legacy && cli_argon_enabled("CLAMAV_ARGON_PCRE_CONTAINER_GATE")));
    cli_file_t container = container_gate ? cli_recursion_stack_get_type(ctx, -2) : CL_TYPE_ANY;
#endif

    for (i = 0; i < root->pcre_metas; ++i) {

        pm = root->pcre_metatable[i];
        pd = &(pm->pdata);
#ifdef HAVE_ARGON_MATCHER
        static const struct cli_argon_pcre_slot inactive_slot = {0};
        const struct cli_argon_pcre_slot *slot = root->extra && i < root->extra->argon_pcre_slot_count
                                                  ? &root->extra->argon_pcre_slots[i] : &inactive_slot;
#endif

        /* skip checking and running disabled pcres */
        if (pm->flags & CLI_PCRE_DISABLED) {
            cli_dbgmsg("cli_pcre_scanbuf: skipping disabled regex /%s/\n", pd->expression);
            continue;
        }

        /* skip checking and running CLI_OFF_NONE pcres */
        if (data && data->offset[i] == CLI_OFF_NONE) {
            pm_dbgmsg("cli_pcre_scanbuf: skipping CLI_OFF_NONE regex /%s/\n", pd->expression);
            continue;
        }

        /* evaluate trigger */
        if (pm->lsigid[0]) {
            pm_dbgmsg("cli_pcre_scanbuf: checking %s; running regex /%s/\n", pm->trigger, pd->expression);
#ifdef PCRE_BYPASS
            if (strcmp(pm->trigger, PCRE_BYPASS))
#endif
                if (cli_ac_chklsig(pm->trigger, pm->trigger + strlen(pm->trigger), mdata->lsigcnt[pm->lsigid[1]], &evalcnt, &evalids, 0) != 1)
                    continue;
        } else {
            cli_dbgmsg("cli_pcre_scanbuf: skipping %s check due to uninitialized lsigid\n", pm->trigger);
            /* fall-through to unconditional execution - sigtool-only */
        }

        global    = (pm->flags & CLI_PCRE_GLOBAL);    /* globally search for all matches (within bounds) */
        encompass = (pm->flags & CLI_PCRE_ENCOMPASS); /* encompass search to offset->offset+maxshift */
        rolling   = (pm->flags & CLI_PCRE_ROLLING);   /* rolling search (unanchored) */
        offset    = pd->search_offset;                /* this is usually 0 */

        pm_dbgmsg("cli_pcre_scanbuf: triggered %s; running regex /%s/%s%s\n", pm->trigger, pd->expression,
                  global ? " (global)" : "", rolling ? " (rolling)" : "");

        /* adjust the buffer sent to cli_pcre_match for offset and maxshift */
        if (!data) {
            if (cli_pcre_qoff(pm, length, &adjbuffer, &adjshift) != CL_SUCCESS)
                continue;
        } else {
            adjbuffer = data->offset[i];
            adjshift  = data->shift[i];
        }

        /* check for need to anchoring */
        if (!rolling && !adjshift && (adjbuffer != CLI_OFF_ANY))
            options |= PCRE2_ANCHORED;
        else
            options = 0;

        if (adjbuffer == CLI_OFF_ANY)
            adjbuffer = 0;

        /* check the offset bounds */
        if (adjbuffer < length) {
            /* handle encompass flag */
            if (encompass && adjshift != 0 && adjshift != CLI_OFF_NONE) {
                if (adjbuffer + adjshift > length)
                    adjlength = length - adjbuffer;
                else
                    adjlength = adjshift;
            } else {
                /* NOTE - if using non-encompass method 2, alter shift universally */
                /* TODO - limitations on non-encompassed buffers? */
                adjlength = length - adjbuffer;
            }
        } else {
            /* starting offset is outside bounds of file, skip pcre execution silently */
            pm_dbgmsg("cli_pcre_scanbuf: starting offset is outside bounds of file %u >= %u\n", adjbuffer, length);
            continue;
        }

        pm_dbgmsg("cli_pcre_scanbuf: passed buffer adjusted to %u +%u(%u)[%u]%s\n", adjbuffer, adjlength, adjbuffer + adjlength, adjshift, encompass ? " (encompass)" : "");

        /* if the global flag is set, loop through the scanning */
        do {
            if (cli_checktimelimit(ctx) != CL_SUCCESS) {
                cli_dbgmsg("cli_unzip: Time limit reached (max: %u)\n", ctx->engine->maxscantime);
                ret = CL_ETIMEOUT;
                break;
            }

            bool alternate = false;
            bool timing_started = false;
#ifdef HAVE_ARGON_MATCHER
            bool jit_eligible = slot->jit_gate && options == 0 &&
                                !cli_debug_flag && offset <= adjlength;
            if (early_container_gate && jit_eligible && pcre_container_miss(root, pm, container)) {
                if (trace)
                    cli_warnmsg("Argon PCRE container gate skipped regex execution\n");
                rc = PCRE2_ERROR_NOMATCH;
                p_res.err = CL_SUCCESS;
                p_res.match[0] = p_res.match[1] = 0;
                break;
            }
#endif
#ifdef HAVE_ARGON_VECTORSCAN
            /* The syntax certificate rejects subject-relative assertions.
             * A consuming substring accepted in a slice also exists in the
             * parent buffer. Anchoring and offsets still run in PCRE2. */
            if (root->extra && root->extra->argon_pcre_vectorscan && !cli_debug_flag &&
                (root->extra->argon_pcre_vectorscan_slices ||
                 (adjbuffer == 0 && adjlength == length && options == 0))) {
                const struct hs_database *database = vectorscan_attempted ? NULL :
                    cli_argon_pcre_vectorscan_database(root->extra->argon_pcre_vectorscan, i);
                if (database) {
                    vectorscan_attempted = true;
                    vectorscan_candidates = cli_max_malloc(root->pcre_metas);
                    if (vectorscan_candidates) {
                        struct hs_scratch *scratch = cli_argon_vectorscan_scratch(database, root, ctx);
                        if (cli_argon_pcre_vectorscan_candidates(root->extra->argon_pcre_vectorscan, buffer, length,
                                                                 vectorscan_candidates, root->pcre_metas, scratch) != 0) {
                            free(vectorscan_candidates);
                            vectorscan_candidates = NULL;
                        }
                    }
                    if (cli_checktimelimit(ctx) != CL_SUCCESS) {
                        ret = CL_ETIMEOUT;
                        break;
                    }
                }
                if (vectorscan_candidates && !vectorscan_candidates[i]) {
                    if (trace)
                        cli_warnmsg("Argon Vectorscan PCRE gate skipped native execution\n");
                    rc = PCRE2_ERROR_NOMATCH;
                    p_res.err = CL_SUCCESS;
                    p_res.match[0] = p_res.match[1] = 0;
                    break;
                }
            }
#endif
#ifdef HAVE_ARGON_MATCHER
            if (root->extra && root->extra->argon_pcre_atoms && !cli_debug_flag) {
                if (!atom_candidates_attempted) {
                    atom_candidates_attempted = true;
                    atom_candidates = cli_max_malloc(root->pcre_metas);
                    if (atom_candidates &&
                        argon_matrix_pcre_atom_gate_candidates(root->extra->argon_pcre_atoms, buffer, length,
                                                              atom_candidates, root->pcre_metas) != 0) {
                        free(atom_candidates);
                        atom_candidates = NULL;
                    }
                }
                /* Every match window is a slice of buffer. An atom absent
                 * from the whole buffer is also absent from that window. */
                if (atom_candidates && !atom_candidates[i]) {
                    if (trace)
                        cli_warnmsg("Argon PCRE atom gate skipped native execution\n");
                    rc = PCRE2_ERROR_NOMATCH;
                    p_res.err = CL_SUCCESS;
                    p_res.match[0] = p_res.match[1] = 0;
                    break;
                }
            }
            if (slot->regex && options == 0 && !cli_debug_flag) {
                size_t start = 0, end = 0;
                cli_event_time_start(p_sigevents, pm->sigtime_id);
                int status = argon_matrix_byte_regex_find(slot->regex, buffer + adjbuffer,
                                                          adjlength, offset, &start, &end);
                cli_event_time_stop(p_sigevents, pm->sigtime_id);
                if (status >= 0) {
                    alternate = true;
                    p_res.err = CL_SUCCESS;
                    p_res.match[0] = (uint32_t)start;
                    p_res.match[1] = (uint32_t)end;
                    rc = status ? 1 : PCRE2_ERROR_NOMATCH;
                    if (trace)
                        cli_warnmsg("Argon regex replaced native execution\n");
                }
            }
            if (!alternate && jit_eligible) {
                if (container_gate && !early_container_gate && pcre_container_miss(root, pm, container)) {
                    if (trace)
                        cli_warnmsg("Argon PCRE container gate skipped JIT execution\n");
                    rc = PCRE2_ERROR_NOMATCH;
                    p_res.err = CL_SUCCESS;
                    p_res.match[0] = p_res.match[1] = 0;
                    break;
                }
                if (!jit_data_attempted) {
                    jit_data_attempted = true;
                    jit_data = pcre2_match_data_create(1, NULL);
                }
                pcre2_match_context *jit_context = pd->mctx;
                if ((pm->flags & CLI_PCRE_ARGON_SMALL_JIT) && small_input &&
                    adjlength <= ARGON_SMALL_JIT_MAX_BYTES) {
                    if (!jit_probe_attempted) {
                        jit_probe_attempted = true;
                        jit_probe_context = pcre2_match_context_copy(pd->mctx);
                        if (jit_probe_context &&
                            pcre2_set_match_limit(jit_probe_context, ARGON_SMALL_JIT_MATCH_LIMIT) != 0) {
                            pcre2_match_context_free(jit_probe_context);
                            jit_probe_context = NULL;
                        }
                    }
                    jit_context = jit_probe_context;
                }
                if (jit_data && jit_context) {
                    cli_event_time_start(p_sigevents, pm->sigtime_id);
                    timing_started = true;
                    int jit_status = pcre2_jit_match(pd->re, buffer + adjbuffer, adjlength, offset,
                                                    0, jit_data, jit_context);
                    if (jit_status == PCRE2_ERROR_NOMATCH) {
                        cli_event_time_stop(p_sigevents, pm->sigtime_id);
                        alternate = true;
                        rc = PCRE2_ERROR_NOMATCH;
                        p_res.err = CL_SUCCESS;
                        p_res.match[0] = p_res.match[1] = 0;
                        if (trace)
                            cli_warnmsg("Argon PCRE JIT gate skipped native execution\n");
                    }
                }
            }
#endif
            if (!alternate) {
                int native_options = options;
#ifdef HAVE_ARGON_MATCHER
                if (slot->jit_gate)
                    native_options |= PCRE2_NO_JIT;
#endif
                if ((ret = cli_pcre_results_reset(&p_res, pd)) != CL_SUCCESS) {
                    if (timing_started)
                        cli_event_time_stop(p_sigevents, pm->sigtime_id);
                    break;
                }
                /* A JIT probe and its native verification are one evaluation. */
                if (!timing_started)
                    cli_event_time_start(p_sigevents, pm->sigtime_id);
                rc = cli_pcre_match(pd, buffer + adjbuffer, adjlength, offset, native_options, &p_res);
                cli_event_time_stop(p_sigevents, pm->sigtime_id);
            }
            /* if debug, generate a match report */
            if (cli_debug_flag)
                cli_pcre_report(pd, buffer + adjbuffer, adjlength, rc, &p_res);

            /* matched, rc shouldn't be >0 unless a full match occurs */
            if (rc > 0) {
                cli_dbgmsg("cli_pcre_scanbuf: located regex match @ %d\n", adjbuffer + p_res.match[0]);

                /* check if we've gone over offset+shift */
                if (!encompass && adjshift) {
                    if (p_res.match[0] > adjshift) {
                        /* ignore matched offset (outside of maxshift) */
                        cli_dbgmsg("cli_pcre_scanbuf: match found outside of maxshift @%u\n", adjbuffer + p_res.match[0]);
                        break;
                    }
                }

                /* track the detection count */
                cli_event_count(p_sigevents, pm->sigmatch_id);

                /* for logical signature evaluation */

                if (pm->lsigid[0]) {
                    pm_dbgmsg("cli_pcre_scanbuf: assigning lsigcnt[%d][%d], located @ %d\n",
                              pm->lsigid[1], pm->lsigid[2], adjbuffer + p_res.match[0]);

                    ret = lsig_sub_matched(root, mdata, pm->lsigid[1], pm->lsigid[2], adjbuffer + p_res.match[0], 0);
                    if (ret != CL_SUCCESS) {
                        break;
                    }
                } else {
                    /* for raw match data - sigtool only */
                    if (res) {
                        newres = (struct cli_ac_result *)calloc(1, sizeof(struct cli_ac_result));
                        if (!newres) {
                            cli_errmsg("cli_pcre_scanbuff: Can't allocate memory for new result\n");
                            ret = CL_EMEM;
                            break;
                        }
                        newres->virname    = "test";
                        newres->customdata = NULL; /* get value? */
                        newres->next       = *res;
                        newres->offset     = adjbuffer + p_res.match[0];
                        *res               = newres;
                    } else {
                        ret = CL_VIRUS;

                        if (virname) {
                            *virname = "test";
                        }

                        // ctx is not provided in the unit tests.
                        if (ctx) {
                            ret = cli_append_virus(ctx, "test");
                            if (ret != CL_SUCCESS) {
                                break;
                            }
                        }
                    }
                }
            }

            /* move off to the end of the match for next match; offset is relative to adjbuffer
             * NOTE: misses matches starting within the last match; TODO: start from start of last match? */
            offset = p_res.match[1];

        } while ((global && rc > 0) && (offset < adjlength));

        /* handle error code */
        if (rc < 0 && p_res.err != CL_SUCCESS) {
            ret = p_res.err;
        }

        /* jumps out of main loop from 'global' loop */
        if (ret != CL_SUCCESS) {
            break;
        }
    }

    /* free match results */
#ifdef HAVE_ARGON_VECTORSCAN
    free(vectorscan_candidates);
#endif
#ifdef HAVE_ARGON_MATCHER
    pcre2_match_data_free(jit_data);
    pcre2_match_context_free(jit_probe_context);
    free(atom_candidates);
#endif
    cli_pcre_results_free(&p_res);

    return ret;
}

void cli_pcre_freemeta(struct cli_matcher *root, struct cli_pcre_meta *pm)
{
    if (!pm)
        return;

#ifndef USE_MPOOL
    UNUSEDPARAM(root);
#endif

    if (pm->trigger) {
        MPOOL_FREE(root->mempool, pm->trigger);
        pm->trigger = NULL;
    }

    if (pm->statname) {
        free(pm->statname);
        pm->statname = NULL;
    }

    cli_pcre_free_single(&(pm->pdata));
}

void cli_pcre_freetable(struct cli_matcher *root)
{
    uint32_t i;
    struct cli_pcre_meta *pm = NULL;

    for (i = 0; i < root->pcre_metas; ++i) {
        /* free pcre meta */
        pm = root->pcre_metatable[i];
        cli_pcre_freemeta(root, pm);
        MPOOL_FREE(root->mempool, pm);
    }

    if (root->extra) {
#ifdef HAVE_ARGON_MATCHER
        if (root->extra->argon_pcre_slots) {
            for (i = 0; i < root->extra->argon_pcre_slot_count; ++i)
                argon_matrix_byte_regex_free(root->extra->argon_pcre_slots[i].regex);
            free(root->extra->argon_pcre_slots);
            root->extra->argon_pcre_slots = NULL;
            root->extra->argon_pcre_slot_count = 0;
        }
        argon_matrix_pcre_atom_gate_free(root->extra->argon_pcre_atoms);
        root->extra->argon_pcre_atoms = NULL;
#endif
#ifdef HAVE_ARGON_VECTORSCAN
        cli_argon_pcre_vectorscan_free(root->extra->argon_pcre_vectorscan);
        root->extra->argon_pcre_vectorscan = NULL;
#endif
        cli_matcher_extra_release(root);
    }
    /* free holding structures and set count to zero */
    MPOOL_FREE(root->mempool, root->pcre_metatable);
    root->pcre_metatable = NULL;
    root->pcre_metas     = 0;
}
