/*
 * Daachorse supplies exact two- and three-byte PE candidates. The native AC
 * verifier still handles offsets, multipart state and all alert emission.
 */

typedef int (*pe_daachorse_callback)(uint32_t atom, uint32_t end, void *context);
extern void *clamav_pe_daachorse_build(const uint32_t *keys, uint32_t count);
extern int clamav_pe_daachorse_scan(const void *handle, const unsigned char *bytes,
                                  uint32_t length, pe_daachorse_callback callback, void *context);
extern void clamav_pe_daachorse_free(void *handle);

#define PE_ATOM_TWO UINT32_C(0x020000)
#define PE_ATOM_THREE UINT32_C(0x03000000)

struct pe_daachorse_bucket {
    struct cli_ac_list *list, *suffix, *last;
    uint32_t key;
};

struct cli_pe_daachorse {
    struct pe_daachorse_bucket *buckets;
    struct cli_ac_list *links;
    void *automaton;
    unsigned int atoms;
    bool trace;
};

struct pe_daachorse_reference {
    uint32_t key;
    struct cli_ac_patt *pattern;
};

struct pe_daachorse_hit {
    uint32_t end, atom;
};

struct pe_daachorse_hits {
    struct pe_daachorse_hit *entries;
    uint32_t count, capacity, length;
};

static void pe_daachorse_free(struct cli_pe_daachorse *matcher)
{
    clamav_pe_daachorse_free(matcher->automaton);
    free(matcher->links);
    free(matcher->buckets);
    free(matcher);
}

static int pe_daachorse_compare_references(const void *left, const void *right)
{
    const struct pe_daachorse_reference *a = left, *b = right;
    return (a->key > b->key) - (a->key < b->key);
}

static unsigned int pe_daachorse_expand(struct cli_ac_patt *pattern, struct pe_daachorse_reference *references)
{
    uint32_t keys[8] = {pattern->depth};
    unsigned int i, j, count = 1;
    for (i = 0; i < pattern->depth; i++) {
        unsigned char byte = (unsigned char)pattern->pattern[i];
        bool fold = (pattern->sigopts & ACPATT_OPTION_NOCASE) && byte < 0x80 && isalpha(byte);
        for (j = 0; j < count; j++) {
            if (fold)
                keys[j + count] = (keys[j] << 8) | CLI_NOCASEI(byte);
            keys[j] = (keys[j] << 8) | byte;
        }
        if (fold)
            count *= 2;
    }
    if (references) {
        for (i = 0; i < count; i++) {
            references[i].key = keys[i];
            references[i].pattern = pattern;
        }
    }
    return count;
}

static struct cli_ac_list *pe_daachorse_suffix(const struct cli_pe_daachorse *matcher, uint32_t key)
{
    unsigned int lo = 0, hi = matcher->atoms;
    while (lo < hi) {
        unsigned int mid = lo + (hi - lo) / 2;
        if (matcher->buckets[mid].key < key)
            lo = mid + 1;
        else
            hi = mid;
    }
    if (lo < matcher->atoms && matcher->buckets[lo].key == key)
        return matcher->buckets[lo].list;
    return NULL;
}

static cl_error_t pe_daachorse_build(struct cli_matcher *root)
{
    struct cli_pe_daachorse *matcher = root->extra->pe_daachorse;
    struct pe_daachorse_reference *references = NULL;
    struct cli_ac_list **sorted = NULL;
    uint32_t *keys = NULL;
    unsigned int i, begin, end, total = 0;
    cl_error_t result = CL_EMEM;

    if (!root->ac_patterns)
        return CL_SUCCESS;
    if (root->ac_patterns > UINT_MAX / 8)
        return CL_EMALFDB;

    /* Count case expansions before allocating the build arrays. */
    for (i = 0; i < root->ac_patterns; i++)
        total += pe_daachorse_expand(root->ac_pattable[i], NULL);
    references = cli_max_calloc(total, sizeof(*references));
    if (!references)
        goto done;
    total = 0;
    for (i = 0; i < root->ac_patterns; i++)
        total += pe_daachorse_expand(root->ac_pattable[i], references + total);
    cli_qsort(references, total, sizeof(*references), pe_daachorse_compare_references);

    matcher->atoms = 1;
    for (i = 1; i < total; i++)
        matcher->atoms += references[i].key != references[i - 1].key;
    matcher->buckets = cli_max_calloc(matcher->atoms, sizeof(*matcher->buckets));
    matcher->links = cli_max_calloc(total, sizeof(*matcher->links));
    sorted = cli_max_calloc(total, sizeof(*sorted));
    keys = cli_max_calloc(matcher->atoms, sizeof(*keys));
    if (!matcher->buckets || !matcher->links || !sorted || !keys)
        goto done;

    struct ac_guard_group_build groups = ac_group_setup(root, total);
    size_t budget = groups.budget;
    for (begin = 0, i = 0; begin < total; begin = end, i++) {
        struct pe_daachorse_bucket *bucket = &matcher->buckets[i];
        unsigned int heads;
        keys[i] = bucket->key = references[begin].key;
        for (end = begin; end < total && references[end].key == bucket->key; end++) {
            matcher->links[end].me = references[end].pattern;
            sorted[end] = &matcher->links[end];
        }
        cli_qsort(sorted + begin, end - begin, sizeof(*sorted), sort_list_fn);
        bucket->list = ac_link_ordered_heads(sorted + begin, end - begin, &heads);
        bucket->last = sorted[begin + heads - 1];
        if (groups.runs)
            ac_group_guard_runs(&groups, &bucket->list, sorted + begin, heads);
    }
    if (groups.runs) {
        ac_install_guard_groups(root, &groups, &budget);
        free(groups.runs);
    }

    /* At one end offset the native walk verifies the three-byte bucket
     * first. Its two-byte suffix also serves as the multipart cutoff. */
    for (i = 0; i < matcher->atoms; i++) {
        struct pe_daachorse_bucket *bucket = &matcher->buckets[i];
        if (bucket->key >= PE_ATOM_THREE) {
            bucket->suffix = pe_daachorse_suffix(matcher, PE_ATOM_TWO | (bucket->key & UINT32_C(0xffff)));
            bucket->last->next = bucket->suffix;
        }
    }
    matcher->automaton = clamav_pe_daachorse_build(keys, matcher->atoms);
    if (!matcher->automaton) {
        cli_errmsg("Could not build the PE Daachorse automaton\n");
        result = CL_EMALFDB;
        goto done;
    }
    if (matcher->trace)
        cli_warnmsg("PE Daachorse build target=%u prefilter=%u bm_patterns=%u ac_patterns=%u atoms=%u\n",
                    root->type, (unsigned int)(root->filter != NULL), root->bm_patterns, root->ac_patterns, matcher->atoms);
    result = CL_SUCCESS;
done:
    free(keys);
    free(sorted);
    free(references);
    return result;
}

static int pe_daachorse_record(uint32_t atom, uint32_t end, void *context)
{
    struct pe_daachorse_hits *hits = context;
    if (end < 2 || end > hits->length || (hits->count && hits->entries[hits->count - 1].end > end))
        return -1;
    if (hits->count && hits->entries[hits->count - 1].end == end) {
        /* Three-byte keys have larger IDs. Retain only the longest hit
         * since its verification list includes the two-byte suffix. */
        struct pe_daachorse_hit *last = &hits->entries[hits->count - 1];
        last->atom = MAX(last->atom, atom);
        return 0;
    }
    if (hits->count == hits->capacity) {
        size_t capacity = hits->capacity ? hits->capacity + MIN(hits->capacity, hits->length - hits->capacity) :
                                          MIN(64u, hits->length);
        if (capacity <= hits->capacity || capacity > SIZE_MAX / sizeof(*hits->entries))
            return 1;
        struct pe_daachorse_hit *entries = cli_max_realloc(hits->entries, (size_t)capacity * sizeof(*entries));
        if (!entries)
            return 1;
        hits->entries = entries;
        hits->capacity = capacity;
    }
    hits->entries[hits->count++] = (struct pe_daachorse_hit){end, atom};
    return 0;
}
