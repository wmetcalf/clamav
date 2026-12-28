#include <clamav.h>
#include <string.h>
extern int observe_pe(void *, uint64_t, uint64_t, const char *, const uint8_t *, size_t);
struct run { void *user; int incomplete; };

static cl_error_t observe(cl_scan_layer_t *layer, void *opaque) {
    struct run *r = opaque;
    cl_scan_layer_t *parent = NULL;
    cl_fmap_t *map = NULL;
    char name[4097];
    const uint8_t *path = NULL;
    uint64_t id, pid;
    const uint8_t *data;
    size_t size, n;
    if (cl_scan_layer_get_parent_layer(layer, &parent)) goto incomplete;
    if (!parent) return CL_SUCCESS;
    if (cl_scan_layer_get_object_id(layer, &id) ||
        cl_scan_layer_get_object_id(parent, &pid) ||
        cl_scan_layer_get_fmap(layer, &map) ||
        cl_fmap_get_size(map, &size)) goto incomplete;
    if (size < 2) return CL_SUCCESS;
    if (cl_fmap_get_data(map, 0, 2, &data, &n) || n != 2) goto incomplete;
    if (memcmp(data, "MZ", 2)) return CL_SUCCESS;
    if (cl_scan_layer_get_member_path(layer, &path, &n) || !path || !n ||
        n >= sizeof(name) || memchr(path, 0, n)) goto incomplete;
    memcpy(name, path, n);
    name[n] = 0;
    if (size > 32 * 1024 * 1024 ||
        cl_fmap_get_data(map, 0, size, &data, &n) || n != size ||
        observe_pe(r->user, id, pid, name, data, n)) goto incomplete;
    return CL_SUCCESS;
incomplete:
    r->incomplete = 1;
    return CL_SUCCESS; /* never short-circuit ClamAV */
}

static cl_error_t alert_cb(cl_scan_layer_t *layer, void *opaque) {
    struct run *r = opaque;
    const char *name = NULL;
    if (cl_scan_layer_get_last_alert(layer, &name) || !name ||
        strstr(name, "Heuristics.Limits.Exceeded.") == name ||
        strstr(name, "Heuristics.Encrypted.") == name)
        r->incomplete = 1;
    return CL_VIRUS; /* retain the original ClamAV alert */
}

struct cl_engine *make_engine(const char *db) {
    unsigned int count = 0;
    if (cl_init(CL_INIT_DEFAULT)) return NULL;
    struct cl_engine *e = cl_engine_new();
    if (!e) return NULL;
    cl_engine_set_scan_callback(e, observe, CL_SCAN_CALLBACK_PRE_HASH);
    cl_engine_set_scan_callback(e, alert_cb, CL_SCAN_CALLBACK_ALERT);
    if (cl_engine_set_num(e, CL_ENGINE_DISABLE_CACHE, 1) ||
        cl_load(db,e,&count,CL_DB_STDOPT) || !count || cl_engine_compile(e)) {
        cl_engine_free(e);
        return NULL;
    }
    return e;
}

int scan(struct cl_engine *e, const char *path, void *user, int *alert) {
    struct run r = {user,0};
    struct cl_scan_options options = {0};
    options.parse = ~0u;
    options.general = CL_SCAN_GENERAL_ALLMATCHES | CL_SCAN_GENERAL_HEURISTICS;
    options.heuristic = CL_SCAN_HEURISTIC_EXCEEDS_MAX | CL_SCAN_HEURISTIC_ENCRYPTED_ARCHIVE;
    cl_verdict_t verdict = CL_VERDICT_NOTHING_FOUND;
    const char *last = NULL;
    cl_error_t rc = cl_scanfile_ex(path, &verdict, &last, NULL, e, &options,
                                   &r, NULL, NULL, NULL, NULL, NULL);
    *alert = verdict == CL_VERDICT_STRONG_INDICATOR || verdict == CL_VERDICT_POTENTIALLY_UNWANTED;
    return rc != CL_SUCCESS || r.incomplete || (last && strstr(last, "Heuristics.Limits.Exceeded."));
}
