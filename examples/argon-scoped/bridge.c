#include <clamav.h>
#include <string.h>
extern int observe_pe(void *, uint64_t, uint64_t, const char *, const uint8_t *, size_t);
struct run {
    void *user;
    int incomplete;
};

static cl_error_t observe(cl_scan_layer_t *layer, void *opaque)
{
    struct run *r           = opaque;
    cl_scan_layer_t *parent = NULL;
    cl_fmap_t *map          = NULL;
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

static cl_error_t alert_cb(cl_scan_layer_t *layer, void *opaque)
{
    struct run *r    = opaque;
    const char *name = NULL;
    if (cl_scan_layer_get_last_alert(layer, &name) || !name ||
        strstr(name, "Heuristics.Limits.Exceeded.") == name ||
        strstr(name, "Heuristics.Encrypted.") == name)
        r->incomplete = 1;
    return CL_VIRUS; /* retain the original ClamAV alert */
}

struct cl_engine *make_engine(const char *db, int worker)
{
    unsigned int count = 0;
    if (cl_init(CL_INIT_DEFAULT)) return NULL;
    struct cl_engine *e = cl_engine_new();
    if (!e) return NULL;
    cl_engine_set_scan_callback(e, observe, CL_SCAN_CALLBACK_PRE_HASH);
    cl_engine_set_scan_callback(e, alert_cb, CL_SCAN_CALLBACK_ALERT);
    if ((worker && cl_engine_set_num(e, CL_ENGINE_MAX_SCANTIME, 4500)) ||
        cl_engine_set_num(e, CL_ENGINE_DISABLE_CACHE, 1) ||
        cl_load(db, e, &count, CL_DB_STDOPT) || !count || cl_engine_compile(e)) {
        cl_engine_free(e);
        return NULL;
    }
    return e;
}

int scan(struct cl_engine *e, const char *path, int fd, void *user, int *alert)
{
    struct run r                   = {user, 0};
    struct cl_scan_options options = {0};
    options.parse                  = ~0u;
    options.general                = CL_SCAN_GENERAL_ALLMATCHES | CL_SCAN_GENERAL_HEURISTICS;
    options.heuristic              = CL_SCAN_HEURISTIC_EXCEEDS_MAX | CL_SCAN_HEURISTIC_ENCRYPTED_ARCHIVE;
    cl_verdict_t verdict           = CL_VERDICT_NOTHING_FOUND;
    const char *last               = NULL;
    cl_error_t rc                  = fd >= 0 ? cl_scandesc_ex(fd, NULL, &verdict, &last, NULL, e, &options,
                                                              &r, NULL, NULL, NULL, NULL, NULL)
                                             : cl_scanfile_ex(path, &verdict, &last, NULL, e, &options,
                                                              &r, NULL, NULL, NULL, NULL, NULL);
    *alert                         = verdict == CL_VERDICT_STRONG_INDICATOR || verdict == CL_VERDICT_POTENTIALLY_UNWANTED;
    return rc != CL_SUCCESS || r.incomplete || (last && strstr(last, "Heuristics.Limits.Exceeded."));
}

#ifdef __linux__
#include <sys/socket.h>
#include <unistd.h>
// The receive buffer fits one or two fds on 64-bit systems. Reject extras.
int worker_fd(int socket_fd, int *details)
{
    char tag;
    struct iovec io = {&tag, 1};
    union {
        struct cmsghdr align;
        unsigned char bytes[CMSG_SPACE(sizeof(int))];
    } control         = {0};
    struct msghdr msg = {.msg_iov = &io, .msg_iovlen = 1, .msg_control = control.bytes, .msg_controllen = sizeof(control.bytes)};
    if (recvmsg(socket_fd, &msg, MSG_CMSG_CLOEXEC) != 1) return -1;
    *details = tag == 'D';
    int fd = -1, bad = (tag != 'F' && tag != 'D') || (msg.msg_flags & MSG_CTRUNC);
    for (struct cmsghdr *h = CMSG_FIRSTHDR(&msg); h; h = CMSG_NXTHDR(&msg, h)) {
        if (h->cmsg_level != SOL_SOCKET || h->cmsg_type != SCM_RIGHTS) continue;
        size_t n = (h->cmsg_len - CMSG_LEN(0)) / sizeof(int);
        for (size_t i = 0; i < n; i++) {
            int f;
            memcpy(&f, CMSG_DATA(h) + i * sizeof(int), sizeof(int));
            if (fd >= 0) {
                close(f);
                bad = 1;
            } else
                fd = f;
        }
    }
    if (bad && fd >= 0) {
        close(fd);
        return -1;
    }
    return fd;
}
#endif
