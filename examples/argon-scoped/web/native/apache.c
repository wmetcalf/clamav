#include "httpd.h"
#include "http_connection.h"
#include "http_main.h"

#include "apr_strings.h"
#include "argon.h"
#include "http_config.h"
#include "http_protocol.h"
#include "http_request.h"
#include "util_filter.h"
typedef struct {
    ar_tx *tx;
    const char *data;
    size_t left;
    int error;
} state;
static apr_status_t cleanup(void *p)
{
    ar_free(p);
    return APR_SUCCESS;
}
static int header(void *p, const char *k, const char *v)
{
    state *s = p;
    s->error = ar_header(s->tx, k, strlen(k), v, strlen(v));
    return !s->error;
}
static apr_status_t replay(ap_filter_t *f, apr_bucket_brigade *bb,
                           ap_input_mode_t mode, apr_read_type_e block,
                           apr_off_t count)
{
    state *s = f->ctx;
    if (mode == AP_MODE_INIT)
        return APR_SUCCESS;
    if (mode != AP_MODE_READBYTES && mode != AP_MODE_SPECULATIVE &&
        mode != AP_MODE_GETLINE)
        return APR_ENOTIMPL;
    size_t n = s->left;
    if (count > 0 && (apr_off_t)n > count)
        n = count;
    if (mode == AP_MODE_GETLINE) {
        const char *end = memchr(s->data, '\n', n);
        if (end)
            n = end - s->data + 1;
    }
    if (n)
        APR_BRIGADE_INSERT_TAIL(
            bb, apr_bucket_pool_create(s->data, n, f->r->pool, bb->bucket_alloc));
    if (n == s->left)
        APR_BRIGADE_INSERT_TAIL(bb, apr_bucket_eos_create(bb->bucket_alloc));
    if (mode != AP_MODE_SPECULATIVE) {
        s->data += n;
        s->left -= n;
    }
    return APR_SUCCESS;
}
static void collect(state *s, apr_bucket_brigade *bb, int *done)
{
    for (apr_bucket *b = APR_BRIGADE_FIRST(bb); b != APR_BRIGADE_SENTINEL(bb);
         b             = APR_BUCKET_NEXT(b)) {
        if (APR_BUCKET_IS_EOS(b)) {
            *done = 1;
            break;
        }
        if (AP_BUCKET_IS_ERROR(b) || AP_BUCKET_IS_EOC(b)) {
            s->error = HTTP_BAD_GATEWAY;
            continue;
        }
        if (APR_BUCKET_IS_METADATA(b) || s->error)
            continue;
        const char *p;
        apr_size_t n;
        if (apr_bucket_read(b, &p, &n, APR_BLOCK_READ) != APR_SUCCESS) {
            s->error = 502;
            continue;
        }
        int rc = ar_add(s->tx, p, n);
        if (rc)
            s->error = rc;
    }
}
static apr_status_t output(ap_filter_t *f, apr_bucket_brigade *bb)
{
    request_rec *r = f->r;
    state *s       = f->ctx;
    int done       = 0;
    collect(s, bb, &done);
    apr_brigade_cleanup(bb);
    if (!done)
        return APR_SUCCESS;
    if (!s->error)
        apr_table_do(header, s, r->headers_out, NULL);
    if (!s->error)
        apr_table_do(header, s, r->err_headers_out, NULL);
    if (!s->error)
        s->error = ar_response(s->tx, r->status);
    if (s->error) {
        r->status      = s->error;
        r->status_line = NULL;
        apr_table_clear(r->headers_out);
        apr_table_clear(r->err_headers_out);
        r->content_type     = NULL;
        r->content_encoding = NULL;
        ap_set_content_length(r, 0);
    } else {
        size_t n;
        const unsigned char *v = ar_bytes(s->tx, 1, &n);
        if (n)
            apr_table_addn(r->headers_out, "Set-Cookie",
                           apr_pstrmemdup(r->pool, (const char *)v, n));
        v = ar_bytes(s->tx, 0, &n);
        if (n)
            APR_BRIGADE_INSERT_TAIL(
                bb,
                apr_bucket_heap_create((const char *)v, n, NULL, bb->bucket_alloc));
    }
    APR_BRIGADE_INSERT_TAIL(bb, apr_bucket_eos_create(bb->bucket_alloc));
    ap_remove_output_filter(f);
    return ap_pass_brigade(f->next, bb);
}
// Run before mod_proxy but after ModSecurity has installed its replay filter.
static int inspect(request_rec *r)
{
    if (!ap_is_initial_req(r))
        return DECLINED;
    state *s = apr_pcalloc(r->pool, sizeof(*s));
    s->tx    = ar_new();
    apr_pool_cleanup_register(r->pool, s->tx, cleanup, apr_pool_cleanup_null);
    apr_table_do(header, s, r->headers_in, NULL);
    if (s->error)
        return s->error;
    const char *len = apr_table_get(r->headers_in, "Content-Length");
    if ((len && apr_atoi64(len) > 0) ||
        apr_table_get(r->headers_in, "Transfer-Encoding")) {
        apr_bucket_brigade *bb =
            apr_brigade_create(r->pool, r->connection->bucket_alloc);
        int done = 0;
        while (!done) {
            if (ap_get_brigade(r->input_filters, bb, AP_MODE_READBYTES,
                               APR_BLOCK_READ, 8192) != APR_SUCCESS ||
                APR_BRIGADE_EMPTY(bb))
                return 400;
            collect(s, bb, &done);
            if (s->error)
                return s->error;
            apr_brigade_cleanup(bb);
        }
        const unsigned char *v = ar_bytes(s->tx, 0, &s->left);
        if (len && apr_atoi64(len) != (apr_int64_t)s->left)
            return 400;
        s->data = apr_pmemdup(r->pool, v, s->left);
        ap_add_input_filter("ARGON_IN", s, r, r->connection);
    }
    // Inspect Apache's normalized path with the query kept separate.
    if (strchr(r->unparsed_uri, '#'))
        return HTTP_BAD_REQUEST;
    const char *path   = ap_escape_uri(r->pool, r->uri);
    const char *target = r->args ? apr_pstrcat(r->pool, path, "?", r->args, NULL) : path;
    int e              = ar_request(s->tx, r->method, strlen(r->method), target, strlen(target));
    if (e)
        return e;
    size_t n;
    const unsigned char *v = ar_bytes(s->tx, 1, &n);
    apr_table_unset(r->headers_in, "Accept-Encoding");
    apr_table_unset(r->headers_in, "Cookie");
    if (n)
        apr_table_setn(r->headers_in, "Cookie",
                       apr_pstrmemdup(r->pool, (const char *)v, n));
    ar_reset(s->tx);
    ap_add_output_filter("ARGON_OUT", s, r, r->connection);
    return DECLINED;
}
static void child_init(apr_pool_t *pool, server_rec *server)
{
    if (ar_init()) {
        fprintf(stderr, "argon session initialization failed\n");
        exit(APEXIT_CHILDFATAL);
    }
}
static void hooks(apr_pool_t *pool)
{
    ap_hook_child_init(child_init, NULL, NULL, APR_HOOK_LAST);
    ap_register_input_filter("ARGON_IN", replay, NULL, AP_FTYPE_RESOURCE);
    ap_register_output_filter("ARGON_OUT", output, NULL, AP_FTYPE_RESOURCE);
    ap_hook_handler(inspect, NULL, NULL, APR_HOOK_REALLY_FIRST);
}
module AP_MODULE_DECLARE_DATA argon_module = {
    STANDARD20_MODULE_STUFF, NULL, NULL, NULL, NULL, NULL, hooks};
