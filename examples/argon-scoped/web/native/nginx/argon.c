#include "../argon.h"
#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>

extern ngx_module_t ngx_http_argon_module;
typedef struct {
    ar_tx *tx;
    int active, error;
} state;
static ngx_http_output_header_filter_pt next_header;
static ngx_http_output_body_filter_pt next_body;
static void cleanup(void *p)
{
    ar_free(p);
}

static int collect(ar_tx *tx, ngx_buf_t *b)
{
    if (ngx_buf_in_memory(b))
        return ar_add(tx, b->pos, b->last - b->pos);
    if (b->in_file) {
        u_char buf[8192];
        off_t pos = b->file_pos;
        while (pos < b->file_last) {
            ssize_t n = ngx_read_file(
                b->file, buf, ngx_min((off_t)sizeof(buf), b->file_last - pos), pos);
            if (n <= 0)
                return 503;
            int e = ar_add(tx, buf, n);
            if (e)
                return e;
            pos += n;
        }
    }
    return 0;
}
static int named(ngx_table_elt_t *h, const char *name)
{
    return h->key.len == strlen(name) &&
           ngx_strncasecmp(h->key.data, (u_char *)name, h->key.len) == 0;
}
static int headers(ar_tx *tx, ngx_list_t *l)
{
    for (ngx_list_part_t *part = &l->part; part; part = part->next) {
        ngx_table_elt_t *h = part->elts;
        for (ngx_uint_t i = 0; i < part->nelts; i++, h++) {
            if (!h->hash)
                continue;
            int e =
                ar_header(tx, h->key.data, h->key.len, h->value.data, h->value.len);
            if (e)
                return e;
        }
    }
    return 0;
}
static ngx_int_t access_check(ngx_http_request_t *r)
{
    if (r != r->main)
        return NGX_DECLINED;
    // ModSecurity phase 2 must have buffered the complete body first.
    if ((r->headers_in.content_length_n > 0 || r->headers_in.chunked) &&
        (!r->request_body || r->request_body->rest != 0))
        return 503;
    state *s               = ngx_pcalloc(r->pool, sizeof(*s));
    ngx_pool_cleanup_t *cl = ngx_pool_cleanup_add(r->pool, 0);
    if (!cl || !s)
        return 503;
    cl->data = s->tx = ar_new();
    cl->handler      = cleanup;
    int e            = headers(s->tx, &r->headers_in.headers);
    if (e)
        return e;
    for (ngx_chain_t *c = r->request_body ? r->request_body->bufs : NULL; c;
         c              = c->next) {
        e = collect(s->tx, c->buf);
        if (e)
            return e;
    }
    size_t n;
    ar_bytes(s->tx, 0, &n);
    if (r->headers_in.content_length_n >= 0 &&
        (off_t)n != r->headers_in.content_length_n)
        return 400;
    e = ar_request(s->tx, r->method_name.data, r->method_name.len,
                   r->unparsed_uri.data, r->unparsed_uri.len);
    if (e)
        return e;
    const unsigned char *cookie = ar_bytes(s->tx, 1, &n);
    for (ngx_list_part_t *part = &r->headers_in.headers.part; part;
         part                  = part->next) {
        ngx_table_elt_t *h = part->elts;
        for (ngx_uint_t i = 0; i < part->nelts; i++, h++) {
            if (!h->hash)
                continue;
            /* Do not clear Accept-Encoding hashes. The proxy needs them for suppression. */
            if (named(h, "Cookie")) {
                if (!n) {
                    h->value.len = 0;
                    h->hash      = 0;
                    continue;
                }
                h->value.data = ngx_pnalloc(r->pool, n);
                if (!h->value.data)
                    return 503;
                ngx_memcpy(h->value.data, cookie, n);
                h->value.len = n;
                n            = 0;
            }
        }
    }
    ar_reset(s->tx);
    s->active = 1;
    ngx_http_set_ctx(r, s, ngx_http_argon_module);
    return NGX_DECLINED;
}
static ngx_int_t finish(ngx_http_request_t *r, state *s)
{
    s->active = 0;
    if (!s->error)
        s->error = ar_response(s->tx, r->headers_out.status);
    if (s->error) {
        ngx_memzero(&r->headers_out, sizeof(r->headers_out));
        if (ngx_list_init(&r->headers_out.headers, r->pool, 4,
                          sizeof(ngx_table_elt_t)) != NGX_OK ||
            ngx_list_init(&r->headers_out.trailers, r->pool, 1,
                          sizeof(ngx_table_elt_t)) != NGX_OK)
            return NGX_ERROR;
        r->headers_out.status             = s->error;
        r->headers_out.last_modified_time = -1;
    } else {
        size_t n;
        const unsigned char *v = ar_bytes(s->tx, 1, &n);
        if (n) {
            ngx_table_elt_t *h = ngx_list_push(&r->headers_out.headers);
            if (!h)
                return NGX_ERROR;
            ngx_memzero(h, sizeof(*h));
            h->hash = 1;
            ngx_str_set(&h->key, "Set-Cookie");
            h->value.data = (u_char *)v;
            h->value.len  = n;
        }
    }
    return next_header(r);
}
// Hold upstream headers until the final buffer. Send neither on denial.
static ngx_int_t head(ngx_http_request_t *r)
{
    state *s = ngx_http_get_module_ctx(r, ngx_http_argon_module);
    if (!s || !s->active)
        return next_header(r);
    s->error = headers(s->tx, &r->headers_out.headers);
    if (r->headers_out.content_type.len && !s->error)
        s->error =
            ar_header(s->tx, "content-type", 12, r->headers_out.content_type.data,
                      r->headers_out.content_type.len);
    if (r->header_only || r->headers_out.status == 204 ||
        r->headers_out.status == 304 || r->headers_out.content_length_n == 0)
        return finish(r, s);
    return NGX_OK;
}
static ngx_int_t body(ngx_http_request_t *r, ngx_chain_t *in)
{
    state *s = ngx_http_get_module_ctx(r, ngx_http_argon_module);
    if (!s || !s->active)
        return next_body(r, in);
    int done = 0;
    for (ngx_chain_t *c = in; c; c = c->next) {
        ngx_buf_t *b = c->buf;
        if (!s->error)
            s->error = collect(s->tx, b);
        b->pos = b->last;
        if (b->in_file)
            b->file_pos = b->file_last;
        done |= b->last_buf;
    }
    if (!done)
        return NGX_OK;
    ngx_int_t rc = finish(r, s);
    if ((rc != NGX_OK && rc != NGX_AGAIN) || r->header_only)
        return rc;
    ngx_buf_t *b = ngx_calloc_buf(r->pool);
    if (!b)
        return NGX_ERROR;
    if (!s->error) {
        size_t n;
        b->pos    = (u_char *)ar_bytes(s->tx, 0, &n);
        b->last   = b->pos + n;
        b->memory = n != 0;
    }
    b->last_buf      = 1;
    b->last_in_chain = 1;
    ngx_chain_t out  = {b, NULL};
    return next_body(r, &out);
}
static ngx_int_t init(ngx_conf_t *cf)
{
    ngx_http_core_main_conf_t *m =
        ngx_http_conf_get_module_main_conf(cf, ngx_http_core_module);
    ngx_http_handler_pt *h =
        ngx_array_push(&m->phases[NGX_HTTP_ACCESS_PHASE].handlers);
    if (!h)
        return NGX_ERROR;
    *h                         = access_check;
    next_header                = ngx_http_top_header_filter;
    ngx_http_top_header_filter = head;
    next_body                  = ngx_http_top_body_filter;
    ngx_http_top_body_filter   = body;
    return NGX_OK;
}
static ngx_int_t worker_init(ngx_cycle_t *cycle)
{
    if (ngx_process == NGX_PROCESS_WORKER || ngx_process == NGX_PROCESS_SINGLE) {
        if (ar_init()) {
            ngx_log_error(NGX_LOG_EMERG, cycle->log, 0, "argon session initialization failed");
            return NGX_ERROR;
        }
    }
    return NGX_OK;
}
static ngx_http_module_t ctx       = {NULL, init, NULL, NULL, NULL, NULL, NULL, NULL};
ngx_module_t ngx_http_argon_module = {
    NGX_MODULE_V1, &ctx, NULL, NGX_HTTP_MODULE, NULL, NULL, worker_init, NULL,
    NULL, NULL, NULL, NGX_MODULE_V1_PADDING};
