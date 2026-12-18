/* Synchronous, bounded client for operator-selected endpoints only. */
#include <curl/curl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>
#include <pthread.h>

static pthread_once_t once = PTHREAD_ONCE_INIT;
static CURLcode init_status = CURLE_FAILED_INIT;

static void init_curl(void)
{
    init_status = curl_global_init(CURL_GLOBAL_DEFAULT);
}

struct sink {
    unsigned char *ptr;
    size_t used, cap;
};

static size_t collect(char *src, size_t size, size_t count, void *user)
{
    struct sink *s = user;
    if (size && count > (s->cap - s->used) / size) return 0;
    size_t n = size * count;
    memcpy(s->ptr + s->used, src, n);
    s->used += n;
    return n;
}

static int header(struct curl_slist **list, const char *name, const char *value)
{
    char line[4352];
    if (!value || !*value || strpbrk(value, "\r\n")) return 0;
    int n = snprintf(line, sizeof(line), "%s%s", name, value);
    if (n < 0 || (size_t)n >= sizeof(line)) return 0;
    struct curl_slist *next = curl_slist_append(*list, line);
    if (!next) return 0;
    *list = next;
    return 1;
}

/* 0 GET, 1 direct POST, 2 Blastbox multipart POST. Caller supplies a
 * preallocated bounded output and passes the remaining absolute budget. */
int ca_http(int op, const char *url, const char *token, const char *engine,
            const char *sha, const unsigned char *data, size_t length,
            int pdf, long connect_ms, long timeout_ms,
            unsigned char *out, size_t cap, size_t *used)
{
    struct sink sink = {out, 0, cap};
    struct curl_slist *headers = NULL;
    curl_mime *form = NULL;
    CURL *curl = NULL;
    int ret = 2;
    long status = 0;
    char timeout[32];
    const char *mime = pdf ? "application/pdf" : "application/octet-stream";
    *used = 0;
    if (timeout_ms <= 0 || connect_ms <= 0) return 1;
    if (op < 0 || op > 2 || !url || !out || !cap || (op && (!data || !length))) return 2;
    if (strncmp(url, "https://", 8) && strncmp(url, "http://127.0.0.1:", 17) &&
        strncmp(url, "http://127.0.0.1/", 17)) return 2;
    if (strpbrk(url, "@#\\\r\n\t ")) return 2;
    if (pthread_once(&once, init_curl) || init_status != CURLE_OK) return 2;
    curl = curl_easy_init();
    if (!curl) return 2;
#define SET(k, v) do { if (CURLE_OK != curl_easy_setopt(curl, CURLOPT_##k, v)) goto done; } while (0)
    SET(URL, url);
    SET(NOSIGNAL, 1L);
    SET(PROXY, "");
    SET(FOLLOWLOCATION, 0L);
    SET(SSL_VERIFYPEER, 1L);
    SET(SSL_VERIFYHOST, 2L);
    SET(CONNECTTIMEOUT_MS, connect_ms);
    SET(TIMEOUT_MS, timeout_ms);
    SET(WRITEFUNCTION, collect);
    SET(WRITEDATA, &sink);
    if (!header(&headers, "Authorization: Bearer ", token)) goto done;
    if (op == 1) {
        snprintf(timeout, sizeof(timeout), "%ld", timeout_ms);
        if (!header(&headers, "Content-Type: ", mime) ||
            !header(&headers, "X-Analysis-Engine: ", engine) ||
            !header(&headers, "X-Input-SHA256: ", sha) ||
            !header(&headers, "X-Timeout-Ms: ", timeout) ||
            !header(&headers, "Accept: ", "application/json")) goto done;
        SET(POSTFIELDSIZE_LARGE, (curl_off_t)length);
        SET(POSTFIELDS, data);
    } else if (op == 2) {
        form = curl_mime_init(curl);
        if (!form) goto done;
        curl_mimepart *p = curl_mime_addpart(form);
        if (!p || curl_mime_name(p, "engine") || curl_mime_data(p, engine, CURL_ZERO_TERMINATED)) goto done;
        p = curl_mime_addpart(form);
        if (!p || curl_mime_name(p, "net_policy") || curl_mime_data(p, "none", CURL_ZERO_TERMINATED)) goto done;
        p = curl_mime_addpart(form);
        if (!p || curl_mime_name(p, "file") || curl_mime_filename(p, pdf ? "layer.pdf" : "layer.bin") ||
            curl_mime_type(p, mime) || curl_mime_data(p, (const char *)data, length)) goto done;
        SET(MIMEPOST, form);
    }
    SET(HTTPHEADER, headers);
    CURLcode rc = curl_easy_perform(curl);
    if (rc == CURLE_OPERATION_TIMEDOUT) ret = 1;
    if (rc != CURLE_OK || curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status) ||
        status != (op == 2 ? 202 : 200)) goto done;
    if (op == 1) {
        char *type = NULL;
        if (curl_easy_getinfo(curl, CURLINFO_CONTENT_TYPE, &type) || !type ||
            strncasecmp(type, "application/json", 16) || (type[16] && type[16] != ';')) goto done;
    }
    *used = sink.used;
    ret = 0;
done:
    curl_easy_cleanup(curl);
    curl_mime_free(form);
    curl_slist_free_all(headers);
    return ret;
}
