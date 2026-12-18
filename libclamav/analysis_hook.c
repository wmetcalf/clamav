/* Linux local analysis broker. No worker-controlled strings enter the scanner. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "analysis_hook.h"
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include <openssl/sha.h>
#include <openssl/rand.h>

int64_t ah_now(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts)) return -1;
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static int wait_ready(int fd, short events, int64_t end)
{
    struct pollfd p = {fd, events, 0};
    for (;;) {
        int64_t now = ah_now();
        if (now < 0) return AH_ERROR;
        if (now >= end) return AH_TIMEOUT;
        int rc = poll(&p, 1, (int)(end - now));
        if (rc > 0) return AH_OK; /* recv/send observes HUP and socket errors */
        if (!rc) return AH_TIMEOUT;
        if (errno != EINTR) return AH_ERROR;
    }
}

int ah_connect(const char *path, int64_t end)
{
    struct sockaddr_un addr = {.sun_family = AF_UNIX};
    struct ucred peer;
    socklen_t size = sizeof(peer);
    if (!path || path[0] != '/' || strlen(path) >= sizeof(addr.sun_path)) return -1;
    memcpy(addr.sun_path, path, strlen(path) + 1);
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr))) {
        int err = 0;
        socklen_t n = sizeof(err);
        if (errno != EINPROGRESS || wait_ready(fd, POLLOUT, end) ||
            getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &n) || err) goto fail;
    }
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &peer, &size) ||
        size != sizeof(peer) || peer.uid != geteuid()) goto fail;
    return fd;
fail:
    close(fd);
    return -1;
}

static int transfer(int fd, const uint8_t *src, uint8_t *dst, size_t n, int64_t end)
{
    while (n) {
        int rc = wait_ready(fd, src ? POLLOUT : POLLIN, end);
        if (rc) return rc;
        ssize_t got = src ? send(fd, src, n, MSG_NOSIGNAL | MSG_DONTWAIT)
                          : recv(fd, dst, n, MSG_DONTWAIT);
        if (got < 0 && (errno == EAGAIN || errno == EINTR)) continue;
        if (got <= 0) return AH_ERROR;
        if (src) src += got;
        else dst += got;
        n -= (size_t)got;
    }
    return AH_OK;
}

static void put32(uint8_t *p, uint32_t v)
{
    p[0] = v >> 24;
    p[1] = v >> 16;
    p[2] = v >> 8;
    p[3] = v;
}

static uint32_t get32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

int ah_exchange(int fd, uint8_t action, const uint8_t *input, uint32_t length, unsigned depth,
                unsigned files, uint32_t bytes, int64_t end, struct ah_result *out)
{
    uint8_t req[AH_REQUEST] = {'B','B','H','1'}, hdr[AH_RESPONSE], hash[32];
    uint32_t used = 0, seen = 0, names = 0;
    int rc;
    memset(out, 0, sizeof(*out));
    if (!length || length > AH_MAX_BYTES || depth > 255 || files > AH_MAX_ITEMS ||
        bytes > AH_MAX_BYTES) return AH_LIMIT;
    if (action) req[3] = '2';
    if (RAND_bytes(req + 4, 16) != 1 || !SHA256(input, length, req + 20)) return AH_ERROR;
    int64_t now = ah_now();
    if (now < 0 || now >= end) return AH_TIMEOUT;
    put32(req + 52, length);
    req[56] = depth;
    req[57] = files;
    req[58] = (uint8_t)((end - now) >> 8);
    req[59] = (uint8_t)(end - now);
    put32(req + 60, bytes);
    if ((rc = transfer(fd, req, NULL, sizeof(req), end)) ||
        (action && (rc = transfer(fd, &action, NULL, 1, end))) ||
        (rc = transfer(fd, input, NULL, length, end))) return rc;
    if (shutdown(fd, SHUT_WR)) return AH_ERROR;
    if ((rc = transfer(fd, NULL, hdr, sizeof(hdr), end))) return rc;
    if (memcmp(req, hdr, AH_PREFIX)) return AH_ERROR;
    if (hdr[52]) return hdr[52] == AH_TIMEOUT ? AH_TIMEOUT : AH_ERROR;
    out->nhits = hdr[53];
    out->nbuffers = hdr[54];
    out->nfiles = hdr[55];
    uint32_t total = get32(hdr + 56);
    if (out->nhits > AH_MAX_HITS || out->nbuffers > AH_MAX_BUFFERS ||
        out->nfiles > files || total > bytes) return AH_LIMIT;
    if ((rc = transfer(fd, NULL, out->hits, out->nhits, end))) return rc;
    for (unsigned i = 0; i < out->nhits; i++) {
        unsigned code = out->hits[i];
        if (!code || code > 3 || (seen & (1u << code))) return AH_ERROR;
        seen |= 1u << code;
    }
    if (total && !(out->storage = malloc(total))) return AH_ERROR;
    for (unsigned i = 0; i < out->nbuffers + out->nfiles; i++) {
        uint8_t desc[37];
        if ((rc = transfer(fd, NULL, desc, sizeof(desc), end))) return rc;
        uint32_t len = get32(desc + 1);
        if (!len || len > total - used) return AH_LIMIT;
        struct ah_item *item;
        if (i < out->nbuffers) {
            if (!desc[0] || desc[0] > 4 || (names & (1u << desc[0])) || len > 262144) return AH_ERROR;
            names |= 1u << desc[0];
            item = &out->buffers[i];
        } else {
            if ((desc[0] != 16 && desc[0] != 17) || len <= 5 ||
                !memcmp(desc + 5, req + 20, 32)) return AH_ERROR;
            item = &out->files[i - out->nbuffers];
        }
        if ((rc = transfer(fd, NULL, out->storage + used, len, end))) return rc;
        if (!SHA256(out->storage + used, len, hash) || memcmp(hash, desc + 5, 32)) return AH_ERROR;
        item->kind = desc[0];
        item->length = len;
        item->data = out->storage + used;
        memcpy(item->digest, hash, sizeof(hash));
        used += len;
    }
    if (used != total) return AH_ERROR;
    if ((rc = wait_ready(fd, POLLIN, end))) return rc;
    if (recv(fd, hash, 1, MSG_DONTWAIT) != 0) return AH_ERROR;
    now = ah_now();
    return now < 0 || now >= end ? AH_TIMEOUT : AH_OK;
}
