/* Loopback-only fixture for the transport tests and real clamscan smoke test. */
#define _GNU_SOURCE
#include <assert.h>
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
#include "../http.c"

#define DIGEST "39acf18d76e3b7b0bb3f4a85c755ec93d7e115619ffa468dfc55e914f7ca5360"
static const char reply[] =
    "{\"schema\":\"clam-analysis/1\",\"engine\":\"titanarum\",\"input_sha256\":\"" DIGEST "\","
    "\"status\":\"ok\",\"detections\":[],\"structured\":{\"document\":{\"brand\":\"Example Bank\"}},"
    "\"buffers\":[{\"name\":\"text\",\"data_b64\":\"VkVSSUZZIFlPVVIgQUNDT1VOVCBwYXNzd29yZA==\"}],"
    "\"files\":[{\"kind\":\"embedded\",\"bytes\":23,\"data_b64\":\"Q0xBTS1BUkdPTi1MT0NBTC1NQVJLRVI=\","
    "\"sha256\":\"6b7b581fe2762ceaf7d844a4342e2daccdf6a1b34eaf6797e6a1e0acbf93f066\"}]}";

static void serve(int listener, int test)
{
    alarm(15);
    int fd = accept(listener, NULL, NULL);
    assert(fd >= 0);
    char buf[8192] = {0};
    size_t pos = 0;
    for (;;) {
        ssize_t n = read(fd, buf + pos, sizeof(buf) - pos - 1);
        assert(n > 0);
        pos += n;
        char *body = strstr(buf, "\r\n\r\n");
        if (!body) continue;
        if (test == 2) break;
        char *len = strcasestr(buf, "content-length: ");
        assert(len);
        if (strlen(body + 4) >= strtoul(len + 16, NULL, 10)) break;
    }
    assert(strstr(buf, "Authorization: Bearer fixture"));
    if (test == 1) {
        assert(strstr(buf, "multipart/form-data") && strstr(buf, "name=\"net_policy\"\r\n\r\nnone"));
        assert(strstr(buf, "name=\"engine\"\r\n\r\ntitanarum") && strstr(buf, "ARGON-EXTRACT-ME"));
    } else if (test == 2) {
        assert(!strncmp(buf, "GET ", 4));
    } else {
        assert(strstr(buf, "X-Analysis-Engine: titanarum") && strstr(buf, "X-Timeout-Ms: "));
        assert(strstr(buf, "X-Input-SHA256: " DIGEST) && strstr(buf, "\r\n\r\nARGON-EXTRACT-ME"));
    }
    if (test == 3) usleep(200000);
    else dprintf(fd, "HTTP/1.1 %d Test\r\nContent-Type: %s\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
                 test == 1 ? 202 : test == 4 ? 302 : 200, test == 5 ? "text/plain" : "application/json; charset=utf-8",
                 strlen(reply), reply);
    close(fd);
    close(listener);
}

int main(int argc, char **argv)
{
    (void)argv;
    int expected[] = {0,0,0,1,2,2,2};
    for (int i = 0; i < 7; i++) {
        int s = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in a = {.sin_family=AF_INET, .sin_addr.s_addr=htonl(INADDR_LOOPBACK)};
        socklen_t sz = sizeof(a);
        assert(!bind(s, (void *)&a, sz) && !getsockname(s, (void *)&a, &sz) && !listen(s, 1));
        char url[128];
        snprintf(url, sizeof(url), "http://127.0.0.1:%u/scan", ntohs(a.sin_port));
        if (argc > 1) {
            puts(url);
            fflush(stdout);
            serve(s, 0);
            return 0;
        }
        pid_t pid = fork();
        assert(pid >= 0);
        if (!pid) { serve(s, i); _exit(0); }
        close(s);
        unsigned char out[2048];
        size_t used = 0;
        int rc = ca_http(i == 1 ? 2 : i == 2 ? 0 : 1, url, "fixture", "titanarum", DIGEST,
                         (const unsigned char *)"ARGON-EXTRACT-ME", 16, 0, 500, i == 3 ? 80 : 2000,
                         out, i == 6 ? 10 : sizeof(out), &used);
        int status;
        assert(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && !WEXITSTATUS(status));
        assert(rc == expected[i]);
        if (!rc) assert(used == strlen(reply) && !memcmp(out, reply, used));
        else assert(!used);
    }
    puts("7 transport cases passed");
}
