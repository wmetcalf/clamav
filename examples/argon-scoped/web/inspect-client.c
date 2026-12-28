// Linux ModSecurity @inspectFile client. Pass only the generated file descriptor.
#define _GNU_SOURCE
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
static int inspect(const char *path)
{
    const char prefix[] = "/var/tmp/argon/";
    if (strncmp(path, prefix, sizeof(prefix) - 1) ||
        strchr(path + sizeof(prefix) - 1, '/')) return 2;
    int f = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    struct stat st;
    if (f < 0 || fstat(f, &st) || !S_ISREG(st.st_mode) || st.st_uid != geteuid()) return 2;
    int s                   = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    struct sockaddr_un addr = {.sun_family = AF_UNIX, .sun_path = "/run/argon/scan.sock"};
    if (s < 0 || connect(s, (struct sockaddr *)&addr, sizeof(addr))) return 2;
    char tag        = 'F';
    struct iovec io = {&tag, 1};
    union {
        struct cmsghdr align;
        unsigned char bytes[CMSG_SPACE(sizeof(int))];
    } control         = {0};
    struct msghdr msg = {.msg_iov = &io, .msg_iovlen = 1, .msg_control = control.bytes, .msg_controllen = sizeof(control.bytes)};
    struct cmsghdr *h = CMSG_FIRSTHDR(&msg);
    h->cmsg_level     = SOL_SOCKET;
    h->cmsg_type      = SCM_RIGHTS;
    h->cmsg_len       = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(h), &f, sizeof(f));
    if (sendmsg(s, &msg, MSG_NOSIGNAL) != 1 || read(s, &tag, 1) != 1) return 2;
    return tag == '0' ? 0 : tag == '1' ? 1
                                       : 2;
}
static void timeout_handler(int sig)
{
    (void)sig;
    ssize_t n = write(1, "0 inspection timeout\n", 21);
    (void)n;
    _exit(0);
}
int main(int argc, char **argv)
{
    signal(SIGALRM, timeout_handler);
    alarm(6);
    int v = argc == 2 ? inspect(argv[1]) : 2;
    alarm(0);
    puts(v == 0 ? "1 no match" : v == 1 ? "0 scan finding"
                                        : "0 incomplete inspection");
    return 0;
}
