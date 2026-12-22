/* Small program run under the preload shim by tests/preload_e2e.sh. It makes
 * one libc call and reports the result:
 *
 *   probe open PATH r|w|c        open(PATH, O_RDONLY | O_WRONLY | O_WRONLY|O_CREAT|O_TRUNC, 0644)
 *   probe open2 PATH r|w         two-argument open with runtime flags
 *                                (__open_2 / __open64_2 when built with _FORTIFY_SOURCE)
 *   probe openat DIR NAME r|c    openat on a directory descriptor
 *   probe creat PATH
 *   probe fopen PATH MODE
 *   probe connect IP PORT        IPv4 or IPv6 literal
 *   probe clock                  clock_gettime(CLOCK_REALTIME) seconds
 *
 * Prints "ok ..." and exits 0, or "err ERRNO strerror" and exits 1. */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static int report(int rc) {
    if (rc < 0) {
        int e = errno;
        printf("err %d %s\n", e, strerror(e));
        return 1;
    }
    printf("ok %d\n", rc);
    return 0;
}

static int mode_flags(const char *m) {
    switch (m[0]) {
    case 'w': return O_WRONLY;
    case 'c': return O_WRONLY | O_CREAT | O_TRUNC;
    default: return O_RDONLY;
    }
}

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    const char *op = argv[1];
    if (strcmp(op, "open") == 0 && argc == 4) return report(open(argv[2], mode_flags(argv[3]), 0644));
    if (strcmp(op, "open2") == 0 && argc == 4) {
        int flags = mode_flags(argv[3]) & ~(O_CREAT | O_TRUNC);
        return report(open(argv[2], flags));
    }
    if (strcmp(op, "openat") == 0 && argc == 5) {
        int dfd = open(argv[2], O_RDONLY | O_DIRECTORY);
        if (dfd < 0) return report(dfd);
        return report(openat(dfd, argv[3], mode_flags(argv[4]), 0644));
    }
    if (strcmp(op, "creat") == 0 && argc == 3) return report(creat(argv[2], 0644));
    if (strcmp(op, "fopen") == 0 && argc == 4) {
        FILE *f = fopen(argv[2], argv[3]);
        if (!f) return report(-1);
        fclose(f);
        return report(0);
    }
    if (strcmp(op, "connect") == 0 && argc == 4) {
        int port = atoi(argv[3]);
        struct sockaddr_storage ss;
        memset(&ss, 0, sizeof ss);
        socklen_t len;
        int fam;
        if (strchr(argv[2], ':')) {
            struct sockaddr_in6 *a = (struct sockaddr_in6 *)&ss;
            fam = a->sin6_family = AF_INET6;
            a->sin6_port = htons((uint16_t)port);
            if (inet_pton(AF_INET6, argv[2], &a->sin6_addr) != 1) return 2;
            len = sizeof *a;
        } else {
            struct sockaddr_in *a = (struct sockaddr_in *)&ss;
            fam = a->sin_family = AF_INET;
            a->sin_port = htons((uint16_t)port);
            if (inet_pton(AF_INET, argv[2], &a->sin_addr) != 1) return 2;
            len = sizeof *a;
        }
#if defined(__APPLE__)
        ((struct sockaddr *)&ss)->sa_len = (uint8_t)len;
#endif
        int s = socket(fam, SOCK_STREAM, 0);
        if (s < 0) return report(s);
        int rc = connect(s, (struct sockaddr *)&ss, len);
        close(s);
        return report(rc);
    }
    if (strcmp(op, "clock") == 0) {
        struct timespec ts;
        if (clock_gettime(CLOCK_REALTIME, &ts) != 0) return report(-1);
        printf("ok %lld\n", (long long)ts.tv_sec);
        return 0;
    }
    return 2;
}
