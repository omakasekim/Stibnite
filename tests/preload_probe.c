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
 *   probe now                    time() and gettimeofday() seconds
 *   probe deep DIR NAME          create NAME below DIR in a directory whose
 *                                path is longer than PATH_MAX, by relative path
 *   probe reuse OTHER FILE       close every descriptor above 2, create FILE,
 *                                open OTHER a few times, report FILE's size
 *   probe forks FILE             fork while other threads are opening FILE;
 *                                each child opens FILE too
 *
 * Prints "ok ..." and exits 0, or "err ERRNO strerror" and exits 1. */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/wait.h>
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

static const char *spin_path;

static void *spin(void *arg) {
    (void)arg;
    for (;;) {
        int fd = open(spin_path, O_RDONLY);
        if (fd >= 0) close(fd);
    }
    return NULL;
}

/* A child that inherits a held lock hangs in open(); SIGALRM ends it. */
static int forks(const char *path) {
    pthread_t t;
    spin_path = path;
    for (int i = 0; i < 4; i++)
        if (pthread_create(&t, NULL, spin, NULL) != 0) return report(-1);
    int hung = 0;
    for (int i = 0; i < 300 && hung == 0; i++) {
        pid_t pid = fork();
        if (pid < 0) return report(-1);
        if (pid == 0) {
            alarm(5);
            int fd = open(path, O_RDONLY);
            _exit(fd >= 0 ? 0 : 1);
        }
        int st = 0;
        waitpid(pid, &st, 0);
        if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) hung++;
    }
    printf(hung ? "err hung child\n" : "ok\n");
    fflush(stdout);
    _exit(hung ? 1 : 0);
}

static int deep(const char *dir, const char *name) {
    char seg[201];
    memset(seg, 'd', 200);
    seg[200] = 0;
    if (chdir(dir) != 0) return report(-1);
    for (int i = 0; i < 25; i++) {
        if (mkdir(seg, 0755) != 0 || chdir(seg) != 0) return report(-1);
    }
    return report(open(name, O_WRONLY | O_CREAT, 0644));
}

static int reuse(const char *other, const char *file) {
    for (int fd = 3; fd < 4096; fd++) close(fd);
    int fd[8];
    for (int i = 0; i < 8; i++) fd[i] = open(file, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    /* Also take over high numbers, where a shim might have moved its log. */
    for (int i = 10; i < 200; i++) dup2(fd[0], i);
    for (int i = 0; i < 5; i++) (void)!open(other, O_RDONLY);
    struct stat st;
    if (fd[0] < 0 || fstat(fd[0], &st) != 0) return report(-1);
    printf("ok size %lld\n", (long long)st.st_size);
    return 0;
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
    if (strcmp(op, "forks") == 0 && argc == 3) return forks(argv[2]);
    if (strcmp(op, "deep") == 0 && argc == 4) return deep(argv[2], argv[3]);
    if (strcmp(op, "reuse") == 0 && argc == 4) return reuse(argv[2], argv[3]);
    if (strcmp(op, "now") == 0) {
        struct timeval tv;
        time_t t = time(NULL);
        if (gettimeofday(&tv, NULL) != 0) return report(-1);
        printf("ok %lld %lld\n", (long long)t, (long long)tv.tv_sec);
        return 0;
    }
    if (strcmp(op, "clock") == 0) {
        struct timespec ts;
        if (clock_gettime(CLOCK_REALTIME, &ts) != 0) return report(-1);
        printf("ok %lld\n", (long long)ts.tv_sec);
        return 0;
    }
    return 2;
}
