/*
 * Stibnite preload shim: defines the libc entry points and asks the policy
 * engine (src/preload.zig) before forwarding to the real implementation.
 *
 *   Linux:  LD_PRELOAD=libstibnite_preload.so, real symbols via dlsym(RTLD_NEXT)
 *   macOS:  DYLD_INSERT_LIBRARIES=libstibnite_preload.dylib, __DATA,__interpose
 *
 * Environment:
 *   STIBNITE_POLICY  policy file (stibnite eval format). Unreadable or invalid
 *                    -> the process exits with status 126 (fail closed).
 *   STIBNITE_LOG     "stderr" or a file path; one JSON line per decision.
 *   STIBNITE_CLOCK   "virtual": clock_gettime(CLOCK_REALTIME) returns the
 *                    deterministic virtual clock (policy epoch / tick-ms).
 *
 * Licensed under the MIT License.
 */
#undef _FORTIFY_SOURCE
#if !defined(__APPLE__)
#define _GNU_SOURCE 1
#endif

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

/* ---- engine (src/preload.zig, src/interceptor.zig) ---- */
int32_t stibnite_preload_apply_policy(const char *text, size_t len, char *err, size_t err_len);
int32_t stibnite_preload_decide_open(const char *path, int32_t flags, int32_t dirfd, int32_t is_openat,
                                     int32_t pid, char *log, size_t cap, size_t *log_len);
int32_t stibnite_preload_decide_connect(int32_t fd, const void *addr, uint32_t addrlen, int32_t pid,
                                        char *log, size_t cap, size_t *log_len);
int32_t stibnite_intercept_clock_gettime(int64_t *out_sec, int64_t *out_nsec);

/* ---- real functions ---- */
#if defined(__APPLE__)
/* Inside the interposing image, calls bind to the original functions. */
#define WRAP(name) stibnite_wrap_##name
#define REAL(name) name
#define HAVE_REAL(name) 1
#else
#define WRAP(name) name
#define REAL(name) real_##name
#define HAVE_REAL(name) (real_##name != NULL)
typedef int (*open_fn)(const char *, int, ...);
typedef int (*openat_fn)(int, const char *, int, ...);
typedef int (*open2_fn)(const char *, int);
typedef int (*openat2_fn)(int, const char *, int);
typedef int (*creat_fn)(const char *, mode_t);
typedef FILE *(*fopen_fn)(const char *, const char *);
typedef int (*connect_fn)(int, const struct sockaddr *, socklen_t);
typedef int (*clock_gettime_fn)(clockid_t, struct timespec *);
static open_fn real_open, real_open64;
static openat_fn real_openat, real_openat64;
static open2_fn real___open_2, real___open64_2;
static openat2_fn real___openat_2, real___openat64_2;
static creat_fn real_creat, real_creat64;
static fopen_fn real_fopen, real_fopen64;
static connect_fn real_connect;
static clock_gettime_fn real_clock_gettime;
#endif

/* libc headers mark path and timespec arguments nonnull, which lets the
 * compiler drop NULL checks. Callers can still pass NULL, so test through
 * an opaque helper (the build also uses -fno-delete-null-pointer-checks). */
__attribute__((noinline)) static int is_null(const void *p) {
    const void *volatile v = p;
    return v == NULL;
}

static pthread_once_t init_once = PTHREAD_ONCE_INIT;
static int log_fd = -1;
static int virtual_clock = 0;
/* Set while the shim itself runs, so libc calls it makes (realpath,
 * getcwd, reading the policy) are forwarded without a decision. */
static __thread int in_shim = 0;

static void die(const char *what, const char *detail) {
    char msg[512];
    int n = snprintf(msg, sizeof msg, "stibnite: %s%s%s; refusing to run unsandboxed\n", what,
                     detail ? ": " : "", detail ? detail : "");
    if (n > 0) (void)!write(2, msg, (size_t)n < sizeof msg ? (size_t)n : sizeof msg - 1);
    _exit(126);
}

static int real_open_plain(const char *path, int flags, mode_t mode) {
#if defined(__APPLE__)
    return open(path, flags, mode);
#else
    if (!real_open) {
        errno = ENOSYS;
        return -1;
    }
    return real_open(path, flags, mode);
#endif
}

static void init(void) {
    in_shim++;
#if !defined(__APPLE__)
    real_open = (open_fn)dlsym(RTLD_NEXT, "open");
    real_open64 = (open_fn)dlsym(RTLD_NEXT, "open64");
    real_openat = (openat_fn)dlsym(RTLD_NEXT, "openat");
    real_openat64 = (openat_fn)dlsym(RTLD_NEXT, "openat64");
    real___open_2 = (open2_fn)dlsym(RTLD_NEXT, "__open_2");
    real___open64_2 = (open2_fn)dlsym(RTLD_NEXT, "__open64_2");
    real___openat_2 = (openat2_fn)dlsym(RTLD_NEXT, "__openat_2");
    real___openat64_2 = (openat2_fn)dlsym(RTLD_NEXT, "__openat64_2");
    real_creat = (creat_fn)dlsym(RTLD_NEXT, "creat");
    real_creat64 = (creat_fn)dlsym(RTLD_NEXT, "creat64");
    real_fopen = (fopen_fn)dlsym(RTLD_NEXT, "fopen");
    real_fopen64 = (fopen_fn)dlsym(RTLD_NEXT, "fopen64");
    real_connect = (connect_fn)dlsym(RTLD_NEXT, "connect");
    real_clock_gettime = (clock_gettime_fn)dlsym(RTLD_NEXT, "clock_gettime");
#endif
    const char *logp = getenv("STIBNITE_LOG");
    if (logp && *logp) {
        if (strcmp(logp, "stderr") == 0) {
            log_fd = 2;
        } else {
            log_fd = real_open_plain(logp, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
            if (log_fd < 0) die("cannot open STIBNITE_LOG", strerror(errno));
        }
    }
    const char *clk = getenv("STIBNITE_CLOCK");
    virtual_clock = clk && strcmp(clk, "virtual") == 0;

    const char *pol = getenv("STIBNITE_POLICY");
    if (pol && *pol) {
        int fd = real_open_plain(pol, O_RDONLY | O_CLOEXEC, 0);
        if (fd < 0) die("cannot open STIBNITE_POLICY", strerror(errno));
        size_t cap = 1 << 20, len = 0;
        char *text = malloc(cap);
        if (!text) die("out of memory reading STIBNITE_POLICY", NULL);
        for (;;) {
            ssize_t r = read(fd, text + len, cap - len);
            if (r < 0 && errno == EINTR) continue;
            if (r < 0) die("cannot read STIBNITE_POLICY", strerror(errno));
            if (r == 0) break;
            len += (size_t)r;
            if (len == cap) die("STIBNITE_POLICY is larger than 1 MiB", NULL);
        }
        close(fd);
        char err[256] = {0};
        if (stibnite_preload_apply_policy(text, len, err, sizeof err) != 0) die("invalid STIBNITE_POLICY", err);
        free(text);
    }
    in_shim--;
}

static void ensure_init(void) { pthread_once(&init_once, init); }

static void emit(const char *line, size_t n) {
    if (log_fd < 0 || n == 0) return;
    while (n > 0) {
        ssize_t w = write(log_fd, line, n);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) return;
        line += w;
        n -= (size_t)w;
    }
}

/* Directory that `dirfd` refers to, or NULL. */
static const char *dirfd_path(int dirfd, char *out) {
#if defined(__APPLE__)
    if (fcntl(dirfd, F_GETPATH, out) == 0) return out;
    return NULL;
#else
    char proc[64];
    snprintf(proc, sizeof proc, "/proc/self/fd/%d", dirfd);
    ssize_t n = readlink(proc, out, PATH_MAX - 1);
    if (n <= 0 || out[0] != '/') return NULL;
    out[n] = 0;
    return out;
#endif
}

/* Resolve what the kernel will actually open: absolute, with symlinks in
 * existing components followed. Falls back to the lexical path (the engine
 * canonicalizes it) when resolution is impossible. */
static const char *resolve_path(const char *path, int dirfd, char *out, char *tmp) {
    if (is_null(path) || !*path) return path;
    const char *abs = path;
    if (path[0] != '/') {
        char base[PATH_MAX];
        const char *dir = dirfd == AT_FDCWD ? getcwd(base, sizeof base) : dirfd_path(dirfd, base);
        if (!dir) return path; /* engine fails closed on unresolved dirfds */
        if ((size_t)snprintf(tmp, PATH_MAX, "%s/%s", dir, path) >= PATH_MAX) return path;
        abs = tmp;
    }
    if (realpath(abs, out)) return out;
    /* Target does not exist yet (O_CREAT): resolve the parent. */
    const char *slash = strrchr(abs, '/');
    if (!slash) return abs;
    char parent[PATH_MAX];
    size_t plen = (size_t)(slash - abs);
    if (plen == 0) return abs;
    if (plen >= sizeof parent) return abs;
    memcpy(parent, abs, plen);
    parent[plen] = 0;
    char real_parent[PATH_MAX];
    if (!realpath(parent, real_parent)) return abs;
    if ((size_t)snprintf(out, PATH_MAX, "%s/%s", strcmp(real_parent, "/") == 0 ? "" : real_parent, slash + 1) >= PATH_MAX)
        return abs;
    return out;
}

/* 1 = forward to the real call, 0 = denied (errno set). */
static int gate_open(const char *path, int flags, int dirfd, int is_openat) {
    if (in_shim) return 1;
    ensure_init();
    int saved = errno;
    in_shim++;
    char out[PATH_MAX], tmp[PATH_MAX], log[4096];
    size_t n = 0;
    const char *judged = resolve_path(path, dirfd, out, tmp);
    int ok = stibnite_preload_decide_open(judged, flags, dirfd, is_openat, (int32_t)getpid(), log, sizeof log, &n);
    emit(log, n);
    in_shim--;
    errno = ok ? saved : EACCES;
    return ok;
}

static int gate_connect(int fd, const struct sockaddr *addr, socklen_t len) {
    if (in_shim) return 1;
    ensure_init();
    int saved = errno;
    in_shim++;
    char log[4096];
    size_t n = 0;
    int ok = stibnite_preload_decide_connect(fd, addr, (uint32_t)len, (int32_t)getpid(), log, sizeof log, &n);
    emit(log, n);
    in_shim--;
    errno = ok ? saved : ECONNREFUSED;
    return ok;
}

#if defined(O_TMPFILE)
#define NEEDS_MODE(f) (((f) & O_CREAT) != 0 || ((f) & O_TMPFILE) == O_TMPFILE)
#else
#define NEEDS_MODE(f) (((f) & O_CREAT) != 0)
#endif

#define TAKE_MODE(last)                                                                                          \
    mode_t mode = 0;                                                                                             \
    if (NEEDS_MODE(flags)) {                                                                                     \
        va_list ap;                                                                                              \
        va_start(ap, last);                                                                                      \
        mode = (mode_t)va_arg(ap, int);                                                                          \
        va_end(ap);                                                                                              \
    }

#define NOSYS(ret)                                                                                               \
    do {                                                                                                         \
        errno = ENOSYS;                                                                                          \
        return ret;                                                                                              \
    } while (0)

int WRAP(open)(const char *path, int flags, ...) {
    TAKE_MODE(flags);
    if (!gate_open(path, flags, AT_FDCWD, 0)) return -1;
    if (!HAVE_REAL(open)) NOSYS(-1);
    return REAL(open)(path, flags, mode);
}

int WRAP(openat)(int dirfd, const char *path, int flags, ...) {
    TAKE_MODE(flags);
    if (!gate_open(path, flags, dirfd, 1)) return -1;
    if (!HAVE_REAL(openat)) NOSYS(-1);
    return REAL(openat)(dirfd, path, flags, mode);
}

int WRAP(creat)(const char *path, mode_t mode) {
    if (!gate_open(path, O_WRONLY | O_CREAT | O_TRUNC, AT_FDCWD, 0)) return -1;
    if (!HAVE_REAL(creat)) NOSYS(-1);
    return REAL(creat)(path, mode);
}

int WRAP(connect)(int fd, const struct sockaddr *addr, socklen_t len) {
    if (!gate_connect(fd, addr, len)) return -1;
    if (!HAVE_REAL(connect)) NOSYS(-1);
    return REAL(connect)(fd, addr, len);
}

int WRAP(clock_gettime)(clockid_t clk, struct timespec *ts) {
    if (!in_shim) ensure_init();
    if (virtual_clock && clk == CLOCK_REALTIME && !in_shim) {
        int64_t sec = 0, nsec = 0;
        if (is_null(ts) || stibnite_intercept_clock_gettime(&sec, &nsec) != 0) {
            errno = EFAULT;
            return -1;
        }
        ts->tv_sec = (time_t)sec;
        ts->tv_nsec = (long)nsec;
        return 0;
    }
    if (!HAVE_REAL(clock_gettime)) NOSYS(-1);
    return REAL(clock_gettime)(clk, ts);
}

static int fopen_flags(const char *mode) {
    if (is_null(mode)) return O_RDONLY;
    int plus = strchr(mode, '+') != NULL;
    switch (mode[0]) {
    case 'w': return (plus ? O_RDWR : O_WRONLY) | O_CREAT | O_TRUNC;
    case 'a': return (plus ? O_RDWR : O_WRONLY) | O_CREAT | O_APPEND;
    default: return plus ? O_RDWR : O_RDONLY;
    }
}

/* Both glibc and Apple's libc open fopen's file through an internal call
 * that symbol interposition cannot see, so fopen is gated itself. */
FILE *WRAP(fopen)(const char *path, const char *mode) {
    if (!gate_open(path, fopen_flags(mode), AT_FDCWD, 0)) return NULL;
    if (!HAVE_REAL(fopen)) NOSYS(NULL);
    return REAL(fopen)(path, mode);
}

#if defined(__APPLE__)

#define INTERPOSE(replacement, original)                                                                         \
    __attribute__((used)) static const struct {                                                                 \
        const void *replacement;                                                                                 \
        const void *original;                                                                                    \
    } stibnite_interpose_##original __attribute__((section("__DATA,__interpose"))) = {                           \
        (const void *)(uintptr_t)&replacement, (const void *)(uintptr_t)&original}

INTERPOSE(stibnite_wrap_open, open);
INTERPOSE(stibnite_wrap_openat, openat);
INTERPOSE(stibnite_wrap_creat, creat);
INTERPOSE(stibnite_wrap_connect, connect);
INTERPOSE(stibnite_wrap_clock_gettime, clock_gettime);
INTERPOSE(stibnite_wrap_fopen, fopen);

#else /* glibc / musl: extra entry points that do not go through open() */

int open64(const char *path, int flags, ...) {
    TAKE_MODE(flags);
    if (!gate_open(path, flags, AT_FDCWD, 0)) return -1;
    if (!real_open64) NOSYS(-1);
    return real_open64(path, flags, mode);
}

int openat64(int dirfd, const char *path, int flags, ...) {
    TAKE_MODE(flags);
    if (!gate_open(path, flags, dirfd, 1)) return -1;
    if (!real_openat64) NOSYS(-1);
    return real_openat64(dirfd, path, flags, mode);
}

/* _FORTIFY_SOURCE variants (glibc). */
int __open_2(const char *path, int flags) {
    if (!gate_open(path, flags, AT_FDCWD, 0)) return -1;
    if (!real___open_2) NOSYS(-1);
    return real___open_2(path, flags);
}

int __open64_2(const char *path, int flags) {
    if (!gate_open(path, flags, AT_FDCWD, 0)) return -1;
    if (!real___open64_2) NOSYS(-1);
    return real___open64_2(path, flags);
}

int __openat_2(int dirfd, const char *path, int flags) {
    if (!gate_open(path, flags, dirfd, 1)) return -1;
    if (!real___openat_2) NOSYS(-1);
    return real___openat_2(dirfd, path, flags);
}

int __openat64_2(int dirfd, const char *path, int flags) {
    if (!gate_open(path, flags, dirfd, 1)) return -1;
    if (!real___openat64_2) NOSYS(-1);
    return real___openat64_2(dirfd, path, flags);
}

int creat64(const char *path, mode_t mode) {
    if (!gate_open(path, O_WRONLY | O_CREAT | O_TRUNC, AT_FDCWD, 0)) return -1;
    if (!real_creat64) NOSYS(-1);
    return real_creat64(path, mode);
}

FILE *fopen64(const char *path, const char *mode) {
    if (!gate_open(path, fopen_flags(mode), AT_FDCWD, 0)) return NULL;
    if (!real_fopen64) NOSYS(NULL);
    return real_fopen64(path, mode);
}

#endif

__attribute__((constructor)) static void stibnite_preload_ctor(void) { ensure_init(); }
