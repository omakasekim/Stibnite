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
 *   STIBNITE_CLOCK   "virtual": clock_gettime(CLOCK_REALTIME), time() and
 *                    gettimeofday() return the deterministic virtual clock
 *                    (policy epoch / tick-ms).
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
#include <sys/time.h>
#include <time.h>
#include <unistd.h>
#if defined(__APPLE__)
#include <sys/attr.h>
#endif

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

/* ---- engine (src/preload.zig, src/interceptor.zig) ---- */
int32_t stibnite_preload_apply_policy(const char *text, size_t len, char *err, size_t err_len);
int32_t stibnite_preload_decide_open(const char *path, int32_t flags, int32_t dirfd, int32_t is_openat,
                                     int32_t pid, char *log, size_t cap, size_t *log_len);
int32_t stibnite_preload_decide_connect(int32_t fd, const void *addr, uint32_t addrlen, int32_t pid,
                                        char *log, size_t cap, size_t *log_len);
void stibnite_preload_lock(void);
void stibnite_preload_unlock(void);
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
typedef time_t (*time_fn)(time_t *);
typedef int (*gettimeofday_fn)(struct timeval *, void *);
static open_fn real_open, real_open64;
static openat_fn real_openat, real_openat64;
static open2_fn real___open_2, real___open64_2;
static openat2_fn real___openat_2, real___openat64_2;
static creat_fn real_creat, real_creat64;
static fopen_fn real_fopen, real_fopen64;
static connect_fn real_connect;
static clock_gettime_fn real_clock_gettime;
static time_fn real_time;
static gettimeofday_fn real_gettimeofday;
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
/* Identity of the log file. Programs close or reuse descriptors they did not
 * open (closefrom, `exec 3>file`), so log_fd is checked before every write:
 * an audit line must never end up in a file of the program. Empty path: the
 * log is stderr or off. */
static char log_path[PATH_MAX];
static dev_t log_dev;
static ino_t log_ino;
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

/* Opens log_path on a high descriptor, out of the way of the program. */
static int open_log(void) {
    struct stat st;
    int fd = real_open_plain(log_path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
    if (fd < 0) return -1;
    int high = fcntl(fd, F_DUPFD_CLOEXEC, 200);
    if (high >= 0) {
        close(fd);
        fd = high;
    }
    if (fstat(fd, &st) != 0) {
        close(fd);
        return -1;
    }
    log_dev = st.st_dev;
    log_ino = st.st_ino;
    log_fd = fd;
    return 0;
}

static int log_is_ours(void) {
    struct stat st;
    return log_fd >= 0 && fstat(log_fd, &st) == 0 && st.st_dev == log_dev && st.st_ino == log_ino;
}

/* Child processes read the same variables, possibly after a chdir: a relative
 * name would then be missing or, worse, name some other file. */
static void export_absolute(const char *var, const char *value) {
    char abs[PATH_MAX];
    if (value[0] != '/' && realpath(value, abs)) (void)setenv(var, abs, 1);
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
    real_time = (time_fn)dlsym(RTLD_NEXT, "time");
    real_gettimeofday = (gettimeofday_fn)dlsym(RTLD_NEXT, "gettimeofday");
    /* musl has no public *64 functions; there the plain ones are the same. */
    if (!real_open64) real_open64 = real_open;
    if (!real_openat64) real_openat64 = real_openat;
    if (!real_creat64) real_creat64 = real_creat;
    if (!real_fopen64) real_fopen64 = real_fopen;
#endif
    /* Another thread may hold the engine lock at fork time; without this the
     * child would wait for it forever. */
    pthread_atfork(stibnite_preload_lock, stibnite_preload_unlock, stibnite_preload_unlock);
    const char *logp = getenv("STIBNITE_LOG");
    if (logp && *logp) {
        if (strcmp(logp, "stderr") == 0) {
            log_fd = 2;
        } else {
            char abs[PATH_MAX];
            if ((size_t)snprintf(log_path, sizeof log_path, "%s", logp) >= sizeof log_path)
                die("cannot open STIBNITE_LOG", strerror(ENAMETOOLONG));
            if (open_log() != 0) die("cannot open STIBNITE_LOG", strerror(errno));
            /* Keep an absolute name for reopening after a chdir. */
            if (realpath(log_path, abs)) memcpy(log_path, abs, strlen(abs) + 1);
            export_absolute("STIBNITE_LOG", logp);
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
        export_absolute("STIBNITE_POLICY", pol);
    }
    in_shim--;
}

static void ensure_init(void) { pthread_once(&init_once, init); }

static void emit(const char *line, size_t n) {
    if (n == 0) return;
    if (log_path[0] && !log_is_ours()) {
        stibnite_preload_lock();
        if (!log_is_ours()) {
            log_fd = -1; /* closed or taken over by the program: not ours to close */
            (void)open_log();
        }
        stibnite_preload_unlock();
    }
    if (log_fd < 0) return;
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

/* Canonical path of an existing file, as realpath(3). On macOS the kernel's
 * own full path is preferred: realpath keeps aliases of the same file such as
 * /System/Volumes/Data/Users/... and fails on /.vol/<dev>/<inode>. */
static const char *real_name(const char *abs, char *out) {
#if defined(__APPLE__)
    struct attrlist want;
    struct {
        uint32_t len;
        attrreference_t ref;
        char text[3 * PATH_MAX];
    } __attribute__((packed, aligned(4))) got;
    memset(&want, 0, sizeof want);
    want.bitmapcount = ATTR_BIT_MAP_COUNT;
    want.commonattr = ATTR_CMN_FULLPATH;
    if (getattrlist(abs, &want, &got, sizeof got, 0) == 0) {
        const char *full = (const char *)&got.ref + got.ref.attr_dataoffset;
        if (full[0] == '/' && got.ref.attr_length <= PATH_MAX) {
            memcpy(out, full, got.ref.attr_length);
            out[got.ref.attr_length - 1] = 0;
            return out;
        }
    }
#endif
    return realpath(abs, out);
}

/* Errors for which open(2) on the same path fails as well, so that judging
 * the lexical path is enough. */
static int open_fails_too(int e) { return e == ENOENT || e == ENOTDIR || e == EACCES || e == ELOOP; }

/* Resolve what the kernel will actually open: absolute, with every symlink
 * followed, including a final link to a file that does not exist yet (O_CREAT
 * creates its target). Returns a relative path, which the engine denies, when
 * the location cannot be determined. `out` and `tmp` hold PATH_MAX bytes. */
static const char *resolve_path(const char *path, int dirfd, char *out, char *tmp) {
    if (is_null(path) || !*path) return path;
    const char *abs = path;
    if (path[0] != '/') {
        char base[PATH_MAX];
        const char *dir = dirfd == AT_FDCWD ? getcwd(base, sizeof base) : dirfd_path(dirfd, base);
        if (!dir || dir[0] != '/') return path;
        if ((size_t)snprintf(tmp, PATH_MAX, "%s/%s", dir, path) >= PATH_MAX) return path;
        abs = tmp;
    }
    for (int hops = 0; hops < 40; hops++) {
        if (real_name(abs, out)) return out;
        if (errno != ENOENT) return open_fails_too(errno) ? abs : "unresolved";
        /* The target does not exist: resolve its parent directory. */
        size_t end = strlen(abs);
        while (end > 1 && abs[end - 1] == '/') end--;
        size_t start = end;
        while (start > 0 && abs[start - 1] != '/') start--;
        char name[PATH_MAX], parent[PATH_MAX], real_parent[PATH_MAX], target[PATH_MAX];
        if (end - start >= sizeof name || start >= sizeof parent) return "unresolved";
        memcpy(name, abs + start, end - start);
        name[end - start] = 0;
        if (!*name || strcmp(name, ".") == 0 || strcmp(name, "..") == 0) return abs;
        memcpy(parent, abs, start);
        parent[start] = 0;
        if (!real_name(parent, real_parent)) return open_fails_too(errno) ? abs : "unresolved";
        const char *prefix = strcmp(real_parent, "/") == 0 ? "" : real_parent;
        if ((size_t)snprintf(out, PATH_MAX, "%s/%s", prefix, name) >= PATH_MAX) return "unresolved";
        ssize_t n = readlink(out, target, sizeof target - 1);
        if (n <= 0) return out;
        /* A dangling symlink: go on with what it points to. */
        target[n] = 0;
        int len = target[0] == '/' ? snprintf(tmp, PATH_MAX, "%s", target)
                                   : snprintf(tmp, PATH_MAX, "%s/%s", prefix, target);
        if ((size_t)len >= PATH_MAX) return "unresolved";
        abs = tmp;
    }
    return "unresolved";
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

/* 1 and the virtual time, or 0 when the real clock is to be used. */
static int virtual_now(int64_t *sec, int64_t *nsec) {
    if (in_shim) return 0;
    ensure_init();
    return virtual_clock && stibnite_intercept_clock_gettime(sec, nsec) == 0;
}

static int is_wall_clock(clockid_t clk) {
#if defined(CLOCK_REALTIME_COARSE)
    if (clk == CLOCK_REALTIME_COARSE) return 1;
#endif
    return clk == CLOCK_REALTIME;
}

int WRAP(clock_gettime)(clockid_t clk, struct timespec *ts) {
    int64_t sec, nsec;
    if (is_wall_clock(clk) && virtual_now(&sec, &nsec)) {
        if (is_null(ts)) {
            errno = EFAULT;
            return -1;
        }
        ts->tv_sec = (time_t)sec;
        ts->tv_nsec = (long)nsec;
        return 0;
    }
    if (!in_shim) ensure_init();
    if (!HAVE_REAL(clock_gettime)) NOSYS(-1);
    return REAL(clock_gettime)(clk, ts);
}

time_t WRAP(time)(time_t *out) {
    int64_t sec, nsec;
    if (virtual_now(&sec, &nsec)) {
        if (!is_null(out)) *out = (time_t)sec;
        return (time_t)sec;
    }
    if (!HAVE_REAL(time)) NOSYS((time_t)-1);
    return REAL(time)(out);
}

int WRAP(gettimeofday)(struct timeval *restrict tv, void *restrict tz) {
    int64_t sec, nsec;
    if (!is_null(tv) && virtual_now(&sec, &nsec)) {
        tv->tv_sec = (time_t)sec;
        tv->tv_usec = (suseconds_t)(nsec / 1000);
        if (!is_null(tz)) memset(tz, 0, sizeof(struct timezone));
        return 0;
    }
    if (!in_shim) ensure_init();
    if (!HAVE_REAL(gettimeofday)) NOSYS(-1);
    return REAL(gettimeofday)(tv, tz);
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
INTERPOSE(stibnite_wrap_time, time);
INTERPOSE(stibnite_wrap_gettimeofday, gettimeofday);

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
