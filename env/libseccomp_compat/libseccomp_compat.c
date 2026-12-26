/*
 * libseccomp_compat.c - Android x86_64 seccomp compatibility preload library for glibc.
 *
 * Android's x86_64 app seccomp policy (SECCOMP_RET_TRAP / SIGSYS) blocks legacy
 * x86_64 syscalls that only exist on non-generic architectures (access, lstat,
 * unlink, rmdir, mkdir, rename, chmod, chown, lchown, symlink, link, pipe, dup2,
 * epoll_create, epoll_wait, poll, inotify_init, creat, mknod, utimes, select).
 * Preloaded via glibc's `--preload` CLI flag (never exported in LD_PRELOAD),
 * this library redirects those glibc entry points to their allowed *at / modern
 * Linux syscalls so the glibc core runs cleanly under Android 13+ seccomp.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stddef.h>
#include <sys/epoll.h>
#include <sys/select.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

static inline long raw_sc6(long n, long a1, long a2, long a3, long a4, long a5, long a6) {
    long ret;
    register long r10 __asm__("r10") = a4;
    register long r8  __asm__("r8")  = a5;
    register long r9  __asm__("r9")  = a6;
    __asm__ volatile(
        "syscall"
        : "=a"(ret)
        : "a"(n), "D"(a1), "S"(a2), "d"(a3), "r"(r10), "r"(r8), "r"(r9)
        : "rcx", "r11", "memory"
    );
    return ret;
}

static inline int sc_ret(long r) {
    if (r < 0 && r >= -4095) {
        errno = (int)(-r);
        return -1;
    }
    return (int)r;
}

int access(const char *path, int mode) {
    return sc_ret(raw_sc6(__NR_faccessat, AT_FDCWD, (long)path, mode, 0, 0, 0));
}
int __access(const char *path, int mode) __attribute__((alias("access")));

int unlink(const char *path) {
    return sc_ret(raw_sc6(__NR_unlinkat, AT_FDCWD, (long)path, 0, 0, 0, 0));
}

int rmdir(const char *path) {
    return sc_ret(raw_sc6(__NR_unlinkat, AT_FDCWD, (long)path, AT_REMOVEDIR, 0, 0, 0));
}

int mkdir(const char *path, mode_t mode) {
    return sc_ret(raw_sc6(__NR_mkdirat, AT_FDCWD, (long)path, mode, 0, 0, 0));
}

int rename(const char *oldpath, const char *newpath) {
    return sc_ret(raw_sc6(__NR_renameat, AT_FDCWD, (long)oldpath, AT_FDCWD, (long)newpath, 0, 0));
}

int chmod(const char *path, mode_t mode) {
    return sc_ret(raw_sc6(__NR_fchmodat, AT_FDCWD, (long)path, mode, 0, 0, 0));
}

int chown(const char *path, uid_t owner, gid_t group) {
    return sc_ret(raw_sc6(__NR_fchownat, AT_FDCWD, (long)path, owner, group, 0, 0));
}

int lchown(const char *path, uid_t owner, gid_t group) {
    return sc_ret(raw_sc6(__NR_fchownat, AT_FDCWD, (long)path, owner, group, AT_SYMLINK_NOFOLLOW, 0));
}

int symlink(const char *target, const char *linkpath) {
    return sc_ret(raw_sc6(__NR_symlinkat, (long)target, AT_FDCWD, (long)linkpath, 0, 0, 0));
}

int link(const char *oldpath, const char *newpath) {
    return sc_ret(raw_sc6(__NR_linkat, AT_FDCWD, (long)oldpath, AT_FDCWD, (long)newpath, 0, 0));
}

int lstat(const char *path, struct stat *buf) {
    return sc_ret(raw_sc6(__NR_newfstatat, AT_FDCWD, (long)path, (long)buf, AT_SYMLINK_NOFOLLOW, 0, 0));
}

int lstat64(const char *path, struct stat64 *buf) {
    return sc_ret(raw_sc6(__NR_newfstatat, AT_FDCWD, (long)path, (long)buf, AT_SYMLINK_NOFOLLOW, 0, 0));
}

int __lxstat(int ver, const char *path, struct stat *buf) {
    (void)ver;
    return lstat(path, buf);
}

int __lxstat64(int ver, const char *path, struct stat64 *buf) {
    (void)ver;
    return lstat64(path, buf);
}

int creat(const char *path, mode_t mode) {
    return sc_ret(raw_sc6(__NR_openat, AT_FDCWD, (long)path, O_CREAT | O_WRONLY | O_TRUNC, mode, 0, 0));
}
int creat64(const char *path, mode_t mode) __attribute__((alias("creat")));

int mknod(const char *path, mode_t mode, dev_t dev) {
    return sc_ret(raw_sc6(__NR_mknodat, AT_FDCWD, (long)path, mode, (long)dev, 0, 0));
}

int pipe(int fds[2]) {
    return sc_ret(raw_sc6(__NR_pipe2, (long)fds, 0, 0, 0, 0, 0));
}

int dup2(int oldfd, int newfd) {
    if (oldfd == newfd) {
        long r = raw_sc6(__NR_fcntl, oldfd, F_GETFL, 0, 0, 0, 0);
        return r < 0 ? sc_ret(r) : newfd;
    }
    return sc_ret(raw_sc6(__NR_dup3, oldfd, newfd, 0, 0, 0, 0));
}
int __dup2(int oldfd, int newfd) __attribute__((alias("dup2")));

int epoll_create(int size) {
    if (size <= 0) {
        errno = EINVAL;
        return -1;
    }
    return sc_ret(raw_sc6(__NR_epoll_create1, 0, 0, 0, 0, 0, 0));
}

int epoll_wait(int epfd, struct epoll_event *events, int maxevents, int timeout) {
    return sc_ret(raw_sc6(__NR_epoll_pwait, epfd, (long)events, maxevents, timeout, 0, 8));
}

int poll(struct pollfd *fds, nfds_t nfds, int timeout) {
    struct timespec ts;
    struct timespec *tsp = NULL;
    if (timeout >= 0) {
        ts.tv_sec = timeout / 1000;
        ts.tv_nsec = (timeout % 1000) * 1000000L;
        tsp = &ts;
    }
    return sc_ret(raw_sc6(__NR_ppoll, (long)fds, (long)nfds, (long)tsp, 0, 8, 0));
}

int select(int nfds, fd_set *readfds, fd_set *writefds, fd_set *exceptfds, struct timeval *timeout) {
    struct timespec ts;
    struct timespec *tsp = NULL;
    if (timeout != NULL) {
        if (timeout->tv_sec < 0 || timeout->tv_usec < 0) {
            errno = EINVAL;
            return -1;
        }
        ts.tv_sec = timeout->tv_sec + timeout->tv_usec / 1000000;
        ts.tv_nsec = (timeout->tv_usec % 1000000) * 1000L;
        tsp = &ts;
    }
    struct {
        const void *ss;
        size_t ss_len;
    } sigdata = { NULL, 8 };
    return sc_ret(raw_sc6(__NR_pselect6, nfds, (long)readfds, (long)writefds, (long)exceptfds, (long)tsp, (long)&sigdata));
}

int utimes(const char *path, const struct timeval times[2]) {
    struct timespec ts[2];
    const struct timespec *tsp = NULL;
    if (times != NULL) {
        ts[0].tv_sec = times[0].tv_sec;
        ts[0].tv_nsec = times[0].tv_usec * 1000L;
        ts[1].tv_sec = times[1].tv_sec;
        ts[1].tv_nsec = times[1].tv_usec * 1000L;
        tsp = ts;
    }
    return sc_ret(raw_sc6(__NR_utimensat, AT_FDCWD, (long)path, (long)tsp, 0, 0, 0));
}

int inotify_init(void) {
    return sc_ret(raw_sc6(__NR_inotify_init1, 0, 0, 0, 0, 0, 0));
}
