/* fcntl 异步 I/O 通知（F_SETOWN/F_GETOWN/F_SETOWN_EX/F_GETOWN_EX/F_SETSIG/F_GETSIG、O_ASYNC、SIGIO）定向测试。 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(expr)                                                            \
    do {                                                                       \
        if (!(expr)) {                                                         \
            fprintf(stderr, "FAIL line %d: %s (errno=%d)\n", __LINE__, #expr,  \
                    errno);                                                    \
            return 1;                                                          \
        }                                                                      \
    } while (0)

static volatile sig_atomic_t got_sigio = 0;
static volatile sig_atomic_t got_rtsig = 0;
static volatile sig_atomic_t got_code = 0;
static volatile sig_atomic_t got_fd = -1;
static volatile long got_band = 0;

static void on_sigio(int sig) {
    (void)sig;
    got_sigio++;
}

static void on_rtsig(int sig, siginfo_t *si, void *uc) {
    (void)sig;
    (void)uc;
    got_rtsig++;
    got_code = si->si_code;
    got_fd = si->si_fd;
    got_band = si->si_band;
}

static int test_pipe_async(void) {
    int p[2];
    CHECK(pipe(p) == 0);

    pid_t me = getpid();
    pid_t tid = (pid_t)syscall(SYS_gettid);

    /* 默认 owner=0, sig=0 */
    CHECK(fcntl(p[0], F_GETOWN) == 0);
    CHECK(fcntl(p[0], F_GETSIG) == 0);

    struct f_owner_ex ex = {0};
    CHECK(fcntl(p[0], F_GETOWN_EX, &ex) == 0 && ex.pid == 0);

    /* F_SETOWN / F_GETOWN */
    CHECK(fcntl(p[0], F_SETOWN, me) == 0);
    CHECK(fcntl(p[0], F_GETOWN) == me);
    CHECK(fcntl(p[0], F_GETOWN_EX, &ex) == 0 && ex.type == F_OWNER_PID && ex.pid == me);

    /* dup 共享异步属主 */
    int dup_r = dup(p[0]);
    CHECK(dup_r >= 0);
    CHECK(fcntl(dup_r, F_GETOWN) == me);
    close(dup_r);

    /* 开启 O_ASYNC，写入触发默认 SIGIO */
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_sigio;
    CHECK(sigaction(SIGIO, &sa, NULL) == 0);

    int fl = fcntl(p[0], F_GETFL);
    CHECK(fl >= 0);
    CHECK(fcntl(p[0], F_SETFL, fl | O_ASYNC) == 0);
    CHECK((fcntl(p[0], F_GETFL) & O_ASYNC) != 0);

    got_sigio = 0;
    CHECK(write(p[1], "A", 1) == 1);
    CHECK(got_sigio >= 1);
    char c = 0;
    CHECK(read(p[0], &c, 1) == 1 && c == 'A');

    /* F_SETSIG(SIGRTMIN+2) + F_SETOWN_EX(F_OWNER_TID) 验证 si_code/si_fd/si_band */
    int rtsig = SIGRTMIN + 2;
    struct sigaction sa_rt;
    memset(&sa_rt, 0, sizeof(sa_rt));
    sa_rt.sa_sigaction = on_rtsig;
    sa_rt.sa_flags = SA_SIGINFO;
    CHECK(sigaction(rtsig, &sa_rt, NULL) == 0);

    ex.type = F_OWNER_TID;
    ex.pid = tid;
    CHECK(fcntl(p[0], F_SETOWN_EX, &ex) == 0);
    struct f_owner_ex ex2 = {0};
    CHECK(fcntl(p[0], F_GETOWN_EX, &ex2) == 0 && ex2.type == F_OWNER_TID && ex2.pid == tid);
    CHECK(fcntl(p[0], F_SETSIG, rtsig) == 0);
    CHECK(fcntl(p[0], F_GETSIG) == rtsig);

    got_rtsig = 0;
    got_code = 0;
    got_fd = -1;
    got_band = 0;
    CHECK(write(p[1], "B", 1) == 1);
    CHECK(got_rtsig >= 1);
    CHECK(got_code == POLL_IN);
    CHECK(got_fd == p[0]);
    CHECK((got_band & POLLIN) != 0);
    CHECK(read(p[0], &c, 1) == 1 && c == 'B');

    /* 关闭 O_ASYNC 后不应再投递 */
    CHECK(fcntl(p[0], F_SETFL, fl & ~O_ASYNC) == 0);
    got_rtsig = 0;
    CHECK(write(p[1], "C", 1) == 1);
    CHECK(got_rtsig == 0);
    CHECK(read(p[0], &c, 1) == 1 && c == 'C');

    /* 非法参数校验 */
    errno = 0;
    CHECK(fcntl(p[0], F_SETSIG, 99) < 0 && errno == EINVAL);
    struct f_owner_ex bad = {.type = 99, .pid = me};
    errno = 0;
    CHECK(fcntl(p[0], F_SETOWN_EX, &bad) < 0 && errno == EINVAL);

    /* O_PATH 应返回 EBADF */
    int pfd = open("/dev/null", O_PATH);
    CHECK(pfd >= 0);
    errno = 0;
    CHECK(fcntl(pfd, F_GETOWN) < 0 && errno == EBADF);
    close(pfd);

    close(p[0]);
    close(p[1]);
    return 0;
}

static int test_socket_and_pty_async(void) {
    /* 1. socketpair O_ASYNC -> SIGIO */
    int sv[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_sigio;
    CHECK(sigaction(SIGIO, &sa, NULL) == 0);

    CHECK(fcntl(sv[0], F_SETOWN, getpid()) == 0);
    int fl = fcntl(sv[0], F_GETFL);
    CHECK(fcntl(sv[0], F_SETFL, fl | O_ASYNC) == 0);

    got_sigio = 0;
    CHECK(send(sv[1], "sock", 4, 0) == 4);
    CHECK(got_sigio >= 1);
    char buf[8];
    CHECK(recv(sv[0], buf, 4, 0) == 4 && memcmp(buf, "sock", 4) == 0);
    close(sv[0]);
    close(sv[1]);

    /* 2. PTY slave O_ASYNC -> SIGIO */
    int master = open("/dev/ptmx", O_RDWR | O_NOCTTY);
    CHECK(master >= 0);
    unsigned int ptn = 0;
    int unlock = 0;
    CHECK(ioctl(master, TIOCGPTN, &ptn) == 0);
    CHECK(ioctl(master, TIOCSPTLCK, &unlock) == 0);
    char path[64];
    snprintf(path, sizeof(path), "/dev/pts/%u", ptn);
    int slave = open(path, O_RDWR | O_NOCTTY);
    CHECK(slave >= 0);

    CHECK(fcntl(slave, F_SETOWN, getpid()) == 0);
    fl = fcntl(slave, F_GETFL);
    CHECK(fcntl(slave, F_SETFL, fl | O_ASYNC) == 0);

    got_sigio = 0;
    CHECK(write(master, "ok\n", 3) == 3);
    CHECK(got_sigio >= 1);
    CHECK(read(slave, buf, sizeof(buf)) == 3);

    close(slave);
    close(master);
    return 0;
}

static int test_pgrp_async(void) {
    int p[2], sync_p[2];
    CHECK(pipe(p) == 0);
    CHECK(pipe(sync_p) == 0);
    got_sigio = 0;
    pid_t child = fork();
    CHECK(child >= 0);
    if (child == 0) {
        close(p[1]);
        close(sync_p[0]);
        if (setpgid(0, 0) != 0) _exit(10);
        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = on_sigio;
        if (sigaction(SIGIO, &sa, NULL) != 0) _exit(11);

        struct f_owner_ex ex = {.type = F_OWNER_PGRP, .pid = getpid()};
        if (fcntl(p[0], F_SETOWN_EX, &ex) != 0) _exit(12);
        int fl = fcntl(p[0], F_GETFL);
        if (fcntl(p[0], F_SETFL, fl | O_ASYNC) != 0) _exit(13);

        if (write(sync_p[1], "R", 1) != 1) _exit(15);
        for (int i = 0; i < 200 && !got_sigio; i++) {
            struct pollfd pf = {.fd = -1};
            poll(&pf, 0, 10);
        }
        _exit(got_sigio ? 0 : 14);
    }
    close(p[0]);
    close(sync_p[1]);
    char tok = 0;
    CHECK(read(sync_p[0], &tok, 1) == 1 && tok == 'R');
    CHECK(write(p[1], "G", 1) == 1);
    int st = 0;
    CHECK(waitpid(child, &st, 0) == child);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0);
    close(p[1]);
    close(sync_p[0]);
    return 0;
}

int main(void) {
    if (test_pipe_async() != 0) return 1;
    if (test_socket_and_pty_async() != 0) return 2;
    if (test_pgrp_async() != 0) return 3;
    printf("fcntl_async_io ok\n");
    return 0;
}
