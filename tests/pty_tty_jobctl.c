/* 伪终端（PTY）、TTY 基础行规程与控制终端作业控制信号定向测试。 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

#define CHECK(expr)                                                            \
    do {                                                                       \
        if (!(expr)) {                                                         \
            fprintf(stderr, "FAIL line %d: %s (errno=%d)\n", __LINE__, #expr,  \
                    errno);                                                    \
            return 1;                                                          \
        }                                                                      \
    } while (0)

static volatile sig_atomic_t got_winch = 0;
static volatile sig_atomic_t got_int = 0;
static volatile sig_atomic_t got_hup = 0;

static void on_winch(int sig) {
    (void)sig;
    got_winch = 1;
}
static void on_int(int sig) {
    (void)sig;
    got_int = 1;
}
static void on_hup(int sig) {
    (void)sig;
    got_hup = 1;
}

static int test_pty_basic_and_ldisc(void) {
    int master = open("/dev/ptmx", O_RDWR | O_NOCTTY);
    CHECK(master >= 0);

    unsigned int ptn = 9999;
    CHECK(ioctl(master, TIOCGPTN, &ptn) == 0);

    int locked = -1;
    CHECK(ioctl(master, TIOCGPTLCK, &locked) == 0 && locked == 1);

    char slave_path[64];
    snprintf(slave_path, sizeof(slave_path), "/dev/pts/%u", ptn);

    /* 锁定态打开从端必须返回 EIO */
    errno = 0;
    CHECK(open(slave_path, O_RDWR | O_NOCTTY) < 0 && errno == EIO);

    /* statfs("/dev/pts") 应返回 DEVPTS_SUPER_MAGIC(0x1cd1) */
    struct statfs sfs;
    CHECK(statfs("/dev/pts", &sfs) == 0 && sfs.f_type == 0x1cd1);

    /* /dev/pts getdents64 应包含 ptmx 与当前 pts 编号 */
    DIR *d = opendir("/dev/pts");
    CHECK(d != NULL);
    int found_ptn = 0, found_ptmx = 0;
    char want_name[16];
    snprintf(want_name, sizeof(want_name), "%u", ptn);
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, want_name) == 0) found_ptn = 1;
        if (strcmp(de->d_name, "ptmx") == 0) found_ptmx = 1;
    }
    closedir(d);
    CHECK(found_ptn && found_ptmx);

    /* 解锁并打开从端 */
    int unlock = 0;
    CHECK(ioctl(master, TIOCSPTLCK, &unlock) == 0);
    CHECK(ioctl(master, TIOCGPTLCK, &locked) == 0 && locked == 0);

    int slave = open(slave_path, O_RDWR | O_NOCTTY);
    CHECK(slave >= 0);
    CHECK(isatty(master) == 1 && isatty(slave) == 1);

    /* /proc/self/fd/<slave> 指向 /dev/pts/<N> */
    char fdlink[64], target[64];
    snprintf(fdlink, sizeof(fdlink), "/proc/self/fd/%d", slave);
    ssize_t rl = readlink(fdlink, target, sizeof(target) - 1);
    CHECK(rl > 0);
    target[rl] = '\0';
    CHECK(strcmp(target, slave_path) == 0);

    /* 规范模式：行编辑 VERASE、ICRNL(\r->\n)、ECHO、OPOST|ONLCR */
    CHECK(fcntl(slave, F_SETFL, O_NONBLOCK) == 0);
    CHECK(write(master, "ab", 2) == 2);
    char buf[64];
    /* 未遇到换行前，规范模式从端无可读数据 */
    errno = 0;
    CHECK(read(slave, buf, sizeof(buf)) < 0 && errno == EAGAIN);

    /* 退格删掉 'b'，再输入 "c\r" -> 从端读到 "ac\n" */
    CHECK(write(master, "\x7f" "c\r", 3) == 3);
    struct pollfd pfd = {.fd = slave, .events = POLLIN};
    CHECK(poll(&pfd, 1, 200) == 1 && (pfd.revents & POLLIN));
    int avail = 0;
    CHECK(ioctl(slave, FIONREAD, &avail) == 0 && avail == 3);
    ssize_t n = read(slave, buf, sizeof(buf));
    CHECK(n == 3 && memcmp(buf, "ac\n", 3) == 0);

    /* VEOF (^D) 在空行产生 0 字节 EOF */
    CHECK(write(master, "\x04", 1) == 1);
    CHECK(read(slave, buf, sizeof(buf)) == 0);

    /* 排空主端回显，再验证从端 OPOST|ONLCR 写输出 */
    CHECK(ioctl(master, TCFLSH, TCOFLUSH) == 0);
    CHECK(write(slave, "hi\n", 3) == 3);
    int ep = epoll_create1(0);
    CHECK(ep >= 0);
    struct epoll_event ev = {.events = EPOLLIN, .data.fd = master}, got;
    CHECK(epoll_ctl(ep, EPOLL_CTL_ADD, master, &ev) == 0);
    CHECK(epoll_wait(ep, &got, 1, 200) == 1 && got.data.fd == master);
    close(ep);
    n = read(master, buf, sizeof(buf));
    CHECK(n == 4 && memcmp(buf, "hi\r\n", 4) == 0);

    /* 切换到 raw 模式（关闭 ICANON/ECHO/OPOST）：字节立即可读、不转换 \n */
    struct termios tio;
    CHECK(tcgetattr(slave, &tio) == 0);
    tio.c_lflag &= ~(ICANON | ECHO | ISIG);
    tio.c_oflag &= ~OPOST;
    CHECK(tcsetattr(slave, TCSANOW, &tio) == 0);
    CHECK(write(master, "xy", 2) == 2);
    n = read(slave, buf, sizeof(buf));
    CHECK(n == 2 && memcmp(buf, "xy", 2) == 0);
    CHECK(write(slave, "z\n", 2) == 2);
    n = read(master, buf, sizeof(buf));
    CHECK(n == 2 && memcmp(buf, "z\n", 2) == 0);

    close(slave);
    /* 关闭全部从端后主端 poll 应报 POLLHUP，read 报 EIO */
    struct pollfd mpfd = {.fd = master, .events = POLLIN};
    CHECK(poll(&mpfd, 1, 100) == 1 && (mpfd.revents & POLLHUP));
    errno = 0;
    CHECK(read(master, buf, sizeof(buf)) < 0 && errno == EIO);
    close(master);
    return 0;
}

static int test_job_control_and_signals(void) {
    int master = open("/dev/ptmx", O_RDWR | O_NOCTTY);
    CHECK(master >= 0);
    unsigned int ptn = 0;
    int unlock = 0;
    CHECK(ioctl(master, TIOCGPTN, &ptn) == 0);
    CHECK(ioctl(master, TIOCSPTLCK, &unlock) == 0);
    char slave_path[64];
    snprintf(slave_path, sizeof(slave_path), "/dev/pts/%u", ptn);

    int sync_p[2];
    CHECK(pipe(sync_p) == 0);

    pid_t child = fork();
    CHECK(child >= 0);
    if (child == 0) {
        close(master);
        close(sync_p[0]);
        /* 脱离旧控制终端并新建会话 */
        if (setsid() < 0) _exit(10);
        /* 未绑定控制终端前，/dev/tty 应返回 ENXIO */
        errno = 0;
        if (open("/dev/tty", O_RDWR) >= 0 || errno != ENXIO) _exit(11);

        /* 打开从端（带 O_NOCTTY），再用 TIOCSCTTY 绑定控制终端 */
        int slave = open(slave_path, O_RDWR | O_NOCTTY);
        if (slave < 0) _exit(12);
        if (ioctl(slave, TIOCSCTTY, 0) != 0) _exit(13);

        int ttyfd = open("/dev/tty", O_RDWR);
        if (ttyfd < 0) _exit(14);
        pid_t sid = -1;
        if (ioctl(ttyfd, TIOCGSID, &sid) != 0 || sid != getpid()) _exit(15);
        if (tcgetpgrp(ttyfd) != getpid()) _exit(16);

        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = on_winch;
        if (sigaction(SIGWINCH, &sa, NULL) != 0) _exit(17);
        sa.sa_handler = on_int;
        if (sigaction(SIGINT, &sa, NULL) != 0) _exit(18);
        sa.sa_handler = on_hup;
        if (sigaction(SIGHUP, &sa, NULL) != 0) _exit(19);

        /* 通知父进程已完成控制终端绑定 */
        if (write(sync_p[1], "R", 1) != 1) _exit(20);

        /* 等待 SIGWINCH 与 SIGINT */
        for (int i = 0; i < 200 && (!got_winch || !got_int); i++) {
            struct pollfd p = {.fd = -1};
            poll(&p, 0, 10);
        }
        if (!got_winch) _exit(21);
        if (!got_int) _exit(22);

        /* 验证后台子进程读控制终端收到 SIGTTIN 停止 */
        pid_t bg = fork();
        if (bg < 0) _exit(23);
        if (bg == 0) {
            if (setpgid(0, 0) != 0) _exit(30);
            char c = 0;
            (void)read(ttyfd, &c, 1);
            _exit(0);
        }
        (void)setpgid(bg, bg);
        int wst = 0;
        if (waitpid(bg, &wst, WUNTRACED) != bg) _exit(24);
        if (!WIFSTOPPED(wst) || WSTOPSIG(wst) != SIGTTIN) _exit(25);
        kill(bg, SIGKILL);
        waitpid(bg, &wst, 0);

        /* 通知父进程发送 ^Z（测试 SIGTSTP 停止） */
        if (write(sync_p[1], "Z", 1) != 1) _exit(26);
        /* 等待被 SIGTSTP 暂停后又被父进程 SIGCONT 恢复，再等主端关闭触发 SIGHUP */
        for (int i = 0; i < 300 && !got_hup; i++) {
            struct pollfd p = {.fd = -1};
            poll(&p, 0, 10);
        }
        if (!got_hup) _exit(27);

        /* 主端已关闭，读从端应立即返回 0 (EOF) */
        char eof_c = 0;
        if (read(slave, &eof_c, 1) != 0) _exit(28);
        close(ttyfd);
        close(slave);
        close(sync_p[1]);
        _exit(0);
    }

    close(sync_p[1]);
    char tok = 0;
    CHECK(read(sync_p[0], &tok, 1) == 1 && tok == 'R');

    /* 修改窗口大小触发 SIGWINCH */
    struct winsize ws = {.ws_row = 40, .ws_col = 120};
    CHECK(ioctl(master, TIOCSWINSZ, &ws) == 0);

    /* 主端写入 ^C 触发前台组 SIGINT */
    CHECK(write(master, "\x03", 1) == 1);

    /* 等待子进程进入 ^Z 阶段 */
    CHECK(read(sync_p[0], &tok, 1) == 1 && tok == 'Z');
    CHECK(write(master, "\x1a", 1) == 1);

    int st = 0;
    CHECK(waitpid(child, &st, WUNTRACED) == child);
    CHECK(WIFSTOPPED(st) && WSTOPSIG(st) == SIGTSTP);

    /* 恢复子进程并关闭主端触发 SIGHUP */
    CHECK(kill(child, SIGCONT) == 0);
    close(master);

    CHECK(waitpid(child, &st, 0) == child);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0);
    close(sync_p[0]);
    return 0;
}

int main(void) {
    if (test_pty_basic_and_ldisc() != 0) return 1;
    if (test_job_control_and_signals() != 0) return 2;
    printf("pty_tty_jobctl ok\n");
    return 0;
}
