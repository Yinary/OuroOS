// 定向回归测试：wait4/waitid rusage、waitid(infop=NULL) 返回 0、getrusage maxrss/minflt、/proc/<pid>/stat 记账字段。
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static int fail(const char *msg) {
    fprintf(stderr, "FAIL: %s (errno=%d)\n", msg, errno);
    return 1;
}

struct proc_stat_fields {
    long fields[51]; // proc(5) 字段 3..=53（索引 0 对应字段 3 状态字符的占位，仅解析数值字段）
    char state;
    int count;
};

static int read_self_stat(struct proc_stat_fields *out) {
    int fd = open("/proc/self/stat", O_RDONLY);
    if (fd < 0) {
        return -1;
    }
    char buf[1024];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) {
        return -1;
    }
    buf[n] = '\0';

    char *rparen = strrchr(buf, ')');
    if (!rparen || rparen[1] != ' ') {
        return -1;
    }
    char *p = rparen + 2;
    out->state = *p;
    p++;
    if (*p != ' ') {
        return -1;
    }
    p++;

    int idx = 1; // 索引 0 为 state（字段 3），索引 1 起为字段 4..=53
    memset(out->fields, 0, sizeof(out->fields));
    while (*p && *p != '\n') {
        while (*p == ' ') {
            p++;
        }
        if (!*p || *p == '\n') {
            break;
        }
        if (idx >= 51) {
            return -1;
        }
        char *end = NULL;
        out->fields[idx++] = strtol(p, &end, 10);
        if (end == p) {
            return -1;
        }
        p = end;
    }
    out->count = idx + 2; // 加上 pid 与 (comm)
    return 0;
}

static void touch_pages(void *ptr, size_t pages) {
    volatile unsigned char *p = (volatile unsigned char *)ptr;
    for (size_t i = 0; i < pages; i++) {
        p[i * 4096] = (unsigned char)(i & 0xff);
    }
}

static pid_t spawn_touch_child(size_t pages, int exit_code) {
    pid_t pid = fork();
    if (pid == 0) {
        void *mem = mmap(NULL, pages * 4096, PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (mem == MAP_FAILED) {
            _exit(99);
        }
        touch_pages(mem, pages);
        _exit(exit_code);
    }
    return pid;
}

int main(void) {
    // 1. getrusage(RUSAGE_SELF) maxrss 与 minflt 跟踪，以及 munmap 后峰值单调不减
    struct rusage ru_before, ru_after, ru_unmap;
    if (getrusage(RUSAGE_SELF, &ru_before) != 0) {
        return fail("getrusage(RUSAGE_SELF) before");
    }
    if (ru_before.ru_maxrss <= 0) {
        return fail("initial ru_maxrss must be > 0");
    }

    const size_t self_pages = 512; // 2 MiB
    void *buf = mmap(NULL, self_pages * 4096, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (buf == MAP_FAILED) {
        return fail("mmap 2 MiB failed");
    }
    touch_pages(buf, self_pages);

    if (getrusage(RUSAGE_SELF, &ru_after) != 0) {
        return fail("getrusage(RUSAGE_SELF) after");
    }
    if (ru_after.ru_maxrss < ru_before.ru_maxrss + (long)(self_pages * 4)) {
        fprintf(stderr, "before=%ld after=%ld\n", ru_before.ru_maxrss, ru_after.ru_maxrss);
        return fail("ru_maxrss did not grow by touched pages");
    }
    if (ru_after.ru_minflt < ru_before.ru_minflt + (long)self_pages) {
        fprintf(stderr, "minflt before=%ld after=%ld\n", ru_before.ru_minflt, ru_after.ru_minflt);
        return fail("ru_minflt did not grow by touched pages");
    }

    // 2. /proc/self/stat 53 字段校验及 vsize/rss/minflt/num_threads 实时同步
    struct proc_stat_fields st1, st2, st3;
    if (read_self_stat(&st1) != 0) {
        return fail("read /proc/self/stat #1");
    }
    if (st1.count != 53) {
        fprintf(stderr, "stat field count=%d (expected 53)\n", st1.count);
        return fail("/proc/self/stat field count mismatch");
    }
    // proc(5): 字段 N 对应 st.fields[N - 3]
    long minflt1 = st1.fields[10 - 3];
    long num_threads1 = st1.fields[20 - 3];
    long vsize1 = st1.fields[23 - 3];
    long rss1 = st1.fields[24 - 3];
    if (num_threads1 != 1 || minflt1 < (long)self_pages || vsize1 <= 0 || rss1 < (long)self_pages) {
        fprintf(stderr, "st1: minflt=%ld threads=%ld vsize=%ld rss=%ld\n",
                minflt1, num_threads1, vsize1, rss1);
        return fail("/proc/self/stat initial values invalid");
    }

    const size_t extra_pages = 256; // 1 MiB
    void *extra = mmap(NULL, extra_pages * 4096, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (extra == MAP_FAILED) {
        return fail("mmap extra 1 MiB failed");
    }
    touch_pages(extra, extra_pages);
    if (read_self_stat(&st2) != 0) {
        return fail("read /proc/self/stat #2");
    }
    long vsize2 = st2.fields[23 - 3];
    long rss2 = st2.fields[24 - 3];
    if (vsize2 < vsize1 + (long)(extra_pages * 4096) || rss2 < rss1 + (long)extra_pages) {
        fprintf(stderr, "vsize %ld->%ld rss %ld->%ld\n", vsize1, vsize2, rss1, rss2);
        return fail("/proc/self/stat vsize/rss did not increase");
    }

    if (munmap(extra, extra_pages * 4096) != 0 || munmap(buf, self_pages * 4096) != 0) {
        return fail("munmap failed");
    }
    if (read_self_stat(&st3) != 0) {
        return fail("read /proc/self/stat #3");
    }
    if (st3.fields[23 - 3] >= vsize2 || st3.fields[24 - 3] >= rss2) {
        return fail("/proc/self/stat vsize/rss did not shrink after munmap");
    }
    if (getrusage(RUSAGE_SELF, &ru_unmap) != 0) {
        return fail("getrusage(RUSAGE_SELF) after munmap");
    }
    if (ru_unmap.ru_maxrss < ru_after.ru_maxrss) {
        return fail("ru_maxrss must not decrease after munmap");
    }

    // 3. wait4 填充 rusage、非法 rusage 指针返 EFAULT，以及 RUSAGE_CHILDREN.ru_maxrss 取最大值
    pid_t pid_a = spawn_touch_child(256, 11); // 1 MiB
    if (pid_a < 0) {
        return fail("fork child A");
    }
    int status = 0;
    errno = 0;
    long r = syscall(SYS_wait4, pid_a, &status, 0, (void *)0x10);
    if (r != -1 || errno != EFAULT) {
        fprintf(stderr, "wait4 bad rusage: r=%ld errno=%d\n", r, errno);
        return fail("wait4 bad rusage should return EFAULT");
    }
    struct rusage ru_a;
    memset(&ru_a, 0, sizeof(ru_a));
    r = syscall(SYS_wait4, pid_a, &status, 0, &ru_a);
    if (r != pid_a || !WIFEXITED(status) || WEXITSTATUS(status) != 11) {
        return fail("wait4 child A status/pid mismatch");
    }
    if (ru_a.ru_maxrss < 1024 || ru_a.ru_minflt < 256) {
        fprintf(stderr, "child A: maxrss=%ld minflt=%ld\n", ru_a.ru_maxrss, ru_a.ru_minflt);
        return fail("wait4 child A rusage too small");
    }

    pid_t pid_b = spawn_touch_child(1024, 22); // 4 MiB
    if (pid_b < 0) {
        return fail("fork child B");
    }
    struct rusage ru_b;
    memset(&ru_b, 0, sizeof(ru_b));
    r = syscall(SYS_wait4, pid_b, &status, 0, &ru_b);
    if (r != pid_b || !WIFEXITED(status) || WEXITSTATUS(status) != 22) {
        return fail("wait4 child B status/pid mismatch");
    }
    if (ru_b.ru_maxrss < 4096 || ru_b.ru_maxrss <= ru_a.ru_maxrss || ru_b.ru_minflt < 1024) {
        fprintf(stderr, "child B: maxrss=%ld minflt=%ld\n", ru_b.ru_maxrss, ru_b.ru_minflt);
        return fail("wait4 child B rusage mismatch");
    }

    pid_t pid_c = spawn_touch_child(256, 33); // 1 MiB
    if (pid_c < 0) {
        return fail("fork child C");
    }
    struct rusage ru_c;
    memset(&ru_c, 0, sizeof(ru_c));
    r = syscall(SYS_wait4, pid_c, &status, 0, &ru_c);
    if (r != pid_c || !WIFEXITED(status) || WEXITSTATUS(status) != 33) {
        return fail("wait4 child C status/pid mismatch");
    }

    struct rusage ru_children;
    if (getrusage(RUSAGE_CHILDREN, &ru_children) != 0) {
        return fail("getrusage(RUSAGE_CHILDREN)");
    }
    if (ru_children.ru_maxrss != ru_b.ru_maxrss) {
        fprintf(stderr, "children maxrss=%ld expected max(A=%ld,B=%ld,C=%ld)=%ld\n",
                ru_children.ru_maxrss, ru_a.ru_maxrss, ru_b.ru_maxrss, ru_c.ru_maxrss,
                ru_b.ru_maxrss);
        return fail("RUSAGE_CHILDREN.ru_maxrss must be max, not sum");
    }
    if (ru_children.ru_minflt < ru_a.ru_minflt + ru_b.ru_minflt + ru_c.ru_minflt) {
        return fail("RUSAGE_CHILDREN.ru_minflt must sum reaped children");
    }

    struct proc_stat_fields st4;
    if (read_self_stat(&st4) != 0) {
        return fail("read /proc/self/stat #4");
    }
    if (st4.fields[11 - 3] != ru_children.ru_minflt) {
        fprintf(stderr, "cminflt=%ld vs RUSAGE_CHILDREN.ru_minflt=%ld\n",
                st4.fields[11 - 3], ru_children.ru_minflt);
        return fail("/proc/self/stat cminflt mismatch");
    }

    // 4. waitid(infop=NULL) 必须返回 0 且支持第 5 参数 rusage（含 WNOWAIT 与 EFAULT）
    pid_t pid_d = spawn_touch_child(256, 44);
    if (pid_d < 0) {
        return fail("fork child D");
    }
    struct rusage ru_d;
    memset(&ru_d, 0, sizeof(ru_d));
    r = syscall(SYS_waitid, P_PID, (id_t)pid_d, NULL, WEXITED, &ru_d);
    if (r != 0) {
        fprintf(stderr, "waitid(infop=NULL) returned %ld (expected 0)\n", r);
        return fail("waitid with NULL infop must return 0");
    }
    if (ru_d.ru_maxrss < 1024 || ru_d.ru_minflt < 256) {
        fprintf(stderr, "waitid child D: maxrss=%ld minflt=%ld\n", ru_d.ru_maxrss, ru_d.ru_minflt);
        return fail("waitid 5th arg rusage not populated");
    }
    errno = 0;
    r = syscall(SYS_waitid, P_PID, (id_t)pid_d, NULL, WEXITED, NULL);
    if (r != -1 || errno != ECHILD) {
        return fail("child D should already be reaped");
    }

    pid_t pid_e = spawn_touch_child(128, 55);
    if (pid_e < 0) {
        return fail("fork child E");
    }
    siginfo_t si;
    struct rusage ru_e;
    memset(&si, 0, sizeof(si));
    memset(&ru_e, 0, sizeof(ru_e));
    r = syscall(SYS_waitid, P_PID, (id_t)pid_e, &si, WEXITED | WNOWAIT, &ru_e);
    if (r != 0 || si.si_signo != SIGCHLD || si.si_code != CLD_EXITED ||
        si.si_pid != pid_e || si.si_status != 55 || ru_e.ru_minflt < 128) {
        return fail("waitid WNOWAIT siginfo/rusage mismatch");
    }
    errno = 0;
    r = syscall(SYS_waitid, P_PID, (id_t)pid_e, &si, WEXITED, (void *)0x10);
    if (r != -1 || errno != EFAULT) {
        return fail("waitid bad rusage should return EFAULT");
    }
    r = syscall(SYS_waitid, P_PID, (id_t)pid_e, NULL, WEXITED, NULL);
    if (r != 0) {
        return fail("waitid final reap of child E failed");
    }

    printf("wait_rusage: all checks passed\n");
    return 0;
}
