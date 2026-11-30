// 定向回归测试：sigaltstack 线程隔离、MINSIGSTKSZ(ENOMEM)、SS_AUTODISARM、rt_sigreturn 恢复 uc_stack 与嵌套备用栈。
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <ucontext.h>
#include <unistd.h>

#ifndef SS_AUTODISARM
#define SS_AUTODISARM (1U << 31)
#endif

static int fail(const char *msg) {
    fprintf(stderr, "FAIL: %s (errno=%d)\n", msg, errno);
    return 1;
}

static unsigned char g_alt1[16384] __attribute__((aligned(16)));
static unsigned char g_alt2[16384] __attribute__((aligned(16)));
static unsigned char g_alt_thread[16384] __attribute__((aligned(16)));

static volatile int g_mode = 0;
static volatile int g_handler_err = 0;
static volatile int g_nested_hits = 0;

static int in_range(const void *p, const unsigned char *base, size_t size) {
    uintptr_t a = (uintptr_t)p;
    uintptr_t b = (uintptr_t)base;
    return a >= b && a < b + size;
}

static void sigusr1_handler(int sig, siginfo_t *info, void *uctx) {
    (void)sig;
    (void)info;
    volatile int local = 0;
    ucontext_t *uc = (ucontext_t *)uctx;

    if (g_mode == 1) {
        // 模式 1：普通 SA_ONSTACK，检查 SS_ONSTACK、EPERM，并改写 uc_stack 为 alt2
        if (!in_range((const void *)&local, g_alt1, sizeof(g_alt1))) {
            g_handler_err = 101;
            return;
        }
        stack_t cur;
        memset(&cur, 0, sizeof(cur));
        if (sigaltstack(NULL, &cur) != 0 || cur.ss_flags != SS_ONSTACK ||
            cur.ss_sp != g_alt1 || cur.ss_size != sizeof(g_alt1)) {
            g_handler_err = 102;
            return;
        }
        stack_t next = { .ss_sp = g_alt2, .ss_flags = 0, .ss_size = sizeof(g_alt2) };
        errno = 0;
        if (sigaltstack(&next, NULL) != -1 || errno != EPERM) {
            g_handler_err = 103;
            return;
        }
        stack_t dis = { .ss_sp = NULL, .ss_flags = SS_DISABLE, .ss_size = 0 };
        errno = 0;
        if (sigaltstack(&dis, NULL) != -1 || errno != EPERM) {
            g_handler_err = 104;
            return;
        }
        // 修改 ucontext->uc_stack，验证 rt_sigreturn 恢复为 alt2
        uc->uc_stack.ss_sp = g_alt2;
        uc->uc_stack.ss_size = sizeof(g_alt2);
        uc->uc_stack.ss_flags = 0;
    } else if (g_mode == 2) {
        // 模式 2：SS_AUTODISARM，进入 handler 后当前备用栈已被自动禁用，允许临时改设新栈
        if (!in_range((const void *)&local, g_alt1, sizeof(g_alt1))) {
            g_handler_err = 201;
            return;
        }
        stack_t cur;
        memset(&cur, 0, sizeof(cur));
        if (sigaltstack(NULL, &cur) != 0 || cur.ss_flags != SS_DISABLE ||
            cur.ss_sp != NULL || cur.ss_size != 0) {
            g_handler_err = 202;
            return;
        }
        stack_t tmp = { .ss_sp = g_alt2, .ss_flags = 0, .ss_size = sizeof(g_alt2) };
        if (sigaltstack(&tmp, NULL) != 0) {
            g_handler_err = 203;
            return;
        }
        // uc_stack 仍保存触发前的 alt1 + SS_AUTODISARM，rt_sigreturn 应恢复回它
    } else if (g_mode == 3) {
        // 模式 3：嵌套信号都在 alt1 上执行，内层 sigreturn 不得破坏外层 alt1
        if (!in_range((const void *)&local, g_alt1, sizeof(g_alt1))) {
            g_handler_err = 301;
            return;
        }
        raise(SIGUSR2);
        stack_t cur;
        memset(&cur, 0, sizeof(cur));
        if (sigaltstack(NULL, &cur) != 0 || cur.ss_flags != SS_ONSTACK ||
            cur.ss_sp != g_alt1) {
            g_handler_err = 302;
            return;
        }
    } else if (g_mode == 4) {
        // 模式 4：子线程独享 g_alt_thread
        if (!in_range((const void *)&local, g_alt_thread, sizeof(g_alt_thread))) {
            g_handler_err = 401;
            return;
        }
        stack_t cur;
        memset(&cur, 0, sizeof(cur));
        if (sigaltstack(NULL, &cur) != 0 || cur.ss_flags != SS_ONSTACK ||
            cur.ss_sp != g_alt_thread) {
            g_handler_err = 402;
            return;
        }
    }
}

static void sigusr2_handler(int sig, siginfo_t *info, void *uctx) {
    (void)sig;
    (void)info;
    (void)uctx;
    volatile int local = 0;
    if (!in_range((const void *)&local, g_alt1, sizeof(g_alt1))) {
        g_handler_err = 351;
        return;
    }
    stack_t cur;
    memset(&cur, 0, sizeof(cur));
    if (sigaltstack(NULL, &cur) != 0 || cur.ss_flags != SS_ONSTACK ||
        cur.ss_sp != g_alt1) {
        g_handler_err = 352;
        return;
    }
    g_nested_hits++;
}

static void *worker_thread(void *arg) {
    (void)arg;
    // 新线程（CLONE_THREAD|CLONE_VM）不得继承父线程备用栈，初始必须为 SS_DISABLE
    stack_t init;
    memset(&init, 0xff, sizeof(init));
    if (sigaltstack(NULL, &init) != 0 || init.ss_flags != SS_DISABLE ||
        init.ss_sp != NULL || init.ss_size != 0) {
        return (void *)(intptr_t)410;
    }

    stack_t ts = { .ss_sp = g_alt_thread, .ss_flags = 0, .ss_size = sizeof(g_alt_thread) };
    if (sigaltstack(&ts, NULL) != 0) {
        return (void *)(intptr_t)411;
    }

    g_mode = 4;
    g_handler_err = 0;
    pid_t tid = (pid_t)syscall(SYS_gettid);
    if (syscall(SYS_tgkill, getpid(), tid, SIGUSR1) != 0) {
        return (void *)(intptr_t)412;
    }
    if (g_handler_err != 0) {
        return (void *)(intptr_t)g_handler_err;
    }

    stack_t after;
    memset(&after, 0, sizeof(after));
    if (sigaltstack(NULL, &after) != 0 || after.ss_sp != g_alt_thread ||
        after.ss_flags != 0 || after.ss_size != sizeof(g_alt_thread)) {
        return (void *)(intptr_t)413;
    }
    return NULL;
}

int main(void) {
    // 1. 初始状态与参数校验（MINSIGSTKSZ -> ENOMEM，非法标志 -> EINVAL）
    stack_t old;
    memset(&old, 0xff, sizeof(old));
    if (sigaltstack(NULL, &old) != 0 || old.ss_flags != SS_DISABLE ||
        old.ss_sp != NULL || old.ss_size != 0) {
        return fail("initial sigaltstack should be SS_DISABLE");
    }

    stack_t bad_zero = { .ss_sp = g_alt1, .ss_flags = 0, .ss_size = 0 };
    errno = 0;
    if (sigaltstack(&bad_zero, NULL) != -1 || errno != ENOMEM) {
        return fail("ss_size=0 with flags=0 must fail with ENOMEM");
    }

    stack_t too_small = { .ss_sp = g_alt1, .ss_flags = 0, .ss_size = (size_t)MINSIGSTKSZ - 1 };
    errno = 0;
    if (sigaltstack(&too_small, NULL) != -1 || errno != ENOMEM) {
        return fail("ss_size=MINSIGSTKSZ-1 must fail with ENOMEM");
    }

    stack_t bad_onstack = { .ss_sp = g_alt1, .ss_flags = SS_ONSTACK, .ss_size = sizeof(g_alt1) };
    errno = 0;
    if (sigaltstack(&bad_onstack, NULL) != -1 || errno != EINVAL) {
        return fail("SS_ONSTACK input must fail with EINVAL");
    }

    stack_t bad_combo = {
        .ss_sp = g_alt1,
        .ss_flags = (int)(SS_DISABLE | SS_AUTODISARM),
        .ss_size = sizeof(g_alt1),
    };
    errno = 0;
    if (sigaltstack(&bad_combo, NULL) != -1 || errno != EINVAL) {
        return fail("SS_DISABLE|SS_AUTODISARM must fail with EINVAL");
    }

    // 刚好等于 MINSIGSTKSZ 应成功
    stack_t exact_min = { .ss_sp = g_alt1, .ss_flags = 0, .ss_size = (size_t)MINSIGSTKSZ };
    if (sigaltstack(&exact_min, NULL) != 0) {
        return fail("ss_size=MINSIGSTKSZ should succeed");
    }
    stack_t dis = { .ss_sp = NULL, .ss_flags = SS_DISABLE, .ss_size = 0 };
    if (sigaltstack(&dis, &old) != 0 || old.ss_sp != g_alt1 ||
        old.ss_size != (size_t)MINSIGSTKSZ || old.ss_flags != 0) {
        return fail("disable after exact MINSIGSTKSZ mismatch");
    }

    // 安装 SIGUSR1 / SIGUSR2 (SA_SIGINFO | SA_ONSTACK)
    struct sigaction sa1, sa2;
    memset(&sa1, 0, sizeof(sa1));
    sa1.sa_sigaction = sigusr1_handler;
    sa1.sa_flags = SA_SIGINFO | SA_ONSTACK;
    if (sigaction(SIGUSR1, &sa1, NULL) != 0) {
        return fail("sigaction SIGUSR1");
    }
    memset(&sa2, 0, sizeof(sa2));
    sa2.sa_sigaction = sigusr2_handler;
    sa2.sa_flags = SA_SIGINFO | SA_ONSTACK;
    if (sigaction(SIGUSR2, &sa2, NULL) != 0) {
        return fail("sigaction SIGUSR2");
    }

    // 2. SA_ONSTACK + SS_ONSTACK + EPERM + rt_sigreturn 恢复 uc_stack 为 alt2
    stack_t s1 = { .ss_sp = g_alt1, .ss_flags = 0, .ss_size = sizeof(g_alt1) };
    if (sigaltstack(&s1, NULL) != 0) {
        return fail("install alt1");
    }
    g_mode = 1;
    g_handler_err = 0;
    if (raise(SIGUSR1) != 0 || g_handler_err != 0) {
        fprintf(stderr, "mode 1 handler_err=%d\n", g_handler_err);
        return fail("mode 1 SA_ONSTACK/uc_stack restore");
    }
    stack_t after1;
    memset(&after1, 0, sizeof(after1));
    if (sigaltstack(NULL, &after1) != 0 || after1.ss_sp != g_alt2 ||
        after1.ss_size != sizeof(g_alt2) || after1.ss_flags != 0) {
        fprintf(stderr, "after1: sp=%p size=%zu flags=%d\n",
                after1.ss_sp, after1.ss_size, after1.ss_flags);
        return fail("rt_sigreturn did not restore modified uc_stack");
    }

    // 3. SS_AUTODISARM：投递自动禁用，handler 可重设，rt_sigreturn 恢复原 SS_AUTODISARM 登记
    stack_t s_auto = {
        .ss_sp = g_alt1,
        .ss_flags = (int)SS_AUTODISARM,
        .ss_size = sizeof(g_alt1),
    };
    if (sigaltstack(&s_auto, NULL) != 0) {
        return fail("install SS_AUTODISARM");
    }
    stack_t chk;
    if (sigaltstack(NULL, &chk) != 0 || chk.ss_flags != (int)SS_AUTODISARM ||
        chk.ss_sp != g_alt1 || chk.ss_size != sizeof(g_alt1)) {
        return fail("query SS_AUTODISARM mismatch");
    }
    g_mode = 2;
    g_handler_err = 0;
    if (raise(SIGUSR1) != 0 || g_handler_err != 0) {
        fprintf(stderr, "mode 2 handler_err=%d\n", g_handler_err);
        return fail("mode 2 SS_AUTODISARM handler");
    }
    stack_t after2;
    memset(&after2, 0, sizeof(after2));
    if (sigaltstack(NULL, &after2) != 0 || after2.ss_sp != g_alt1 ||
        after2.ss_size != sizeof(g_alt1) || after2.ss_flags != (int)SS_AUTODISARM) {
        fprintf(stderr, "after2: sp=%p size=%zu flags=0x%x\n",
                after2.ss_sp, after2.ss_size, (unsigned)after2.ss_flags);
        return fail("rt_sigreturn did not restore SS_AUTODISARM altstack");
    }

    // 4. 嵌套信号在备用栈上执行，内层 rt_sigreturn 不破坏外层备用栈
    if (sigaltstack(&s1, NULL) != 0) {
        return fail("reinstall alt1 for nesting");
    }
    g_mode = 3;
    g_handler_err = 0;
    g_nested_hits = 0;
    if (raise(SIGUSR1) != 0 || g_handler_err != 0 || g_nested_hits != 1) {
        fprintf(stderr, "mode 3 handler_err=%d nested_hits=%d\n", g_handler_err, g_nested_hits);
        return fail("mode 3 nested altstack delivery");
    }
    stack_t after3;
    if (sigaltstack(NULL, &after3) != 0 || after3.ss_sp != g_alt1 ||
        after3.ss_size != sizeof(g_alt1) || after3.ss_flags != 0) {
        return fail("after3 altstack corrupted");
    }

    // 5. 多线程独立备用栈隔离（主线程保持 alt1，子线程初态 SS_DISABLE 且独立使用 g_alt_thread）
    pthread_t th;
    if (pthread_create(&th, NULL, worker_thread, NULL) != 0) {
        return fail("pthread_create");
    }
    void *tret = NULL;
    if (pthread_join(th, &tret) != 0 || tret != NULL) {
        fprintf(stderr, "worker_thread failed: %ld\n", (long)(intptr_t)tret);
        return fail("worker_thread altstack isolation");
    }
    stack_t after4;
    if (sigaltstack(NULL, &after4) != 0 || after4.ss_sp != g_alt1 ||
        after4.ss_size != sizeof(g_alt1) || after4.ss_flags != 0) {
        return fail("main thread altstack modified by worker thread");
    }

    printf("sigaltstack: all checks passed\n");
    return 0;
}
